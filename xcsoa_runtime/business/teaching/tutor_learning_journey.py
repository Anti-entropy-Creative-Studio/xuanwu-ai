"""Host journeys over the original Tutor/L1 journal; no new learner authority.

These are explicit host operations, never model-selected tools or grants. Course
relations, attachment bytes, practice conditions and corpus partitions must come
from their owning host ports. State and scheduling outputs remain candidates.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import PurePosixPath
import hashlib
import json
import math
import unicodedata

from xcsoa_runtime.context.runtime_sources import RuntimeSources
from xcsoa_runtime.business.teaching.vocabulary import canonical
from xcsoa_runtime.business.teaching.vocabulary import content_hash


@dataclass(frozen=True)
class LearningJourneyOptions:
    resolve_assignment: object = None
    read_attachment: object = None
    validate_attachment: object = None
    read_practice_conditions: object = None
    resolve_language_partition: object = None

    def __post_init__(self):
        if any(value is not None and not callable(value) for value in vars(self).values()):
            raise ValueError('HOST_LEARNING_PORT_REQUIRED')
        if (self.read_attachment is None) != (self.validate_attachment is None):
            raise ValueError('ATTACHMENT_READER_AND_VALIDATOR_REQUIRED')


def _time(value):
    result = datetime.fromisoformat(value) if type(value) is str else value
    if not isinstance(result, datetime) or result.tzinfo is None or result.utcoffset() is None:
        raise ValueError('AWARE_LEARNING_TIME_REQUIRED')
    return result.astimezone(timezone.utc)


def _nonempty(value):
    return type(value) is str and bool(value.strip())


def _serialized(method):
    @wraps(method)
    def call(self, *args, **kwargs):
        with self.tutor.controller.lock:
            return method(self, *args, **kwargs)
    return call


def validate_language_partition(existing, sample):
    """A frozen host group assignment prevents exact/normalized/group leakage.

    Grouping paraphrases and a genuinely held-out evaluation still require the
    corpus owner. This function neither creates real examples nor scores them.
    """
    required = {'partition', 'group_ref', 'content_sha256', 'normalized_sha256'}
    if (type(sample) is not dict or set(sample) != required
            or sample['partition'] not in ('CALIBRATION', 'TEST')
            or not all(_nonempty(sample[k]) for k in required - {'partition'})):
        raise ValueError('FROZEN_LANGUAGE_PARTITION_REQUIRED')
    for row in existing:
        if (row['partition'] != sample['partition'] and any(
                row[k] == sample[k] for k in ('group_ref', 'content_sha256', 'normalized_sha256'))):
            raise ValueError('HELD_OUT_LANGUAGE_LEAKAGE')
    return dict(sample)


def learning_metrics(observations):
    """Reduce revalidated practice observations; UNKNOWN never becomes zero.

    An independent success requires an observed correct attempt AND verified
    zero hints/answer exposure. Rates describe this evidence window, not an
    intervention's causal effect or the learner's permanent ability.
    """
    unique = {}
    for row in observations:
        key = content_hash([row['scope'], row['feedback_source'], row['question_id']])
        if key in unique and unique[key] != row:
            raise ValueError('CONFLICTING_PRACTICE_EVIDENCE')
        unique[key] = row
    rows = list(unique.values())
    assessed = [r for r in rows if r['correctness'] in ('CORRECT', 'INCORRECT')]
    known = [r for r in assessed if r['conditions']['status'] == 'SOURCE_BOUND'
             and r['conditions']['hint_count'] is not None]
    independent = [r for r in known if r['conditions']['hint_count'] == 0
                   and r['conditions']['answer_exposed'] is False]
    transfer = [r for r in known if r['conditions']['practice_kind'] == 'TRANSFER']
    def ratio(numerator, denominator):
        return dict(value=numerator / denominator if denominator else None,
                    numerator=numerator, denominator=denominator)
    timings = []
    for task in sorted({(r['lesson_ref'], r['question_id']) for r in rows}):
        current = [r for r in rows if (r['lesson_ref'], r['question_id']) == task]
        successes = [r for r in independent if r in current and r['correctness'] == 'CORRECT']
        if successes:
            start = min(_time(r['occurred_at']) for r in current)
            end = min(_time(r['occurred_at']) for r in successes)
            timings.append(dict(lesson_ref=task[0], question_id=task[1],
                                observed_seconds=(end - start).total_seconds()))
    return dict(schema='TUTOR_INDEPENDENCE_METRICS_V1', observation_count=len(rows),
        assessed_count=len(assessed), unknown_conditions_count=len(assessed) - len(known),
        independent_success_rate=ratio(sum(r['correctness'] == 'CORRECT' for r in independent), len(independent)),
        hint_dependency=ratio(sum(r['conditions']['hint_count'] > 0 or
                                 r['conditions']['answer_exposed'] is True for r in known), len(known)),
        transfer_success=ratio(sum(r in independent and r['correctness'] == 'CORRECT' for r in transfer), len(transfer)),
        time_to_independence=timings, coverage='CURRENT_AUTHORIZED_OBSERVATIONS_ONLY',
        learner_effect='NOT_EVALUATED', mastery='UNKNOWN')


class TutorLearningJourney:
    def __init__(self, tutor, sources, *, options=None):
        if type(sources) is not RuntimeSources:
            raise ValueError('ORIGINAL_RUNTIME_SOURCES_REQUIRED')
        if options is not None and type(options) is not LearningJourneyOptions:
            raise ValueError('HOST_LEARNING_OPTIONS_REQUIRED')
        self.tutor = tutor
        self.sources = sources
        self.journal = tutor.journal
        self.options = options or LearningJourneyOptions()

    def _scope(self, ctx):
        self.sources.require(ctx, 'READ')
        return list(RuntimeSources.scope_key(ctx))

    def _source(self, ctx, message_ref):
        self._scope(ctx)
        row = self.sources.read_message(ctx, 'chat-current', message_ref)
        if (type(row) is not dict or row.get('archival_status') != 'STORED'
                or row.get('member_id') != ctx.member_id or row.get('binding_id') != ctx.binding.binding_id
                or type(row.get('content')) is not str
                or hashlib.sha256(row['content'].encode()).hexdigest() != row.get('content_sha256')):
            raise ValueError('CURRENT_SELF_SOURCE_REQUIRED')
        anchor = {k: row[k] for k in ('source_ref', 'message_ref', 'source_version',
                                     'message_revision', 'content_sha256')}
        return row, anchor

    def _save(self, value, suffix='json'):
        raw = value if type(value) is bytes else canonical(value).encode()
        name = 'tutor_learning/' + hashlib.sha256(raw).hexdigest() + '.' + suffix
        path = self.journal.root / name
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('LEARNING_ARTIFACT_SYMLINK')
        if path.exists():
            if path.read_bytes() != raw:
                raise ValueError('LEARNING_ARTIFACT_DRIFT')
            return dict(ref=name, sha256=hashlib.sha256(raw).hexdigest())
        return self.journal.artifact(name, raw)

    def _load(self, ctx, ref):
        scope = self._scope(ctx)
        if type(ref) is not dict or set(ref) != {'ref', 'sha256'} or type(ref['ref']) is not str:
            raise ValueError('EXACT_LEARNING_ARTIFACT_REQUIRED')
        rel = PurePosixPath(ref['ref'])
        if rel.is_absolute() or '..' in rel.parts or len(rel.parts) != 2 or rel.parts[0] != 'tutor_learning':
            raise ValueError('LEARNING_ARTIFACT_SCOPE')
        path = self.journal.root / str(rel)
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('LEARNING_ARTIFACT_SYMLINK')
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != ref['sha256']:
            raise ValueError('LEARNING_ARTIFACT_DRIFT')
        value = json.loads(raw)
        if value['scope'] != scope:
            raise ValueError('LEARNING_MEMBER_SCOPE')
        self.sources.validate_dependencies(ctx, value['source_bindings'])
        return value

    def _assignment(self, ctx, assignment_ref):
        resolver = self.options.resolve_assignment
        if not callable(resolver):
            raise ValueError('ORIGINAL_ASSIGNMENT_OWNER_UNBOUND')
        value = resolver(ctx, assignment_ref)
        fields = {'assignment_ref', 'course_ref', 'lesson_ref', 'material_ref',
                  'material_sha256', 'source_bindings'}
        if (type(value) is not dict or set(value) != fields or value['assignment_ref'] != assignment_ref
                or not all(_nonempty(value[k]) for k in fields - {'source_bindings'})
                or not value['source_bindings']):
            raise ValueError('HOST_COURSE_ASSIGNMENT_REQUIRED')
        self.sources.validate_dependencies(ctx, value['source_bindings'])
        self.tutor._material(ctx, value['material_ref'], value['material_sha256'], value['lesson_ref'])
        return value

    @staticmethod
    def _same_assignment(current, original):
        # A later chat append changes coverage, not this exact course message.
        # Both sets of anchors still pass original-owner dependency checks.
        if {k: v for k, v in current.items() if k != 'source_bindings'} != {
                k: v for k, v in original.items() if k != 'source_bindings'}:
            return False
        left, right = current['source_bindings'], original['source_bindings']
        if len(left) != len(right):
            return False
        exact_message = {'source_ref', 'message_ref', 'message_revision', 'content_sha256', 'source_version'}
        for now, old in zip(left, right):
            if now == old:
                continue
            if (not exact_message <= now.keys() or not exact_message <= old.keys()
                    or type(now['source_version']) is not int or type(old['source_version']) is not int
                    or now['source_version'] < old['source_version']
                    or {k: v for k, v in now.items() if k != 'source_version'} != {
                        k: v for k, v in old.items() if k != 'source_version'}):
                return False
        return True

    @_serialized
    def submit_markdown(self, ctx, *, work_id, expected_revision, assignment_ref,
                        message_ref, filename, attachment_ref=None):
        """Intake exact inline UTF-8 bytes or original-owner attachment bytes.

        A filename is display metadata, never opened as a path. No front matter,
        code block, HTML or purported member identity is executed or trusted.
        """
        self._scope(ctx)  # denial before protected reads or an audit write
        writing = False
        try:
            binding = self._assignment(ctx, assignment_ref)
            self.tutor._current(ctx, work_id, expected_revision, binding['lesson_ref'])
            if (not _nonempty(filename) or not filename.lower().endswith('.md')
                    or any(c in filename for c in ('/', '\\')) or any(ord(c) < 32 for c in filename)):
                raise ValueError('MARKDOWN_FILENAME_REQUIRED')
            row, anchor = self._source(ctx, message_ref)
            attachment = None
            if attachment_ref is None:
                raw = row['content'].encode('utf-8')
                representation = 'EXACT_L1_INLINE_UTF8_NOT_ORIGINAL_ATTACHMENT'
            else:
                if not callable(self.options.read_attachment):
                    raise ValueError('ORIGINAL_ATTACHMENT_OWNER_UNBOUND')
                pack = self.options.read_attachment(ctx, anchor, attachment_ref)
                if (type(pack) is not dict or set(pack) != {'bytes', 'receipt'}
                        or type(pack['bytes']) is not bytes or type(pack['receipt']) is not dict):
                    raise ValueError('ORIGINAL_ATTACHMENT_BYTES_REQUIRED')
                raw, attachment = pack['bytes'], pack['receipt']
                if (attachment.get('attachment_ref') != attachment_ref
                        or attachment.get('content_sha256') != hashlib.sha256(raw).hexdigest()
                        or not ((type(attachment.get('file_version')) is int and attachment['file_version'] > 0)
                                or _nonempty(attachment.get('file_version')))
                        or self.options.validate_attachment(ctx, anchor, attachment) is not True):
                    raise ValueError('ORIGINAL_ATTACHMENT_BINDING_REQUIRED')
                representation = 'ORIGINAL_ATTACHMENT_BYTES'
            text = raw.decode('utf-8')
            if not text.strip() or '\x00' in text:
                raise ValueError('NONEMPTY_UTF8_MARKDOWN_REQUIRED')
            value = dict(schema='MARKDOWN_HOMEWORK_SUBMISSION_V1', scope=self._scope(ctx),
                work_id=work_id, input_revision=expected_revision, member_id=row['member_id'],
                binding=binding, submitted_at=_time(row['occurred_at']).isoformat(),
                version=row['message_revision'], filename=filename, representation=representation,
                submission_source=anchor, attachment=attachment, content_sha256=hashlib.sha256(raw).hexdigest(),
                byte_length=len(raw), source_bindings=[anchor, *binding['source_bindings']],
                status='RECEIVED_NOT_GRADED', mastery='UNKNOWN', permission_effect='NONE')
            # Recheck original owners before committing a derived receipt.
            if self._assignment(ctx, assignment_ref) != binding or self._source(ctx, message_ref)[1] != anchor:
                raise ValueError('SUBMISSION_SOURCE_CHANGED')
            self.tutor._current(ctx, work_id, expected_revision, binding['lesson_ref'])
            if attachment is not None and self.options.validate_attachment(ctx, anchor, attachment) is not True:
                raise ValueError('ORIGINAL_ATTACHMENT_BINDING_REQUIRED')
            writing = True
            value['bytes_ref'] = self._save(raw, 'md')
            receipt = self._save(value)
            self.journal.event('tutor_homework_received', receipt=receipt,
                               before_commit=lambda: self.sources.require(ctx, 'READ') is ctx)
            return dict(status=value['status'], submission=value, receipt=receipt)
        except (ValueError, TypeError, KeyError, UnicodeError, OSError) as exc:
            if writing and isinstance(exc, OSError):
                return dict(status='UNKNOWN', reason='RECEIPT_OR_AUDIT_PERSISTENCE_UNCERTAIN',
                            retry='RECONCILE_PRIVATE_JOURNAL_BEFORE_RETRY', content='WITHHELD')
            self.journal.event('tutor_homework_refused', reason='SOURCE_OR_SUBMISSION_REJECTED',
                               before_commit=lambda: self.sources.require(ctx, 'READ') is ctx)
            return dict(status='REFUSED', reason='SOURCE_OR_SUBMISSION_REJECTED', content='WITHHELD')

    @_serialized
    def read_submission(self, ctx, receipt):
        value = self._load(ctx, receipt)
        if value.get('schema') != 'MARKDOWN_HOMEWORK_SUBMISSION_V1':
            raise ValueError('HOMEWORK_RECEIPT_REQUIRED')
        def admit():
            if not self._same_assignment(self._assignment(ctx, value['binding']['assignment_ref']), value['binding']):
                raise ValueError('ASSIGNMENT_RELATION_CHANGED')
            if value['attachment'] is not None and (not callable(self.options.validate_attachment)
                    or self.options.validate_attachment(ctx, value['submission_source'], value['attachment']) is not True):
                raise ValueError('ORIGINAL_ATTACHMENT_BINDING_REQUIRED')
            # Owner callbacks may interleave source edits or member revocation.
            # Their earlier True never replaces the original fresh read fences.
            self._scope(ctx)
            self.sources.validate_dependencies(ctx, value['source_bindings'])
            self._scope(ctx)
        admit()
        ref = value['bytes_ref']
        expected = 'tutor_learning/' + value['content_sha256'] + '.md'
        if ref != dict(ref=expected, sha256=value['content_sha256']):
            raise ValueError('HOMEWORK_BYTES_BINDING')
        path = self.journal.root / expected
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('LEARNING_ARTIFACT_SYMLINK')
        raw = path.read_bytes()
        if len(raw) != value['byte_length'] or hashlib.sha256(raw).hexdigest() != value['content_sha256']:
            raise ValueError('HOMEWORK_BYTES_DRIFT')
        admit()
        return dict(submission=value, bytes=raw)

    @_serialized
    def baseline_hypothesis(self, ctx, message_ref):
        row, anchor = self._source(ctx, message_ref)
        value = dict(schema='LEARNER_SELF_REPORT_V1', scope=self._scope(ctx),
            member_id=ctx.member_id, reported_text=row['content'], reported_at=row['occurred_at'],
            status='SELF_REPORT_HYPOTHESIS', revisable=True, verified_skill=False,
            supersedable_by=['PROJECT_EVIDENCE', 'FOUNDER_REVIEW', 'MEMBER_CORRECTION'],
            source_bindings=[anchor], permission_effect='NONE', apply_status='NOT_APPLIED')
        self.sources.validate_dependencies(ctx, value['source_bindings'])
        return dict(hypothesis=value, receipt=self._save(value))

    @_serialized
    def bind_member_answer(self, ctx, *, context_ref, message_ref, expected_revision):
        """Host routes a natural reply to the question the member actually saw.

        The user supplies ordinary text. Ambiguous utterances remain unbound
        until the host's reply-to/confirmation route selects this operation.
        No generated JSON is substituted for the original L1 message.
        """
        self._scope(ctx)
        context = self.tutor._load(ctx, context_ref, expected_revision)
        work, view = self.tutor._current(ctx, context['work_id'], expected_revision, context['lesson_ref'])
        self.tutor._material(ctx, context['material_ref'], context['material_sha256'], context['lesson_ref'])
        row, anchor = self._source(ctx, message_ref)
        if (expected_revision <= context['input_revision'] or self.tutor.controller.focus != work['id']
                or work['state'] not in ('NEW', 'READY') or not row['content'].strip()
                or work['inputs'][-1]['message_ref'] != message_ref or work['inputs'][-1]['text'] != row['content']):
            raise ValueError('LATEST_EXPLICIT_MEMBER_ANSWER_REQUIRED')
        observed = [ob for ob in view['observations']
                    if ob.get('result', {}).get('tutor_context_ref') == context_ref]
        presented = any(event['kind'] == 'captured_result' and event.get('work_id') == work['id']
            and event.get('revision') == context['input_revision']
            and event.get('value', {}).get('kind') == 'final'
            and context['question']['prompt'] in event['value'].get('answer', '')
            and any(ob['observation_ref'] in event['value'].get('observation_refs', []) for ob in observed)
            for event in self.journal.rows)
        if not presented:
            raise ValueError('ORIGINAL_PRESENTED_QUESTION_REQUIRED')
        newest = max((ob['result']['tutor_context_ref']['input_revision'] for ob in view['observations']
            if type(ob.get('result', {}).get('tutor_context_ref')) is dict), default=0)
        if context['input_revision'] < newest:
            raise ValueError('SUPERSEDED_QUESTION_NOT_AN_ANSWER_TARGET')
        feedback_source = dict(anchor, response_format='NATURAL_TEXT', episode_ref=context_ref['sha256'])
        prior = self.tutor.natural_feedback_reference(work, expected_revision)
        if prior is not None:
            if prior != feedback_source:
                raise ValueError('NATURAL_ANSWER_BINDING_CONFLICT')
            return dict(status='ALREADY_BOUND', feedback_source=prior)
        self.sources.validate_dependencies(ctx, [anchor, *context['source_bindings']])
        self.journal.event('tutor_natural_answer_bound', work_id=work['id'], input_revision=expected_revision,
            feedback_source=feedback_source, context_ref=context_ref,
            before_commit=lambda: self.sources.require(ctx, 'READ') is ctx)
        return dict(status='BOUND_NOT_ASSESSED', feedback_source=feedback_source)

    @_serialized
    def observe_practice(self, ctx, context_ref, feedback_ref, expected_revision):
        self._scope(ctx)
        context = self.tutor._load(ctx, context_ref, expected_revision)
        feedback = self.tutor._load(ctx, feedback_ref, expected_revision)
        work, view = self.tutor._current(ctx, context['work_id'], expected_revision, context['lesson_ref'])
        attempts, _ = self.tutor._observed_attempts(ctx, work, view, context_ref)
        if (feedback.get('context_ref') != context_ref or not any(
                ob.get('result', {}).get('tutor_feedback_ref') == feedback_ref for ob in view['observations'])):
            raise ValueError('ORIGINAL_OBSERVED_PRACTICE_REQUIRED')
        row, anchor = self._source(ctx, feedback['feedback_source']['message_ref'])
        if any(anchor[k] != feedback['feedback_source'][k] for k in ('message_revision', 'content_sha256')):
            raise ValueError('PRACTICE_SOURCE_CHANGED')
        conditions = dict(status='UNKNOWN', hint_count=None, answer_exposed=None,
                          practice_kind='UNKNOWN', confidence=None, source_bindings=[])
        if callable(self.options.read_practice_conditions):
            supplied = self.options.read_practice_conditions(ctx, feedback['feedback_source'])
            if supplied is not None:
                fields = {'hint_count', 'answer_exposed', 'practice_kind', 'confidence', 'source_bindings'}
                if (type(supplied) is not dict or set(supplied) != fields
                        or type(supplied['hint_count']) is not int or supplied['hint_count'] < 0
                        or type(supplied['answer_exposed']) is not bool
                        or supplied['practice_kind'] not in ('PRACTICE', 'RETRIEVAL', 'TRANSFER')
                        or type(supplied['confidence']) not in (int, float)
                        or not math.isfinite(supplied['confidence']) or not 0 <= supplied['confidence'] <= 1
                        or not supplied['source_bindings']):
                    raise ValueError('ORIGINAL_PRACTICE_CONDITIONS_REQUIRED')
                self.sources.validate_dependencies(ctx, supplied['source_bindings'])
                conditions = dict(supplied, status='SOURCE_BOUND')
        ordered = [a for a in attempts if a['input_revision'] <= feedback['input_revision']]
        value = dict(schema='TUTOR_PRACTICE_OBSERVATION_V1', scope=self._scope(ctx),
            member_id=ctx.member_id, work_id=work['id'], lesson_ref=context['lesson_ref'],
            question_id=context['question']['question_id'], feedback_ref=feedback_ref,
            feedback_source=feedback['feedback_source'], occurred_at=_time(row['occurred_at']).isoformat(),
            correctness=feedback['grade']['correctness'], retry_index=max(0, len(ordered) - 1),
            improvement=('OBSERVED_CORRECTION' if len(ordered) > 1 and
                ordered[-2]['observed_correctness'] == 'INCORRECT' and
                feedback['grade']['correctness'] == 'CORRECT' else 'NOT_ESTABLISHED'),
            conditions=conditions, confidence_basis='HOST_CONDITIONS' if conditions['status'] == 'SOURCE_BOUND' else 'UNKNOWN',
            source_bindings=[*context['source_bindings'], anchor, *conditions['source_bindings']],
            learner_effect='NOT_EVALUATED', mastery='UNKNOWN')
        self.sources.validate_dependencies(ctx, value['source_bindings'])
        return dict(observation=value, receipt=self._save(value))

    @_serialized
    def metrics(self, ctx, observation_refs):
        rows = [self._load(ctx, ref) for ref in observation_refs]
        if any(r.get('schema') != 'TUTOR_PRACTICE_OBSERVATION_V1' for r in rows):
            raise ValueError('PRACTICE_OBSERVATIONS_REQUIRED')
        return learning_metrics(rows)

    @_serialized
    def lesson_end(self, ctx, *, event_message_ref, summary_ref,
                   expected_revision, ended_at, retrieval_after):
        """Explicit host-selected LESSON_END over an actual archived event.

        The host captures the original Tutor summary when the lesson final is
        current. A later end event revalidates that historical evidence rather
        than recapturing an old final under a newer chat coverage version. This
        adapter returns a recap and scheduling/state candidates, never applies
        State, infers mastery, sends a message, or writes another task database.
        """
        event, anchor = self._source(ctx, event_message_ref)
        end = _time(ended_at)
        if type(retrieval_after) is not timedelta or retrieval_after.total_seconds() <= 0:
            raise ValueError('EXPLICIT_POSITIVE_RETRIEVAL_DELAY_REQUIRED')
        if _time(event['occurred_at']) > end:
            raise ValueError('LESSON_END_BEFORE_EVENT')
        summary = self.tutor._load(ctx, summary_ref, expected_revision)
        if summary.get('schema') != 'TUTOR_SUMMARY_V1' or summary['runtime_assembly'] != 'OBSERVED':
            raise ValueError('OBSERVED_LESSON_SUMMARY_REQUIRED')
        work, view = self.tutor._current(ctx, summary['work_id'], expected_revision, summary['lesson_ref'])
        if summary['input_revision'] != expected_revision or work['state'] != 'DONE':
            raise ValueError('CURRENT_COMPLETED_LESSON_REQUIRED')
        self.tutor._material(ctx, summary['material_ref'], summary['material_sha256'], summary['lesson_ref'])
        adjustment = self.tutor._load(ctx, summary['adjustment_ref'], expected_revision)
        context = self.tutor._load(ctx, adjustment['context_ref'], expected_revision)
        feedback = self.tutor._load(ctx, adjustment['feedback_ref'], expected_revision)
        if (feedback['context_ref'] != adjustment['context_ref']
                or feedback['feedback_source'] != summary['feedback_source']
                or feedback['question_id'] != summary['question_id']
                or feedback['grade']['correctness'] != summary['observed_correctness']
                or adjustment['runtime_assembly'] != 'OBSERVED'):
            raise ValueError('LESSON_REVIEW_ORIGINAL_EVIDENCE_REQUIRED')
        self.tutor._feedback_record(ctx, context, feedback['feedback_source'],
                                    feedback['input_revision'], work, historical=True)
        attempts, attempt_sources = self.tutor._observed_attempts(ctx, work, view, adjustment['context_ref'])
        history = self.tutor.read_learning_context(ctx, ctx.member_id, summary['lesson_ref'])
        history_bound = (type(history) is dict and history.get('status') == 'SOURCE_BOUND'
                         and bool(history.get('source_bindings')))
        history_sources = history['source_bindings'] if history_bound else []
        value = dict(schema='POST_LESSON_REVIEW_V1', event='LESSON_END', scope=self._scope(ctx),
            member_id=ctx.member_id, work_id=summary['work_id'], lesson_ref=summary['lesson_ref'],
            input_revision=expected_revision, ended_at=end.isoformat(), trigger_source=anchor,
            trigger_classification='EXPLICIT_HOST_EVENT_NOT_NATURAL_LANGUAGE_INFERENCE',
            original_summary=summary_ref,
            recap=dict(question_id=summary['question_id'], observed_correctness=summary['observed_correctness'],
                       observed_attempt_count=len(attempts), observed_retries=max(0, len(attempts) - 1),
                       learning_history_status='SOURCE_BOUND' if history_bound else 'UNKNOWN',
                       related_skill_evidence='NOT_PROVIDED',
                       next_step='RETRY_SAME_QUESTION' if summary['observed_correctness'] == 'INCORRECT'
                       else 'UNAIDED_RETRIEVAL_AND_NEW_TRANSFER_CHECK' if summary['observed_correctness'] == 'CORRECT'
                       else 'CLARIFY_BASIS', mastery='UNKNOWN'),
            state_candidate=dict(summary['state_candidate'], status='REQUIRES_ORIGINAL_STATE_OWNER_REVIEW',
                                 destination='L3_CANDIDATE', l5_truth='NOT_PROPOSED'),
            retrieval_candidate=dict(status='CANDIDATE_NOT_SCHEDULED', due_at=(end + retrieval_after).isoformat(),
                request_key=content_hash([self._scope(ctx), summary['work_id'], expected_revision,
                                          anchor['message_ref'], anchor['message_revision'], anchor['content_sha256']]),
                member_id=ctx.member_id, lesson_ref=summary['lesson_ref'], question_id=summary['question_id'],
                initial_hint_policy='NO_HINT_BEFORE_ATTEMPT', include_near_transfer=True,
                completion='REQUIRES_ACTUAL_LATER_ATTEMPT', scheduler_owner='EXISTING_TASK_CALENDAR_PORT'),
            source_bindings=[anchor, summary['feedback_source'], *summary['source_bindings'],
                             *attempt_sources, *history_sources],
            learner_effect='NOT_EVALUATED', permission_effect='NONE', external_send='NOT_ASSEMBLED')
        self.sources.validate_dependencies(ctx, value['source_bindings'])
        receipt = self._save(value)
        self.journal.event('tutor_lesson_end_review', receipt=receipt,
                           before_commit=lambda: self.sources.require(ctx, 'READ') is ctx)
        return dict(review=value, receipt=receipt)

    @_serialized
    def collect_member_language(self, ctx, message_ref):
        row, anchor = self._source(ctx, message_ref)
        if self.sources.synthetic_sources_only or not row.get('origin'):
            raise ValueError('REAL_AUTHENTICATED_MEMBER_CORPUS_REQUIRED')
        resolver = self.options.resolve_language_partition
        if not callable(resolver):
            raise ValueError('FROZEN_LANGUAGE_PARTITION_REQUIRED')
        choice = resolver(ctx, anchor)
        if type(choice) is not dict or set(choice) != {'partition', 'group_ref'}:
            raise ValueError('FROZEN_LANGUAGE_PARTITION_REQUIRED')
        normalized = ' '.join(unicodedata.normalize('NFKC', row['content']).casefold().split())
        sample = dict(choice, content_sha256=row['content_sha256'],
                      normalized_sha256=hashlib.sha256(normalized.encode()).hexdigest())
        existing = [r['sample'] for r in self.journal.rows if r['kind'] == 'tutor_language_sample']
        validate_language_partition(existing, sample)
        value = dict(schema='REAL_MEMBER_LANGUAGE_SAMPLE_V1', scope=self._scope(ctx),
            source_bindings=[anchor], sample=sample, status='COLLECTED_NOT_EVALUATED',
            accuracy=None, semantic_label='REQUIRES_INDEPENDENT_ANNOTATION')
        receipt = self._save(value)
        self.journal.event('tutor_language_sample', sample=sample, receipt=receipt,
                           before_commit=lambda: self.sources.require(ctx, 'READ') is ctx)
        return dict(sample=value, receipt=receipt)
