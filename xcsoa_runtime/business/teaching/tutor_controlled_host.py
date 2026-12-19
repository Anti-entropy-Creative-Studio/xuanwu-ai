"""Optional synthetic Tutor composition on the original controlled CLI/session.

No permission, source, learner, task or effect owner is introduced. Every command
borrows the same authenticated runtime, ConsumerLease, L1 SQLite and journal.
The local teaching provider is explicitly scripted, never a native model test.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json

from xcsoa_runtime.business.teaching.p4_runtime_harness import LessonBinding
from xcsoa_runtime.business.teaching.p4_runtime_harness import TesseraOptions
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.tessera.tessera_source import StudentMaterialView


def _local_script(decisions, current):
    # Reuse the existing guarded local-serialization provider, including its
    # original WireBinding checks. Resolve scripts only from the visible view.
    from scripts.tessera_demo import DeterministicProjectionProvider
    class LocalTutorScript(DeterministicProjectionProvider):
        def generate(self, system, snapshot, stop_event, limit_seconds=110, *, model_projection=None, wire_guard=None):
            current()
            if self.decisions and callable(self.decisions[0]):
                self.decisions[0] = self.decisions[0](model_projection if model_projection is not None else snapshot)
            result = super().generate(system, snapshot, stop_event, limit_seconds,
                                      model_projection=model_projection, wire_guard=wire_guard)
            current()
            return result
    return LocalTutorScript(decisions)


@dataclass(frozen=True)
class ControlledTutorConfig:
    course_ref: str
    assignment_ref: str
    lesson: LessonBinding
    student_view: StudentMaterialView
    homework_artifact_id: str
    retrieval_after_seconds: int

    @classmethod
    def checked(cls, value):
        from xcsoa_runtime.auth import identifier
        required = {'schema', 'course_ref', 'assignment_ref', 'lesson', 'student_view',
                    'homework_artifact_id', 'retrieval_after_seconds'}
        if (type(value) is not dict or set(value) != required or value['schema'] != 'CONTROLLED_TUTOR_LOCAL_V1'
                or not all(identifier(value[k]) for k in ('course_ref', 'assignment_ref', 'homework_artifact_id'))
                or type(value['lesson']) is not dict or type(value['student_view']) is not dict
                or type(value['retrieval_after_seconds']) is not int or value['retrieval_after_seconds'] <= 0):
            raise ValueError('PINNED_SYNTHETIC_TUTOR_CONFIG_REQUIRED')
        lesson = LessonBinding(**value['lesson'])
        view = StudentMaterialView(**value['student_view'])
        if view.material_ref != lesson.material_ref or view.material_sha256 != lesson.material_sha256:
            raise ValueError('EXACT_TUTOR_STUDENT_SOURCE_BINDING_REQUIRED')
        return cls(value['course_ref'], value['assignment_ref'], lesson, view,
                   value['homework_artifact_id'], value['retrieval_after_seconds'])

    def validate_initial_source(self, envelope):
        def unique(rows):
            result = {}
            for key, value in rows:
                if key in result:
                    raise ValueError('DUPLICATE_TUTOR_SOURCE_FIELD')
                result[key] = value
            return result
        material = json.loads(envelope.message.content_text, object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('NONFINITE_TUTOR_SOURCE')))
        if (envelope.message.message_id != self.lesson.message_ref or type(material) is not dict
                or digest(material) != self.lesson.material_sha256
                or material.get('schema') != 'TUTOR_MATERIAL_V1'
                or material.get('lesson_ref') != self.lesson.lesson_ref
                or material.get('material_ref') != self.lesson.material_ref
                or material.get('phase') == 'DRAFT' or material.get('state') == 'DRAFT'):
            raise ValueError('PINNED_ORIGINAL_COURSE_SOURCE_REQUIRED')

    def context_options(self):
        return TesseraOptions(student_views=(self.student_view,))


class ControlledTutorJourneyHost:
    def __init__(self, session, ports, config):
        self.session = session
        self.ports = ports
        self.config = config

    @property
    def runtime(self):
        return self.session.runtime

    def resolve_assignment(self, ctx, assignment_ref):
        self.session.host.current(ctx, command=True)
        if assignment_ref != self.config.assignment_ref:
            raise PermissionError('CONFIGURED_TUTOR_ASSIGNMENT_REQUIRED')
        pack = self.ports.read_material(ctx, self.config.lesson.material_ref)
        return dict(assignment_ref=assignment_ref, course_ref=self.config.course_ref,
            lesson_ref=self.config.lesson.lesson_ref, material_ref=self.config.lesson.material_ref,
            material_sha256=self.config.lesson.material_sha256, source_bindings=pack['source_bindings'])

    def _event(self, packet):
        envelope = self.session._event(packet)
        ctx = self.runtime.authority.begin(envelope, self.runtime.adapter)
        self.session.host.current(ctx, command=True)
        return envelope

    def _work(self, work_id, revision):
        if type(revision) is not int or revision < 1:
            raise ValueError('EXACT_TUTOR_WORK_REVISION_REQUIRED')
        c = self.runtime.controller
        ctx = self.runtime.current_context(work_id)
        self.session.host.current(ctx, command=True)
        if c.focus != work_id or work_id not in c.works or c.works[work_id]['revision'] != revision:
            raise ValueError('CURRENT_TUTOR_WORK_REQUIRED')
        return ctx, c.works[work_id]

    def _context(self, ctx, work, ref):
        value = self.ports.tutor._load(ctx, ref, work['revision'])
        if value.get('schema') != 'TUTOR_CONTEXT_V1' or value['work_id'] != work['id']:
            raise ValueError('ORIGINAL_TUTOR_CONTEXT_REQUIRED')
        self.ports.tutor._material(ctx, value['material_ref'], value['material_sha256'], value['lesson_ref'])
        # Reuse original presentation/binding checks before accepting a reply.
        snapshot = self.runtime.controller.view(work)
        observed = [ob for ob in snapshot['observations']
                    if ob.get('result', {}).get('tutor_context_ref') == ref]
        presented = any(row['kind'] == 'captured_result' and row.get('work_id') == work['id']
            and row.get('revision') == ref['input_revision'] and row.get('value', {}).get('kind') == 'final'
            and value['question']['prompt'] in row['value'].get('answer', '')
            and any(ob['observation_ref'] in row['value'].get('observation_refs', []) for ob in observed)
            for row in self.runtime.controller.journal.rows)
        if not presented:
            raise ValueError('ORIGINAL_PRESENTED_TUTOR_QUESTION_REQUIRED')
        return value

    def _drive(self, work_id, decisions):
        c = self.runtime.controller
        previous = c.provider
        try:
            c.provider = _local_script(decisions, lambda: self.session.host.current(command=True))
            work = c.drive(work_id)
            if work['state'] != 'DONE':
                raise ValueError('TUTOR_LOCAL_PROTOCOL_HOLD:' + str(work.get('error', work['state'])))
            return work
        finally:
            c.provider = previous

    def command(self, command):
        shapes = {
            'tutor_begin': {'kind', 'event'},
            'tutor_homework': {'kind', 'event', 'work_id', 'expected_revision', 'input_ref',
                               'artifact_id', 'version', 'expected_latest_version', 'assignment_ref'},
            'tutor_answer': {'kind', 'event', 'work_id', 'expected_revision', 'context_ref'},
            'tutor_end': {'kind', 'event', 'work_id', 'expected_revision', 'summary_ref'},
            'tutor_read_homework': {'kind', 'event', 'work_id', 'expected_revision', 'receipt'},
        }
        kind = command.get('kind')
        if kind not in shapes or set(command) != shapes[kind]:
            raise ValueError('EXACT_LOCAL_TUTOR_COMMAND_REQUIRED')
        with self.runtime.controller.lock:
            envelope = self._event(command['event'])
            if kind == 'tutor_begin':
                result = self._begin(envelope)
            else:
                ctx, work = self._work(command['work_id'], command['expected_revision'])
                if kind == 'tutor_homework':
                    result = self._homework(envelope, ctx, work, command)
                elif kind == 'tutor_answer':
                    result = self._answer(envelope, ctx, work, command['context_ref'])
                elif kind == 'tutor_read_homework':
                    result = self._read_homework(envelope, ctx, work, command['receipt'])
                else:
                    result = self._end(envelope, ctx, work, command['summary_ref'])
            self.session.host.current(command=True)
            return result

    def _read_homework(self, envelope, ctx, work, receipt):
        metadata = self.ports.learning._load(ctx, receipt)
        if (metadata.get('schema') != 'MARKDOWN_HOMEWORK_SUBMISSION_V1'
                or metadata.get('work_id') != work['id']
                or type(metadata.get('input_revision')) is not int
                or metadata['input_revision'] > work['revision']):
            raise ValueError('EXACT_ORIGINAL_WORK_HOMEWORK_RECEIPT_REQUIRED')
        result = self.runtime.submit(envelope, action='archive_only')
        if result['status'] != 'ARCHIVED_ONLY':
            raise ValueError('ORIGINAL_HOMEWORK_READ_REQUEST_REQUIRED')
        readback = self.ports.learning.read_submission(ctx, receipt)
        return dict(status='ORIGINAL_HOMEWORK_BYTES', receipt=receipt,
            markdown_utf8=readback['bytes'].decode('utf-8'),
            content_sha256=readback['submission']['content_sha256'],
            byte_length=len(readback['bytes']), learning_truth='NOT_ESTABLISHED')

    def _begin(self, envelope):
        ctx = self.runtime.authority.begin(envelope, self.runtime.adapter)
        self.resolve_assignment(ctx, self.config.assignment_ref)
        result = self.runtime.submit(envelope)
        if result['status'] != 'HANDLED':
            raise ValueError('TUTOR_BEGIN_INGRESS_REQUIRED')
        wid = result['work_id']
        refs = {name: ref for ref, name in self.runtime.controller.directory.handlers.items()}
        def final(snapshot):
            ob = next(ob for ob in snapshot['observations'] if ob['output_type'] == 'TutorContext')
            context = ob['result']['context']
            return dict(kind='final', answer=context['material_text'] + '\n' + context['question']['prompt'],
                        observation_refs=[ob['observation_ref']])
        lesson = self.config.lesson
        work = self._drive(wid, [dict(kind='describe', tool_refs=[refs['tutor.read_context'], refs['tutor.read_feedback']]),
            dict(kind='read', tool_ref=refs['tutor.read_context'], arguments=dict(lesson_ref=lesson.lesson_ref,
                material_ref=lesson.material_ref, material_sha256=lesson.material_sha256)), final])
        ctx = self.runtime.current_context(wid)
        ref = work['observations'][-1]['result']['tutor_context_ref']
        capture = self.ports.tutor.capture_explanation(ctx, ref, work['revision'])
        self.runtime.controller.journal.event('tutor_host_question_ready', work_id=wid,
            input_revision=work['revision'], context_ref=ref, explanation_ref=capture['capture_ref'])
        return dict(status='QUESTION_PRESENTED', work_id=wid, revision=work['revision'],
            context_ref=ref, explanation_ref=capture['capture_ref'], presentation=work['result']['answer'],
            teaching='SOURCE_BOUND_SCRIPTED_LOCAL_ONLY', native_model='NOT_RUN')

    def _homework(self, envelope, ctx, work, command):
        if (command['assignment_ref'] != self.config.assignment_ref
                or command['artifact_id'] != self.config.homework_artifact_id
                or type(command['input_ref']) is not str or not command['input_ref'].lower().endswith('.md')):
            raise PermissionError('CONFIGURED_MARKDOWN_HOMEWORK_REQUIRED')
        if (type(command['version']) is not int or command['version'] < 1
                or command['expected_latest_version'] is not None and
                   (type(command['expected_latest_version']) is not int or command['expected_latest_version'] < 1)):
            raise ValueError('EXACT_HOMEWORK_VERSION_REQUIRED')
        self.resolve_assignment(ctx, command['assignment_ref'])
        result = self.runtime.submit(envelope, target_work_id=work['id'],
            expected_input_revision=work['revision'], action='supplement')
        if result['status'] != 'HANDLED':
            raise ValueError('HOMEWORK_ORIGINAL_INGRESS_REQUIRED')
        # The existing command owns fresh pre-open admission, confined loading,
        # immutable SQL bytes and provenance. DRAFT is a submission, not a key.
        draft = self.session.command({k: command[k] for k in
            ('artifact_id', 'version', 'input_ref', 'expected_latest_version')} | {'kind': 'draft'})
        ctx = self.runtime.current_context(work['id'])
        source = self.runtime.sources.reference(ctx, envelope.message.message_id)
        if draft['sha256'] != source['content_sha256']:
            raise ValueError('HOMEWORK_FILE_AND_AUTHENTICATED_TEXT_BYTES_DIFFER')
        intake = self.ports.learning.submit_markdown(ctx, work_id=work['id'],
            expected_revision=work['revision'], assignment_ref=command['assignment_ref'],
            message_ref=envelope.message.message_id, filename=command['input_ref'].split('/')[-1])
        if intake['status'] != 'RECEIVED_NOT_GRADED':
            return intake
        actual = self.ports.learning.read_submission(ctx, intake['receipt'])['bytes']
        if digest(actual) != draft['sha256']:
            raise ValueError('HOMEWORK_JOURNAL_SQL_BYTE_BINDING_CHANGED')
        return dict(status='RECEIVED_NOT_GRADED', work_id=work['id'], revision=work['revision'],
            original_sql_artifact=draft, submission=intake['submission'], receipt=intake['receipt'],
            source_sqlite=Path(self.runtime.sources.sources['chat-current']['path']).name,
            byte_equality='INPUT_FILE_SHA256_EQUALS_ORIGINAL_L1_AND_SQL_AND_JOURNAL',
            learning_truth='NOT_ESTABLISHED', transport='NOT_USED')

    def _answer(self, envelope, ctx, work, context_ref):
        self._context(ctx, work, context_ref)
        result = self.runtime.submit(envelope, target_work_id=work['id'],
            expected_input_revision=work['revision'], action='supplement')
        if result['status'] != 'HANDLED':
            raise ValueError('NATURAL_ANSWER_INGRESS_REQUIRED')
        ctx = self.runtime.current_context(work['id'])
        bound = self.ports.learning.bind_member_answer(ctx, context_ref=context_ref,
            message_ref=envelope.message.message_id, expected_revision=work['revision'])
        ref = next(ref for ref, name in self.runtime.controller.directory.handlers.items() if name == 'tutor.read_feedback')
        def final(snapshot):
            turn = snapshot['tutor_turn']
            grade = next(ob['result']['observation']['grade']['correctness'] for ob in snapshot['observations']
                         if ob['observation_ref'] == turn['feedback_observation_ref'])
            text = {'INCORRECT': '先用课程定义检查一个步骤，再自己重试同一道题。',
                    'CORRECT': '这次按原题规则核对正确。稍后先不看提示回忆，再试一道不同的题。',
                    'UNDETERMINED': '现有原文不足以判定。先说明你的推理或澄清题目。'}[grade]
            return dict(kind='final', answer=text, observation_refs=[turn['feedback_observation_ref']])
        self._drive(work['id'], [dict(kind='read', tool_ref=ref, arguments=dict(
            context_ref=context_ref['ref'], message_ref=envelope.message.message_id)), final])
        feedback = work['observations'][-1]['result']
        practice = self.ports.learning.observe_practice(ctx, context_ref, feedback['tutor_feedback_ref'], work['revision'])
        adjustment = self.ports.tutor.capture_adjustment(ctx, context_ref, feedback['tutor_feedback_ref'], work['revision'])
        questions = [row for row in self.runtime.controller.journal.rows if row['kind'] == 'tutor_host_question_ready'
                     and row.get('context_ref') == context_ref and row.get('work_id') == work['id']]
        if len(questions) != 1:
            raise ValueError('ORIGINAL_HOST_EXPLANATION_REQUIRED')
        summary = self.ports.tutor.summary(ctx, context_ref, feedback['tutor_feedback_ref'],
            questions[0]['explanation_ref'], adjustment['capture_ref'], work['revision'])
        return dict(status='ATTEMPT_OBSERVED_NOT_MASTERED', work_id=work['id'], revision=work['revision'],
            answer_source=bound['feedback_source'], correctness=practice['observation']['correctness'],
            practice=practice, summary_ref=summary['summary_ref'], adjustment=work['result']['answer'],
            metrics=self.ports.learning.metrics(ctx, [practice['receipt']]), native_model='NOT_RUN')

    def _end(self, envelope, ctx, work, summary_ref):
        original = self.ports.tutor._load(ctx, summary_ref, work['revision'])
        if original.get('schema') != 'TUTOR_SUMMARY_V1' or original['work_id'] != work['id']:
            raise ValueError('ORIGINAL_LESSON_SUMMARY_REQUIRED')
        result = self.runtime.submit(envelope, action='archive_only')
        if result['status'] != 'ARCHIVED_ONLY':
            raise ValueError('ORIGINAL_LESSON_END_INGRESS_REQUIRED')
        review = self.ports.learning.lesson_end(ctx, event_message_ref=envelope.message.message_id,
            summary_ref=summary_ref, expected_revision=work['revision'],
            ended_at=datetime.fromtimestamp(self.session.clock.now(), timezone.utc),
            retrieval_after=timedelta(seconds=self.config.retrieval_after_seconds))
        return dict(status='REVIEW_CANDIDATE_ONLY', **review)
