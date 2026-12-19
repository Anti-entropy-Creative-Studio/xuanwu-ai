"""Opt-in READ adapters in the original Registry/Tutor/Journal assembly.

Bindings locate authorized L1 messages and original Work inputs. No observer,
authoring lifecycle, invitation, training, activation or second state owner.
"""
from copy import deepcopy
from dataclasses import dataclass
import inspect
import re

from xcsoa_m00.contracts import parse_json
from xcsoa_runtime.capabilities.creative import creative_ports as cp
from xcsoa_runtime.workspace.runtime_registry import LiveMethod
from xcsoa_runtime.workspace.storage import digest


def _need(ok, code):
    if not ok:
        raise ValueError(code)


@dataclass(frozen=True)
class CreativeMessageBinding:
    object_type: str
    object_id: str
    message_ref: str
    message_revision: int
    message_sha256: str
    payload_sha256: str
    work_id: str | None = None
    capture_provenance: object = None

    def __post_init__(self):
        _need(self.object_type in ('WORKFLOW_OBSERVATION', 'PERCEPTION_OBSERVATION')
              and all(cp._token(x) for x in (self.object_id, self.message_ref))
              and type(self.message_revision) is int and self.message_revision > 0
              and all(type(x) is str and re.fullmatch('[0-9a-f]{64}', x)
                      for x in (self.message_sha256, self.payload_sha256))
              and (self.work_id is None or cp._token(self.work_id)), 'CREATIVE_MESSAGE_BINDING_REQUIRED')
        _need(self.object_type != 'WORKFLOW_OBSERVATION' or self.work_id is not None,
              'ORIGINAL_WORK_BINDING_REQUIRED')
        if self.capture_provenance is not None:
            from xcsoa_runtime.capabilities.creative.creative_capture import WorkflowCaptureProvenance
            _need(self.object_type == 'WORKFLOW_OBSERVATION'
                  and type(self.capture_provenance) is WorkflowCaptureProvenance,
                  'EXPLICIT_WORKFLOW_CAPTURE_PROVENANCE_REQUIRED')

    def reference(self):
        return dict(object_type=self.object_type, object_id=self.object_id,
            revision_kind='RECORD_INTEGER', revision=self.message_revision, content_hash=self.payload_sha256)


@dataclass(frozen=True)
class CreativeOptions:
    """Host-only explicit evidence selection, not runtime catalog authority.

    Workflows: (binding_ref, exact workflow_signature, tuple[message binding]).
    Critiques: (binding_ref, tuple[message binding], four commentary strings).
    Acquisition verifier is a fixed bound host method; no model-selected code.
    """
    workflows: tuple = ()
    critiques: tuple = ()
    verify_structure: object = None

    def __post_init__(self):
        _need(type(self.workflows) is tuple and type(self.critiques) is tuple,
              'EXPLICIT_CREATIVE_OPTIONS_REQUIRED')
        _need(self.verify_structure is None or inspect.ismethod(self.verify_structure),
              'BOUND_ACQUISITION_VERIFIER_REQUIRED')
        keys = []
        for key, signature, bindings in self.workflows:
            _need(cp._token(key) and type(signature) is str
                  and re.fullmatch('[0-9a-f]{64}', signature), 'EXACT_WORKFLOW_SELECTION_REQUIRED')
            self._bindings(bindings, 'WORKFLOW_OBSERVATION')
            keys.append(key)
        for key, bindings, texts in self.critiques:
            _need(cp._token(key) and type(texts) is tuple and len(texts) == 4
                  and all(type(x) is str for x in texts), 'CRITIQUE_BINDING_REQUIRED')
            self._bindings(bindings, 'PERCEPTION_OBSERVATION')
            keys.append(key)
        _need(len(set(keys)) == len(keys), 'UNIQUE_CREATIVE_SELECTIONS_REQUIRED')

    @staticmethod
    def _bindings(bindings, kind):
        _need(type(bindings) is tuple and len(bindings) <= 128
              and all(type(x) is CreativeMessageBinding and x.object_type == kind for x in bindings),
              'EXACT_CREATIVE_MESSAGE_BINDINGS_REQUIRED')
        _need(len({x.object_id for x in bindings}) == len(bindings), 'UNIQUE_CREATIVE_OBJECT_IDS_REQUIRED')


class CreativeRuntimePorts:
    DOMAIN = 'creative-candidate-view'

    def __init__(self, owner, options):
        _need(type(options) is CreativeOptions, 'EXPLICIT_CREATIVE_OPTIONS_REQUIRED')
        # Existing student view contract must be explicitly extended by its
        # owner before these evidence bodies may enter a narrowed model view.
        _need(owner.context_fusion is None, 'CREATIVE_NARROWED_VIEW_NOT_QUALIFIED')
        self.owner = owner
        self.options = options

    def _current(self, ctx, work):
        self.owner.sources.require(ctx, 'READ')
        runtime = self.owner.runtime
        _need(runtime is not None and runtime.controller.works.get(work['id']) is work
              and runtime.current_context(work['id']) == ctx, 'CREATIVE_CURRENT_WORK_REQUIRED')

    def _now(self):
        value = self.owner.sources.authority.clock.now()
        _need(type(value) in (int, float) and value >= 0, 'CREATIVE_CLOCK_REQUIRED')
        return int(value * 1000)

    def _selection(self, key, kind):
        rows = self.options.workflows if kind == 'potential' else self.options.critiques
        selected = [row for row in rows if row[0] == key]
        _need(len(selected) == 1, 'CREATIVE_SELECTION_NOT_AVAILABLE')
        return selected[0]

    def _binding(self, ref):
        all_bindings = [x for _, _, rows in self.options.workflows for x in rows]
        all_bindings += [x for _, rows, _ in self.options.critiques for x in rows]
        selected = [x for x in all_bindings if x.reference() == ref]
        _need(bool(selected) and all(x == selected[0] for x in selected), 'CREATIVE_REVISION_NOT_BOUND')
        return selected[0]

    def _message(self, ctx, binding):
        self.owner.sources.require(ctx, 'READ')
        row = self.owner.sources.read_message(ctx, 'chat-current', binding.message_ref)
        _need(row is not None and row['archival_status'] == 'STORED'
              and row['member_id'] == ctx.member_id
              and row['message_revision'] == binding.message_revision
              and row['content_sha256'] == binding.message_sha256, 'CREATIVE_L1_REVISION_UNAVAILABLE')
        return row

    def authorize_revision(self, ctx, ref, member_ref, phase):
        self.owner.sources.require(ctx, 'READ')
        if member_ref != ctx.member_id or phase not in ('read', 'disclose'):
            return False
        binding = self._binding(ref)
        self._message(ctx, binding)
        return True

    def read_revision(self, ctx, ref):
        binding = self._binding(ref)
        message = self._message(ctx, binding)
        if binding.capture_provenance is None:
            body = parse_json(message['content'])
        else:
            from xcsoa_runtime.capabilities.creative.creative_capture import derive_workflow_capture
            body, facts = derive_workflow_capture(self.owner.runtime, ctx, binding.message_ref, binding.work_id)
            _need(facts == binding.capture_provenance, 'CREATIVE_CAPTURE_PROVENANCE_CHANGED')
        _need(digest(body) == binding.payload_sha256, 'CREATIVE_PAYLOAD_HASH_MISMATCH')
        if binding.object_type == 'WORKFLOW_OBSERVATION':
            cp.workflow_fingerprint(body)
            work = self.owner.runtime.controller.works.get(binding.work_id)
            _need(work is not None and work['state'] != 'MERGED'
                  and work.get('authenticated_scope') == digest(self.owner.runtime.scope.key)
                  and body['work_instance_id'] == work['id']
                  and body['observation_id'] == binding.object_id
                  and body['scope_ref'] == ctx.conversation_ref
                  and any(x['message_ref'] == binding.message_ref for x in work['inputs']),
                  'CREATIVE_ORIGINAL_WORK_RELATION_REQUIRED')
            first = self.owner.sources.reference(ctx, work['inputs'][0]['message_ref'])
            expected = dict(object_type='MESSAGE', object_id=first['message_ref'],
                revision_kind='RECORD_INTEGER', revision=first['message_revision'],
                content_hash=first['content_sha256'])
            _need(body['derived_from'] == [expected] and body['source_refs'] == [first['message_ref']],
                  'CREATIVE_ORIGINAL_PROVENANCE_REQUIRED')
            # Timestamp must agree with the original authenticated event; a
            # model cannot backdate observations to manufacture a window.
            _need(body['observed_at'] == message['origin']['authenticated_at'],
                  'CREATIVE_ORIGINAL_EVENT_TIME_REQUIRED')
        else:
            # This adapter resolves current-chat MESSAGE provenance only. Other
            # native evidence types require their real original-owner adapter.
            _need(type(body) is dict and type(body.get('source_refs')) is list
                  and bool(body['source_refs']), 'CREATIVE_STRUCTURE_PROVENANCE_REQUIRED')
            for source in body['source_refs']:
                cp._reference(source, {'MESSAGE'})
                current = self.owner.sources.reference(ctx, source['object_id'])
                expected = dict(object_type='MESSAGE', object_id=current['message_ref'],
                    revision_kind='RECORD_INTEGER', revision=current['message_revision'],
                    content_hash=current['content_sha256'])
                _need(source == expected, 'CREATIVE_STRUCTURE_SOURCE_CHANGED')
        return body

    def verify_structure(self, ctx, ref):
        self._message(ctx, self._binding(ref))
        verifier = self.options.verify_structure
        return verifier is not None and verifier(ctx, deepcopy(ref)) is True

    def _compute(self, ctx, kind, key, now):
        consumer = cp.CreativeEvidenceConsumer(read_revision=self.read_revision,
            authorize_revision=self.authorize_revision, verify_structure=self.verify_structure)
        selected = self._selection(key, kind)
        if kind == 'potential':
            _, signature, bindings = selected
            return consumer.discover(ctx, member_ref=ctx.member_id,
                observation_refs=[x.reference() for x in bindings], workflow_signature=signature, now_ms=now)
        _, bindings, texts = selected
        return consumer.critique(ctx, member_ref=ctx.member_id, structure_refs=[x.reference() for x in bindings],
            commentary=dict(zip(('observation', 'analysis', 'interpretation', 'critique'), texts)))

    def _handle(self, ctx, args, work, kind):
        self._current(ctx, work)
        now = self._now()
        value = self._compute(ctx, kind, args['binding_ref'], now)
        self._current(ctx, work)
        record = dict(schema='CREATIVE_RUNTIME_VIEW_V1', kind=kind, binding_ref=args['binding_ref'],
            work_id=work['id'], input_revision=work['revision'], member_ref=ctx.member_id,
            scope_sha256=digest(self.owner.runtime.scope.key), purpose=ctx.purpose,
            audience_ref=ctx.audience_ref, as_of_ms=now, value=value)
        journal = self.owner.runtime.controller.journal
        proof = journal.artifact('creative_views/' + digest(record) + '.json', record)
        anchor = dict(source_ref=self.DOMAIN, version=1, view_ref=proof)
        # The original executor validates this domain before writing its
        # ToolResult, and Controller repeats it before subsequent model input.
        return dict(status='SOURCE_BOUND', creative=value, _dependencies=[anchor])

    def discover(self, ctx, args, work):
        return self._handle(ctx, args, work, 'potential')

    def critique(self, ctx, args, work):
        return self._handle(ctx, args, work, 'critique')

    def validate_view(self, ctx, anchor):
        self.owner.sources.require(ctx, 'READ')
        _need(set(anchor) == {'source_ref', 'version', 'view_ref'} and anchor['source_ref'] == self.DOMAIN
              and type(anchor['version']) is int and anchor['version'] == 1, 'CREATIVE_VIEW_ANCHOR_REQUIRED')
        proof = anchor['view_ref']
        _need(type(proof) is dict and set(proof) == {'ref', 'sha256'}
              and type(proof['ref']) is str
              and re.fullmatch(r'creative_views/[0-9a-f]{64}\.json', proof['ref']), 'CREATIVE_VIEW_REF_REQUIRED')
        path = self.owner.runtime.controller.journal.root / proof['ref']
        _need(not any(p.is_symlink() for p in [path, *path.parents]), 'CREATIVE_VIEW_SYMLINK')
        raw = path.read_bytes()
        _need(digest(raw) == proof['sha256'], 'CREATIVE_VIEW_HASH_MISMATCH')
        record = parse_json(raw)
        work = self.owner.runtime.controller.works.get(record['work_id'])
        _need(work is not None and work['revision'] == record['input_revision']
              and record['member_ref'] == ctx.member_id and record['purpose'] == ctx.purpose
              and record['audience_ref'] == ctx.audience_ref
              and record['scope_sha256'] == digest(self.owner.runtime.scope.key), 'CREATIVE_VIEW_SCOPE_OR_REVISION')
        self._current(ctx, work)
        now = self._now()
        _need(now >= record['as_of_ms'], 'CREATIVE_CLOCK_REGRESSED')
        fresh = self._compute(ctx, record['kind'], record['binding_ref'], record['as_of_ms'])
        _need(fresh == record['value'], 'CREATIVE_VIEW_SOURCE_CHANGED')
        if record['kind'] == 'potential':
            # Same source hashes may outlive the discovery window. Re-evaluate
            # current eligibility without letting clock passage mutate L4.
            current = self._compute(ctx, 'potential', record['binding_ref'], now)
            _need(current['status'] == fresh['status'] and current['evidence_summary'] == fresh['evidence_summary'],
                  'CREATIVE_WINDOW_CHANGED')
        return True

    def registry_rows(self):
        self.owner.sources.bind_result_domain(self.DOMAIN, self.validate_view)
        import sys
        dependencies = [LiveMethod(CreativeRuntimePorts, name) for name in (
            '_current', '_now', '_selection', '_binding', '_message', 'authorize_revision',
            'read_revision', 'verify_structure', '_compute', '_handle', 'validate_view')]
        dependencies += [LiveMethod(sys.modules[__name__], '_need'), LiveMethod(CreativeMessageBinding, 'reference'),
                         LiveMethod(cp, 'workflow_fingerprint')]
        dependencies += [LiveMethod(cp.CreativeEvidenceConsumer, name) for name in (
            'discover', 'critique', '_read', '_refresh', '_verify_structure')]
        dependencies += [LiveMethod(cp, name) for name in ('_require', '_token', '_reference', '_references')]
        from xcsoa_runtime.capabilities.creative import creative_capture
        dependencies += [LiveMethod(creative_capture, name) for name in ('derive_workflow_capture', '_require')]
        dependencies.append(LiveMethod(creative_capture.WorkflowCaptureProvenance, '__post_init__'))
        if self.options.verify_structure is not None:
            dependencies.append(self.options.verify_structure)
        rows = []
        for kind, method, output, entries in (
            ('potential', self.discover, 'SkillPotentialView', self.options.workflows),
            ('critique', self.critique, 'CreativeCritiqueView', self.options.critiques)):
            if entries:
                rows.append(('creative.' + kind, 'c18-' + kind,
                    'Read authorized practice evidence and ' + output + '; candidate discussion only, human judgment required',
                    {'binding_ref': 'explicit host-selected evidence binding'}, 'Query', output, method, dependencies))
        return rows
