"""Original Controller/P4/L1 assembly for explicit authenticated capture.

No provider default, SDK service, new ACL, Task DB, sender or Outbox. The host
selects adapter/scope/Registry. Persistent processing facts stay in the original
Controller journal and original L1. Cross-medium uncertainty is held, not replayed.
"""
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from types import MappingProxyType, SimpleNamespace
import copy
import json,os,hashlib,stat
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
from pathlib import Path
from xcsoa_runtime.auth import AccessDenied, AuthContext, Verdict
from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptMismatch
from xcsoa_runtime.workspace.storage import AdmissionConfirmationPending, AdmissionNotCommitted, Journal, JournalRecoveryError, durable_publish
from xcsoa_runtime.workspace.storage import COMPLETION_SCHEMA, COMPLETION_KINDS, CURRENT_READ_SCHEMA, CURRENT_READ_KINDS, PLAN_CONTROL_SCHEMA, PLAN_CONTROL_KINDS, NEXT_CALL_SCHEMA, LIGHT_NEXT_CALL_SCHEMA, NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND, CONTEXT_REQUEST_SCHEMA, CONTEXT_REQUEST_ACCEPTED, ESTIMATE_SCHEMA, canonical, TRACE_V1, TRACE_V2, reads_trace_v2, require_readers, row_trace_schema, UnsupportedSchema
from xcsoa_runtime.workspace.storage import INGRESS_SCHEMA, digest, _clear_admission_park
from xcsoa_runtime.workspace.controller import Controller, awaiting_clarification
from xcsoa_runtime.workspace.work_trace import TERMINAL, _projection_view
from xcsoa_runtime.workspace.work_records import ProjectionPending, require_work_record_readers
from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge, _BorrowedCloseJournalPort
from xcsoa_runtime.workspace.capabilities import ReadExecutor
from xcsoa_runtime.workspace.protocols import DecisionProtocol
from xcsoa_runtime.context.runtime_sources import CaptureConfirmationPending, RuntimeSources


TOPIC_DRAWER_FOLLOWUP_WINDOW_MS = 900_000
TOPIC_DRAWER_CLARIFY_WINDOW_MS = 86_400_000
TOPIC_DRAWER_INTAKE_SLACK_MS = 120_000


def in_group_followup_window(anchor_ms, now_ms, window_ms=30_000):
    return (type(anchor_ms) is int and type(now_ms) is int
            and type(window_ms) is int and window_ms > 0
            and 0 <= now_ms - anchor_ms < window_ms)


@dataclass(frozen=True)
class RuntimeScope:
    key: tuple
    @classmethod
    def from_context(cls,ctx):
        if type(ctx) is not AuthContext:raise ValueError('ORIGINAL_AUTH_CONTEXT_REQUIRED')
        return cls(RuntimeSources.scope_key(ctx))


@dataclass(frozen=True, eq=False)
class BackgroundIdentity:
    schema: str
    policy_epoch: int
    job_id: str
    scope_ref: str
    purpose: str
    sponsor_account_ref: str
    responsibility_ref: str
    member_id: str
    deadline: float
    source_versions: tuple
    manifest_sha256: str

    def as_dict(self):
        return json.loads(canonical(asdict(self)))


@dataclass(frozen=True)
class ExternalMetadataPin:
    """A host-classified external desktop file, read-only and byte-exact."""
    name: str
    sha256: str
    size: int
    mode: int
    uid: int
    gid: int


@dataclass(frozen=True,eq=False)
class WakeJournalEvidence:
    """Immutable proof of one already acknowledged Wake journal outcome.

    Issued only by ``RuntimeAssembly.inspect_wake_outcome`` from the original
    Journal's acknowledged rows. ``eq=False`` keeps identity semantics so a
    caller-rebuilt structure with equal fields is never the issued object, and
    ``verify_wake_outcome`` checks this Runtime's own registration rather than
    trusting these values. Nothing here grants a permission, a Wake or an
    effect; it only attests an event the Journal already acknowledged.
    """
    status: str
    wake_id: str
    runtime_scope_sha256: str
    expected_payload_hash: str
    runtime_receipt_event_id: object = None
    runtime_receipt_seq: object = None
    work_id: object = None
    work_created_event_id: object = None
    work_created_seq: object = None
    receipt_artifact_ref: object = None
    receipt_artifact_sha256: object = None
    journal_identity: str = ''
    issuer_ref: str = ''


WORK_PURPOSE_SUMMARY = 'WORK_PURPOSE_SUMMARY'
SUMMARY_FACTS_MAX_BYTES = 8192
SUMMARY_WAKE_REQUEST_SCHEMA = 'SUMMARY_WAKE_REQUEST_V1'
# The bounded summary Work goal is a constant plus the frozen W03 facts; it is
# never composed from history and never changes between attempts.
SUMMARY_WORK_GOAL = '生成指定 Work 的用途摘要'


@dataclass(frozen=True)
class SummaryWakeRequestV1:
    """One bounded Summary Wake request for one already CLOSED source Work.

    Issued only by ``RuntimeAssembly.build_summary_request`` from the original
    Controller/Journal cut. It grants nothing: no Wake, Task, permission,
    Outbox effect, model context or Raw body is created here, and ``facts``
    carries only the authorized finite goal, verified tool kinds/status,
    outcome and Gap references already acknowledged by the original Journal.
    A consumer must still pass the original Wake admission, and
    ``RuntimeAssembly.verify_summary_wake`` re-reads the source every time.
    """
    source_work_id: str
    source_closed_revision: int
    source_close_event_ref: str
    scope_ref: str
    purpose: str
    facts_manifest_ref: str
    facts_sha256: str
    policy_ref: str
    wake_id: str
    facts: dict

    def to_dict(self):
        """Detached plain form for an existing Host/Task receipt boundary."""
        return json.loads(canonical(dict(
            schema=SUMMARY_WAKE_REQUEST_SCHEMA,
            source_work_id=self.source_work_id,
            source_closed_revision=self.source_closed_revision,
            source_close_event_ref=self.source_close_event_ref,
            scope_ref=self.scope_ref, purpose=self.purpose,
            facts_manifest_ref=self.facts_manifest_ref,
            facts_sha256=self.facts_sha256, policy_ref=self.policy_ref,
            wake_id=self.wake_id, facts=self.facts)))


@dataclass(frozen=True)
class RuntimeOwnerPorts:
    """Explicit existing Owners. Construction of this value opens nothing.

    The host creates/opens these Owners under its own authorization. Attach
    never initializes Raw, Sources, F0, Journal or Work databases. Empty
    owned_resources means borrowed: close restores callbacks, not handles.
    """
    workspace_root: Path
    candidate_label: str
    stream_id: str
    scope: RuntimeScope
    sources: RuntimeSources
    journal: Journal
    work_store: object
    owned_resources: tuple = ()
    external_metadata: tuple = ()
    prepared_archive: object = None


def _receipt(status,raw='NOT_ATTEMPTED',handling='NOT_ATTEMPTED',w=None,checkpoint=None,journal=None):
    return dict(status=status,raw_status=raw,handling_status=handling,work_id=w['id'] if w else None,
        input_revision=w['revision'] if w else None,checkpoint_ref=checkpoint,journal_ref=journal,
        external_send='NOT_ASSEMBLED',provider_ack='NOT_APPLICABLE',business_acceptance='NOT_EVALUATED')


# These existing Controller and budget consumers belong to an unchanged module.
_CONTROLLER_READERS = (Controller.restore_checkpoint, Controller._checkpoint_projection,
                       Controller.usage, Controller.current_usage)
_CALL_CLAIM_READERS = (Controller._call_claim_state, Controller._call_claim_basis,
    Controller.claim_next_call, Controller._write_call_claim, Controller._qualified_call_ticket, Controller.consume_call_claim,
    Controller.bind_next_call_claim, Controller.defer_call_request, Controller.pending_call_requests)
_TASK_READERS = (Controller.restore_checkpoint, Controller.view, Controller.current_task_obligations,
                 Controller.prepare_task_request)
from xcsoa_runtime.tessera.execution_loop import ExecutionLoop as _TaskExecutionLoop
from xcsoa_runtime.business.teaching.p4_tutor import TutorEpisode as _TutorTaskOwner
from xcsoa_runtime.business.studio.studio_runtime_ports import StudioReadPorts as _StudioTaskOwner

# Retain the registered reader so a later rebind cannot qualify another owner.
_TASK_JOURNAL_READERS = (Journal._load, Journal.committed_ingress_view)
_TASK_LOOP_READER = _TaskExecutionLoop._step
_TASK_OWNER_READERS = {
    _StudioTaskOwner: tuple(getattr(_StudioTaskOwner, n) for n in (
        'reviewable_result', 'task_obligation_basis', 'context_request_basis',
        'validate_context_request_basis', '_quote_current', '_quote_basis', '_quote_cause', 'admit_exact_quote',
        '_quote_set_basis','admit_quote_set','_accept_quote_selection','quote_set_result')),
    _TutorTaskOwner: tuple(getattr(_TutorTaskOwner, n) for n in (
        'reviewable_result', 'task_obligation_basis', 'admit_reviewable_reply', 'reviewable_reply_admission', '_reviewable_basis',
        'capture_model_summary','_capture','_current','_material','_load','_artifact','_save','_observed_attempts','_feedback_record')),
}
_CONTEXT_REQUEST_READERS = (Controller._context_request_state, Controller.current_context_request,
                            Controller.restore_checkpoint, Controller.view,
                            Controller._projected_input_dependencies, Controller.accept_context_request)
_ESTIMATE_READERS = (Controller.restore_checkpoint, Controller.current_initial_estimate, Controller.prepare_task_request,
                     Controller._check_first_estimate, Controller.estimate_budget_basis)
_BRIDGE_READERS = (WorkTraceBridge.compiled, WorkTraceBridge.dispatch, WorkTraceBridge._finish_episode,
                   WorkTraceBridge.previous_private_turn, WorkTraceBridge.authorize_work,
                   WorkTraceBridge.require_work_receipts)



# Bind the readers selected at registration.
from xcsoa_runtime.tessera.execution_loop import ExecutionLoop as _NextCallLoop
from .protocols import RuntimeReadProtocol as _NextCallProtocol, DecisionProtocol as _NextCallBaseProtocol
_NEXT_CALL_READERS = (
    ('journal', (Journal._load, Journal.event, Journal.committed_ingress_view, Journal._validate_next_call_history,
                 Journal._ingress_artifact, Journal.verify_artifacts)),
    ('loop', (_NextCallLoop.step, _NextCallLoop.drive, _NextCallLoop._step,
              _NextCallLoop._repair_scope, _NextCallLoop._reconcile_repairs, _NextCallLoop.repair_feedback)),
    ('controller', tuple(getattr(Controller,n) for n in (
        'current_next_call','accept_next_call','ensure_next_call','accept_model_next_call','accept_protocol_repair_next_call','bind_accepted_next_call',
        '_project_next_call','_next_current_bindings','_next_selection','_next_resource_gate','_next_resource_view',
        'view','prepare_task_request','restore_checkpoint','_projection_dependencies','_projected_input_dependencies','usage','current_usage'))),
    ('protocol', (_NextCallProtocol.decorate,_NextCallProtocol.next_call_proposal,_NextCallProtocol.enable_next_call_requests,
                  _NextCallProtocol.enable_light_next_call_requests,
                  _NextCallProtocol.admit,_NextCallProtocol.can_repair,_NextCallProtocol.bind_repair_owner)))
_NEXT_CALL_BASE_DECORATOR = _NextCallBaseProtocol.decorate
_NEXT_CALL_QUOTA_READERS = {False:Controller.usage,True:Controller.current_usage}
from xcsoa_runtime.tessera.tessera_source import SourcePurposeGate as _NextCallSourceGate
from xcsoa_runtime.context.runtime_sources import OwnerOperationProjectionGate as _NextCallOriginGate
from . import controller as _next_call_controller_module
_NEXT_CALL_PURE_READERS=tuple((n,getattr(_next_call_controller_module,n))
    for n in ('fold_next_calls','validate_next_call_event','validate_next_call_reference',
              'validate_next_call_proposal','next_call_reference','_next_proposal',
              '_next_repair_origin','_next_repair_proposal','validate_next_repair_artifacts',
              'validate_next_model_proposal_artifacts','_resolved_model_next_call','_next_plan_at_cut','parse','frozen_decision_contract'))
_NEXT_CALL_SOURCE_READERS=tuple((cls,n,getattr(cls,n))
    for cls,names in ((_NextCallSourceGate,('read_message','validate_result')),(_NextCallOriginGate,('prepare',)))
    for n in names)


_CALL_CLAIM_JOURNAL_READERS = (Journal._load, Journal.event, Journal.committed_ingress_view,
                               Journal._validate_call_claim_history)
_CALL_CLAIM_LOOP_READERS = (_NextCallLoop.step, _NextCallLoop.drive, _NextCallLoop._step)
from . import storage as _claim_storage
_CALL_CLAIM_PURE_READERS = tuple((name, getattr(_claim_storage, name))
    for name in ('validate_call_claim_row', 'fold_call_claims', 'call_claim_ref'))


class RuntimeAssembly:
    _schema_host = None

    def __init__(self):
        from threading import current_thread
        self._resource_thread = current_thread()
        self._pending_5s_batch_ctx = {}
        self._settled_seal_batches = {}
        self._settled_capture_batches = {}
        self._has_unsealed_ingress_batches = False

    def _background_basis(self, ctx, control, job_id):
        import math
        import time
        from scripts.studio_service_control import ServiceControl, read_pinned
        from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider
        if (type(control) is not ServiceControl or self.controller._runtime is not self
                or control is not getattr(self, '_service_budget_control', None)):
            raise AccessDenied('BACKGROUND_ORIGINAL_SERVICE_REQUIRED')
        manifest = read_pinned(dict(path=str(control.manifest_path), sha256=control.manifest_sha256))
        if manifest != control.manifest or type(job_id) is not str or not 1 <= len(job_id) <= 128:
            raise AccessDenied('BACKGROUND_OPERATOR_JOB_REQUIRED')
        job = manifest.get('background_jobs', {}).get(job_id)
        if type(job) is not dict or set(job) != {'scope_ref', 'purpose', 'member_id', 'deadline', 'source_versions',
                                                'sponsor_account_ref', 'responsibility_ref'}:
            raise AccessDenied('BACKGROUND_OPERATOR_JOB_REQUIRED')
        self.require_context(ctx, 'READ')
        provider = self.controller.provider
        provider = getattr(provider, 'provider', provider)
        if type(provider) is not P3NativeProvider:
            raise ValueError('BACKGROUND_ORIGINAL_PROVIDER_REQUIRED')
        budget = provider.budget
        account = budget._account or {}
        if (not budget.owns_service_controller(self.controller)
                or account.get('source_receipt', {}).get('service_ref') != manifest['owner_instruction_ref']
                or job['sponsor_account_ref'] != account.get('account_ref')
                or job['responsibility_ref'] != account.get('responsibility_ref')
                or job['scope_ref'] != digest(self.scope.key) or self.scope != RuntimeScope.from_context(ctx)
                or job['member_id'] != ctx.member_id or job['purpose'] != 'SUMMARIZE_APPROVED_MESSAGES'
                or type(job['deadline']) not in (int, float) or not math.isfinite(job['deadline'])
                or not time.time() < job['deadline'] <= ctx.expires_at / 1000):
            raise AccessDenied('BACKGROUND_SPONSOR_SCOPE_OR_DEADLINE')
        pins = job['source_versions']
        if type(pins) is not list or not 1 <= len(pins) <= 16:
            raise ValueError('BACKGROUND_EXPLICIT_SOURCE_PINS_REQUIRED')
        originals = []
        for pin in pins:
            if type(pin) is not dict or set(pin) != {'message_ref','message_revision','content_sha256','source_version'}:
                raise ValueError('BACKGROUND_SOURCE_PIN_REQUIRED')
            compiler_gate = self.controller.context_compiler.source_gate
            gate = getattr(compiler_gate, 'platform_gate', compiler_gate)
            from xcsoa_runtime.tessera.tessera_source import SourcePurposeGate
            if type(gate) is not SourcePurposeGate or gate.sources is not self.sources:
                raise AccessDenied('BACKGROUND_ORIGINAL_SOURCE_GATE_REQUIRED')
            source = gate.approved_message(ctx, pin['message_ref'])
            if any(source.get(k) != v for k, v in pin.items()):
                raise AccessDenied('BACKGROUND_SOURCE_CHANGED')
            originals.append(source)
        versions = tuple((p['message_ref'], p['message_revision'], p['content_sha256'], p['source_version']) for p in pins)
        if len({v[0] for v in versions}) != len(versions):
            raise ValueError('BACKGROUND_REPEATED_SOURCE')
        identity = BackgroundIdentity('BACKGROUND_IDENTITY_V1', ctx.policy_version, job_id, job['scope_ref'], job['purpose'],
                                      job['sponsor_account_ref'], job['responsibility_ref'], ctx.member_id,
                                      job['deadline'], versions, control.manifest_sha256)
        return identity, originals

    def issue_background(self, ctx, *, control, job_id):
        identity, _ = self._background_basis(ctx, control, job_id)
        grants = getattr(self, '_background_grants', None)
        if grants is None:
            grants = self._background_grants = {}
        # Each slot is owned by a manifest task, bounded by the explicit operator roster.
        previous = grants.get(job_id)
        if previous and previous[1] is ctx and previous[2] is control and previous[0].as_dict() == identity.as_dict():
            return previous[0]
        grants[job_id] = (identity, ctx, control)
        return identity

    def require_background_identity(self, identity):
        if type(identity) is not BackgroundIdentity:
            raise AccessDenied('BACKGROUND_ISSUED_IDENTITY_REQUIRED')
        grant = getattr(self, '_background_grants', {}).get(identity.job_id)
        if grant is None or grant[0] is not identity:
            raise AccessDenied('BACKGROUND_ISSUED_IDENTITY_REQUIRED')
        current, sources = self._background_basis(grant[1], grant[2], identity.job_id)
        if identity.as_dict() != current.as_dict():
            raise AccessDenied('BACKGROUND_IDENTITY_STALE')
        return sources

    def enable_ingress_seals(self):
        """Bind an explicitly provisioned SealProposalV1 layout to its original registered Host."""
        host = self._schema_host
        binding = host._bindings.get(self.scope) if host else None
        if binding is None or binding.runtime is not self or not binding.storage._layout.get("seal_schema"):
            raise ValueError("SEAL_WORKSPACE_BINDING_REQUIRED")
        self.require_schema(binding.required_schema, read_only=True)
        store = binding.storage
        if store._seal_host is not None and store._seal_host is not host:
            raise ValueError("SEAL_WORKSPACE_BINDING_CONFLICT")
        with self.controller.lock:
            job = 'ingress-seal:' + digest(self.scope.key)
            if job not in self.controller._host_tick_jobs:
                self.controller.register_host_tick_job(job, self._seal_due_ingress)
            store._seal_host = host
            for wid in self.controller.works:
                self.controller._track_idle_work(wid, restored=True)

    def _seal_due_ingress(self, on_admitted=None):
        host = self._schema_host
        binding = host._bindings[self.scope]
        # Controller.tick invokes host jobs after releasing its lock. Reuse
        # the original Host deferred-notification boundary, so a newly ready
        # Task cannot run model/Outbox I/O while this scope lock is held.
        from xcsoa_runtime.workspace.work_lifecycle_and_semantic_recall import prewarm_pending_seal_recall_outside_locks
        prewarm_pending_seal_recall_outside_locks(self)
        admitted = []
        with host._scope_ingress(binding):
            self.controller.service_idle_closes()
            pending_5s = getattr(self, '_pending_5s_batch_ctx', None)
            now_seal_ms = host.clock_ms()
            fresh_5s_ctx = None
            if isinstance(pending_5s, dict) and pending_5s:
                for saved_ctx in reversed(tuple(pending_5s.values())):
                    if (saved_ctx is not None
                            and RuntimeScope.from_context(saved_ctx) == self.scope
                            and saved_ctx.authenticated_at <= now_seal_ms < saved_ctx.expires_at):
                        fresh_5s_ctx = saved_ctx
                        break
            try:
                ctx = self.current_context()
                if fresh_5s_ctx is not None and not (ctx.authenticated_at <= now_seal_ms < ctx.expires_at):
                    self.sources.set_context(fresh_5s_ctx)
                    ctx = fresh_5s_ctx
            except (PermissionError, ValueError):
                if fresh_5s_ctx is None:
                    # When no 5s batch is pending and the stored context lease naturally
                    # expired during idle time, return quietly instead of spamming HELD logs.
                    from xcsoa_runtime.workspace.work_lifecycle_and_semantic_recall import can_skip_expired_or_unauth_idle_seal
                    if can_skip_expired_or_unauth_idle_seal(self, binding, now_seal_ms):
                        return
                    raise
                self.sources.set_context(fresh_5s_ctx)
                ctx = fresh_5s_ctx
            first_error = None
            batches = self.pending_ingress_batches(ctx, include_unrouted=True)
            # A previous tick can have committed the original L1 body before
            # the Workspace claim. Retry only this real current member's seal;
            # another envelope is never impersonated to authorize an old batch.
            if isinstance(pending_5s, dict):
                for saved_batch, saved_ctx in list(pending_5s.items()):
                    if not (saved_ctx.authenticated_at <= now_seal_ms < saved_ctx.expires_at):
                        pending_5s.pop(saved_batch, None)
                        continue
                    if (saved_batch not in batches
                            and saved_ctx.member_id == ctx.member_id
                            and saved_ctx.audience_ref == ctx.audience_ref):
                        try:
                            saved_seal = self._signed_member_seal(saved_ctx, binding.storage)
                        except (PermissionError, ValueError):
                            saved_seal = None
                        if saved_seal and saved_seal['batch_ref'] == saved_batch:
                            if self._batch_claim_needs_resume(saved_batch):
                                batches.append(saved_batch)
                            else:
                                pending_5s.pop(saved_batch, None)
            resume_bref = self._member_seal_batch_if_needs_resume(ctx, binding.storage, batches)
            if resume_bref is not None:
                batches.append(resume_bref)
            for batch in batches:
                try:
                    saved_ctx = pending_5s.get(batch) if isinstance(pending_5s, dict) else None
                    seal_ctx = (
                        saved_ctx
                        if (saved_ctx is not None
                            and saved_ctx.member_id == ctx.member_id
                            and saved_ctx.audience_ref == ctx.audience_ref
                            and RuntimeScope.from_context(saved_ctx) == self.scope
                            and saved_ctx.authenticated_at <= now_seal_ms < saved_ctx.expires_at)
                        else ctx
                    )
                    if self.controller.execution_loop.is_running:
                        with binding.storage._db(binding.storage.journal) as db:
                            _dc_row = db.execute(
                                "SELECT group_key FROM deferred_captures WHERE batch_ref=? LIMIT 1",
                                (batch,),
                            ).fetchone()
                        if _dc_row is not None:
                            _dc_group = json.loads(_dc_row['group_key'])
                            _dc_cont = str(_dc_group.get('continuity') or '')
                            _dc_wid = _dc_cont[5:] if _dc_cont.startswith('work:') else None
                            if (_dc_group.get('policy') == 'private-incremental-5s'
                                    and _dc_wid and _dc_wid in self.controller.works):
                                # Defer sealing until the active execution_loop turn ends so
                                # ChatShardStore.source_version does not advance mid-call and
                                # invalidate next_call source_bindings (NEXT_CALL_CURRENT_BINDING_STALE).
                                # Store on runtime (NOT inside work JSON dict) so checkpoint() never hits AuthContext serialization TypeError.
                                q_map = self.__dict__.setdefault('_queued_sealed_supplements_by_work', {})
                                queued = q_map.setdefault(_dc_wid, [])
                                if batch not in [b for _, b in queued]:
                                    queued.append((seal_ctx, batch))
                                self._has_unsealed_ingress_batches = True
                                continue
                    result = self.seal_ingress_batch(seal_ctx, batch)
                    if result['status'] != 'SEALED':
                        self._has_unsealed_ingress_batches = True
                    if result['status'] == 'SEALED':
                        seal_group = ((result.get('seal') or {}).get('group') or {})
                        target_wid = (seal_group.get('continuity') or '')[5:] if str(seal_group.get('continuity') or '').startswith('work:') else None
                        if (seal_group.get('policy') == 'private-incremental-5s'
                                and target_wid and target_wid in self.controller.works
                                and self.controller.execution_loop.is_running):
                            q_map = self.__dict__.setdefault('_queued_sealed_supplements_by_work', {})
                            queued = q_map.setdefault(target_wid, [])
                            if batch not in [b for _, b in queued]:
                                queued.append((seal_ctx, batch))
                            if isinstance(pending_5s, dict):
                                pending_5s.pop(batch, None)
                        else:
                            if (seal_group.get('policy') == 'private-incremental-5s'
                                    and target_wid and target_wid in self.controller.works):
                                _tw = self.controller.works[target_wid]
                                if _tw.get('state') in ('NEW', 'READY'):
                                    _prev_rev = int(_tw.get('revision', 1))
                                    _prev_created = f'status-created:{target_wid}' if _prev_rev <= 1 else f'status-created:{target_wid}:r{_prev_rev}'
                                    if _prev_created in self.controller.journal._event_ids:
                                        _tw.setdefault('_burst_status_card_rev', _prev_rev)
                            if seal_ctx is not ctx:
                                self.sources.set_context(seal_ctx)
                            try:
                                receipt = binding.bridge.resume_sealed_batch(seal_ctx, batch)
                            finally:
                                if seal_ctx is not ctx:
                                    self.sources.set_context(ctx)
                            if receipt.get('status') == 'HANDLED' and receipt.get('work_id'):
                                if isinstance(pending_5s, dict):
                                    pending_5s.pop(batch, None)
                                admitted.append((receipt['work_id'], seal_ctx.envelope.event_id,
                                                 seal_ctx.envelope.message.message_id))
                except Exception as exc:
                    # Each portal has its own durable cut. Report a failure to the original tick
                    # after the other portals have had their opportunity to advance.
                    self._has_unsealed_ingress_batches = True
                    if first_error is None:
                        first_error = exc
            if not batches and not pending_5s:
                self._has_unsealed_ingress_batches = False
            elif batches and first_error is None:
                rem = self.pending_ingress_batches(ctx, include_unrouted=True)
                self._has_unsealed_ingress_batches = bool(rem or pending_5s)
        if on_admitted is not None:
            for job in admitted:
                on_admitted(job)
        if first_error is not None:
            raise first_error

    def _batch_claim_needs_resume(self, batch_ref, *, work_id=None):
        settled = getattr(self, '_settled_seal_batches', None)
        if settled is None:
            settled = self._settled_seal_batches = {}
        event_ids = self.controller.journal._event_ids
        if batch_ref in settled:
            cached_ready = settled[batch_ref]
            if cached_ready is None or (cached_ready + ':started') in event_ids:
                return False
            settled.pop(batch_ref, None)
        _, selected = self._ingress_outcome(batch_ref, work_id, fact_only=True)
        claim = selected.get('selected') if selected else None
        if not claim:
            return True
        ready = claim['envelope'].get('input_ready_ref')
        if ready and (ready + ':started') not in event_ids:
            return True
        if len(settled) >= 512:
            settled.clear()
        settled[batch_ref] = ready
        return False

    def _member_seal_batch_if_needs_resume(self, ctx, store, existing_batches):
        settled_caps = getattr(self, '_settled_capture_batches', None)
        if settled_caps is None:
            settled_caps = self._settled_capture_batches = {}
        cap_ref = store._capture_ref(ctx.envelope)
        event_ids = self.controller.journal._event_ids
        if cap_ref in settled_caps:
            _, cached_ready = settled_caps[cap_ref]
            if cached_ready is None or (cached_ready + ':started') in event_ids:
                return None
            settled_caps.pop(cap_ref, None)
        seal = self._signed_member_seal(ctx, store)
        if not seal or seal['batch_ref'] in existing_batches:
            return None
        bref = seal['batch_ref']
        if self._batch_claim_needs_resume(bref):
            return bref
        settled_batches = getattr(self, '_settled_seal_batches', None) or {}
        if len(settled_caps) >= 512:
            settled_caps.clear()
        settled_caps[cap_ref] = (bref, settled_batches.get(bref))
        return None

    def _ingress_seal_store(self, ctx):
        host = self._schema_host
        binding = host._bindings.get(self.scope) if host else None
        if (binding is None or binding.runtime is not self or RuntimeScope.from_context(ctx) != self.scope
                or binding.storage._seal_host is not host):
            raise ValueError("SEAL_WORKSPACE_BINDING_REQUIRED")
        return binding.storage

    def _live_group_followup(self, ctx):
        host = self._schema_host
        binding = host._bindings.get(self.scope) if host else None
        call = getattr(getattr(binding, 'coordinator', None), '_active_call', None) or {}
        original = call.get('source_context')
        return bool(call.get('group_followup') and original is not None and original.envelope is ctx.envelope)

    def private_followup_work(self, ctx, parent, text):
        """Route an explicit continuation of the completed foreground task to its open Work."""
        unified = bool(getattr(self, '_unified_1work_ncontexts', False))
        unified_clarify_resume = (
            unified
            and parent
            and parent.get('state') == 'PAUSED'
            and parent.get('wait_reason') == 'CLARIFY'
        )
        unified_pre_run_merge = (
            unified
            and parent
            and parent.get('state') in ('NEW', 'READY')
            and not self.controller.execution_loop.is_running
        )
        unified_morning_resume = bool(
            unified
            and parent
            and not parent.get('stop_ref')
            and isinstance(parent.get('_morning_resumed_at_ms'), int)
            and parent.get('state') in ('DONE', 'PAUSED', 'READY', 'NEW')
        )
        unified_recoverable_resume = bool(
            unified
            and parent
            and parent.get('inputs')
            and not parent.get('stop_ref')
            and not self.controller.execution_loop.is_running
            and (
                parent.get('state') in ('HOLD', 'FAILED')
                or (parent.get('state') == 'PAUSED' and parent.get('wait_reason') != 'CLARIFY')
            )
        )
        if (ctx.chat_type != 'p2p' or not parent
                or (parent['state'] != 'DONE' and not unified_clarify_resume and not unified_pre_run_merge and not unified_morning_resume and not unified_recoverable_resume)
                or not getattr(self.sources, 'registered_member_display', None)
                or parent.get('input_pending') or parent.get('close_state')
                or parent['id'] in self.controller.journal._work_controls.close
                or (self.controller.tokens[parent['id']].is_set() and not unified_clarify_resume and not unified_morning_resume and not unified_recoverable_resume)
                or getattr(ctx.envelope.message, 'payload_hash_domain', None) == 'FEISHU_HISTORY_ROW_SHA256'):
            return None
        message = ctx.envelope.message
        from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern as _gcp_nt
        if _gcp_nt("short_turn_grammar", "explicit_topic_reset_regex").search(str(text or '')):
            return None
        quote = getattr(message, 'parent_id', None)
        if quote and not unified:
            previous_reply = getattr(self.sources, 'registered_prior_reply', None)
            if (not any(item['message_ref'] == quote for item in parent['inputs'])
                    and not (previous_reply and previous_reply(parent['id'], quote))):
                return None
        elif not getattr(self, '_unified_1work_ncontexts', False):
            import re
            if not re.match(r'^(?:那.{0,32}呢[？?]?\s*$|刚才(?:说的|提到的|那个)|接着(?:刚才|上面)|'
                            r'继续(?:解释|说说|讲讲)|你刚才|这个(?:为什么|怎么)|'
                            r'what about\b|could you elaborate\b|in your (?:last|previous) answer\b)',
                            text.strip(), re.IGNORECASE):
                return None
        wid = parent['id']
        if (parent.get('authenticated_scope') != digest(self.scope.key)
                or RuntimeScope.from_context(ctx) != self.scope
                or self.controller.work_trace_bridge.is_closed(wid)):
            return None
        if getattr(self, '_unified_1work_ncontexts', False):
            if len(self.controller.journal._borrow_work_events(wid)) >= 4500:
                self._stage_rotation_handoff(ctx, parent, reason='EVENT_CAP_4500')
                return None
        deadline, _, _ = self.controller._idle_close_cut(wid)
        if self._schema_host.clock_ms() >= deadline:
            from xcsoa_runtime.workspace.work_lifecycle_and_semantic_recall import handle_expired_followup_work
            handle_expired_followup_work(self, wid, parent, self._schema_host.clock_ms())
            return None
        return wid

    def _rotation_handoff_scope_key(self, ctx) -> tuple[str, str, str]:
        msg = getattr(getattr(ctx, 'envelope', None), 'message', None)
        th = str(getattr(msg, 'thread_id', None) or getattr(msg, 'root_id', None) or '')
        return (str(getattr(ctx, 'conversation_ref', '') or ''), str(getattr(ctx, 'member_id', '') or ''), th)

    def _stage_rotation_handoff(self, ctx, old_work: dict, *, reason: str) -> dict | None:
        if not isinstance(old_work, dict) or not old_work.get('id'):
            return None
        from xcsoa_runtime.tessera.handoff_compiler import compile_context_handoff_v2
        from xcsoa_runtime.tessera.context_chain_compiler import compile_work_context_tape
        out_rec = getattr(getattr(self, 'work_store', None), 'output_records', None)
        try:
            tape = compile_work_context_tape(
                ctx, old_work, out_rec, self.sources,
                token_budget=6_000, journal=self.controller.journal, include_current_revision=True,
            )
            turns = list(tape.get('dialogue_turns') or ())
            deps = list(tape.get('dependencies') or ())
        except Exception:
            turns, deps = [], []
        pkt = compile_context_handoff_v2(
            work=old_work,
            dialogue_turns=turns,
            verified_dependencies=deps,
            prior_packet=old_work.get('_active_handoff_packet'),
        )
        pkt['rotation_reason'] = reason
        pkt['predecessor_work_id'] = str(old_work['id'])
        if old_work.get('_active_context_id'):
            pkt['folded_context_id'] = str(old_work['_active_context_id'])
        pkt.setdefault('pinned_att_handles', copy.deepcopy(old_work.get('_ctx_pinned_att_handles') or {}))
        staged_map = self.__dict__.setdefault('_staged_rotation_handoffs', {})
        record = dict(
            predecessor_work_id=str(old_work['id']),
            reason=reason,
            handoff_packet=pkt,
            batched_work_memories=list(old_work.get('_batched_work_memories') or ()),
            active_context_id=str(old_work.get('_active_context_id') or ''),
            pinned_att_handles=copy.deepcopy(old_work.get('_ctx_pinned_att_handles')),
        )
        staged_map[self._rotation_handoff_scope_key(ctx)] = record
        return record

    def consume_staged_rotation_handoff(self, ctx) -> dict | None:
        staged_map = self.__dict__.get('_staged_rotation_handoffs')
        if not isinstance(staged_map, dict) or not staged_map:
            return None
        return staged_map.pop(self._rotation_handoff_scope_key(ctx), None)

    def group_parent_in_scope(self, ctx, parent):
        if not parent or getattr(ctx, 'chat_type', None) != 'group':
            return parent
        wid = parent['id']
        c = self.controller
        if ((c.work_trace_bridge is not None and c.work_trace_bridge.is_closed(wid))
                or wid in c.journal._work_controls.close
                or parent.get('close_state')):
            return None
        host = self._schema_host
        if host is not None:
            try:
                deadline, _, _ = c._idle_close_cut(wid)
                if host.clock_ms() >= deadline:
                    return None
            except Exception:
                pass
        msg = ctx.envelope.message
        old_thread = old_topic = old_msg_id = None
        has_origin = False
        try:
            origin = self._foreground_work_row(wid)
            old_thread = origin.get('thread_ref')
            old_topic = origin.get('topic_ref')
            old_msg_id = origin.get('message_ref')
            has_origin = True
        except Exception:
            prior = c._external_contexts.get(wid)
            if prior is not None:
                old = prior.envelope.message
                old_thread = old.thread_id
                old_topic = old.root_id
                old_msg_id = old.message_id
                has_origin = True
        binding = host._bindings.get(self.scope) if host else None
        allow_threads = getattr(getattr(binding, 'coordinator', None), 'allow_group_threads', False)
        if not has_origin:
            return None if allow_threads else parent
        if not (msg.thread_id or msg.root_id or old_thread or old_topic):
            return parent
        if (msg.thread_id and old_thread and msg.thread_id != old_thread
                or msg.root_id and old_topic and msg.root_id != old_topic
                and not (msg.thread_id and old_thread == msg.thread_id)):
            return None
        if (msg.thread_id and old_thread == msg.thread_id
                or msg.root_id and (old_topic == msg.root_id or old_msg_id == msg.root_id)):
            return parent
        return None

    def group_topic_followup_work(self, ctx, rows, text):
        """Reuse the same member's open same-day Work within the same group topic drawer (1 Work -> N Contexts)."""
        if (not getattr(self, '_group_topic_drawer', False)
                or not getattr(self, '_unified_1work_ncontexts', False)
                or getattr(ctx, 'chat_type', None) != 'group'
                or getattr(ctx.envelope.message, 'payload_hash_domain', None) == 'FEISHU_HISTORY_ROW_SHA256'):
            return None
        msg = ctx.envelope.message
        msg_thread = getattr(msg, 'thread_id', None)
        msg_root = getattr(msg, 'root_id', None)
        if not (msg_thread or msg_root):
            return None
        from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern as _gcp_gnt
        if _gcp_gnt("short_turn_grammar", "explicit_topic_reset_regex").search(str(text or '')):
            return None
        stripped_txt = str(text or '').strip()
        if stripped_txt in ('稍等', '⏳', '停止', '取消'):
            return None
        c = self.controller
        if c.execution_loop.is_running or c.work_trace_bridge is None:
            return None
        host = self._schema_host
        now_val = host.clock_ms() if host is not None else None
        scope_digest = digest(self.scope.key)
        for row in reversed(rows):
            if (row.get('kind') != 'WORK_CREATED'
                    or row.get('purpose_kind') != 'INTERACTION'
                    or row.get('trigger_kind') != 'INTERACTION'
                    or row.get('wake_id') is not None
                    or row.get('member_id') != ctx.member_id
                    or row.get('chat_ref') != ctx.conversation_ref
                    or row.get('scope_ref') != scope_digest):
                continue
            wid = row.get('work_id')
            cand = c.works.get(wid)
            if not cand or cand.get('input_pending') or cand.get('close_state'):
                continue
            if (wid in c.journal._work_controls.close
                    or c.work_trace_bridge.is_closed(wid)
                    or cand.get('authenticated_scope') != scope_digest):
                continue
            c_state = cand.get('state')
            if stripped_txt in ('发完了', '继续') and c_state in ('PAUSED', 'SWITCH_CONFIRM', 'WINDOW') and cand.get('wait_reason') != 'CLARIFY':
                return None
            clarify_resume = (
                c_state == 'WAIT_INPUT'
                or (c_state == 'PAUSED' and cand.get('wait_reason') in (None, 'CLARIFY'))
            )
            if c_state not in ('DONE', 'NEW', 'READY') and not clarify_resume:
                continue
            if c.tokens[wid].is_set() and not clarify_resume:
                continue
            old_thread = row.get('thread_ref')
            old_topic = row.get('topic_ref')
            old_msg_id = row.get('message_ref')
            _same_grp_topic = bool(
                (msg_thread and old_thread == msg_thread)
                or (msg_root and (old_topic == msg_root or old_msg_id == msg_root))
            )
            if len(c.journal._borrow_work_events(wid)) >= 4500:
                if _same_grp_topic:
                    self._stage_rotation_handoff(ctx, cand, reason='EVENT_CAP_4500')
                continue
            if now_val is not None:
                try:
                    deadline, _, _ = c._idle_close_cut(wid)
                    if now_val >= deadline:
                        from xcsoa_runtime.workspace.work_lifecycle_and_semantic_recall import handle_expired_followup_work
                        handle_expired_followup_work(self, wid, cand, now_val)
                        continue
                except Exception:
                    continue
            old_thread = row.get('thread_ref')
            old_topic = row.get('topic_ref')
            old_msg_id = row.get('message_ref')
            if (msg_thread and old_thread and msg_thread != old_thread):
                continue
            if (msg_root and old_topic and msg_root != old_topic
                    and not (msg_thread and old_thread == msg_thread)):
                continue
            if ((msg_thread and old_thread == msg_thread)
                    or (msg_root and (old_topic == msg_root or old_msg_id == msg_root))):
                return wid
        return None

    def _work_listener_origin(self, ctx, wid, *, rows=None):
        """Read the original foreground Work identity, not a caller's listener label."""
        self.require_context(ctx, 'READ')
        if RuntimeScope.from_context(ctx) != self.scope:
            raise ValueError('WORK_LISTENER_FOREGROUND_WORK_REQUIRED')
        return self._foreground_work_row(wid, rows)

    def _foreground_work_row(self, wid, rows=None):
        rows = self.controller.journal.committed_work_events(wid) if rows is None else rows
        origins = [r for r in rows if r['kind']=='WORK_CREATED' and r.get('work_id')==wid]
        if len(origins) != 1:
            raise ValueError('WORK_LISTENER_ORIGINAL_WORK_REQUIRED')
        origin, scope = origins[0], self.scope.key
        if (origin.get('trigger_kind')!='INTERACTION' or origin.get('purpose_kind')!='INTERACTION'
                or origin.get('wake_id') is not None or origin['scope_ref'] != digest(scope)
                or origin['member_id'] != scope[6] or origin['authority_subject_ref'] != scope[5]
                or origin['chat_ref'] != scope[7]):
            raise ValueError('WORK_LISTENER_FOREGROUND_WORK_REQUIRED')
        return origin

    @staticmethod
    def _listener_position(origin):
        topic = origin.get('topic_ref') or (origin['message_ref'] if origin.get('thread_ref') else None)
        return origin.get('thread_ref') or topic, topic

    def _work_listener_inputs(self, ctx, wid):
        """First legitimate input times from the existing L1 member rows only."""
        host = self._schema_host
        binding = host._bindings.get(self.scope) if host else None
        if binding is None or not binding.storage._layout.get('seal_schema'):
            return []
        store = self._ingress_seal_store(ctx)
        store._context(ctx, operation='READ')
        origin = self._work_listener_origin(ctx, wid)
        return self._captured_work_times(store, wid, origin, ctx.member_id, ctx.audience_ref, ctx.conversation_ref)

    def _idle_work_facts(self, wid):
        """Internal timer metadata for its own opened scope. No raw data or user authority is issued."""
        host = self._schema_host
        binding = host._bindings.get(self.scope) if host else None
        if not binding or binding.runtime is not self or self.controller._runtime is not self:
            raise ValueError('WORK_IDLE_HOST_OWNER_REQUIRED')
        work = self.controller.works[wid]
        rows = self.controller.journal.committed_work_events(wid)
        origin, scope = self._foreground_work_row(wid, rows), self.scope.key
        if work.get('authenticated_scope') != digest(scope):
            raise ValueError('WORK_LISTENER_FOREGROUND_WORK_REQUIRED')
        captures = []
        if binding.storage._layout.get('seal_schema'):
            if binding.storage._seal_host is not host:
                raise ValueError('SEAL_WORKSPACE_BINDING_REQUIRED')
            captures = self._captured_work_times(binding.storage, wid, origin, scope[6], scope[9], scope[7])
        return rows, captures

    def _captured_work_times(self, store, wid, origin, member, audience, chat):
        position = self._listener_position(origin)
        inputs = {r['message_ref'] for r in self.controller.works[wid]['inputs'] if not r.get('wake_receipt')}
        with store._db(store.journal) as db:
            members = db.execute(
                "SELECT d.batch_ref,d.group_key,d.admitted_at_ms,o.observation_ref,o.message_id "
                "FROM deferred_captures d JOIN observations o USING(observation_ref) "
                "WHERE json_extract(d.group_key,'$.member')=? AND json_extract(d.group_key,'$.scope')=? "
                "AND json_extract(d.group_key,'$.chat')=? "
                "AND (json_extract(d.group_key,'$.continuity')=? OR o.message_id IN (SELECT value FROM json_each(?))) "
                "AND json_extract(o.observation_json,'$.content_state')='REPLAYABLE_BODY' "
                "AND json_extract(o.observation_json,'$.resolution_state')='RESOLVED' "
                "ORDER BY d.observation_sequence", (member, audience, chat, 'work:'+wid, json.dumps(sorted(inputs)))).fetchall()
        from datetime import datetime, timezone
        result = []
        for row in members:
            group = json.loads(row['group_key'])
            if (group.get('namespace') != list(store.session.namespace.key)
                    or group.get('grouping_policy_revision') != 1):
                continue
            bound = (group.get('policy') in ('incremental-20s', 'private-incremental-5s') and group.get('continuity') == 'work:' + wid
                     and (group.get('thread'), group.get('topic')) == position)
            if not bound and row['message_id'] not in inputs:
                continue
            result.append(dict(message_ref=row['message_id'], event_id=row['observation_ref'],
                batch_ref=row['batch_ref'] if bound else None, utc_at=datetime.fromtimestamp(row['admitted_at_ms'] / 1000, timezone.utc).isoformat()))
        return result

    def current_incremental_admission(self, ctx, capture_ref):
        """Resolve a sealed, Work-bound L1 batch at the current admission cut.

        Capture-time Task state never chooses the consumer. The original
        selected claim wins on replay; otherwise the same open Work's current
        revision is the only candidate for the existing supplement CAS.
        """
        host = self._schema_host
        binding = host._bindings.get(self.scope) if host else None
        if binding is None or not binding.storage._layout.get('seal_schema'):
            return None
        self.require_task_outcome_readers()
        store = self._ingress_seal_store(ctx)
        store._context(ctx, operation='READ')
        with binding.io_lock, self.controller.lock, store._db(store.journal) as db:
            row = db.execute('SELECT d.group_key,d.batch_ref,o.observation_ref FROM deferred_captures d '
                'JOIN observations o USING(observation_ref) WHERE d.capture_ref=?', (capture_ref,)).fetchone()
            if row is None:
                return None
            group = json.loads(row['group_key'])
            if (group.get('policy') not in ('incremental-20s', 'private-incremental-5s') or group.get('grouping_policy_revision') != 1
                    or not str(group.get('continuity', '')).startswith('work:')):
                return None
            wid = group['continuity'][5:]
            c = self.controller; work = c.works.get(wid)
            if work is None or c.focus != wid:
                raise ValueError('INCREMENTAL_CURRENT_WORK_REQUIRED')
            origin = self._work_listener_origin(ctx, wid)
            if (group.get('namespace') != list(store.session.namespace.key)
                    or group.get('member') != ctx.member_id or group.get('scope') != ctx.audience_ref
                    or group.get('chat') != ctx.conversation_ref
                    or (group.get('thread'), group.get('topic')) != self._listener_position(origin)):
                raise ValueError('INCREMENTAL_CURRENT_SCOPE_REQUIRED')
            if (work['state'] == 'STOPPED' or c.tokens[wid].is_set() or work.get('input_pending')
                    or c.work_trace_bridge.is_closed(wid)):
                raise ValueError('INCREMENTAL_WORK_FENCED')
            observation = store._observation(row['observation_ref'])
            store._authorize_retained_ingest(ctx, observation)
            seal = store._member_seal(ctx, observation)
            if seal is None:
                return None
            _, prior = self._ingress_outcome(row['batch_ref'], wid, fact_only=True)
            selected = prior.get('selected') if prior else None
            # A seal proves durable capture, not a readable body/attachment.
            # Reuse the original admission Source reader before M4 selects its
            # path, so an unfinished member remains pending with its real reason.
            self._sealed_sources(ctx, store, seal, selected['envelope']['bindings'] if selected else None)
            if selected:
                if (selected['envelope']['action'] != 'supplement'
                        or selected['envelope']['work_id'] != wid):
                    raise ValueError('INCREMENTAL_SELECTED_BINDING_CONFLICT')
                revision = selected['expected_previous_revision']
            else:
                if not (group.get('policy') == 'private-incremental-5s'
                        and work['state'] in ('NEW', 'READY', 'DONE', 'PAUSED')
                        and not c.execution_loop.is_running):
                    self.controller.qualify_candidate_route(ctx, wid, seal)
                revision = work['revision']
            return dict(action='supplement', target_work_id=wid, expected_input_revision=revision,
                        batch_ref=seal['batch_ref'], seal_manifest_sha256=seal['manifest_sha256'])

    @staticmethod
    def signed_stop_input(ctx):
        if getattr(ctx.envelope.message, 'payload_hash_domain', None) == 'FEISHU_HISTORY_ROW_SHA256':
            return False
        text = ctx.envelope.message.content_text
        if type(text) is not str or not text.startswith('{"command":{') or not text.endswith(',"kind":"typed_stop"}'):
            return False
        try:
            from .controller import validate_stop_command
            payload = json.loads(text)
            return (set(payload) == {'command','kind'} and canonical(payload) == text
                    and validate_stop_command(payload['command']) is not None)
        except (TypeError, ValueError):
            return False

    def capture_ingress_member(self, ctx, *, continuity_ref=None, segment_ref=None,
                              monitor_opened_at_ms=None, fault_hook=None):
        """Workspace chooses the grouping. Persist only refs and admission time alongside the Observation."""
        store = self._ingress_seal_store(ctx)
        binding = self._schema_host._bindings[self.scope]
        with binding.io_lock, self.controller.lock:
            store._context(ctx, operation=store._write_operation(ctx))
            from .work_controls import signed_card_action
            history = getattr(ctx.envelope.message, 'payload_hash_domain', None) == 'FEISHU_HISTORY_ROW_SHA256'
            if not history and signed_card_action(ctx) is not None:
                # Controls remain original signed Observations but cannot join a parent input batch.
                intake = store._capture_for_routing(ctx, fault_hook=fault_hook)
                return dict(intake, work_card_control=True)
            coordinator = self._schema_host._bindings[self.scope].coordinator
            call = coordinator._active_call or {}
            raw = call.get('raw_body') if call.get('source_context') is ctx else None
            from xcsoa_runtime.channels.feishu.feishu_reply_gate import _mentioned
            private = ctx.chat_type == 'p2p'
            mentioned = (not private and type(raw) is bytes and digest(raw) == ctx.envelope.payload_hash
                         and _mentioned(ctx.envelope, coordinator.reply_policy, raw))
            def plan(db):
                return self._prepare_ingress_member(db, store, ctx, continuity_ref, segment_ref,
                                                    monitor_opened_at_ms, mentioned)

            admission = (ctx, plan, {})
            intake = store._capture_for_routing(ctx, fault_hook=fault_hook, admission=admission)
            if intake['state'] == 'PENDING_RESOLUTION' or not intake.get('application_ack'):
                return intake
            with store._db(store.journal) as db:
                row = db.execute("SELECT batch_ref,seal_batch_ref,group_key FROM deferred_captures WHERE capture_ref=?",
                                 (intake['application_ack']['capture_ref'],)).fetchone()
            if row is None:
                if not store._uses_sealed_capture(intake['application_ack']['capture_ref']):
                    return intake
                return dict(intake, batch_ref=None, state='ADMISSION_PENDING', reason='INGRESS_CLOCK_UNCERTAIN')
            group = json.loads(row['group_key'])
            if group.get('policy') == 'incremental-20s' and str(group.get('continuity', '')).startswith('work:'):
                candidate = self.controller.record_candidate_material(ctx, group['continuity'][5:], row['batch_ref'],
                    intake['application_ack']['capture_ref'])
                if candidate:
                    intake = dict(intake, candidate_work_id=group['continuity'][5:])
            elif group.get('policy') == 'private-incremental-5s':
                cont_val = str(group.get('continuity', ''))
                p5_wid = cont_val[5:] if cont_val.startswith('work:') else None
                intake = dict(intake, private_5s_work_id=p5_wid, private_5s_policy='private-incremental-5s')
                if not row['seal_batch_ref'] and not ctx.ingest_only:
                    if not hasattr(self, '_pending_5s_batch_ctx') or self._pending_5s_batch_ctx is None:
                        self._pending_5s_batch_ctx = {}
                    self._pending_5s_batch_ctx[row['batch_ref']] = ctx
            if (not row['seal_batch_ref'] and not mentioned and not ctx.ingest_only
                    and group['policy'] in ('topic-5min', 'incremental-20s', 'private-incremental-5s')
                    and getattr(coordinator, 'allow_group_threads', False)
                    and ctx.envelope.message.raw_content_type in ('text', 'post')
                    and not ctx.envelope.message.resources):
                # Registered topic readers can resolve the original root during its silence
                # window. This stores only the signed plaintext/post body in the existing L1 shard.
                store.publish_captured_group_text(ctx, intake['observation_ref'])
            immediate = group['policy'] in ('history-single-v1', 'group-followup-v1', 'signed-stop-v1',
                                             'registered-group-source-v1', 'private-immediate-v1')
            if (immediate or mentioned) and not row['seal_batch_ref'] and not ctx.ingest_only:
                self.seal_ingress_batch(ctx, row['batch_ref'])
                return dict(intake, batch_ref=row['batch_ref'])
            if not row['seal_batch_ref']:
                self._has_unsealed_ingress_batches = True
            return dict(intake, batch_ref=row['batch_ref'],
                        state=intake['state'] if row['seal_batch_ref'] else 'WAITING_SEAL')

    def _ingress_position(self, ctx):
        if ctx.chat_type == 'p2p' and getattr(self, '_unified_1work_ncontexts', False):
            c = self.controller
            wid = c.focus
            if wid in c.works:
                try:
                    origin = self._work_listener_origin(ctx, wid)
                except ValueError:
                    origin = None
                if origin is not None:
                    return self._listener_position(origin)
            return None, None
        coordinator = self._schema_host._bindings[self.scope].coordinator
        message = ctx.envelope.message
        topology = coordinator.topology.classify_and_validate(message, record=False)
        registered_group = getattr(coordinator, 'group_followup', None) is not None
        if topology.thread_id and not topology.root_message_id:
            topic = message.message_id
        else:
            topic = topology.root_message_id or (None if ctx.chat_type == 'p2p' or registered_group else message.message_id)
        return topology.thread_id or topic, topic

    def _prepare_ingress_member(self, db, store, ctx, continuity_ref, segment_ref, monitor_opened_at_ms, mentioned):
        message = ctx.envelope.message
        coordinator = self._schema_host._bindings[self.scope].coordinator
        private = ctx.chat_type == 'p2p'
        thread, topic = self._ingress_position(ctx)
        followup = (coordinator._active_call or {}).get('group_followup')
        unified_private = private and getattr(self, '_unified_1work_ncontexts', False)
        burst_5s_private = private and getattr(self, '_private_5s_burst_seal', False)
        is_pure_attachment = (
            private
            and message.raw_content_type in ('file', 'image', 'media')
            and not (message.body_text or '').strip()
        )
        continuity_12s_private = private and getattr(self, '_private_12s_continuity_window', False)
        if private:
            if continuity_12s_private:
                ordinary = 'private-12s'
            elif burst_5s_private or (unified_private and is_pure_attachment):
                ordinary = 'private-incremental-5s'
            elif unified_private:
                ordinary = 'private-immediate-v1'
            else:
                ordinary = 'private-12s'
        else:
            ordinary = 'topic-5min'
        if getattr(message, 'payload_hash_domain', None) == 'FEISHU_HISTORY_ROW_SHA256':
            ordinary = 'history-single-v1'
            continuity_ref = segment_ref = ctx.envelope.event_id
        elif self.signed_stop_input(ctx):
            # A signed control has a single immutable member, even in an
            # active task. It cannot release another member's buffered input.
            ordinary = 'signed-stop-v1'
            continuity_ref = segment_ref = 'signed-stop:' + ctx.envelope.event_id
        monitor_active = False
        listener_work = None
        # A private text answer to a clarification is a conversation turn. Sending
        # it through the active Task material listener would demand a button click.
        focus_work = self.controller.works.get(self.controller.focus) or {}
        replying_to_question = (
            awaiting_clarification(focus_work)
            and (
                (
                    private
                    and (
                        (message.raw_content_type == 'text' and not message.resources)
                        or (unified_private and not self.controller.execution_loop.is_running)
                    )
                )
                or (not private and bool(followup) and not self.controller.execution_loop.is_running)
            )
        )
        from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern as _gcp_nt_ing
        explicit_topic_reset = bool(private and _gcp_nt_ing("short_turn_grammar", "explicit_topic_reset_regex").search(str(message.content_text or '')))
        if (ordinary in ('topic-5min', 'private-12s', 'private-immediate-v1', 'private-incremental-5s')
                and monitor_opened_at_ms is None
                and not ctx.ingest_only and not replying_to_question and not explicit_topic_reset):
            c = self.controller; wid = c.focus
            if wid in c.works:
                try:
                    origin = self._work_listener_origin(ctx, wid)
                except ValueError as exc:
                    if str(exc) != 'WORK_LISTENER_FOREGROUND_WORK_REQUIRED':
                        raise
                    origin = None
                if (origin is not None and self._listener_position(origin) == (thread, topic)
                        and not (not c.works[wid].get('inputs') and c.works[wid].get('_active_handoff_packet'))):
                    listener = c.work_listener_view(wid, now_ms=self._schema_host.clock_ms(), context=ctx)
                    if listener['listening'] and c.works[wid]['state'] not in ('STOPPED', 'HOLD', 'FAILED') and not c.tokens[wid].is_set():
                        monitor_active = (
                            (listener['active_task'] and not c.works[wid].get('_healed_unblocked'))
                            or c.execution_loop.is_running
                            or (unified_private and c.works[wid]['state'] in ('NEW', 'READY') and not c.works[wid].get('_healed_unblocked'))
                            or bool(followup and coordinator.group_followup.pending())
                        )
                        monitor_opened_at_ms = None if private else listener['followup_anchor_ms']
                        if monitor_active or monitor_opened_at_ms is not None:
                            listener_work = wid
        if ordinary == 'topic-5min' and followup and not monitor_active:
            # An independently confirmed answer opens the original immediate 30s turn.
            # Additional material for a live Task still uses its 20s incremental batch.
            ordinary = 'group-followup-v1'
            continuity_ref = segment_ref = ctx.envelope.event_id
        inc_policy = 'private-incremental-5s' if unified_private else 'incremental-20s'
        policies = [ordinary]
        if monitor_active or (ordinary == 'topic-5min' and type(monitor_opened_at_ms) is int):
            policies.append(inc_policy)
        choices = {}
        for policy in policies:
            continuity = ('work:' + listener_work if listener_work is not None and policy in ('incremental-20s', 'private-incremental-5s')
                          else continuity_ref or topic or ctx.conversation_ref)
            group = dict(namespace=list(store.session.namespace.key), member=ctx.member_id,
                         scope=ctx.audience_ref, chat=ctx.conversation_ref, thread=thread, topic=topic,
                         continuity=continuity, segment=segment_ref or continuity,
                         policy=policy, grouping_policy_revision=1)
            key = canonical(group)
            tail = store._group_tail(db, key)
            if tail and policy in ('incremental-20s', 'private-incremental-5s') and listener_work:
                prior = self.controller.journal._work_controls.batches.get((listener_work, tail['batch_ref']))
                # The durable button decision fixes its exact members even while an issued call drains.
                tail['decided'] = bool(prior and (prior['confirmed'] or prior.get('rejected')))
            choices[policy] = (key, 'batch:' + digest([group, ctx.envelope.event_id]), tail)
        return dict(ordinary=ordinary, choices=choices, monitor_opened_at_ms=monitor_opened_at_ms,
                    monitor_active=monitor_active,
                    media_kind=canonical([message.raw_content_type, sorted({r.type for r in message.resources})]),
                    continuity_ref=continuity_ref, mentioned=mentioned)

    @staticmethod
    def _ingress_position_at_write(plan, now):
        # Pure Workspace policy at the acquired L1 cut. All topology, clock-port and reader calls are complete.
        opened = plan['monitor_opened_at_ms']
        policy = plan['ordinary']
        inc_choice = ('private-incremental-5s' if 'private-incremental-5s' in plan['choices']
                      else 'incremental-20s' if 'incremental-20s' in plan['choices'] else None)
        if inc_choice is not None:
            tail = plan['choices'][inc_choice][2]
            anchors = [v for v in (opened, tail['latest_legal_interaction_ms'] if tail else None)
                       if type(v) is int]
            rolling = max(anchors) if anchors else None
            extends_open = RuntimeAssembly._ingress_tail_open(tail, now, inc_choice)
            if plan['monitor_active'] or (in_group_followup_window(rolling, now)
                                          and (not plan['mentioned'] or extends_open)):
                policy = inc_choice
        key, batch, tail = plan['choices'][policy]
        same_batch = RuntimeAssembly._ingress_tail_open(tail, now, policy)
        if same_batch:
            batch = tail['batch_ref']
        boundary = same_batch and tail['media_kind'] != plan['media_kind']
        number = tail['segment_number'] + int(boundary) if same_batch else 1
        sequence = tail['segment_sequence'] + 1 if same_batch and not boundary else 1
        return dict(group_key=key, batch_ref=batch, previous_seq=tail['observation_sequence'] if tail else None,
                    admitted_at_ms=now, latest_legal_interaction_ms=max(now, tail['latest_legal_interaction_ms']) if tail else now,
                    portal_release=int(plan['mentioned']), continuity_ref=plan['continuity_ref'] or batch,
                    segment_ref=f'{batch}/segment/{number}', segment_number=number,
                    segment_sequence=sequence, media_kind=plan['media_kind'], media_break=int(boundary))

    @staticmethod
    def _is_pure_attachment_media_kind(media_kind):
        if not isinstance(media_kind, str):
            return False
        try:
            parsed = json.loads(media_kind)
        except (ValueError, TypeError):
            return False
        return isinstance(parsed, list) and len(parsed) >= 1 and parsed[0] in ('file', 'image', 'media')

    @staticmethod
    def _ingress_tail_open(tail, now, policy):
        if not (tail and not tail['seal_batch_ref'] and not tail['portal_release'] and not tail.get('decided')):
            return False
        limit_ms = RuntimeAssembly._ingress_inactivity_ms[policy]
        if policy == 'private-incremental-5s' and RuntimeAssembly._is_pure_attachment_media_kind(tail.get('media_kind')):
            limit_ms = max(limit_ms, 60_000)
        return (now - tail['latest_legal_interaction_ms']) < limit_ms

    _ingress_inactivity_ms = {'history-single-v1': 0, 'group-followup-v1': 0, 'registered-group-source-v1': 0, 'private-immediate-v1': 0, 'private-incremental-5s': 5_000, 'topic-5min': 300_000, 'private-12s': 12_000, 'incremental-20s': 20_000, 'signed-stop-v1': 0}

    def pending_ingress_batches(self, ctx, *, include_unrouted=False):
        store = self._ingress_seal_store(ctx)
        store._context(ctx, operation='READ')
        with store._db(store.journal) as db:
            return [r[0] for r in db.execute(
                "SELECT d.batch_ref FROM deferred_captures d JOIN observations o USING(observation_ref) "
                "WHERE (d.seal_batch_ref IS NULL OR (? AND o.state='PENDING_COMMIT')) AND "
                "json_extract(d.group_key,'$.member')=? AND json_extract(d.group_key,'$.scope')=? "
                "GROUP BY d.batch_ref ORDER BY min(d.observation_sequence)", (include_unrouted,ctx.member_id,ctx.audience_ref))]

    def propose_ingress_seal(self, ctx, batch_ref):
        with self.controller.lock:
            store = self._ingress_seal_store(ctx)
            store._context(ctx, operation='READ')
            group, members, sealed = store._batch_snapshot(ctx, batch_ref)
            if sealed:
                return json.loads(store._raw(sealed['manifest_ref'], sealed['manifest_sha256']))
            last = members[-1]
            elapsed = self._schema_host.clock_ms() - last['latest_legal_interaction_ms']
            mentioned = any(m['portal_release'] for m in members)
            confirmed = None
            if group['policy'] in ('incremental-20s', 'private-incremental-5s') and group['continuity'].startswith('work:'):
                batch = self.controller.journal._work_controls.batches.get((group['continuity'][5:], batch_ref))
                confirmed = batch and batch['confirmed'] and batch['confirmed']['control']
            released = (confirmed and confirmed.get('transport') == 'card.action.trigger'
                        and confirmed['captures'] == [m['capture_ref'] for m in members])
            required_ms = self._ingress_inactivity_ms[group['policy']]
            pure_attachment = bool(
                group['policy'] == 'private-incremental-5s'
                and members
                and all(self._is_pure_attachment_media_kind(m.get('media_kind')) for m in members)
            )
            if pure_attachment:
                required_ms = max(required_ms, 60_000)
            force_now = (
                group['policy'] == 'private-incremental-5s'
                and not pure_attachment
                and batch_ref in (getattr(self, '_force_seal_batches', None) or ())
            )
            if elapsed < 0 or (not mentioned and not released and not force_now and elapsed < required_ms):
                return None
            proposal = dict(schema='SealProposalV1', batch_ref=batch_ref, group=group,
                            grouping_policy_revision=group['grouping_policy_revision'],
                            cut_sequence=max(m['observation_sequence'] for m in members),
                            seal_reason='member-confirmation' if released else 'exact-mention' if mentioned else group['policy'],
                            proposal_ref=batch_ref + '/seal/1', seal_revision=1,
                            exact_members=members, members_sha256=digest(members))
            return dict(proposal, proposal_sha256=digest(proposal))

    def seal_ingress_batch(self, ctx, batch_ref, *, proposal=None, resource_bytes=None):
        with self.controller.lock:
            store = self._ingress_seal_store(ctx)
            current = self.propose_ingress_seal(ctx, batch_ref)
            if proposal is not None and canonical(proposal) != canonical(current):
                raise ValueError('SEAL_PROPOSAL_STALE')
            if current is None:
                return dict(status='WAITING_SEAL', batch_ref=batch_ref)
            seal = store._commit_seal(ctx, current)
        # Original per-component commits are resumable only after the L1 seal has committed.
        routed = store.route_sealed_batch(ctx, batch_ref, resource_bytes=resource_bytes)
        return dict(status='SEALED', seal=seal, routing=routed)

    def _collect_work_private_supplement_batches(self, ctx, work_id):
        """Return ordered list of (seal_ctx, batch_ref, is_pure_attachment) pending for work_id."""
        if not getattr(self, '_unified_1work_ncontexts', False) or ctx.chat_type != 'p2p':
            return []
        host = self._schema_host
        binding = host._bindings.get(self.scope) if host is not None else None
        if binding is None or binding.storage._seal_host is not host:
            return []
        store = binding.storage
        pending_5s = getattr(self, '_pending_5s_batch_ctx', None)
        pending_5s = pending_5s if isinstance(pending_5s, dict) else {}
        now_ms_val = host.clock_ms()
        work = self.controller.works.get(work_id) or {}
        ordered = []
        seen = set()

        def _maybe_renew(candidate):
            if (candidate is None
                    or candidate.member_id != ctx.member_id
                    or candidate.audience_ref != ctx.audience_ref
                    or RuntimeScope.from_context(candidate) != self.scope):
                return None
            if candidate.authenticated_at <= now_ms_val < candidate.expires_at:
                return candidate
            owner = getattr(self, 'authority', None)
            adapter = getattr(owner, 'capture_adapter', None)
            env = getattr(candidate, 'envelope', None)
            if owner is None or adapter is None or env is None:
                return None
            try:
                renew_env = getattr(adapter, 'renew_queued_envelope', None)
                fresh_env = renew_env(env) if callable(renew_env) else env
                fresh = owner.begin(fresh_env, adapter)
                if (fresh.member_id == candidate.member_id
                        and fresh.audience_ref == candidate.audience_ref
                        and fresh.purpose == candidate.purpose
                        and fresh.policy_version == candidate.policy_version):
                    return fresh
            except Exception:
                return None
            return None

        def _pick_ctx(bref, fallback_ctx):
            for cand in (pending_5s.get(bref), fallback_ctx):
                picked = _maybe_renew(cand)
                if picked is not None:
                    return picked
            return ctx

        q_map = getattr(self, '_queued_sealed_supplements_by_work', None)
        runtime_queued = (q_map.get(work_id) or ()) if isinstance(q_map, dict) else ()
        for q_ctx, q_batch in (*runtime_queued, *(work.get('_queued_sealed_supplements') or ())):
            if q_batch in seen:
                continue
            seen.add(q_batch)
            ordered.append((_pick_ctx(q_batch, q_ctx), q_batch, False))

        with store._db(store.journal) as db:
            rows = db.execute(
                "SELECT d.batch_ref, d.group_key, d.media_kind, d.seal_batch_ref, o.state "
                "FROM deferred_captures d JOIN observations o USING(observation_ref) "
                "WHERE json_extract(d.group_key,'$.policy')='private-incremental-5s' "
                "AND json_extract(d.group_key,'$.continuity')=? "
                "AND json_extract(d.group_key,'$.member')=? "
                "AND json_extract(d.group_key,'$.scope')=? "
                "ORDER BY d.observation_sequence",
                ('work:' + work_id, ctx.member_id, ctx.audience_ref),
            ).fetchall()
        by_batch = {}
        for r in rows:
            by_batch.setdefault(r['batch_ref'], []).append(r)
        for bref, brows in by_batch.items():
            if bref in seen:
                continue
            is_unsealed = any(r['seal_batch_ref'] is None for r in brows)
            is_pending_commit = any(r['state'] == 'PENDING_COMMIT' for r in brows)
            if not (is_unsealed or is_pending_commit or bref in pending_5s):
                continue
            if not self._batch_claim_needs_resume(bref, work_id=work_id):
                continue
            pure_att = bool(brows and all(self._is_pure_attachment_media_kind(r['media_kind']) for r in brows))
            seen.add(bref)
            ordered.append((_pick_ctx(bref, None), bref, pure_att))
        return ordered

    def has_queued_sealed_supplements(self, work_id):
        """Return True when a sealed P2P work buffered mid-inference supplement batches on runtime."""
        q = getattr(self, '_queued_sealed_supplements_by_work', None)
        w = self.controller.works.get(work_id)
        return bool((isinstance(q, dict) and q.get(work_id)) or (isinstance(w, dict) and w.get('_queued_sealed_supplements')))

    def pop_queued_sealed_supplements(self, work_id):
        """Pop and return any buffered mid-inference sealed supplement batches for work_id."""
        out = []
        q = getattr(self, '_queued_sealed_supplements_by_work', None)
        if isinstance(q, dict):
            out.extend(q.pop(work_id, ()))
        w = self.controller.works.get(work_id)
        if isinstance(w, dict):
            out.extend(w.pop('_queued_sealed_supplements', ()))
        return out

    def has_queued_direct_supplements(self, work_id):
        """Return True when an unsealed unified P2P work buffered mid-inference supplements."""
        q = getattr(self, '_queued_direct_supplements_by_work', None)
        return bool(isinstance(q, dict) and q.get(work_id))

    def drain_queued_direct_supplements(self, active_ctx, work_id):
        """Merge buffered mid-inference direct supplements onto the same work_id as one new revision."""
        q = getattr(self, '_queued_direct_supplements_by_work', None)
        if not isinstance(q, dict) or not q.get(work_id):
            return None
        c = self.controller
        with c.lock:
            items = list(q.pop(work_id, ()))
            if not items:
                return None
            w = c.works.get(work_id)
            if (w is None
                    or work_id in c.journal._work_controls.close
                    or (c.work_trace_bridge and c.work_trace_bridge.is_closed(work_id))):
                return None
            last_ctx = items[-1]['ctx']
            prev_src_ctx = self.sources.context()
            try:
                self.sources.set_context(last_ctx)
                if c.work_trace_bridge:
                    c.work_trace_bridge.supplement(w, items[0]['raw']['message_ref'])
                w['revision'] += 1
                new_rev = w['revision']
                for entry in items:
                    eraw = entry['raw']
                    etext = entry['text']
                    eart = entry['artifact_ref']
                    row_in = dict(
                        text=etext,
                        artifact_ref=eart,
                        message_ref=eraw['message_ref'],
                        work_revision=new_rev,
                        input_sha256=digest(etext),
                        message_revision=eraw.get('message_revision', 1),
                        source_version_at_ingest=eraw['source_version'],
                    )
                    w['inputs'].append(row_in)
                    if eart is not None:
                        w['attached_refs'].append(eart)
                    c.journal.event(
                        'input',
                        work_id=work_id,
                        revision=new_rev,
                        message_ref=eraw['message_ref'],
                        artifact_ref=eart,
                        parent=w.get('parent'),
                    )
                w['result'] = None
                w['state'] = 'READY'
                w['input_pending'] = False
                w.pop('wait_reason', None)
                w.pop('hold_reason', None)
                w.pop('dispatch_error', None)
                w.pop('error', None)
                w['authenticated_scope'] = digest(self.scope.key)
                c._external_contexts[work_id] = last_ctx
                import threading as _thr_mod
                c.tokens[work_id] = _thr_mod.Event()
                ckpt_ref = c.journal.checkpoint(w)
                for idx_it, entry_it in enumerate(items):
                    is_last = idx_it == len(items) - 1
                    it_raw = entry_it['raw']
                    c.journal.commit_ingress_handled(
                        entry_it['ctx'],
                        event_key=entry_it['event_key'],
                        payload_hash=entry_it['payload_hash'],
                        work_id=work_id if is_last else None,
                        revision=new_rev if is_last else None,
                        checkpoint_ref=ckpt_ref if is_last else None,
                        raw_admission=it_raw.get('admission', 'ORIGINAL_RUNTIME_INGEST'),
                        source_receipt_id=it_raw.get('source_receipt_id'),
                    )
                if work_id in c._idle_due:
                    c._idle_due[work_id] = c._idle_close_cut(work_id)[0]
                return (work_id, last_ctx.envelope.event_id, last_ctx.envelope.message.message_id), last_ctx
            finally:
                if prev_src_ctx is not None:
                    self.sources.set_context(prev_src_ctx)

    def has_pending_private_supplements(self, ctx, work_id):
        """Return True when a unified P2P work has any non-pure-attachment pending supplement batch."""
        if self.has_queued_sealed_supplements(work_id) or self.has_queued_direct_supplements(work_id):
            return True
        items = self._collect_work_private_supplement_batches(ctx, work_id)
        return any(not pure_att for _, _, pure_att in items)

    def seal_ready_private_supplements(self, ctx, work_id, *, force_now=True):
        """Seal queued or pending private-incremental-5s text batches for work_id immediately."""
        items = self._collect_work_private_supplement_batches(ctx, work_id)
        self.pop_queued_sealed_supplements(work_id)
        if not items:
            return []
        pending_5s = getattr(self, '_pending_5s_batch_ctx', None)
        force_set = getattr(self, '_force_seal_batches', None)
        if force_set is None:
            force_set = set()
            self._force_seal_batches = force_set
        sealed_out = []
        prev_src_ctx = self.sources.context()
        try:
            for seal_ctx, bref, pure_att in items:
                use_force = bool(force_now and not pure_att)
                if use_force:
                    force_set.add(bref)
                try:
                    self.sources.set_context(seal_ctx)
                    res = self.seal_ingress_batch(seal_ctx, bref)
                finally:
                    if use_force:
                        force_set.discard(bref)
                if res.get('status') == 'SEALED':
                    if isinstance(pending_5s, dict):
                        pending_5s.pop(bref, None)
                    sealed_out.append((seal_ctx, bref))
        finally:
            if prev_src_ctx is not None:
                self.sources.set_context(prev_src_ctx)
        return sealed_out

    def require_trace_readers(self):
        controller = self.controller
        bridge = controller.work_trace_bridge
        store = self.work_store
        trace = getattr(bridge, 'trace', None)
        trace_journal = getattr(trace, 'journal', None)
        if (bridge is None or store is None or bridge.store is not store
                or controller.journal._work_records is not store
                or bridge.journal is not controller.journal
                or not (trace_journal is controller.journal
                        or type(trace_journal) is _BorrowedCloseJournalPort
                        and trace_journal._journal is controller.journal)
                or getattr(trace, 'on_ack', None) != getattr(store, 'ensure_projected', None)):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:WorkTrace/WorkRecords binding')
        require_readers(TRACE_V2, bridge.trace, ('state', 'unresolved'))
        require_readers(TRACE_V2, self, ('submit', 'select_provider', 'submit_wake', '_platform_checkpoints', '_summary_source_cut',
                                        'inspect_wake_outcome', 'verify_summary_wake'))
        for owner, readers in ((controller, _CONTROLLER_READERS), (bridge, _BRIDGE_READERS)):
            for reader in readers:
                bound = getattr(owner, reader.__name__, None)
                if getattr(bound, '__func__', None) is not reader:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:' + reader.__qualname__)
        if self._schema_host is not None:
            binding = self._schema_host._bindings.get(self.scope)
            if binding is None or binding.runtime is not self:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:Host scope binding')
            if binding.required_schema not in (None, TRACE_V1, TRACE_V2, INGRESS_SCHEMA, ESTIMATE_SCHEMA, NEXT_CALL_SCHEMA, LIGHT_NEXT_CALL_SCHEMA):
                raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{binding.required_schema}')
            require_readers(TRACE_V2, self._schema_host, (
                '_on_work_admitted', '_dispatch_reply_outbox', '_finish_work_from_owner_receipt',
                '_submit_purpose_summary', 'dispatch_work', 'submit_supplement'))

    def require_ingress_readers(self):
        from xcsoa_runtime.tessera.execution_loop import ExecutionLoop
        from xcsoa_runtime.channels.feishu.m4_runtime_bridge import M4CommittedRuntimeBridge, _SEALED_RESUME_READER
        host = self._schema_host
        binding = host._bindings.get(self.scope) if host else None
        c = self.controller
        if (binding is None or binding.runtime is not self or binding.storage._seal_host is not host
                or type(binding.bridge) is not M4CommittedRuntimeBridge or binding.bridge.runtime is not self
                or binding.bridge.storage is not binding.storage or binding.coordinator.committed_intake_observer is not binding.bridge
                or type(c.execution_loop) is not ExecutionLoop or c.execution_loop.workspace is not c):
            raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{INGRESS_SCHEMA}:reader migration pending')
        resume = getattr(binding.bridge, 'resume_sealed_batch', None)
        if (getattr(resume, '__self__', None) is not binding.bridge
                or getattr(resume, '__func__', None) is not _SEALED_RESUME_READER):
            raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{INGRESS_SCHEMA}:sealed consumer replaced')
        refresh = getattr(self, 'refresh_selected_input_context', None)
        if (getattr(refresh, '__self__', None) is not self
                or getattr(refresh, '__func__', None) is not _SELECTED_CONTEXT_READER):
            raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{INGRESS_SCHEMA}:selected context reader replaced')
        self.require_trace_readers()
        require_work_record_readers(self.work_store)

    def require_estimate_readers(self, *, read_only=False):
        from .storage import Journal
        from xcsoa_runtime.tessera.execution_loop import ExecutionLoop
        c = self.controller
        journal, loop, host = c.journal, c.execution_loop, self._schema_host
        binding = host._bindings.get(self.scope) if host else None
        if (journal._schema_runtime is not self or loop.workspace is not c
                or host is None and not read_only
                or host is not None and (binding is None or binding.runtime is not self or binding.required_schema not in (None, TRACE_V2, INGRESS_SCHEMA, ESTIMATE_SCHEMA, NEXT_CALL_SCHEMA,LIGHT_NEXT_CALL_SCHEMA))):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:initial estimate scope')
        readers = ((journal, Journal._load), (journal, Journal.committed_ingress_view),
                   (loop, ExecutionLoop._step), *((c, method) for method in _ESTIMATE_READERS))
        for owner, method in readers:
            bound = getattr(owner, method.__name__, None)
            if getattr(bound, '__self__', None) is not owner or getattr(bound, '__func__', None) is not method:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:' + method.__qualname__)
        if getattr(loop._step, 'initial_estimate_schema', None) != ESTIMATE_SCHEMA:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:ExecutionLoop._step:initial estimate')

    def require_task_readers(self):
        from .storage import Journal, TASK_SCHEMA, TASK_SCHEMA_V2
        controller = self.controller
        journal = controller.journal
        loop = controller.execution_loop
        readers = ([(controller, method) for method in _TASK_READERS]
                   + [(journal, method) for method in _TASK_JOURNAL_READERS]
                   + [(loop, _TASK_LOOP_READER)])
        if (type(loop) is not _TaskExecutionLoop or journal._schema_runtime is not self
                or loop.workspace is not controller):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task runtime binding')
        if getattr(loop._step, 'task_obligation_schema', None) != TASK_SCHEMA:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:ExecutionLoop._step:task obligations')
        # A cold Journal can replay structural facts before the business ports
        # exist. Only a fully assembled owner may interpret current predicates.
        owner = controller.task_obligation_owner
        supported = {
            'RuntimeAssembly': {
                ('RuntimeAssembly.reviewable_result', 'REGISTERED_CHAT_REPLY_V1',
                 'RuntimeAssembly.reviewable_result/1', 'REVIEWABLE')},
            'TutorEpisode': {
                ('TutorEpisode.reviewable_result', 'TUTOR_REVIEWABLE_TEXT_V1',
                 'TutorEpisode.reviewable_result/1', 'REVIEWABLE'),
                ('TutorEpisode.capture_model_summary', 'STUDIO_TUTOR_SUMMARY_CONTRACT_V1',
                 'TutorEpisode.capture_model_summary/1', 'BOUND_PROVIDER_SUMMARY')},
            'StudioReadPorts': {
                ('StudioReadPorts.exact_quote_result', 'EXACT_APPROVED_TEXT_QUOTE_V1',
                 'StudioReadPorts.reviewable_result/1', 'EXACT_QUOTE_AND_CURRENT_READ'),
                ('StudioReadPorts.exact_quote_set','EXACT_APPROVED_QUOTE_SET_V1',
                 'StudioReadPorts.quote_set_result/1','EXACT_QUOTE_SET_AND_CURRENT_READ')}}
        # Contracts are immutable once appended. Recheck the current reader/owner
        # binding on every call, and validate only contracts added since this cut.
        cut, families = getattr(self, '_task_contract_reader_cut', (0, frozenset()))
        tip = len(journal._rows)
        contracts = [row['contract'] for row in journal._rows[cut:tip]
                     if row['kind'] == 'task_obligations_accepted']
        committed_families = families.union(c.get('owner_ref') for c in contracts)
        pending = controller._accepting_task_contract
        if pending is not None:
            contracts.append(pending)
        for contract in contracts:
            family = contract.get('owner_ref')
            required = TASK_SCHEMA if family == 'TutorEpisode' else TASK_SCHEMA_V2
            if contract.get('object_schema_version') != required:
                # Historical non-Tutor V1 experiments remain immutable archives.
                # They are never promoted to an active V2 contract by inference.
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task business semantic version')
            if family not in supported or not contract.get('predicates'):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task business owner')
            for pred in contract['predicates']:
                signature = tuple(pred.get(k) for k in ('predicate_id', 'predicate_version',
                                                        'implementation_version', 'verification_scope'))
                if pred.get('owner_ref') != family or signature not in supported[family]:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task predicate')
        required_families = committed_families if pending is None else committed_families | {pending['owner_ref']}
        for family in required_families:
            if owner is None:
                if not getattr(self, '_task_reader_structural_replay', False):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task business owner missing')
            elif type(owner).__name__ != family:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task business owner mismatch')
        self._task_contract_reader_cut = (tip, committed_families)
        if owner is not None:
            if owner is self and controller._bound_task_owner() is self:
                readers.extend((self, reader) for reader in _REGISTERED_TASK_READERS)
            elif type(owner) is _StudioTaskOwner:
                if controller._bound_task_owner() is not owner:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:quote owner')
                readers.extend((owner, reader) for reader in _TASK_OWNER_READERS[_StudioTaskOwner])
            elif type(owner) is _TutorTaskOwner:
                if controller._bound_task_owner() is not owner:raise UnsupportedSchema('SCHEMA_UNSUPPORTED:tutor owner')
                readers.extend((owner, reader) for reader in _TASK_OWNER_READERS[_TutorTaskOwner])
            else:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task business owner type')
        for owner, reader in readers:
            method = getattr(owner, reader.__name__, None)
            if (getattr(method, '__self__', None) is not owner or getattr(method, '__func__', None) is not reader):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:' + reader.__qualname__)

    def require_context_request_readers(self):
        controller = self.controller
        journal = controller.journal
        if journal._schema_runtime is not self or controller._runtime is not self:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:CONTEXT_REQUEST_V2:runtime binding')
        readers = ([(controller, method) for method in _CONTEXT_REQUEST_READERS]
                   + [(journal, Journal._load), (journal, Journal.committed_ingress_view),
                      (journal, Journal.event)])
        for owner, reader in readers:
            method = getattr(owner, reader.__name__, None)
            if getattr(method, '__self__', None) is not owner or getattr(method, '__func__', None) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:CONTEXT_REQUEST_V2:' + reader.__qualname__)
        self.require_task_readers()

    def require_next_call_readers(self):
        from xcsoa_runtime.tessera.execution_loop import ExecutionLoop
        from .protocols import RuntimeReadProtocol
        from .controller import DECISION_SCHEMA_V2,DECISION_SCHEMA_V3
        c = self.controller
        journal, loop, protocol = c.journal, c.execution_loop, c.protocol
        if (journal._schema_runtime is not self or c._runtime is not self
                or type(loop) is not ExecutionLoop or loop.workspace is not c
                or type(protocol) is not RuntimeReadProtocol or protocol.next_call_requests is not True
                or protocol.decision_contract.get('schema') not in (DECISION_SCHEMA_V2,DECISION_SCHEMA_V3)
                or getattr(loop._step, 'next_call_schema', None) != NEXT_CALL_SCHEMA):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call assembled readers')
        combined=protocol.light_next_call_requests is True
        if (combined or LIGHT_NEXT_CALL_SCHEMA in journal._seen_schemas) and (
                not combined or protocol.light_plans is not True
                or protocol.decision_contract.get('schema')!=DECISION_SCHEMA_V3
                or getattr(loop._step,'light_next_call_schema',None)!=LIGHT_NEXT_CALL_SCHEMA):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:LIGHT successor assembled readers')
        if (_NextCallBaseProtocol.decorate is not _NEXT_CALL_BASE_DECORATOR):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call inherited protocol reader')
        usage=protocol.usage
        if (type(c._per_work_budget) is not bool or getattr(usage,'__self__',None) is not c
                or getattr(usage,'__func__',None) is not _NEXT_CALL_QUOTA_READERS.get(c._per_work_budget)):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call original repair quota reader')
        for name,reader in _NEXT_CALL_PURE_READERS:
            if getattr(_next_call_controller_module,name) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call pure reader:'+name)
        for cls,name,reader in _NEXT_CALL_SOURCE_READERS:
            if getattr(cls,name) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call source reader:'+name)
        owners=dict(journal=journal,loop=loop,controller=c,protocol=protocol)
        for key,readers in _NEXT_CALL_READERS:
            owner=owners[key]
            for reader in readers:
                method=getattr(owner,reader.__name__,None)
                if (getattr(method,'__self__',None) is not owner or getattr(method,'__func__',None) is not reader):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call:'+reader.__qualname__)

        # Negotiate refusal behavior on the actual bound readers before the
        # Journal interprets their schema. These inputs cannot name any Work,
        # authoritative source artifact or accepted successor.
        def require_refusal(reader, arguments, error, reason):
            try:
                reader(*arguments)
            except error as exc:
                if exc.args == (reason,):
                    return
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:next call refusal contract:'+reader.__name__)

        require_refusal(c.current_next_call, (None,), KeyError, None)
        require_refusal(_next_call_controller_module.validate_next_model_proposal_artifacts,
                        ({'work_id': c.focus}, None, None, None), ValueError, 'NEXT_CALL_MODEL_INPUT_CONTRACT_UNBOUND')
        if combined:
            from xcsoa_runtime.errors import ProtocolError
            require_refusal(_next_call_controller_module._resolved_model_next_call,
                            ({}, None), ProtocolError, 'NEXT_CALL_PROPOSAL_SCHEMA')

    def require_call_claim_readers(self):
        """D20-R experimental reader intersection, before granting required meaning."""
        from .storage import CALL_CLAIM_SCHEMA
        from xcsoa_runtime.tessera.execution_loop import ExecutionLoop
        c, journal = self.controller, self.controller.journal
        loop = c.execution_loop
        if (c._runtime is not self or journal._schema_runtime is not self
                or type(loop) is not ExecutionLoop or loop.workspace is not c
                or getattr(loop._step, 'call_claim_schema', None) != CALL_CLAIM_SCHEMA):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim runtime binding')
        readers = [(c, method) for method in _CALL_CLAIM_READERS]
        readers.extend((journal, method) for method in _CALL_CLAIM_JOURNAL_READERS)
        readers.extend((loop, method) for method in _CALL_CLAIM_LOOP_READERS)
        if self._schema_host is not None:
            from .live_pipeline_host import LivePipelineHost, _CALL_CLAIM_HOST_READERS
            host = self._schema_host
            binding = host._bindings.get(self.scope)
            if type(host) is not LivePipelineHost or binding is None or binding.runtime is not self:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim Host binding')
            for method in _CALL_CLAIM_HOST_READERS:
                bound = getattr(host, method.__name__, None)
                if (getattr(bound, '__self__', None) is not host
                        or getattr(bound, '__func__', None) is not method):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim Host reader')
        for owner, method in readers:
            bound = getattr(owner, method.__name__, None)
            if (getattr(bound, '__self__', None) is not owner or getattr(bound, '__func__', None) is not method):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim:' + method.__qualname__)
        for name, reader in _CALL_CLAIM_PURE_READERS:
            if getattr(_claim_storage, name) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim pure reader:' + name)
        next_reader = getattr(self, 'require_next_call_readers', None)
        if not callable(next_reader):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:call claim NextCall reader missing')
        next_reader()

    def require_task_outcome_readers(self):
        from . import controller as module
        c = self.controller; journal = c.journal
        if c._runtime is not self or journal._schema_runtime is not self:
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task outcome assembly')
        for reader in _TASK_LISTENER_RUNTIME_READERS:
            bound = getattr(self, reader.__name__, None)
            if (getattr(bound, '__self__', None) is not self or getattr(bound, '__func__', None) is not reader):
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task listener reader:' + reader.__qualname__)
        if (getattr(self, '_listener_position', None) is not _TASK_LISTENER_POSITION_READER
                or RuntimeAssembly._listener_position is not _TASK_LISTENER_POSITION_READER):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task listener position reader')
        for owner, readers in ((c, _TASK_OUTCOME_CONTROLLER_READERS), (journal, _TASK_OUTCOME_JOURNAL_READERS)):
            for reader in readers:
                bound = getattr(owner, reader.__name__, None)
                if (getattr(bound, '__self__', None) is not owner or getattr(bound, '__func__', None) is not reader):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task outcome reader:' + reader.__qualname__)
        for name, reader in _TASK_OUTCOME_PURE_READERS:
            if getattr(module, name) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:task outcome pure reader:' + name)
        self.require_completion_readers()

    def finish_task(self, work_id, *, expected_revision, outcome='COMPLETED', reason_ref='CURRENT_BUSINESS_COMPLETION'):
        """Bounded original lifecycle entry. Does not call finish_episode."""
        self.require_task_outcome_readers()
        return self.controller.accept_task_outcome(work_id, expected_revision=expected_revision,
            outcome=outcome, reason_ref=reason_ref)

    def require_completion_readers(self):
        from . import controller as module
        from xcsoa_runtime.business.studio import studio_runtime_ports as studio
        c=self.controller;journal=c.journal;loop=c.execution_loop
        if (c._runtime is not self or journal._schema_runtime is not self or type(loop) is not _TaskExecutionLoop
                or loop.workspace is not c or getattr(loop._step,'completion_schema',None)!=COMPLETION_SCHEMA):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:completion assembly')
        for owner,readers in ((c,_COMPLETION_CONTROLLER_READERS),(journal,_COMPLETION_JOURNAL_READERS),
                              (loop,_COMPLETION_LOOP_READERS)):
            for reader in readers:
                bound=getattr(owner,reader.__name__,None)
                if (getattr(bound,'__self__',None) is not owner or getattr(bound,'__func__',None) is not reader):raise UnsupportedSchema('SCHEMA_UNSUPPORTED:completion reader:'+reader.__qualname__)
        for name,reader in _COMPLETION_PURE_READERS:
            if getattr(module,name) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:completion pure reader:'+name)
        if (studio.verify_quote_set_items is not studio._QUOTE_SET_PURE_READER):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:finite quote set Verifier')
        from xcsoa_runtime.business.teaching import p4_tutor as tutor,studio_tutor_summary as summary
        for module,name,reader in (
                (tutor,'validate_summary_completion',tutor._SUMMARY_COMPLETION_READER),
                (tutor,'decode_summary_completion_input',tutor._SUMMARY_INPUT_READER),
                (summary,'decode_summary',tutor._SUMMARY_DECODER_READER),
                (summary,'summary_contract',tutor._SUMMARY_CONTRACT_READER)):
            if getattr(module,name) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:original summary Verifier:'+name)
        self.require_task_readers()

    def require_current_read_readers(self):
        from xcsoa_runtime.channels.feishu import p6_feishu_read as module
        c=self.controller;journal=c.journal;loop=c.execution_loop
        if (journal._schema_runtime is not self or c._runtime is not self
                or type(loop) is not _TaskExecutionLoop or loop.workspace is not c
                or getattr(loop._step,'current_read_schema',None)!=CURRENT_READ_SCHEMA):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:current read assembly')
        for owner,readers in ((c,_CURRENT_READ_CONTROLLER_READERS),(journal,_CURRENT_READ_JOURNAL_READERS),
                              (loop,_CURRENT_READ_LOOP_READERS)):
            for reader in readers:
                bound=getattr(owner,reader.__name__,None)
                if (getattr(bound,'__self__',None) is not owner or getattr(bound,'__func__',None) is not reader):raise UnsupportedSchema('SCHEMA_UNSUPPORTED:current read reader:'+reader.__qualname__)
        for reader in module._CURRENT_READ_PURE_READERS:
            if getattr(module,reader.__name__) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:current read pure reader')
        for reader in module._CURRENT_READ_P6_READERS:
            if getattr(module.P6FeishuReadDriver,reader.__name__) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:current P6 reader')
        if journal._task_obligation_cuts:self.require_task_readers()

    def require_plan_control_readers(self):
        """Original readers are qualified before either first Plan or Stop write."""
        c=self.controller;journal=c.journal;loop=c.execution_loop
        if (journal._schema_runtime is not self or c._runtime is not self
                or type(loop) is not _TaskExecutionLoop or loop.workspace is not c
                or getattr(loop._step,'plan_control_schema',None)!=PLAN_CONTROL_SCHEMA):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:plan control assembly')
        for owner, names in ((c,_PLAN_CONTROL_CONTROLLER_READERS),(journal,_PLAN_CONTROL_JOURNAL_READERS),
                             (loop,_PLAN_CONTROL_LOOP_READERS)):
            for reader in names:
                method=getattr(owner,reader.__name__,None)
                if (getattr(method,'__self__',None) is not owner or getattr(method,'__func__',None) is not reader):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:plan control reader:'+reader.__qualname__)
        from . import controller as module
        for name,reader in _PLAN_CONTROL_PURE_READERS:
            if getattr(module,name) is not reader:
                raise UnsupportedSchema('SCHEMA_UNSUPPORTED:plan control pure reader:'+name)
        if journal._task_obligation_cuts or c._accepting_task_contract is not None:
            self.require_task_readers()
        host=self._schema_host
        if host is not None:
            from .live_pipeline_host import _PLAN_CONTROL_HOST_READERS
            for reader in _PLAN_CONTROL_HOST_READERS:
                method=getattr(host,reader.__name__,None)
                if (getattr(method,'__self__',None) is not host or getattr(method,'__func__',None) is not reader):
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:plan control Host reader')

    def submit_typed_stop(self, envelope):
        """Signed explicit Stop through original L1 capture, then Controller fence."""
        from .controller import validate_stop_command
        def accept():
            self.require_plan_control_readers()
            ctx=self.authority.begin(envelope,self.adapter)
            self.require_context(ctx,'READ');self.require_context(ctx,'INGEST')
            text=envelope.message.content_text
            try:payload=json.loads(text)
            except (TypeError,ValueError) as exc:raise ValueError('SIGNED_TYPED_STOP_REQUIRED') from exc
            if (type(payload) is not dict or set(payload)!={'kind','command'} or payload['kind']!='typed_stop'
                    or text!=canonical(payload)):
                raise ValueError('SIGNED_TYPED_STOP_REQUIRED')
            command=validate_stop_command(payload['command'])
            # The signed command is archived without creating or revising a Work.
            if self.sources._borrowed_shard_store:
                host = self._schema_host
                if host is None:
                    raise ValueError('STOP_ORIGINAL_L1_OWNER_REQUIRED')
                binding = host._bindings[self.scope]
                with binding.io_lock:
                    self.sources.set_context(ctx)
                    from xcsoa_runtime.evidence.l1.l1_source_receipt import L1MessageNotStored
                    try:
                        source_receipt = binding.bridge._issue_receipt(ctx)
                    except L1MessageNotStored:
                        binding.storage.ingest_authenticated(ctx)
                        source_receipt = binding.bridge._issue_receipt(ctx)
                    archived = self.submit_committed(ctx, source_receipt=source_receipt,
                        action='archive_only', required_schema=PLAN_CONTROL_SCHEMA)
            else:
                archived=self.submit(envelope,action='archive_only',required_schema=PLAN_CONTROL_SCHEMA)
            sealed_archive = (archived['status'] == 'HANDLED' and archived.get('work_id') is None
                              and archived.get('handling_status') == 'NOT_REQUESTED' and archived.get('batch_ref'))
            if not sealed_archive and archived['status'] not in ('ARCHIVED_ONLY','DUPLICATE'):
                raise ValueError('STOP_INPUT_NOT_DURABLE:'+archived['status'])
            c=self.controller
            with c.lock:
                self.sources.set_context(ctx)
                source=self.sources.read_message(ctx,'chat-current',envelope.message.message_id)
                if source is None or source['content']!=text:raise ValueError('STOP_INPUT_SOURCE_CHANGED')
                view=c.journal.committed_ingress_view()
                facts=[r for r in view['events'] if r['kind'] in ('runtime_ingress_handled','runtime_ingress_committed')
                       and r.get('payload_hash')==envelope.payload_hash]
                if not facts:
                    from .storage import sealed_stop_archive
                    facts=[proof for selected in view['selections'] if (proof:=sealed_stop_archive(selected))
                           and proof['payload_hash']==envelope.payload_hash
                           and proof['message_ref']==envelope.message.message_id]
                if len(facts)!=1:raise ValueError('STOP_ORIGINAL_ARCHIVED_INPUT_REQUIRED')
                checksum = digest(payload)
                artifact=dict(ref='controls/'+checksum+'.json',sha256=checksum)
                if (c.journal.root/artifact['ref']).exists():
                    if c.journal._ingress_artifact(artifact)!=payload:
                        raise ValueError('STOP_COMMAND_ARTIFACT_CONFLICT')
                    c.journal.bind_artifact(artifact)
                else:
                    artifact=c.journal.artifact(artifact['ref'],payload,bind=True)
                origin=dict(event_ref=facts[-1]['event_id'],request_id=envelope.event_id,
                    payload_hash=envelope.payload_hash,message_ref=envelope.message.message_id,
                    source_anchor={k:source[k] for k in ('source_ref','source_version','message_ref','message_revision','content_sha256')},
                    command_artifact=artifact)
                return c.accept_typed_stop(ctx,command,origin)
        offered=self.controller.execution_loop.offer_to_owner(accept)
        return accept() if offered is None else offered.result()

    def require_schema(self, required_schema=None, *, read_only=False):
        from .storage import TASK_SCHEMA, TASK_SCHEMA_V2, CALL_CLAIM_SCHEMA, CALL_CLAIM_KINDS, TASK_OUTCOME_SCHEMA, TASK_OUTCOME_KIND
        journal = self.controller.journal
        with journal._mutex:
            if self._schema_host is not None:
                binding = self._schema_host._bindings.get(self.scope)
                if binding is None or binding.runtime is not self:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:Host scope binding')
                scope_schema = binding.required_schema
                if scope_schema is not None and scope_schema not in (TRACE_V1, TRACE_V2, INGRESS_SCHEMA, TASK_SCHEMA, TASK_SCHEMA_V2, ESTIMATE_SCHEMA, CONTEXT_REQUEST_SCHEMA, NEXT_CALL_SCHEMA, LIGHT_NEXT_CALL_SCHEMA, CALL_CLAIM_SCHEMA, PLAN_CONTROL_SCHEMA, CURRENT_READ_SCHEMA, COMPLETION_SCHEMA, TASK_OUTCOME_SCHEMA):
                    raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{scope_schema}')
            else:
                scope_schema = None
            if (TASK_OUTCOME_SCHEMA in (scope_schema, required_schema)
                    or TASK_OUTCOME_KIND in journal._seen_kinds):
                self.require_task_outcome_readers()
            if LIGHT_NEXT_CALL_SCHEMA in (scope_schema,required_schema):
                journal.require_schema(LIGHT_NEXT_CALL_SCHEMA)
            if (COMPLETION_SCHEMA in (scope_schema,required_schema)
                    or not journal._seen_kinds.isdisjoint(COMPLETION_KINDS)):
                self.require_completion_readers()
            if (CURRENT_READ_SCHEMA in (scope_schema,required_schema)
                    or not journal._seen_kinds.isdisjoint(CURRENT_READ_KINDS)):
                self.require_current_read_readers()
            if (any(x in (PLAN_CONTROL_SCHEMA,LIGHT_NEXT_CALL_SCHEMA) for x in (scope_schema,required_schema))
                    or not journal._seen_kinds.isdisjoint(PLAN_CONTROL_KINDS)):
                self.require_plan_control_readers()
            if (any(x in (NEXT_CALL_SCHEMA,LIGHT_NEXT_CALL_SCHEMA) for x in (scope_schema,required_schema))
                    or not journal._seen_kinds.isdisjoint((NEXT_CALL_ACCEPTED, NEXT_CALL_BOUND))):
                self.require_next_call_readers()
            if (CALL_CLAIM_SCHEMA in (scope_schema, required_schema)
                    or not journal._seen_kinds.isdisjoint(CALL_CLAIM_KINDS)):
                self.require_call_claim_readers()
            if journal._estimate_states or ESTIMATE_SCHEMA in (scope_schema, required_schema):
                self.require_estimate_readers(read_only=read_only)
            if journal._task_obligation_cuts or any(s in (TASK_SCHEMA, TASK_SCHEMA_V2) for s in (scope_schema, required_schema)):
                self.require_task_readers()
            if (CONTEXT_REQUEST_SCHEMA in (scope_schema, required_schema)
                    or CONTEXT_REQUEST_ACCEPTED in journal._seen_kinds):
                self.require_context_request_readers()
            if required_schema is not None and required_schema not in (TRACE_V1, TRACE_V2, INGRESS_SCHEMA, TASK_SCHEMA, TASK_SCHEMA_V2, ESTIMATE_SCHEMA, CONTEXT_REQUEST_SCHEMA, NEXT_CALL_SCHEMA, LIGHT_NEXT_CALL_SCHEMA, CALL_CLAIM_SCHEMA, PLAN_CONTROL_SCHEMA, CURRENT_READ_SCHEMA, COMPLETION_SCHEMA, TASK_OUTCOME_SCHEMA):
                raise UnsupportedSchema(f'SCHEMA_UNSUPPORTED:{required_schema}')
            if INGRESS_SCHEMA in (scope_schema, required_schema):
                journal.require_schema(INGRESS_SCHEMA, hosted=True)
                return
            traced = self.work_store is not None or self.controller.work_trace_bridge is not None
            hosted = TRACE_V2 in (scope_schema, required_schema)
            schema = TRACE_V2 if traced or hosted or journal._has_v2_trace else required_schema
            if read_only and journal._has_ingress:
                if hosted and self._schema_host is None:
                    raise UnsupportedSchema('SCHEMA_UNSUPPORTED:work-trace.v2:Host admission')
                self.require_trace_readers()
                require_readers(TRACE_V2, journal, ('_load',))
                require_work_record_readers(self.work_store)
                return
            journal.require_schema(schema, hosted=hosted)

    @contextmanager
    def private_previous_turn(self, ctx, wid, inspect_outbox, *, prepare_deadline=None):
        """Borrow the current source and M11 readers for this single FAST request."""
        from xcsoa_runtime.tessera.tessera_context import ContextCompiler

        c = self.controller
        work = c.works[wid]
        bridge = c.work_trace_bridge
        if (bridge is None or c.context_compiler is not None or 'provider_sink' in vars(bridge)
                or getattr(self, '_private_turn', None) is not None
                or RuntimeScope.from_context(ctx) != self.scope):
            raise ValueError('PRIVATE_TURN_REQUIRES_ORIGINAL_SHORT_PATH')
        self.require_context(ctx, 'READ')

        def read():
            try:
                return bridge.previous_private_turn(work, ctx, inspect_outbox)
            except (KeyError, TypeError, ValueError, PermissionError):
                return None

        prior = read()
        observation = None
        raw_anchor = None
        if prior is not None:
            raw_anchor = prior['raw_anchor']
            result = dict(status='FOUND', prior_user_input=prior['question'],
                          prior_assistant_reply=prior['answer'], _dependencies=[raw_anchor])
            observation = dict(actor='HOST_PREFETCH', call_id='private-turn:' + wid,
                               observation_ref='previous-private-turn:' + wid, result=result)
            c.journal.event('private_turn_prefetched', work_id=wid, revision=work['revision'],
                call_id=observation['call_id'], observation_ref=observation['observation_ref'],
                result_sha256=digest(result), previous_work_id=prior['work_id'],
                previous_work_revision=prior['work_revision'], previous_final_event=prior['source_final_event'],
                model_output=prior['model_output'], owner_outcome=prior['owner_outcome'],
                provider_message_id=prior['provider_message_id'], raw_anchor=raw_anchor)

        def prepare(controller, current_work, snapshot):
            if controller is not c or current_work is not work:
                raise ValueError('PRIVATE_TURN_WORK_CHANGED')
            dependencies = c._projection_dependencies(work, snapshot)
            spans = []
            if observation is not None:
                index = next(i for i, item in enumerate(snapshot['observations']) if item == observation)
                for key in ('prior_user_input', 'prior_assistant_reply'):
                    text = observation['result'][key]
                    spans.append(dict(path=f'/observations/{index}/result/{key}', text=text,
                        text_sha256=hashlib.sha256(text.encode()).hexdigest(),
                        source_bindings=[raw_anchor]))
            return dict(snapshot=snapshot, spans=spans, dependencies=dependencies,
                        validate=validate_projection)

        def validate_projection(phase):
            current = validate()
            if current and phase == 'before_send' and prepare_deadline is not None:
                prepare_deadline()
            return current

        def validate():
            self.require_context(ctx, 'READ')
            return c._context_for(work) == ctx and read() == prior

        original_sink = bridge.provider_sink

        def guarded_sink(stage, correlation, evidence):
            original_sink(stage, correlation, evidence)
            if stage == 'SUBMIT_ATTEMPTED' and not validate():
                raise PermissionError('PRIVATE_TURN_CHANGED_BEFORE_PROVIDER_SUBMISSION')

        self._private_turn = (wid, observation, validate)
        c.context_compiler = ContextCompiler(source_gate=SimpleNamespace(prepare=prepare))
        bridge.provider_sink = guarded_sink
        try:
            yield
        finally:
            del bridge.provider_sink
            c.context_compiler = None
            self._private_turn = None

    def private_turn_is_current(self, work_id):
        active = getattr(self, '_private_turn', None)
        return active is None or (active[0] == work_id and active[2]() is True)

    def has_private_turn(self, work_id):
        active = getattr(self, '_private_turn', None)
        return active is not None and active[0] == work_id

    def decorate_private_turn(self, work, snapshot):
        active = getattr(self, '_private_turn', None)
        if active is not None and active[0] == work['id']:
            observation = active[1]
            snapshot['previous_turn_status'] = 'AVAILABLE' if observation is not None else 'UNAVAILABLE'
            if observation is not None:
                snapshot['observations'].append(observation)
        return snapshot

    def finish_episode(self,work_id,*,expected_revision,outcome,reason_ref,owner_receipt,
                       gaps=(),external_unknown_refs=()):
        """Trusted Host boundary; a model result/capture is not acceptance.

        The explicit original business Owner verifier is bound at construction,
        checks this entire frozen request, and cannot be supplied by the model.
        The existing Controller boundary remains for legacy host callers.
        """
        c=self.controller;verifier=getattr(self,'episode_verifier',None)
        if not callable(verifier):raise ValueError('ORIGINAL_HOST_OUTCOME_VERIFIER_REQUIRED')
        if (type(expected_revision) is not int or expected_revision<1
                or outcome not in ('COMPLETED','PARTIAL','BLOCKED','UNKNOWN')
                or type(reason_ref) is not str or not reason_ref.strip()
                or type(owner_receipt) is not dict or not owner_receipt):
            raise ValueError('EXPLICIT_HOST_OUTCOME_REQUIRED')
        request=json.loads(canonical(dict(work_id=work_id,work_revision=expected_revision,
            outcome=outcome,reason_ref=reason_ref,owner_receipt=owner_receipt,
            gaps=list(gaps),external_unknown_refs=list(external_unknown_refs))))
        receipt=request['owner_receipt']
        if (receipt.get('work_id')!=work_id or receipt.get('work_revision')!=expected_revision
                or receipt.get('outcome')!=outcome or type(receipt.get('owner_ref')) is not str
                or not receipt['owner_ref'].strip()):raise ValueError('EXACT_HOST_RECEIPT_BINDING_REQUIRED')
        if outcome=='COMPLETED' and receipt.get('business_acceptance')!='ACCEPTED':
            raise ValueError('BUSINESS_OWNER_ACCEPTANCE_REQUIRED')
        with c.lock:
            w=c.works[work_id];trace=c.work_trace_bridge
            if trace is None:raise ValueError('EXPLICIT_WORK_TRACE_REQUIRED')
            before=digest(w);token=c.tokens[work_id];cancelled=token.is_set()
            def current():
                c.check_execution_authority();self.sources.require(c._context_for(w))
                if (w['revision']!=expected_revision or digest(w)!=before or c.tokens[work_id] is not token):
                    raise ValueError('HOST_OUTCOME_REVISION_CHANGED')
                if token.is_set()!=cancelled:raise ValueError('HOST_OUTCOME_CANCEL_CHANGED')
                if outcome=='COMPLETED' and cancelled:raise ValueError('CANCELLED_WORK_CANNOT_COMPLETE')
                if c.execution_loop.is_running or trace.inflight:raise ValueError('LOCAL_CALL_STILL_RUNNING')
                if trace.is_closed(work_id):raise ValueError('WORK_ALREADY_CLOSED')
                if outcome=='COMPLETED' and (request['external_unknown_refs']
                        or any(wid==work_id for wid,_,_ in trace.trace.unresolved())):
                    raise ValueError('UNRESOLVED_OWNER_OUTCOME_HOLD')
                if outcome=='COMPLETED':trace.require_work_receipts(work_id)
                return True
            current()
            if verifier(c._context_for(w),json.loads(canonical(request))) is not True:
                raise PermissionError('ORIGINAL_HOST_OUTCOME_REJECTED')
            current()
            # A close can HOLD after its Owner artifact is durable. Reuse only
            # the exact original typed request; never overwrite or reissue it.
            checksum = digest(request)
            ref=dict(ref='host_outcomes/'+checksum+'.json',sha256=checksum)
            with c.journal._mutex:
                if (c.journal.root/ref['ref']).exists():
                    if canonical(c.journal._ingress_artifact(ref))!=canonical(request):
                        raise ValueError('HOST_OUTCOME_ARTIFACT_CONFLICT')
                    c.journal.bind_artifact(ref)
                else:ref=c.journal.artifact(ref['ref'],request,bind=True)
            c.journal.event('host_episode_outcome_verified',work_id=work_id,revision=expected_revision,
                outcome=outcome,owner_ref=receipt['owner_ref'],receipt=ref,before_commit=current)
            return c.finish_episode(work_id,outcome=outcome,reason_ref=reason_ref,
                gaps=request['gaps'],external_unknown_refs=request['external_unknown_refs'],
                acceptance_ref=ref['ref'] if outcome=='COMPLETED' else None,commit_guard=current)

    def inspect_provider_profile(self,work_id,*,expected_revision,provider,lifecycle,
                                 profile_binding,profile_expectation,role,required_schema=None,
                                 owner_cut=nullcontext, native_wait=None):
        """Current-scope read of the original lifecycle's exact READY observation.

        This does not select or invoke a Provider, create a grant, or write a
        Journal event. Selection performs H07 before entering this reader. The
        lock is released while the original read-only metadata operation waits.
        """
        from xcsoa_runtime.model_provider.provider_health import NativeLifecycle, READY_PROFILE_READERS, require_text_role
        from xcsoa_runtime.model_provider.model_provider_config import ModelProviderConfig,ProfileExpectation,ProfileBinding
        self.require_schema(required_schema)
        require_text_role(role, config=getattr(provider,'config',None))
        if (type(expected_revision) is not int or expected_revision<1
                or type(lifecycle) is not NativeLifecycle
                or type(profile_expectation) is not ProfileExpectation
                or type(profile_binding) is not ProfileBinding):
            raise ValueError('ORIGINAL_READY_PROFILE_REQUIRED')
        for reader in READY_PROFILE_READERS:
            actual=getattr(lifecycle,reader.__name__,None)
            if (getattr(actual,'__self__',None) is not lifecycle or getattr(actual,'__func__',None) is not reader):
                raise ValueError('PROFILE_READER_UNQUALIFIED')
        c=self.controller
        with owner_cut(), c.lock:
            w=c.works[work_id];token=c.tokens[work_id]
            config=getattr(provider,'config',None)
            def current():
                c.check_execution_authority();self.sources.require(c._context_for(w))
                if (c.works.get(work_id) is not w or w['revision']!=expected_revision
                        or c.tokens.get(work_id) is not token or token.is_set() or w.get('input_pending')):
                    raise ValueError('PROFILE_WORK_STALE')
                actual=getattr(provider,'config',None)
                if (type(actual) is not ModelProviderConfig or actual is not config
                        or actual.fingerprint!=profile_expectation.config.fingerprint
                        or profile_expectation.role!=role):
                    raise ValueError('PROFILE_PROVIDER_CONFIG_MISMATCH')
            current()
            lifecycle.verify_ready_profile(profile_binding,expectation=profile_expectation,role=role)
        def refresh():
            return lifecycle.require_ready_profile(profile_binding,expectation=profile_expectation,role=role)
        fresh = refresh() if native_wait is None else native_wait(refresh)
        with owner_cut(), c.lock:
            current()
            lifecycle.verify_ready_profile(fresh,expectation=profile_expectation,role=role)
        return fresh

    @reads_trace_v2
    def select_provider(self,work_id,*,expected_revision,selection,provider,reason_ref,supplement_id=None,required_schema=None,
                        lifecycle=None,profile_binding=None,profile_expectation=None,owner_cut=nullcontext,native_wait=None):
        """Apply an existing Host StableSelection, without fallback or loading."""
        from xcsoa_runtime.model_provider.provider_health import Selection,require_text_role,require_provider_port
        if (type(selection) is not Selection or type(expected_revision) is not int
                or expected_revision<1):raise ValueError('ORIGINAL_STABLE_SELECTION_REQUIRED')
        self.require_schema(required_schema)
        require_text_role(selection.route, config=getattr(provider,'config',None))
        if type(reason_ref) is not str or not reason_ref.strip():raise ValueError('ROUTE_CAUSE_REQUIRED')
        c=self.controller
        with owner_cut(), c.lock:
            w=c.works[work_id];trace=c.work_trace_bridge
            if trace is None:raise ValueError('EXPLICIT_WORK_TRACE_REQUIRED')
            c.check_execution_authority();self.sources.require(c._context_for(w))
            if w['revision']!=expected_revision:raise ValueError('ROUTE_REVISION_CHANGED')
            if c.execution_loop.is_running or trace.inflight:raise ValueError('LOCAL_CALL_STILL_RUNNING')
            if trace.is_closed(work_id):raise ValueError('WORK_ALREADY_CLOSED')
            if trace.trace.dispatch_held(work_id):raise ValueError('PERSISTENT_OWNER_UNCERTAINTY_HOLD')
            require_provider_port(provider,context_projection=c.context_compiler is not None,trace=True)
            token=c.tokens[work_id]
            config=getattr(provider,'config',None)
        # A StableSelection boolean/alias is not a READY profile. H07 still
        # rejects the unqualified source before this metadata reader is called.
        fresh=self.inspect_provider_profile(work_id,expected_revision=expected_revision,
            provider=provider,lifecycle=lifecycle,profile_binding=profile_binding,
            profile_expectation=profile_expectation,role=selection.route,required_schema=required_schema,
            owner_cut=owner_cut,native_wait=native_wait)
        with owner_cut(), c.lock:
            c.check_execution_authority();self.sources.require(c._context_for(w))
            if (c.works.get(work_id) is not w or w['revision']!=expected_revision
                    or c.tokens.get(work_id) is not token or token.is_set() or w.get('input_pending')):
                raise ValueError('PROFILE_WORK_STALE')
            if c.work_trace_bridge is not trace:raise ValueError('PROFILE_WORK_STALE')
            if c.execution_loop.is_running or trace.inflight:raise ValueError('LOCAL_CALL_STILL_RUNNING')
            if trace.is_closed(work_id):raise ValueError('WORK_ALREADY_CLOSED')
            if trace.trace.dispatch_held(work_id):raise ValueError('PERSISTENT_OWNER_UNCERTAINTY_HOLD')
            require_provider_port(provider,context_projection=c.context_compiler is not None,trace=True)
            if (getattr(provider,'config',None) is not config
                    or config.fingerprint!=profile_expectation.config.fingerprint):
                raise ValueError('PROFILE_PROVIDER_CONFIG_MISMATCH')
            lifecycle.verify_ready_profile(fresh,expectation=profile_expectation,role=selection.route)
            with c.journal._mutex:
                # Preserve the global unreadable-artifact gate. For a current
                # route only this Work's last effective selection is consumed.
                _projection_view(c.journal, after=len(c.journal._rows))
                events = c.journal._borrow_work_events(work_id)
                last = next((row for row in reversed(events)
                             if row['kind'] in ('host_provider_selected', 'ROUTE_CHANGED')), None)
                old = last.get('new_route', last.get('route')) if last else None
            if old is not None:trace.route_changed(w,old,selection.route,reason_ref=reason_ref,supplement_id=supplement_id)
            if old!=selection.route or provider is not c.provider:
                c.journal.event('host_provider_selected',work_id=work_id,revision=expected_revision,
                    route=selection.route,reason_ref=reason_ref,selection_reason=selection.reason,
                    provider_instance_ref=getattr(getattr(provider,'config',None),'instance_id',None))
            c.provider=provider
            # Ephemeral observation only: restart must obtain a new lifecycle
            # receipt. No unversioned READY event or second durable authority.
            self._selected_provider_profile=(work_id,expected_revision,provider,lifecycle,
                                             profile_expectation,fresh)
            return selection

    def require_context(self,ctx,operation='READ'):
        current = self.sources.require(ctx,operation)
        if operation == 'READ' and self.sources._borrowed_shard_store:
            # The original L1 capture and the current Work can use different
            # issued contexts on the same owner thread. Rebind the original
            # borrowed authorizer after checking the requested context, without
            # changing RuntimeSources' current ingress context or its scope.
            self.sources._prepare_source_context(current)
        return current

    def task_obligation_basis(self, work, snapshot, *, acknowledged=None):
        """A registered ordinary interaction owes its sender one reviewable answer."""
        c = self.controller
        ctx = c._context_for(work)
        trace = c.work_trace_bridge.trace.state(work["id"]) or {}
        origin = trace.get("identity") or {}
        if (origin.get("purpose_kind"), origin.get("trigger_kind")) != ("INTERACTION", "INTERACTION"):
            return None
        target = self.authority.registered_reply_target(ctx)
        if not work["inputs"] or target.reply_to_message_id != work["inputs"][-1]["message_ref"]:
            raise ValueError("CURRENT_REGISTERED_REQUEST_REQUIRED")
        request = dict(purpose="REGISTERED_CHAT_REPLY", message_ref=target.reply_to_message_id,
                       event_id=ctx.envelope.event_id, payload_hash=ctx.envelope.payload_hash,
                       reply_target=asdict(target))
        if basis := c.correction_admission(work):
            request.update(trigger_feedback_ref=basis['trigger_feedback_ref'], decision_ref=basis['decision_ref'])
        if acknowledged is not None and acknowledged["business_request"] != request:
            raise ValueError("REGISTERED_REPLY_REQUEST_CHANGED")
        predicate = dict(predicate_id="RuntimeAssembly.reviewable_result",
                         predicate_version="REGISTERED_CHAT_REPLY_V1", verification_scope="REVIEWABLE",
                         owner_ref="RuntimeAssembly", implementation_version="RuntimeAssembly.reviewable_result/1",
                         input_contract=["current_request", "accepted_task_ref", "original_final_output"],
                         failure_type="REGISTERED_REPLY_OUTPUT_CHANGED")
        obligation = dict(obligation_id="reviewable_reply", predicate_id=predicate["predicate_id"],
                          predicate_version=predicate["predicate_version"], verification_scope="REVIEWABLE",
                          parameter_refs=[request["payload_hash"]])
        return dict(lineage_ref=digest([work["id"], "registered_reply"]), request_key=request.get("decision_ref",request["event_id"]),
                    business_request=request, owner_ref="RuntimeAssembly", owner_contract_sha256=digest(request),
                    owner_source_refs=[], quality_scope=dict(delivery="REVIEWABLE", domain_correctness="NOT_EVALUATED"),
                    predicates=[predicate], mandatory_obligations=[obligation], optional_obligations=[],
                    completion_policy="ALL_REQUIRED", freshness_policy="REVALIDATE_EXACT",
                    distinctness_policy="SOURCE_OBJECT_AND_VERSION", conflict_policy="CURRENT_RESOLUTION_REQUIRED",
                    terminal_policy_ref=predicate["predicate_id"])

    def context_request_basis(self, work, task_ref, cause_ref):
        """Bind an explicit registered output selection to the original request and actual model input."""
        from .controller import _task_receipt, parse
        c = self.controller
        ctx = c._context_for(work)
        self.require_context(ctx)
        task = c._latest_task_row(work['id'])
        if task is None or _task_receipt(task) != task_ref or task['contract']['owner_ref'] != 'RuntimeAssembly':
            raise ValueError('REGISTERED_HISTORY_CURRENT_TASK_REQUIRED')
        contract = task['contract']
        view = c.journal.committed_ingress_view()
        selection = c._next_selection(work, view)
        cause = dict(kind='HOST_REQUEST', event_ref=selection['event_ref'], event_sha256=selection['sha256'])
        if cause != cause_ref:
            raise ValueError('REGISTERED_HISTORY_HOST_CAUSE_REQUIRED')
        relevant = [r for r in view['events'] if r.get('work_id') == work['id'] and r.get('revision') == work['revision']]
        choices = [r for r in relevant if r['kind']=='decision' and r['value'].get('prior_output_message_refs')]
        if len(choices) != 1:
            raise ValueError('REGISTERED_HISTORY_ONE_SELECTION_REQUIRED')
        choice, = choices
        decision = choice['value']
        ends = [r for r in relevant if r['kind']=='model_end' and r['seq'] < choice['seq']]
        if not ends:
            raise ValueError('REGISTERED_HISTORY_MODEL_CAUSE_REQUIRED')
        end = ends[-1]
        evidence = end['provider_evidence']
        wire = evidence.get('final_wire') or {}
        actual = wire.get('actual_ref', '').split(':')
        if len(actual) != 3 or wire['correlation']['model_call_id'] != evidence['attempt_evidence_ref']:
            raise ValueError('REGISTERED_HISTORY_WIRE_REQUIRED')
        path = 'final_contexts/'+actual[1]+'.json'
        proofs = [r['artifact'] for r in view['events'] if r['kind']=='artifact_published'
                  and r['seq'] < end['seq'] and r['artifact']['ref']==path]
        if len(proofs)!=1:
            raise ValueError('REGISTERED_HISTORY_INPUT_REQUIRED')
        first = c.journal._ingress_artifact(proofs[0])
        admitted = first['model_projection']
        actual_receipt = first['final_context']
        if (actual_receipt['actual_ref'] != wire['actual_ref'] or actual_receipt['context_hash'] != wire['context_hash']
                or actual_receipt['projection_sha256'] != digest(admitted)
                or actual_receipt['snapshot_sha256'] != digest(first['snapshot'])
                or actual_receipt['serialized_body_sha256'] != wire['serialized_body_sha256']
                or first['final_context']['work_id'] != work['id']
                or first['final_context']['work_revision'] != work['revision']
                or parse(c.journal.read_artifact_json(end['output']), decision_contract=admitted['decision_contract']) != decision
                or decision['next_call']['expected_current'] != admitted['accepted_next_call_ref']):
            raise ValueError('REGISTERED_HISTORY_DECISION_UNBOUND')
        candidates = {v['message_ref'] for v in admitted.get('purpose_candidates', ()) if v['scope']=='HISTORY'}
        selected = decision['prior_output_message_refs']
        gate = c._next_resource_gate(ctx)
        if not set(selected) <= candidates.intersection(gate.public_messages):
            raise PermissionError('REGISTERED_HISTORY_SELECTED_SOURCE_UNAVAILABLE')
        roots = [dict(obligation_id='reviewable_reply', source_or_result_ref=a,
                      exact_object_version=a['message_revision'], accepted_representation='EXACT_SOURCE_TEXT',
                      required_reason='CURRENT_REQUEST') for a in contract['request_anchor_refs']]
        for ref in selected:
            origins = {r['work_id'] for r in view['events'] if r['kind']=='task_obligations_accepted'
                       and r['contract']['owner_ref']=='RuntimeAssembly' and r['contract']['business_request'].get('message_ref')==ref}
            if len(origins)!=1:
                raise ValueError('REGISTERED_HISTORY_ORIGINAL_WORK_REQUIRED')
            wid, = origins
            if wid == work['id'] or not c.work_trace_bridge.is_closed(wid):
                raise ValueError('REGISTERED_HISTORY_CLOSED_WORK_REQUIRED')
            rows, completed = c._completion_state(wid, return_kinds=('output_link_committed',))
            captures = {r['row']['origin']['capture_ref'] for r in completed['accepted'].values()
                        if r['row']['work_id']==wid and r['row']['use_scope']=='DELIVERABLE_ACCEPTED'}
            links = [r for r in rows['events'] if r['pending_link']['body_fact']['event_ref'] in captures
                     and r['pending_link']['identity']['channel']=='ASSISTANT_FINAL']
            if len(links)!=1:
                raise ValueError('REGISTERED_HISTORY_ACCEPTED_OUTPUT_REQUIRED')
            origin = c.journal.output_reference(links[0])
            roots.append(dict(obligation_id='reviewable_reply', source_or_result_ref=origin,
                         exact_object_version=origin['identity']['version'], accepted_representation='ORIGINAL_OUTPUT_TEXT',
                         required_reason='HOST_SELECTED_APPROVED_OUTPUT'))
        return dict(execution_identity=dict(kind='FOREGROUND', work_id=work['id'], work_revision=work['revision'],
                     task_ref=task_ref, task_revision=contract['task_revision']), plan_ref=None, plan_revision=None,
                    cause_ref=cause, goal_contract_ref=task_ref, purpose='REGISTERED_PRIOR_OUTPUTS',
                    required_roots=roots, optional_roots=[], completion_scope_ref=dict(task_ref=task_ref),
                    output_contract_ref=dict(task_ref=task_ref, predicate_id=contract['predicates'][0]['predicate_id']),
                    selection_policy_ref=dict(decision_ref=choice['event_id'], decision_sha256=digest(choice)),
                    budget_ref=contract['budget_scope_ref'], task_deadline_ref=contract['deadline_ref'],
                    scope_binding_ref=work['authenticated_scope'], parent_context_refs=[])

    def validate_context_request_basis(self, work, frozen_request, basis=None):
        current = self.context_request_basis(work, frozen_request['execution_identity']['task_ref'], frozen_request['cause_ref'])
        return (basis is None or canonical(basis)==canonical(current)) and all(
            canonical(frozen_request.get(k))==canonical(v) for k,v in current.items())

    def admit_registered_output_context(self, work, decision):
        c = self.controller
        current = c.current_context_request(work['id'])
        if current:
            raise ValueError('REGISTERED_HISTORY_CONTEXT_ALREADY_BOUND')
        task = c.current_task_obligations(work['id'])
        selection = c._next_selection(work, c.journal.committed_ingress_view())
        cause = dict(kind='HOST_REQUEST', event_ref=selection['event_ref'], event_sha256=selection['sha256'])
        basis = self.context_request_basis(work, task['reference'], cause)
        request = dict(schema=CONTEXT_REQUEST_SCHEMA, request_id='history:'+digest(decision),
                       logical_context_id='registered:'+digest([work['id'],work['revision']]), logical_context_revision=1, **basis)
        c.accept_context_request(ctx=c._context_for(work), proposal=request, expected_work_revision=work['revision'],
                                 expected_logical_revision=None, cause_ref=cause)
        return [root['source_or_result_ref'] for root in basis['required_roots']
                if root['accepted_representation']=='ORIGINAL_OUTPUT_TEXT']

    def reviewable_result(self, work, snapshot, decision, output_ref):
        from .controller import parse
        c = self.controller
        task = c.current_task_obligations(work["id"])
        if (task is None or task["reference"] != snapshot.get("task_obligation_ref")
                or decision.get("kind") != "final" or not isinstance(decision.get("answer"), str)
                or not decision["answer"].strip()):
            raise ValueError("CURRENT_REGISTERED_REPLY_TASK_REQUIRED")
        self.task_obligation_basis(work, snapshot, acknowledged=task["contract"])
        expected = f"model_outputs/{work['id']}-{work['model_calls']}.json"
        if output_ref.get("ref") != expected:
            raise ValueError("REGISTERED_REPLY_OUTPUT_CHANGED")
        c.journal.verify_artifacts([output_ref])
        raw = json.loads((c.journal.root / expected).read_bytes())
        if parse(raw, decision_contract=snapshot.get("decision_contract")) != decision:
            raise ValueError("REGISTERED_REPLY_OUTPUT_CHANGED")
        return dict(task_obligation_ref=task["reference"], quality_scope=task["contract"]["quality_scope"],
                    model_output=output_ref)

    def registered_disclosure_dependencies(self, ctx, work):
        """Bind the Work's protected reads, including results paraphrased without a citation."""
        from xcsoa_runtime.context.derived.registered_file_knowledge import DOMAIN_REF
        gate = self.controller.executor.source_view
        correction_anchors = []
        if self.controller.correction_admission(work):
            from xcsoa_runtime.channels.feishu.registered_correction import correction_material
            _, correction_anchors = correction_material(self.controller, work, ctx)
        occurrences = gate.registered_wire_media_dependencies(ctx, work, self.controller.journal)
        editions = []
        for observation in work['observations']:
            for dep in observation['result'].get('_dependencies', ()):
                if 'resource_ordinal' in dep and dep not in occurrences:
                    occurrences.append(dep)
                if dep.get('source_ref') == DOMAIN_REF and dep not in editions:
                    editions.append(dep)
        if occurrences:
            gate.require_occurrence_publish(ctx, work, occurrences)
        if editions:
            self.sources.validate_dependencies(ctx, editions)
        history = []
        choice = work.get('history_choice_request')
        if choice and choice['work_revision'] == work['revision']:
            from xcsoa_runtime.channels.feishu.registered_feedback import history_material
            accepted = self.controller.journal._event_ids[choice['accepted_event_ref']]
            origin = accepted['request']['origin']
            if (accepted['request_hash'] != choice['request_hash'] or accepted['work_id'] != work['id']
                    or origin['kind'] != 'MEMBER_HISTORY_CHOICE'):
                raise PermissionError('HISTORY_CHOICE_DELIVERY_BINDING_CHANGED')
            _, history = history_material(gate, self.controller, work, ctx, origin)
        return occurrences + editions + correction_anchors + history

    def read_m11_clarification(self, ctx, work_id):
        """Read the question of the current, durably paused foreground Work."""
        from xcsoa_runtime.tessera.execution_loop import owner_read_cut

        controller = self.controller
        if (type(self) is not RuntimeAssembly or controller._runtime is not self
                or getattr(self.read_m11_clarification, '__func__', None) is not _M11_CLARIFICATION_READER):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:m11 clarification reader')
        self.require_schema()
        with owner_read_cut(controller), controller.lock:
            self.require_context(ctx, 'READ')
            work = controller.works.get(work_id)
            if (RuntimeScope.from_context(ctx) != self.scope or work is None or controller.focus != work_id
                    or work['state'] != 'PAUSED' or work.get('wait_reason') not in (None, 'CLARIFY')
                    or work.get('input_pending') or controller.tokens[work_id].is_set()):
                raise PermissionError('M11_CURRENT_CLARIFICATION_REQUIRED')
            original = controller._context_for(work)
            target = self.authority.registered_reply_target(ctx)
            if original.envelope is not ctx.envelope or work['inputs'][-1]['message_ref'] != target.reply_to_message_id:
                raise PermissionError('M11_CURRENT_MESSAGE_TARGET_REQUIRED')
            trace = controller.work_trace_bridge
            identity = ((trace.trace.state(work_id) if trace is not None else None) or {}).get('identity', {})
            if (identity.get('purpose_kind') != 'INTERACTION' or identity.get('trigger_kind') != 'INTERACTION'
                    or trace.is_closed(work_id)):
                raise PermissionError('M11_FOREGROUND_CLARIFICATION_REQUIRED')

            decisions = work.get('decision_history', ())
            decision = decisions[-1] if decisions else {}
            question = decision.get('question')
            if decision.get('kind') != 'clarify' or type(question) is not str or not question.strip() or len(question) > 4096:
                raise ValueError('M11_ORIGINAL_CLARIFICATION_REQUIRED')
            revision = work['revision']
            proof = controller._decision_proof(work, decision, len(decisions) - 1)
            if proof['revision'] != revision or proof['input_digest'] != digest(work['inputs']):
                raise ValueError('M11_CURRENT_CLARIFICATION_PROVENANCE_REQUIRED')
            rows = {row['kind']: row for row in controller.journal.committed_work_events(work_id)
                    if row.get('revision') == revision and row['kind'] in ('decision', 'status_card', 'checkpoint')}
            if rows.keys() != {'decision', 'status_card', 'checkpoint'}:
                raise ValueError('M11_COMMITTED_CLARIFICATION_REQUIRED')
            card, decision_row, checkpoint = rows['status_card'], rows['decision'], rows['checkpoint']
            if (not decision_row['seq'] < card['seq'] < checkpoint['seq'] or decision_row['value'] != decision
                    or card['state'] != 'PAUSED' or card['text'] != question or card.get('destination') != 'CAPTURE_ONLY'):
                raise ValueError('M11_COMMITTED_CLARIFICATION_REQUIRED')
            saved = controller.journal.read_artifact_json({k: checkpoint[k] for k in ('ref', 'sha256')})
            if (saved.get('id') != work_id or saved.get('revision') != revision or saved.get('state') != 'PAUSED'
                    or saved.get('wait_reason') != work.get('wait_reason') or saved.get('decision_history') != decisions
                    or saved.get('decision_provenance') != work.get('decision_provenance')):
                raise ValueError('M11_COMMITTED_CLARIFICATION_REQUIRED')

            self.sources.validate_dependencies(original, proof['dependencies'])
            input_ref = self.sources.verified_input_reference(original, target.reply_to_message_id,
                                                              work['inputs'][-1]['input_sha256'])
            identity = {key: value for key, value in input_ref.items() if key != 'source_version'}
            source = next((dict(identity, source_version=ref['source_version']) for ref in proof['dependencies']
                           if 'source_version' in ref and all(ref.get(key) == value for key, value in identity.items())), None)
            if source is None:
                raise ValueError('M11_ORIGINAL_CLARIFICATION_INPUT_REQUIRED')
            # Keep the model's validated input anchor across unrelated shard appends.
            # The wider dependency witness also includes catalog metadata and is pinned separately.
            proof_sha256 = digest(proof)
            payload_ref = 'clarification:' + digest([decision_row['event_id'], card['event_id'], proof_sha256])
            payload = dict(work_id=work_id, answer=question, chat_id=target.chat_id, reply_target=asdict(target),
                           clarification_ref=payload_ref)
            clar_card = work.get('_pending_clarification_card')
            if isinstance(clar_card, dict) and clar_card.get('work_revision') == revision:
                payload['clarification_card'] = copy.deepcopy(clar_card)
            return dict(work_revision=revision, decision_ref=decision_row['event_id'], card_ref=card['event_id'],
                        proof_sha256=proof_sha256, body=question, source_bindings=(source,),
                        payload=payload, payload_ref=payload_ref)

    def read_m11_visible_result(self,ctx,work_id):
        """Read one current, business-accepted Output for the original M11.

        This is a projection, never a second acceptance or delivery ledger.
        It reopens the actual Output body and joins its immutable capture to
        the original finite Task's DELIVERABLE_ACCEPTED facts. A local DONE,
        model receipt, or caller-provided answer cannot substitute for it.
        """
        from .output_records import OutputRecords
        c=self.controller
        if (type(self) is not RuntimeAssembly or c._runtime is not self
                or getattr(self.read_m11_visible_result,'__func__',None) is not _M11_VISIBLE_READER):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:m11 visible result reader')
        self.require_schema();self.require_completion_readers()
        from xcsoa_runtime.tessera.execution_loop import owner_read_cut
        with owner_read_cut(c), c.lock:
            self.require_context(ctx,'READ')
            if RuntimeScope.from_context(ctx)!=self.scope:
                raise PermissionError('M11_CURRENT_SCOPE_REQUIRED')
            work=c.works.get(work_id)
            if (work is None or work.get('state')!='DONE' or work.get('input_pending')
                    or c.tokens[work_id].is_set()):
                raise ValueError('M11_CURRENT_DONE_RESULT_REQUIRED')
            original=c._context_for(work)
            if (original.member_id!=ctx.member_id or original.principal_id!=ctx.principal_id
                    or original.audience_ref!=ctx.audience_ref
                    or original.conversation_ref!=ctx.conversation_ref
                    or original.binding!=ctx.binding or original.purpose!=ctx.purpose):
                raise PermissionError('M11_WORK_RECIPIENT_BINDING_REQUIRED')
            trace=getattr(c,'work_trace_bridge',None);store=self.work_store
            output=getattr(store,'output_records',None)
            if (trace is None or trace.store is not store or type(output) is not OutputRecords
                    or output.journal is not c.journal or output.store is not store):
                raise ValueError('M11_ORIGINAL_DURABLE_OUTPUT_REQUIRED')
            state=trace.trace.state(work_id)
            identity=(state or {}).get('identity') or {}
            if identity.get('purpose_kind')!='INTERACTION' or identity.get('trigger_kind')!='INTERACTION':
                raise ValueError('M11_FOREGROUND_RESULT_REQUIRED')
            if trace.is_closed(work_id):raise ValueError('M11_WORK_ALREADY_CLOSED')
            task=c.current_task_obligations(work_id);view=c.completion_view(work_id)
            if (task is None or view is None or view.get('status')!='SATISFIED'
                    or canonical(view.get('task_ref'))!=canonical(task['reference'])):
                raise ValueError('M11_CURRENT_BUSINESS_ACCEPTANCE_REQUIRED')
            semantic,fold=c._completion_state(work_id, return_kinds=('captured_result','output_link_committed'))
            references=[ref for item in view['obligations'] for ref in item['accepted_refs']]
            accepted=[]
            for ref in references:
                item=fold['accepted'].get(ref['event_ref'])
                if (item is None or canonical(item['entry']['reference'])!=canonical(ref)
                        or item['row']['use_scope']!='DELIVERABLE_ACCEPTED'):
                    raise ValueError('M11_ORIGINAL_ACCEPTED_RESULT_REQUIRED')
                accepted.append(item['row'])
            if not accepted:raise ValueError('M11_ORIGINAL_ACCEPTED_RESULT_REQUIRED')
            captures=[r for r in semantic['events'] if r['kind']=='captured_result'
                and r.get('work_id')==work_id and r.get('revision')==work['revision']
                and canonical(r.get('value'))==canonical(work.get('result'))]
            if len(captures)!=1:raise ValueError('M11_CURRENT_CAPTURE_REQUIRED')
            capture=captures[0]
            if any(r['origin']['capture_ref']!=capture['event_id'] or
                   r['origin']['capture_sha256']!=digest(capture) for r in accepted):
                raise ValueError('M11_ACCEPTED_OUTPUT_BINDING_REQUIRED')
            links=[r for r in semantic['events'] if r['kind']=='output_link_committed'
                and r['pending_link']['body_fact']['event_ref']==capture['event_id']]
            if len(links)!=1:raise ValueError('M11_LINKED_OUTPUT_REQUIRED')
            output_ref=c.journal.read_output_ref(links[0]['pending_link']['output_id'])
            def authorize(wid):
                self.require_context(ctx,'READ')
                return wid==work_id and trace.authorize_work(wid) is True
            body=output.read_body(output_ref['output_id'],authorize=authorize)
            ident=body['identity']
            if (ident['kind']!='FOREGROUND' or ident['work_id']!=work_id
                    or type(ident['work_revision']) is not int or ident['work_revision']!=work['revision']
                    or ident['scope_ref']!=digest(c._integration_scope)
                    or ident['origin_stream']!=store.binding['stream_id']
                    or ident['channel']!='ASSISTANT_FINAL'
                    or canonical(ident)!=canonical(output_ref['identity'])
                    or body['body_sha256']!=output_ref['body_sha256']
                    or body['body']!=capture['value']['answer']):
                raise ValueError('M11_OUTPUT_BODY_IDENTITY_REQUIRED')
            source_cut=task['contract']['request_anchor_refs']+task['contract']['owner_source_refs']
            self.sources.validate_dependencies(original,source_cut)
            trace.require_work_receipts(work_id)
            if c.tokens[work_id].is_set() or work.get('input_pending'):
                raise ValueError('M11_CURRENT_DONE_RESULT_REQUIRED')
            presentation = {}
            if getattr(self.authority, 'has_registered_replies', False):
                for dep in self.registered_disclosure_dependencies(ctx, work):
                    if dep not in source_cut:
                        source_cut.append(dep)
            if (getattr(self.authority, 'has_registered_replies', False)
                    and capture['value'].get('observation_refs')):
                from xcsoa_runtime.channels.feishu.code_card import registered_code_card
                card, dependencies = registered_code_card(self, ctx, work)
                if card is not None:
                    presentation['code_card'] = card
                    source_cut = [*source_cut, *(dep for dep in dependencies if dep not in source_cut)]
            if 'display_card' in capture['value'] and getattr(self.authority, 'has_registered_replies', False):
                from xcsoa_runtime.channels.feishu.composed_card import render_composed_card
                presentation['display_card'] = render_composed_card(capture['value']['display_card'], body['body'])
                presentation.pop('code_card', None)
            if 'feishu_reaction' in capture['value'] and getattr(self.authority, 'has_registered_replies', False):
                presentation['feishu_reaction'] = copy.deepcopy(capture['value']['feishu_reaction'])
            if ({'archive_proposal','menu_proposal'}.intersection(capture['value'])
                    or (isinstance(work.get('pending_menu_proposal'), dict)
                        and getattr(self.authority, 'has_registered_replies', False)
                        and 'archive_proposal' not in capture['value'])):
                if 'archive_proposal' in capture['value']:
                    from xcsoa_runtime.artifacts.archive_proposal import presentation as proposal_card
                    card, dependencies = proposal_card(self,ctx,work,capture['value'])
                elif 'menu_proposal' in capture['value']:
                    from xcsoa_runtime.business.coordination.menu_proposal import presentation as proposal_card
                    card, dependencies = proposal_card(self,ctx,work,capture['value'])
                else:
                    from xcsoa_runtime.business.coordination.menu_proposal import presentation as proposal_card
                    cmd_decision = dict(capture['value'], menu_proposal=dict(
                        kind='HOST_MENU_COMMAND', work_id=work_id, work_revision=work['revision']))
                    card, dependencies = proposal_card(self,ctx,work,cmd_decision)
                presentation = {'display_card':card}
                source_cut += [dep for dep in dependencies if dep not in source_cut]
            return dict(schema='M11_VISIBLE_RESULT_V1',work_id=work_id,work_revision=work['revision'],
                task_ref=task['reference'],accepted_refs=references,output_ref=output_ref,
                capture_ref=capture['event_id'],body=body['body'],body_sha256=body['body_sha256'],
                source_bindings=source_cut,recipient_binding_id=getattr(ctx,'recipient_binding_id',ctx.binding.binding_id),
                audience_ref=ctx.audience_ref,chat_id=ctx.conversation_ref,member_id=ctx.member_id,
                purpose=ctx.purpose,business_completion='SATISFIED',delivery='NOT_ESTABLISHED',**presentation)

    def read_historical_output(self, ctx, reference, *, meter, archive=False):
        """Read one committed output through the current request's Source gates."""
        c = self.controller
        store = c.journal._work_records
        gate = getattr(c.executor, 'source_view', None)
        self.require_context(ctx, 'READ')
        if (store is None or store.journal is not c.journal or gate is None or
                self.scope.key != RuntimeScope.from_context(ctx).key or gate.common_purpose != ctx.purpose):
            raise ValueError('HISTORICAL_OUTPUT_SCOPE_REQUIRED')
        def authorize(wid):
            self.require_context(ctx, 'READ')
            return wid == reference.get('identity', {}).get('work_id')
        def authorize_origin(state):
            if state['member_id'] != ctx.member_id or state.get('scope_ref') != digest(self.scope.key):
                return False
            from .work_trace_bridge import OWNER_OPERATION_SOURCE_PREFIX
            if state['source_policy_ref'].startswith(OWNER_OPERATION_SOURCE_PREFIX):
                bridge = c.work_trace_bridge
                return bool(bridge and self.sources.context() is ctx and bridge.authorize_work(state['work_id']))
            return True
        with self.sources.authority.authorization_fence(ctx, 'READ'), c.journal._mutex:
            ref_wid = reference.get('identity', {}).get('work_id') if isinstance(reference, dict) else None
            use_work_scoped = bool(archive) and (not isinstance(ref_wid, str) or store.archive_proof_fits(ref_wid))
            result = store.read_historical_output(reference, authorize=authorize, authorize_origin=authorize_origin,
                meter=meter, work_scoped=use_work_scoped,
                authorize_sources=lambda request: self.sources.historical_output_readset(ctx, request, gate, archive=archive))
            self.sources.validate_readset(ctx, result['readset'])
            if not authorize(reference['identity']['work_id']):
                raise PermissionError('CURRENT_OUTPUT_VISIBILITY_REQUIRED')
            result.update(actual_read_cost=meter.snapshot(), request_id=ctx.request_id)
            return result

    def current_context(self,work_id=None):
        ctx=self.controller._external_contexts.get(work_id) if work_id else self.sources.context()
        return self.require_context(ctx)
    def _decode(self,e,target,revision,action):
        if e.binding.provider=='SYNTHETIC' and e.message.raw_content_type=='ws0.workspace-event.fixture.v1':
            from xcsoa_runtime.workspace.workspace_events import _mapped_envelope
            dto=_mapped_envelope(e)
            if target is not None or revision is not None or action!='message':raise ValueError('SIGNED_DTO_ARGUMENT_CONFLICT')
            return dto.text,dto.artifact_ref,dto.target_work_id,dto.expected_input_revision,dto.kind,dto.nonce,dto.confirm
        rct=e.message.raw_content_type
        if (rct in ('file','image','audio','post') and action=='archive_only'
                and target is None and revision is None):
            return e.message.content_text,None,None,None,action,None,None
        post_text_ok=(rct=='post' and isinstance(e.message.content_text,str)
                      and bool(e.message.content_text.strip()))
        image_ok=(rct=='image' and action=='message' and target is None and revision is None
                  and getattr(self.authority, 'has_registered_image_download', False)
                  and self.authority.registered_reply_matches(e)
                  and len(e.message.resources)==1 and e.message.resources[0].type=='image')
        file_ok = (rct == 'file' and action == 'message' and target is None and revision is None
                   and e.sender_id in getattr(self.authority, '_document_members', ())
                   and self.authority.registered_reply_matches(e))
        if (rct!='text' and not post_text_ok and not image_ok and not file_ok) or action not in ('message','supplement','archive_only'):
            raise ValueError('RUNTIME_EVENT_UNSUPPORTED')
        return e.message.content_text,None,target,revision,action,None,None
    def submit_artifact_control(self,envelope,*,host_config_sha256,target_work_id=None,
                                expected_input_revision=None,action='message'):
        """Explicit original host entry; ordinary ingress remains reactive.

        The typed scope grant only admits this original STATE_COMMAND context.
        It does not approve a source mutation, delivery or recipient response.
        """
        from xcsoa_runtime.auth import FeishuOwnerReplyAuthority,OwnerArtifactControlGrant
        authority=self.authority;grant=getattr(authority,'artifact_control_grant',None)
        if (type(host_config_sha256) is not str
                or type(authority) is not FeishuOwnerReplyAuthority or type(grant) is not OwnerArtifactControlGrant
                or grant.host_config_sha256!=host_config_sha256):
            raise PermissionError('EXPLICIT_ORIGINAL_ARTIFACT_CONTROL_HOST_REQUIRED')
        context=authority.begin_artifact_control(envelope,self.adapter)
        return self.submit(envelope,target_work_id=target_work_id,expected_input_revision=expected_input_revision,
            action=action,_artifact_control_context=context)

    def _reject_owner_operation_ingress(self,ctx):
        """An internal OWNER_OPERATION context is never a platform ingest.

        Checked before the journal/ingest section so the refusal cannot be
        folded into a normal ``REJECTED``/``HANDLING_UNKNOWN`` receipt, and so
        no Raw row is attempted.
        """
        if (ctx is not None
                and self.sources.context_origin(ctx)=='OWNER_OPERATION'):
            raise ValueError('OWNER_OPERATION_NOT_PLATFORM_INGEST')
    def _ingress_outcome(self, key, work_id=None, *, fact_only=False, new_message=False):
        from .storage import _history_meter
        journal = self.controller.journal
        with journal._mutex:
            scoped = (fact_only or new_message) and _history_meter.get() is None
            try:
                view = journal._borrow_committed_view() if scoped else journal.committed_ingress_view()
            except (JournalRecoveryError, OSError):
                view = _projection_view(journal, work_id=work_id)
                scoped = False
            if any(issue.get('admission_key') == key for issue in view['rejections']):
                _projection_view(journal, work_id=work_id)
            selected = next((row for row in view['selections'] if row['admission_key'] == key), None)
            state = journal._semantic if scoped else None
            if selected is not None:
                fact = dict(seq=selected['commit_seq'], work_id=selected['work_id'],
                            revision=selected['prepared_revision'], checkpoint_ref=selected['checkpoint_ref'],
                            payload_hash=selected['envelope']['payload_hash'], selected=selected)
            else:
                handled = state['by_kind'].get('runtime_ingress_handled', ()) if state else view['events']
                fact = next((row for row in reversed(handled)
                             if row['kind'] == 'runtime_ingress_handled' and row['event_key'] == key), None)
            if fact_only:
                return None, copy.deepcopy(fact) if scoped else fact
            if (new_message and state and not journal._has_ingress and fact is None
                    and not state['by_ingress_key'].get(key)):
                # A fresh plain turn can only consult Work creation identities.
                # Recovery, supplements, explicit continuation and partial cuts use the full view.
                return dict(cut=view['cut'], events=copy.deepcopy(state['by_kind'].get('WORK_CREATED', ()))), None
            return copy.deepcopy((view, fact)) if scoped else (view, fact)

    def _sealed_sources(self, ctx, store, seal, selected_bindings=None):
        members = self.propose_ingress_seal(ctx, seal['batch_ref'])['exact_members']
        if selected_bindings is not None and len(selected_bindings) != len(members):
            raise ValueError('SELECTED_BATCH_BINDING_CONFLICT')
        inputs = []
        bindings = []
        trigger = False
        for ordinal, member in enumerate(members):
            observation = store._observation(member['observation_ref'])
            store._authorize_retained_ingest(ctx, observation)
            capture = store._capture_receipt(observation)
            if (not capture or member['manifest_sha'] != capture['manifest_sha256']
                    or member['observation_sha'] != observation['observation_sha']
                    or member['auth_hash'] != capture['authenticated_payload_hash']
                    or member['body_sha256'] != capture['body_sha256']):
                raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
            ref, mid = member['source_ref'], member['message_id']
            delivery = self.sources.shard_store.committed_delivery(ctx, ref, member['event_id'])
            origin = delivery['origin']
            saved = store._capture_manifest(observation)
            raw = saved['normalized']
            row = self.sources.shard_store.read_message(ctx, ref, mid)
            if (row is None or delivery['message_ref'] != mid or capture['message_id'] != mid
                    or delivery['payload']['sender'] != ctx.member_id or row['member_id'] != ctx.member_id
                    or delivery['payload']['content'] != row['content'] or row['content'] != raw['content_text']
                    or row['content_sha256'] != capture['body_sha256']
                    or origin['authenticated_payload_hash'] != member['auth_hash']
                    or origin['hash_domain'] != capture['hash_domain']
                    or any(origin[k] != saved['origin'][k] for k in ('thread_id','root_id','parent_id'))
                    or origin.get('raw_content_type') != saved['origin']['message_type']
                    or origin.get('resources') != raw['_transport_resources']):
                raise ValueError('ORIGINAL_COMMITTED_ENVELOPE_MISMATCH')
            if raw['raw_content_json'] != '{}' or 'original_raw_content' in saved:
                if origin.get('raw_content') != saved.get('original_raw_content', raw['raw_content_json']):
                    raise ValueError('ORIGINAL_COMMITTED_ENVELOPE_MISMATCH')
            elif ctx.envelope.event_id != member['event_id'] or origin.get('raw_content') != ctx.envelope.message.raw_content:
                raise ValueError('ORIGINAL_RAW_CONTENT_UNCONFIRMED')
            if ctx.envelope.event_id == member['event_id']:
                if ctx.envelope.payload_hash != member['auth_hash'] or ctx.envelope.message.message_id != mid:
                    raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
                trigger = True
            authority = store.session.receipt_auth
            if selected_bindings is None:
                token = authority.issue(ctx, ref, mid)
                verified = authority.revalidate_anchor(token, ctx=ctx, scope_ref=ctx.conversation_ref, require_exact_version=True)
            else:
                bound = selected_bindings[ordinal]
                anchor = dict(source_receipt_id=bound['source_receipt_ref'], source_ref=ref, message_ref=mid,
                              source_version=bound['source_version'], message_revision=row['message_revision'],
                              author_id=ctx.member_id, content_sha256=row['content_sha256'])
                verified = authority.revalidate_anchor(anchor, ctx=ctx, scope_ref=ctx.conversation_ref)
            if (verified.basis != 'SEALED_OWNER_TOKEN' or verified.message_ref != mid or verified.source_ref != ref
                    or verified.message_revision != row['message_revision'] or verified.content_sha256 != row['content_sha256']):
                raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
            binding = dict(message_ref=mid, source_ref=ref, source_capture_ref=capture['capture_ref'],
                           source_receipt_ref=verified.receipt_id, source_receipt_hash=digest(verified.receipt_id),
                           input_sha256=digest(row['content']), source_version=verified.source_version,
                           message_revision=verified.message_revision)
            if selected_bindings is not None and binding != bound:
                raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
            bindings.append(binding)
            inputs.append(dict(text=row['content'], artifact_ref=row.get('artifact_ref'), message_ref=mid,
                               input_sha256=binding['input_sha256'], message_revision=binding['message_revision'],
                               source_version_at_ingest=binding['source_version']))
        if not trigger:
            raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
        if len(members) == 1:
            domains = {'PLATFORM_BODY_BYTES_SHA256':'sha256:bytes','FEISHU_HISTORY_ROW_SHA256':'sha256:canonical-json', 'SDK_NORMALIZED_EVENT_SHA256':'sha256:canonical-json',
                       'SYNTHETIC_SIGNED_PAYLOAD_SHA256':'sha256:canonical-json'}
            return bindings, inputs, members[0]['auth_hash'], domains[ctx.envelope.message.payload_hash_domain]
        return bindings, inputs, digest([[m['event_id'],m['auth_hash']] for m in members]), 'sha256:canonical-json'

    def _verify_selected_batch_member(self, ctx, store, seal, selected, adopted=None):
        env = selected['envelope']
        if (env['scope_key'] != list(self.scope.key) or env['sealed_batch_id'] != seal['batch_ref']
                or type(env.get('seal_revision')) is not int or env['seal_revision'] != seal['seal_revision']
                or env.get('seal_manifest_sha256') != seal['manifest_sha256']):
            raise ValueError('SELECTED_BATCH_BINDING_CONFLICT')
        _, _, checksum, domain = self._sealed_sources(ctx, store, seal, env['bindings'])
        if env['payload_hash'] != checksum or env['hash_domain'] != domain:
            raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
        if adopted is None:
            proof = store.session.receipt_auth.issue(ctx, store.session.source_ref, ctx.envelope.message.message_id)
            self.sources.adopt_committed_ingress(ctx, proof)

    def _signed_member_seal(self, ctx, store):
        with store._db(store.journal) as db:
            member = db.execute("SELECT observation_ref FROM deferred_captures WHERE capture_ref=?",
                                (store._capture_ref(ctx.envelope),)).fetchone()
        return store._member_seal(ctx, store._observation(member[0])) if member else None

    def refresh_selected_input_context(self, ctx, selected):
        """Refresh one selected input's live context without replaying its Work write.

        Authentication time may advance on legitimate redelivery. The original
        event, body, current selected revision, principal and Source remain the
        binding; this only updates the Controller's existing RAM context slot.
        It never resets Stop, inputs, checkpoints, Task state or admission facts.
        """
        self.require_ingress_readers()
        binding = self._schema_host._bindings[self.scope]
        c = self.controller
        with binding.io_lock, c.lock:
            self.require_context(ctx, 'INGEST'); self.require_context(ctx, 'READ')
            store = self._ingress_seal_store(ctx)
            seal = self._signed_member_seal(ctx, store)
            if seal is None:
                raise ValueError('HOST_CURRENT_SELECTED_INPUT_REQUIRED')
            _, fact = self._ingress_outcome(seal['batch_ref'], fact_only=True)
            if (not fact or not fact.get('selected')
                    or canonical(fact['selected']) != canonical(selected)):
                raise ValueError('HOST_CURRENT_SELECTED_INPUT_REQUIRED')
            wid = fact['work_id']; work = c.works.get(wid)
            if (work is None or c.focus != wid or work['revision'] != fact['revision']
                    or work.get('admission_key') != selected['admission_key']
                    or work.get('prepare_generation') != selected['selected_generation']
                    or work.get('input_pending') or work['state'] == 'STOPPED'
                    or c.tokens[wid].is_set() or c.work_trace_bridge.is_closed(wid)):
                raise ValueError('REVIEWABLE_REPLY_CURRENT_INPUT_REQUIRED')
            previous = c._external_contexts.get(wid)
            identity = ('principal_id', 'member_id', 'binding', 'conversation_ref', 'chat_type',
                        'audience_ref', 'purpose', 'policy_ref', 'policy_version', 'policy_hash')
            event = ('event_id', 'sender_id', 'chat_id', 'chat_type', 'peer_id', 'payload_hash')
            if (not self.authority._owns_context(previous)
                    or any(getattr(previous, k) != getattr(ctx, k) for k in identity)
                    or any(getattr(previous.envelope, k) != getattr(ctx.envelope, k) for k in event)
                    or previous.envelope.message.message_id != ctx.envelope.message.message_id):
                raise ValueError('HOST_SELECTED_INPUT_CONTEXT_MISMATCH')
            self._verify_selected_batch_member(ctx, store, seal, selected)
            anchors = c._input_dependencies(work, ctx=ctx)
            with self.sources.shard_store.task_source_guard(ctx, anchors), self.authority.read_release_fence(ctx):
                self.require_context(ctx, 'READ')
                if c.tokens[wid].is_set() or work.get('input_pending') or c.focus != wid:
                    raise ValueError('REVIEWABLE_REPLY_CURRENT_INPUT_REQUIRED')
                c._external_contexts[wid] = ctx
            return work

    @contextmanager
    def _sealed_commit_fence(self, ctx, key, claim):
        store = self._ingress_seal_store(ctx)
        seal = self._signed_member_seal(ctx, store)
        if seal is None or seal['batch_ref'] != key or claim is None:
            raise ValueError('ADMISSION_CONTEXT_BINDING_MISMATCH')
        self._require_incremental_claim(ctx, store, seal, claim['envelope']['action'],
            claim['envelope']['work_id'], claim['expected_previous_revision'])
        self._verify_selected_batch_member(ctx, store, seal, claim)
        # The claim keeps its original signed tokens and watermark. The existing
        # Source guard checks the current version, exact body and revision for each member.
        anchors = []
        for b in claim['envelope']['bindings']:
            row = self.sources.shard_store.read_message(ctx, b['source_ref'], b['message_ref'])
            if row is None or digest(row['content']) != b['input_sha256'] or row['message_revision'] != b['message_revision']:
                raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
            anchors.append(dict(source_ref=b['source_ref'],message_ref=b['message_ref'],source_version=row['source_version'],
                                message_revision=row['message_revision'],content_sha256=row['content_sha256']))
        with self.sources.shard_store.task_source_guard(ctx, anchors):
            event_key = digest([self.scope.key,ctx.envelope.event_id])
            with self.sources.current_admission_fence(ctx, event_key, ctx.envelope.payload_hash) as cut:
                self._require_incremental_claim(ctx, store, seal, claim['envelope']['action'],
                    claim['envelope']['work_id'], claim['expected_previous_revision'])
                yield cut

    def _require_incremental_claim(self, ctx, store, seal, action, target, revision):
        """Recheck the original pending Work binding inside the admission lock."""
        current = self.current_incremental_admission(ctx, store._capture_ref(ctx.envelope))
        if current is not None and (current['batch_ref'] != seal['batch_ref']
                or current['seal_manifest_sha256'] != seal['manifest_sha256']
                or current['action'] != action or current['target_work_id'] != target
                or current['expected_input_revision'] != revision):
            raise ValueError('INCREMENTAL_CURRENT_CLAIM_REQUIRED')

    def _admit_sealed_input(self, ctx, store, seal, action, target, revision):
        c = self.controller
        journal = c.journal
        key = seal['batch_ref']
        claim = journal.admission_claim(key)
        existing = claim['envelope'] if claim else None
        self._require_incremental_claim(ctx, store, seal, action, target, revision)
        if existing and (existing['action'] != action or existing['scope_key'] != list(self.scope.key)
                         or existing['seal_manifest_sha256'] != seal['manifest_sha256']
                         or action == 'supplement' and existing['work_id'] != target):
            raise ValueError('SELECTED_INGRESS_BINDING_CONFLICT')
        bindings, inputs, checksum, domain = self._sealed_sources(ctx, store, seal, existing['bindings'] if existing else None)
        work, events, previous = c.prepare_input_action(ctx, key, action, inputs, target, revision, existing)
        raw_seal_group = seal.get('group')
        if not isinstance(raw_seal_group, dict) and isinstance(seal.get('group_key'), str):
            try:
                raw_seal_group = json.loads(seal['group_key'])
            except (ValueError, TypeError):
                raw_seal_group = {}
        seal_group = raw_seal_group if isinstance(raw_seal_group, dict) else {}
        if (work is not None and action == 'supplement'
                and seal_group.get('policy') == 'private-incremental-5s'
                and target in c.works and awaiting_clarification(c.works[target])
                and work.get('state') == 'PAUSED'):
            work['state'] = 'READY'
            work.pop('wait_reason', None)
        envelope = dict(sealed_batch_id=key, scope_key=list(self.scope.key), scope_hash=digest(self.scope.key),
                        seal_revision=seal['seal_revision'], seal_manifest_sha256=seal['manifest_sha256'],
                        bindings=bindings, payload_hash=checksum, hash_domain=domain, action=action,
                        work_id=work['id'] if work else None)
        if work is not None and (not existing or 'input_ready_ref' in existing):
            envelope['input_ready_ref'] = 'input-ready:' + key
        if work is not None and previous == 0 and (not existing or 'input_parent' in existing):
            envelope['input_parent'] = work['parent']
        if existing and existing != envelope:
            raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
        anchor, checkpoint = journal.commit_sealed_input(ctx,envelope,previous,work,events)
        _, fact = self._ingress_outcome(key, envelope['work_id'], fact_only=True)
        c.apply_committed_input(ctx,work,fact['selected'],checkpoint)
        progress = self.work_store.ensure_projected(cut=anchor['seq'])
        try:
            with self.authority.read_release_fence(ctx):
                self.require_context(ctx,'READ')
                if progress['status'] == 'PROJECTION_PENDING':
                    return dict(_receipt('PROJECTION_PENDING','STORED','PENDING',work,checkpoint,anchor),projection=progress)
                return dict(_receipt('HANDLED','STORED','HANDLED' if work else 'NOT_REQUESTED',work,checkpoint,anchor),
                            seal=seal,batch_ref=key)
        except (PermissionError, ValueError):
            return dict(_receipt('REJECTED','STORED','NOT_REQUESTED'), reason='CURRENT_READ_REQUIRED')

    def _verified_capture(self, ctx, text, source_receipt):
        if self.sources._borrowed_shard_store:
            return self.sources.adopt_committed_ingress(ctx,source_receipt)
        store=self.sources.shard_store
        message=ctx.envelope.message
        origin=store.message_origin(ctx,'chat-current',message.message_id)
        row=store.read_message(ctx,'chat-current',message.message_id)
        if (origin is None or origin['authenticated_payload_hash']!=ctx.envelope.payload_hash
                or origin['hash_domain']!=getattr(message,'payload_hash_domain','SYNTHETIC_SIGNED_PAYLOAD_SHA256')
                or row is None or row['chat_id']!=ctx.conversation_ref or row['member_id']!=ctx.member_id
                or row['content']!=text):
            raise ValueError('ORIGINAL_COMMITTED_ENVELOPE_MISMATCH')
        self.require_context(ctx,'READ')
        return dict(row,ingest_status='STORED',normalization_status='APPLIED',
                    admission='ORIGINAL_COMMITTED_RAW_READ_ONLY')

    def _reconcile_admission_park(self, work, rows, ctx):
        if work is None or '_admission_park' not in work:
            return
        key = work['_admission_park']['event_key']
        if any(row.get('kind') == 'runtime_ingress_handled' and row['event_key'] == key
               and row['work_id'] == work['id'] and row['revision'] == work['revision']
               for row in rows):
            _clear_admission_park(work)
            if work['state'] in ('NEW', 'READY'):
                self.controller._external_contexts[work['id']] = ctx

    @staticmethod
    def _awaiting_input_commit(work_id, rows):
        # Match a received input to this Work in the same committed view.
        # The Journal also supplies this ordering after a checkpoint reopen.
        handled = set()
        bound_inputs = set()
        for row in reversed(rows):
            kind = row['kind']
            if kind == 'runtime_ingress_handled':
                handled.add(row['event_key'])
            elif (kind in ('WORK_CREATED', 'input', 'SUPPLEMENT_RECEIVED', 'WORK_REVISION_ADVANCED')
                  and row['work_id'] == work_id):
                bound_inputs.add(row['message_ref'])
            elif (kind == 'runtime_ingress_received' and row['action'] in ('message', 'supplement')
                  and row['message_ref'] in bound_inputs and row['event_key'] not in handled):
                return True
        return False

    def _recover_received(self, view, received, raw, ctx, action, target, revision):
        """Resolve old capture facts under the Controller lock, before any repeated input effect."""
        c=self.controller
        mid=ctx.envelope.message.message_id
        key=received[0]['event_key']
        pending=dict(_receipt('ADMISSION_PENDING','STORED','PENDING',
                              journal=dict(event_key=key,cut=view['cut'])), reason='LEGACY_INPUT_BINDING_AMBIGUOUS')
        if len(received)!=1 or action not in ('message','archive_only','supplement'):
            return pending
        later=[r for r in view['events'] if r['seq']>received[0]['seq'] and r['kind']!='boundary_restored']
        input_kinds=('WORK_CREATED','input','SUPPLEMENT_RECEIVED','WORK_REVISION_ADVANCED')
        linked=[r for r in view['events'] if r.get('message_ref')==mid and r['kind'] in input_kinds]
        works={r['work_id'] for r in linked}
        if not works:
            # A separate legacy archive completion or already-observed terminal receipt
            # does not bind this input or move its parent focus.
            other=[r for r in later if not (
                r['kind']=='runtime_ingress_handled' and r['event_key']!=key and r.get('work_id') is None
                or r['kind']=='runtime_ingress_received' and r['action']=='archive_only' and r['message_ref']!=mid
                or r['kind']=='MODEL_TERMINAL' and r.get('work_id') is not None)]
            if (other or action=='supplement' or any(any(i['message_ref']==mid for i in w['inputs'])
                    for w in c.works.values())):return pending
            return None
        if (len(works)!=1 or any(r['seq']<=received[0]['seq'] for r in linked)
                or any(r['kind']=='runtime_ingress_received' and r['message_ref']==mid for r in later)):
            return pending
        wid=next(iter(works))
        expected=linked[0].get('work_revision',linked[0].get('revision'))
        if (wid not in c.works or action=='archive_only' or
                action=='supplement' and (target!=wid or type(revision) is not int or revision+1!=expected)):
            return pending
        checkpoints=[r for r in later if r['kind']=='checkpoint' and r['work_id']==wid and r['revision']==expected]
        for checkpoint in checkpoints:
            ref={k:checkpoint[k] for k in ('ref','sha256')}
            # The old inner checkpoint can precede the authenticated outer one.
            saved=c.journal._ingress_artifact(ref)
            if saved.get('authenticated_scope')!=digest(self.scope.key):continue
            inputs=[i for i in saved['inputs'] if i['message_ref']==mid]
            if (len(inputs)!=1 or inputs[0].get('input_sha256')!=digest(raw.get('content',ctx.envelope.message.content_text))
                    or inputs[0].get('message_revision')!=raw['message_revision']):continue
            saved=c.restore_checkpoint(ref,ctx,_validate_only=True)
            if saved['id']!=wid or saved['revision']!=expected:return pending
            self.require_schema()
            anchor=c.journal.commit_ingress_handled(ctx,event_key=key,payload_hash=ctx.envelope.payload_hash,
                work_id=wid,revision=expected,checkpoint_ref=ref,raw_admission=raw['admission'],
                source_receipt_id=raw.get('source_receipt_id'))
            # Later activity already belongs to this Work. Reconcile the missing
            # legacy marker without issuing another fresh Host admission.
            live=c.works[wid]
            parked_here=live.get('_admission_park',{}).get('event_key')==key
            continued=any(r.get('work_id')==wid and r['seq']>checkpoint['seq']
                          and not (parked_here and r['kind']=='focus_selected') for r in later)
            if parked_here:
                _clear_admission_park(live)
            elif (not continued and live['revision']==expected and live['state']=='HOLD'
                    and live.get('error')=='ADMISSION_AUTHORITY_UNCONFIRMED'):
                live['state']=saved['state']
                if 'error' in saved:live['error']=saved['error']
                else:live.pop('error',None)
            if not continued and live['revision']==expected and live['state'] in ('NEW','READY'):
                c._external_contexts[wid]=ctx
            status='DUPLICATE' if continued else 'HANDLED'
            return _receipt(status,'STORED',status,saved,ref,anchor)
        return pending

    @reads_trace_v2
    def submit(self,envelope,*,target_work_id=None,expected_input_revision=None,action='message',callback_nonce=None,confirm=None,
                _artifact_control_context=None,_committed_context=None,_source_receipt=None,required_schema=None):
        if _committed_context is not None:
            self._reject_owner_operation_ingress(_committed_context)
        c=self.controller;attempted=False;key=None;seal=None
        binding = self._schema_host._bindings.get(self.scope) if self._schema_host is not None else None
        io_lock = getattr(binding, 'io_lock', None) if (binding is not None and
                    (_committed_context is not None or binding.storage._layout.get('seal_schema'))) else None
        from xcsoa_runtime.workspace.work_lifecycle_and_semantic_recall import prewarm_semantic_recall_outside_locks
        prewarm_semantic_recall_outside_locks(self, ctx=_committed_context, envelope=envelope, action=action, target_work_id=target_work_id)
        with (io_lock if io_lock is not None else nullcontext()), c.lock:
            try:
                self.require_schema(required_schema, read_only=True)
                if _committed_context is not None:
                    ctx=_committed_context
                    if (_artifact_control_context is not None or type(ctx) is not AuthContext
                            or ctx.envelope is not envelope or not self.sources._borrowed_shard_store):
                        raise ValueError('EXPLICIT_ORIGINAL_COMMITTED_CONTEXT_REQUIRED')
                    self.require_context(ctx,'INGEST');self.require_context(ctx,'READ')
                elif _artifact_control_context is None:
                    ctx=self.authority.begin(envelope,self.adapter)
                else:
                    from xcsoa_runtime.auth import FeishuOwnerReplyAuthority,OwnerArtifactControlGrant
                    ctx=_artifact_control_context
                    if (type(self.authority) is not FeishuOwnerReplyAuthority
                            or type(getattr(self.authority,'artifact_control_grant',None)) is not OwnerArtifactControlGrant
                            or type(ctx) is not AuthContext or ctx.envelope is not envelope
                            or ctx.purpose!='FEISHU_OWNER_ARTIFACT_CONTROL'
                            or not self.authority._owns_context(ctx)):
                        raise ValueError('ORIGINAL_ISSUED_ARTIFACT_CONTROL_CONTEXT_REQUIRED')
                    self.require_context(ctx,'STATE_COMMAND')
                self.require_context(ctx,'INGEST');self.require_context(ctx,'READ');self.sources.set_context(ctx)
                if (callback_nonce is not None and getattr(c,'_assistant_live',False)
                    and envelope.message.raw_content_type=='text' and action=='confirm_switch'
                    and type(confirm) is bool):
                    text,artifact,target,revision,nonce=envelope.message.content_text,None,target_work_id,expected_input_revision,callback_nonce
                    commands={'/switch yes':True,'确认切换':True,'/switch no':False,'不切换':False}
                    if text.strip() not in commands or commands[text.strip()] is not confirm:raise ValueError('EXPLICIT_HUMAN_SWITCH_REQUIRED')
                else:
                    if callback_nonce is not None or confirm is not None:raise ValueError('UNEXPECTED_CALLBACK_PARAMETERS')
                    text,artifact,target,revision,action,nonce,confirm=self._decode(envelope,target_work_id,expected_input_revision,action)
                key=digest([self.scope.key,envelope.event_id])
                if action=='message' and (target is not None or revision is not None):
                    raise ValueError('EXPLICIT_SUPPLEMENT_REQUIRED')
                if self._schema_host is not None and action in ('message','supplement','archive_only'):
                    store = self._schema_host._bindings[self.scope].storage
                    if store._uses_sealed_capture(store._capture_ref(envelope)):
                        # P009 consumes the original L1 fact. Only P010 may claim it as Work.
                        store = self._ingress_seal_store(ctx)
                        with store._db(store.journal) as db:
                            member = db.execute("SELECT batch_ref,observation_ref FROM deferred_captures "
                                                "WHERE capture_ref=?", (store._capture_ref(envelope),)).fetchone()
                        if member is None:
                            intake = store.capture_for_deferred_routing(ctx)
                            if not intake.get('batch_ref'):
                                if intake.get('application_ack'):
                                    return dict(_receipt('ADMISSION_PENDING', 'STORED', 'PENDING'),
                                                reason=intake.get('reason') or intake['state'])
                                return _receipt('ADMISSION_PENDING', intake['state'], 'PENDING')
                            member = intake
                        observation = store._observation(member['observation_ref'])
                        store._authorize_retained_ingest(ctx, observation)
                        seal = store._member_seal(ctx, observation)
                        adopted = None
                        if seal and _committed_context is not None:
                            # A batch seal identifies the group; adoption still belongs to the
                            # original Source owner and must match this member's envelope and receipt.
                            try:
                                adopted = self.sources.adopt_committed_ingress(ctx, _source_receipt)
                            except SourceReceiptMismatch as exc:
                                return dict(_receipt('REJECTED', 'STORED', 'NOT_REQUESTED'), reason=str(exc).partition(':')[0])
                            except ValueError as exc:
                                if str(exc) not in ('ORIGINAL_COMMITTED_RECEIPT_MISMATCH', 'ORIGINAL_COMMITTED_ENVELOPE_MISMATCH'):
                                    raise
                                return dict(_receipt('REJECTED', 'STORED', 'NOT_REQUESTED'), reason=str(exc))
                        if not seal:
                            return dict(_receipt('ADMISSION_PENDING', 'STORED', 'PENDING'), reason='WAITING_SEAL',
                                        seal=None, batch_ref=member['batch_ref'])
                        view, prior = self._ingress_outcome(seal['batch_ref'], target)
                        if prior is None or not prior.get('selected'):
                            pending = dict(_receipt('ADMISSION_PENDING', 'STORED', 'PENDING'),
                                           reason='SEALED_BATCH_AWAITING_CLAIM', seal=seal, batch_ref=seal['batch_ref'])
                            try:
                                c.journal.require_schema(INGRESS_SCHEMA, hosted=True)
                            except UnsupportedSchema as exc:
                                pending['writer_refusal'] = str(exc)
                                return pending
                            try:
                                return self._admit_sealed_input(ctx, store, seal, action, target, revision)
                            except OSError as exc:
                                return dict(pending, reason=str(exc))
                        try:
                            self._verify_selected_batch_member(ctx, store, seal, prior['selected'], adopted)
                        except ValueError as exc:
                            return dict(_receipt('HANDLING_UNKNOWN', 'STORED', 'UNKNOWN'), reason=str(exc).partition(':')[0])
                        if prior['selected']['envelope']['action'] != action:
                            return dict(_receipt('HANDLING_UNKNOWN', 'STORED', 'UNKNOWN'),
                                        reason='SELECTED_INGRESS_BINDING_CONFLICT')
                if not seal:
                    view,prior=self._ingress_outcome(key, target, new_message=(action == 'message'
                        and artifact is None and text.strip() not in ('继续', '发完了')))
                rows=view['events']
                received=[r for r in rows if r['kind']=='runtime_ingress_received' and r['event_key']==key]
                mid=envelope.message.message_id
                if any((r['message_ref'],r['action'],r['payload_hash'])!=(mid,action,envelope.payload_hash) for r in received):
                    return _receipt('HANDLING_UNKNOWN','UNKNOWN','UNKNOWN')
                if prior:
                    if (not seal and prior['payload_hash']!=envelope.payload_hash or
                            action=='supplement' and (type(revision) is not int or prior['work_id']!=target
                                                       or prior['revision']!=revision+1)):
                        return _receipt('HANDLING_UNKNOWN','STORED','UNKNOWN')
                    anchor={'seq':prior['seq']}
                    selected=prior.get('selected')
                    if selected:
                        env=selected['envelope']
                        domain=getattr(envelope.message,'payload_hash_domain','SYNTHETIC_SIGNED_PAYLOAD_SHA256')
                        hash_domains={'PLATFORM_BODY_BYTES_SHA256':'sha256:bytes','FEISHU_HISTORY_ROW_SHA256':'sha256:canonical-json','SDK_NORMALIZED_EVENT_SHA256':'sha256:canonical-json',
                                      'SYNTHETIC_SIGNED_PAYLOAD_SHA256':'sha256:canonical-json'}
                        if (not seal and env['hash_domain']!=hash_domains.get(domain)
                                or env['scope_key']!=list(self.scope.key) or (not seal and env.get('original_event_id')!=envelope.event_id)
                                or env['action']!=action or target is not None and target!=prior['work_id']
                                or revision is not None and revision!=selected['expected_previous_revision']
                                or action=='supplement' and (target is None or type(revision) is not int)):
                            raise ValueError('SELECTED_INGRESS_BINDING_CONFLICT')
                        if not seal:
                            raw=self._verified_capture(ctx,text,_source_receipt)
                            source=next((b for b in env['bindings'] if b['message_ref']==mid),None)
                            if (source is None or source['source_ref']!=raw['source_ref']
                                    or source['input_sha256']!=digest(text) or source['message_revision']!=raw['message_revision']
                                    or source['source_version']>raw['source_version']):
                                raise ValueError('SELECTED_INPUT_BINDING_CONFLICT')
                        anchor.update(selected_generation=selected['selected_generation'],commit_id=selected['commit_id'])
                    w=dict(id=prior['work_id'],revision=prior['revision']) if prior['work_id'] else None
                    progress = self.work_store.ensure_projected(cut=prior['seq']) if selected else None
                    if progress and progress['status'] == 'PROJECTION_PENDING':
                        receipt = dict(_receipt('PROJECTION_PENDING','STORED','PENDING',w,prior['checkpoint_ref'],anchor),
                                       projection=progress)
                    else:
                        live = c.works.get(prior['work_id'])
                        if (seal and selected and w and (live is None or live['revision'] < prior['revision'])):
                            latest = self._platform_checkpoints(view,c.journal).get(w['id'])
                            if latest == prior['checkpoint_ref']:
                                recovered = c.restore_checkpoint(latest,ctx,_validate_only=True)
                                c.apply_committed_input(ctx,recovered,selected,latest,
                                                        activate=c.focus is None or c.focus == w['id'])
                                live = recovered
                        self._reconcile_admission_park(live, (prior,), ctx)
                        receipt = _receipt('DUPLICATE','DUPLICATE','DUPLICATE' if w else 'NOT_REQUESTED',
                                           w,prior['checkpoint_ref'],anchor)
                    if seal:
                        # The historical selection survives a withdrawal during projection.
                        try:
                            with self.authority.read_release_fence(ctx):
                                self.require_context(ctx, 'READ')
                                return receipt
                        except (AccessDenied, ValueError):
                            return dict(_receipt('REJECTED','STORED','NOT_REQUESTED'),
                                        reason='CURRENT_READ_REQUIRED')
                    return receipt
                raw=None
                if received and self.work_store is None:
                    # The original untraced assembly cannot prove a complete Work cut.
                    return _receipt('HANDLING_UNKNOWN','UNKNOWN','UNKNOWN')
                if received or c.journal._has_ingress:
                    try:raw=self._verified_capture(ctx,text,_source_receipt)
                    except ValueError:
                        return _receipt('HANDLING_UNKNOWN','UNKNOWN','UNKNOWN')
                    anchor=dict(event_key=key,cut=view['cut'])
                    if c.journal._has_ingress:
                        return _receipt('ADMISSION_PENDING','STORED','PENDING',journal=anchor)
                    recovered=self._recover_received(view,received,raw,ctx,action,target,revision)
                    if recovered is not None:return recovered
                self.require_schema(required_schema)
                w=c.works.get(target) if target else None
                if action=='supplement' and (w is None or type(revision) is not int or w['revision']!=revision or c.focus!=target):
                    raise ValueError('WORK_REVISION_MISMATCH')
                callbacks={'pause','resume','stop','select_work','confirm_switch','feedback'}
                if action in callbacks:
                    if w is None or w['revision']!=revision or c._callback_nonces.get(nonce)!=(target,revision,ctx.audience_ref,action,confirm):
                        raise ValueError('CALLBACK_NOT_CURRENT')
                    if action!='select_work' and c.focus!=target:raise ValueError('WORK_NOT_FOCUSED')
                    if action=='confirm_switch' and w['state']!='SWITCH_CONFIRM':raise ValueError('NO_SWITCH_PENDING')
                if action not in callbacks|{'message','supplement','archive_only'}:raise ValueError('ACTION_UNAVAILABLE')
                original_focus=c.works.get(c.focus)
                focus=original_focus
                if (_committed_context is not None and action=='message' and ctx.chat_type=='p2p'
                        and focus is not None and c.work_trace_bridge is not None):
                    from xcsoa_runtime.workspace.work_trace_bridge import PRIVATE_TURN_SCOPE_FIELDS

                    # Restoring a summary Wake makes it readable, but does not
                    # make it the implicit target of an ordinary private turn.
                    identity=next((row for row in reversed(rows)
                        if row['kind']=='WORK_CREATED' and row['work_id']==focus['id']),None)
                    _unified_p2p_scope = bool(getattr(self, '_unified_1work_ncontexts', False))
                    _scope_fields = PRIVATE_TURN_SCOPE_FIELDS[:7] if _unified_p2p_scope else PRIVATE_TURN_SCOPE_FIELDS
                    turn_scope=(
                        (ctx.member_id,ctx.principal_id,ctx.conversation_ref,
                         ctx.binding.tenant_id,ctx.binding.binding_id,ctx.policy_ref+':'+ctx.policy_hash,
                         digest(self.scope.key))
                        if _unified_p2p_scope else
                        (ctx.member_id,ctx.principal_id,ctx.conversation_ref,
                         ctx.binding.tenant_id,ctx.binding.binding_id,ctx.policy_ref+':'+ctx.policy_hash,
                         digest(self.scope.key),getattr(envelope.message,'thread_id',None),
                         getattr(envelope.message,'root_id',None))
                    )
                    if identity is not None and (identity.get('purpose_kind')=='SUMMARIZATION'
                            or (identity.get('trigger_kind')=='INTERACTION' and
                                tuple(identity.get(key) for key in _scope_fields)!=turn_scope)):
                        focus=next((c.works[row['work_id']] for row in reversed(rows)
                            if row['kind']=='WORK_CREATED' and row.get('purpose_kind')=='INTERACTION'
                            and row.get('trigger_kind')=='INTERACTION' and row['work_id'] in c.works
                            and tuple(row.get(key) for key in _scope_fields)==turn_scope),None)
                continuation = (
                    (self.private_followup_work(ctx, focus, text)
                     if ctx.chat_type == 'p2p'
                     else self.group_topic_followup_work(ctx, rows, text))
                    if action == 'message' and _committed_context is not None else None
                )
                if focus and (text.strip() in ('继续','发完了') or action=='resume') and focus['state']=='SWITCH_CONFIRM':raise ValueError('SWITCH_REQUIRES_CONFIRMATION')
                if focus and focus.get('error')=='HANDLING_UNKNOWN' and (action=='supplement' or action=='resume' or text.strip() in ('继续','发完了')):
                    raise ValueError('RECONCILIATION_REQUIRED')
                if artifact is not None and artifact not in self.sources.artifacts:raise ValueError('ARTIFACT_UNAVAILABLE')
                advances_focus = (continuation is not None or action in ('supplement', 'resume') or action == 'message' and
                                  (text.strip() in ('继续', '发完了') or
                                   artifact is not None and focus and focus['state'] in ('WINDOW', 'PAUSED')))
                if focus and advances_focus and self._awaiting_input_commit(focus['id'], rows):
                    # Keep the later input retryable before adding any Workspace fact.
                    if raw is None and _committed_context is not None:
                        raw = self._verified_capture(ctx, text, _source_receipt)
                    raw_status = 'STORED' if raw is not None else 'NOT_ATTEMPTED'
                    return dict(_receipt('ADMISSION_PENDING', raw_status, 'PENDING',
                                         journal=dict(event_key=key, cut=view['cut'])),
                                reason='PREVIOUS_INPUT_ADMISSION_PENDING')
                # Save identity before L1. A crash on either side is UNKNOWN;
                # there is no claimed transaction spanning files and SQLite.
                attempted=True
                if not received:
                    c.journal.event('runtime_ingress_received',event_key=key,payload_hash=envelope.payload_hash,
                        message_ref=envelope.message.message_id,action=action)
                payload=dict(source_ref='chat-current',message_id=envelope.message.message_id,
                    chat_id=ctx.conversation_ref,sender=ctx.member_id,content=text,artifact_ref=artifact,
                    source_revision=None,event_time_ms=getattr(envelope.message,'platform_update_time_ms',None) or envelope.message.create_time,
                    deleted=False,representation='SDK_NORMALIZED')
                if raw is None:
                    raw=(self.sources.adopt_committed_ingress(ctx,_source_receipt)
                         if _committed_context is not None else
                         self.sources.ingest_authenticated(ctx,(ctx.binding.binding_id,envelope.event_id),payload))
                if raw['ingest_status']!='STORED' or raw['normalization_status']!='APPLIED':
                    c._hold_ingress(target);return _receipt('HANDLING_UNKNOWN','DUPLICATE' if raw['ingest_status']=='DUPLICATE' else 'STORED','UNKNOWN')
                from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern as _get_gram_pat
                _topic_reset_pat = _get_gram_pat('short_turn_grammar', 'explicit_topic_reset_regex')
                _can_buffer_direct_p2p = (
                    bool(getattr(self, '_unified_1work_ncontexts', False) and ctx.chat_type == 'p2p')
                    and action == 'message'
                    and target is None
                    and continuation is None
                    and focus is not None
                    and (c.execution_loop.is_running or focus.get('state') in ('RUNNING', 'WINDOW', 'CALL_YIELDED'))
                    and focus.get('state') in ('NEW', 'READY', 'RUNNING', 'WINDOW', 'CALL_YIELDED')
                    and not c.tokens[focus['id']].is_set()
                    and focus['id'] not in c.journal._work_controls.close
                    and not (c.work_trace_bridge and c.work_trace_bridge.is_closed(focus['id']))
                    and text.strip() not in ('稍等', '⏳', '发完了', '继续', '停止', '取消')
                    and not _topic_reset_pat.search(str(text or ''))
                )
                if _can_buffer_direct_p2p:
                    q_map = getattr(self, '_queued_direct_supplements_by_work', None)
                    if not isinstance(q_map, dict):
                        q_map = self._queued_direct_supplements_by_work = {}
                    q_map.setdefault(focus['id'], []).append(
                        dict(
                            ctx=ctx,
                            text=text,
                            artifact_ref=artifact,
                            raw=dict(raw),
                            event_key=key,
                            payload_hash=envelope.payload_hash,
                        )
                    )
                    return dict(
                        _receipt('ARCHIVED_ONLY', 'STORED', 'NOT_REQUESTED', None, None, None),
                        direct_supplement_work_id=focus['id'],
                        direct_supplement_message_id=envelope.message.message_id,
                        direct_supplement_event_id=envelope.event_id,
                    )
                if action=='archive_only':w=None;checkpoint=None
                else:
                    if advances_focus:
                        self._reconcile_admission_park(focus, reversed(rows), ctx)
                    if focus is not original_focus:
                        if focus is None:c.focus=None
                        else:c.select_work(focus['id'])
                    if action in ('message','supplement'):
                        w=c._accept_input(text,artifact,raw['message_ref'],target or continuation,ordinary_followup=self._live_group_followup(ctx))
                    elif action in ('pause','resume','stop'):w=c._accept_input({'pause':'⏳','resume':'继续','stop':'停止'}[action],None,raw['message_ref'])
                    elif action=='select_work':c.select_work(target);w=c.works[target]
                    elif action=='confirm_switch':
                        c.confirm_switch(confirm);w=c.works[target]
                        if getattr(c,'_assistant_live',False):
                            w['inputs'].append(dict(text=text,artifact_ref=None,message_ref=raw['message_ref']))
                            w['revision']+=1
                    else:c.feedback(text);w=c.works[target]
                    if w is None:raise ValueError('NO_ACTIVE_WORK')
                    if (ctx.chat_type == 'p2p' and action == 'message' and w.get('revision', 1) == 1
                            and _topic_reset_pat.search(str(text or ''))):
                        w['_explicit_topic_reset'] = True
                        w['_force_new_context_epoch'] = True
                    for row in w['inputs']:
                        if row['message_ref']==raw['message_ref']:
                            row['input_sha256']=digest(row['text']);row['message_revision']=raw.get('message_revision',1);row['source_version_at_ingest']=raw['source_version']
                    w['authenticated_scope']=digest(self.scope.key);c._external_contexts[w['id']]=ctx
                    if w['state']!='HOLD' and '_admission_park' in w:
                        _clear_admission_park(w)
                    checkpoint=c.journal.checkpoint(w)
                    if action in callbacks:c._callback_nonces.pop(nonce)
                anchor=c.journal.commit_ingress_handled(ctx,event_key=key,payload_hash=envelope.payload_hash,
                    work_id=w['id'] if w else None,revision=w['revision'] if w else None,checkpoint_ref=checkpoint,
                    raw_admission=raw.get('admission','ORIGINAL_RUNTIME_INGEST'),
                    source_receipt_id=raw.get('source_receipt_id'))
                if w and w['revision'] > 1 and w['id'] in c._idle_due and action in ('message', 'supplement'):
                    c._idle_due[w['id']] = c._idle_close_cut(w['id'])[0]
                return _receipt('ARCHIVED_ONLY' if w is None else 'HANDLED','STORED','NOT_REQUESTED' if w is None else 'HANDLED',w,checkpoint,anchor)
            except CaptureConfirmationPending as exc:
                return dict(_receipt('ADMISSION_PENDING','STORED','PENDING',journal=dict(event_key=key)),
                            reason=str(exc),capture_ref=exc.anchor)
            except AdmissionNotCommitted as exc:
                # Keep a runnable Work parked under the Controller lock. Its
                # qualified checkpoint already exists. A new revision here
                # would look like later activity to the original recovery scan.
                live=c.works.get(exc.work_id)
                if live is not None and live['state'] in ('NEW','READY'):
                    park={name:live[name] for name in ('state','error') if name in live}
                    live['_admission_park']=dict(park,event_key=key)
                    live['state']='HOLD'
                    live['error']=str(exc)
                cause=exc.__cause__
                if isinstance(cause,AccessDenied) and cause.state is Verdict.DENY:
                    return dict(_receipt('REJECTED','STORED','NOT_REQUESTED' if exc.work_id is None else 'UNKNOWN',
                                         journal=dict(event_key=key)), reason='CURRENT_AUTHORIZATION_REQUIRED')
                return dict(_receipt('ADMISSION_PENDING','STORED','PENDING',journal=dict(event_key=key)),
                            reason=str(exc))
            except AdmissionConfirmationPending as exc:
                return dict(_receipt('ADMISSION_PENDING','STORED','PENDING',
                                     journal=dict(event_key=key,event_id=exc.event_id,seq=exc.seq)),
                            reason=str(exc))
            except ProjectionPending as exc:
                if seal:
                    return dict(_receipt('PROJECTION_PENDING','STORED','PENDING'), reason=str(exc))
                return dict(_receipt('PROJECTION_PENDING',handling='PENDING',journal=dict(event_key=key,unavailable_seq=exc.seq)),reason=str(exc))
            except UnsupportedSchema as exc:
                if attempted:
                    c._hold_ingress(target_work_id)
                    return dict(_receipt('HANDLING_UNKNOWN','UNKNOWN','UNKNOWN'), reason=str(exc))
                return dict(_receipt('REJECTED'), reason=str(exc))
            except Exception:
                if attempted:
                    if action!='archive_only':c._hold_ingress(target_work_id)
                    return _receipt('HANDLING_UNKNOWN','UNKNOWN','UNKNOWN')
                return _receipt('REJECTED')
    def submit_committed(self,ctx,*,source_receipt,target_work_id=None,expected_input_revision=None,action='message',required_schema=None):
        """Host-only M4 handoff to this original Runtime and Journal."""
        self._reject_owner_operation_ingress(ctx)
        return self.submit(ctx.envelope,target_work_id=target_work_id,
                           expected_input_revision=expected_input_revision,
                           action=action,_committed_context=ctx,
                           _source_receipt=source_receipt,required_schema=required_schema)

    def _bind_origin_projection(self):
        from xcsoa_runtime.context.runtime_sources import OwnerOperationProjectionGate
        from xcsoa_runtime.tessera.tessera_context import ContextCompiler
        c=self.controller;comp=c.context_compiler
        if type(comp) is ContextCompiler:
            c.context_compiler=ContextCompiler(
                source_gate=OwnerOperationProjectionGate(self.sources,comp.source_gate),
                selection_enabled=comp.selection_enabled,token_admission=comp.token_admission)

    def _wake_origin_ref(self,ctx):
        if self.sources.context_origin(ctx)!='OWNER_OPERATION':return None
        e=ctx.envelope
        return digest(dict(scope=self.scope.key,actor=ctx.member_id,kind=e.scope_type,scope_id=e.scope_id,
            purpose=ctx.purpose,policy=ctx.policy_hash,request=e.request_id,
            operation=e.operation_ref,facts=e.request_facts_sha256))

    @staticmethod
    @reads_trace_v2
    def _platform_checkpoints(view,journal=None):
        """No internal Work is resumed with the startup platform context."""
        from xcsoa_runtime.workspace.work_trace_bridge import OWNER_OPERATION_SOURCE_PREFIX
        # Legacy callers can supply trace rows; required version tags still fail closed.
        if isinstance(view,list):
            view={'events':view,'selections':[]}
        rows=view['events']
        selected={item['work_id']:item for item in view['selections'] if item['checkpoint_ref']}
        internal = set()
        for row in rows:
            row_trace_schema(row)
            if (row['kind'] == 'WORK_CREATED'
                    and row.get('source_policy_ref', '').startswith(OWNER_OPERATION_SOURCE_PREFIX)):
                internal.add(row['work_id'])
        closed = {row['work_id'] for row in rows if row['kind'] == 'WORK_CLOSED'}
        latest={}
        for row in rows:
            if row['kind']!='checkpoint' or row['work_id'] in internal or row['work_id'] in closed:continue
            wid=row['work_id']
            ref={'ref':row['ref'],'sha256':row['sha256']}
            selection=selected.get(wid)
            if selection:
                if row['seq']<selection['commit_seq']:continue
                if row['seq']>selection['commit_seq']:
                    if journal is None or row['revision']<selection['prepared_revision']:continue
                    saved=journal._ingress_artifact(ref)
                    previous=journal._ingress_artifact(latest[wid])
                    if (saved.get('id')!=wid or saved.get('revision')!=row['revision']
                            or saved.get('admission_key')!=selection['admission_key']
                            or saved.get('prepare_generation')!=selection['selected_generation']
                            or saved.get('authenticated_scope')!=selection['envelope']['scope_hash']
                            or saved['revision']<previous['revision']
                            or saved.get('inputs',[])[:len(previous['inputs'])]!=previous['inputs']):
                        continue
                elif selection['checkpoint_ref']!=ref:continue
            latest[wid]=ref
        return latest

    @reads_trace_v2
    def submit_wake(self,ctx,*,wake_id,goal,owner_receipt):
        """An existing Scheduler/Task Owner supplies a verified wake; no scheduler."""
        c=self.controller
        with c.lock:
            self.require_schema()
            self.require_context(ctx)
            if c.work_trace_bridge is None or not callable(self.wake_verifier):raise ValueError('EXPLICIT_WAKE_OWNER_REQUIRED')
            if not isinstance(wake_id,str) or not wake_id or not isinstance(goal,str) or not goal:raise ValueError('WAKE_ID_AND_GOAL_REQUIRED')
            if self.wake_verifier(ctx,owner_receipt) is not True:raise PermissionError('CURRENT_WAKE_RECEIPT_REQUIRED')
            self.require_context(ctx)
            payload_hash=digest(dict(wake_id=wake_id,goal=goal,receipt=owner_receipt))
            origin=self._wake_origin_ref(ctx)
            if origin is not None:
                from xcsoa_runtime.context.runtime_sources import OwnerOperationProjectionGate
                if not isinstance(getattr(c.context_compiler,'source_gate',None),OwnerOperationProjectionGate):
                    raise PermissionError('OWNER_OPERATION_CONTEXT_COMPILER_REQUIRED')
            if any(r['kind']=='runtime_wake_received' and r['wake_id']==wake_id for r in _projection_view(c.journal)['events']):
                proof=self.inspect_wake_outcome(ctx,wake_id=wake_id,expected_payload_hash=payload_hash)
                observed=dict(seq=proof.runtime_receipt_seq,wake_outcome=proof.status)
                if proof.status!='WORK_CREATED':
                    return _receipt('HANDLING_UNKNOWN',handling='UNKNOWN',journal=observed)
                work=c.works.get(proof.work_id)
                if origin is not None and work is None:
                    self.sources.set_context(ctx)
                    ref=next(({'ref':r['ref'],'sha256':r['sha256']} for r in reversed(_projection_view(c.journal)['events'])
                              if r['kind']=='checkpoint' and r['work_id']==proof.work_id),None)
                    if ref is None:
                        return _receipt('HANDLING_UNKNOWN',handling='UNKNOWN',journal=observed)
                    try:
                        work=c.restore_checkpoint(ref,ctx)
                        self.work_store.ensure_projected()
                    except (ValueError,PermissionError):
                        return _receipt('HANDLING_UNKNOWN',handling='UNKNOWN',journal=observed)
                if work is None or work.get('authenticated_scope')!=digest(self.scope.key):
                    return _receipt('HANDLING_UNKNOWN',handling='UNKNOWN',journal=observed)
                return _receipt('DUPLICATE',handling='DUPLICATE',w=work,journal=observed)
            ref=c.journal.artifact('wake_receipts/'+payload_hash+'.json',dict(wake_id=wake_id,goal=goal,owner_receipt=owner_receipt))
            source={'owner_operation_ref':origin} if origin is not None else {}
            c.journal.event('runtime_wake_received',wake_id=wake_id,payload_hash=payload_hash,receipt=ref,**source)
            c._pending_wake=dict(wake_id=wake_id,receipt=ref)
            try:
                self.sources.set_context(ctx)
                work=c._accept_input(goal,None,None)
                work['authenticated_scope']=digest(self.scope.key);c._external_contexts[work['id']]=ctx
                checkpoint=c.journal.checkpoint(work);self.work_store.ensure_projected()
                return _receipt('HANDLED',handling='HANDLED',w=work,checkpoint=checkpoint)
            finally:c._pending_wake=None

    # -- W19-WAKE-03: read-only proof of an acknowledged Wake outcome -----
    def _wake_journal_identity(self):
        """Bound Runtime/root/scope identity; never a caller-selected path."""
        journal=self.controller.journal
        return digest(dict(journal_root=str(journal.root),scope=list(self.scope.key)))

    def _wake_evidence_issued(self):
        registry=getattr(self,'_wake_evidence_registry',None)
        if registry is None:
            registry={};self._wake_evidence_registry=registry
        return registry

    @reads_trace_v2
    def inspect_wake_outcome(self,ctx,*,wake_id,expected_payload_hash):
        """Project the original acknowledged Wake outcome; never append.

        Under the original controller lock the original Journal re-verifies its
        disk prefix and the immutable receipt artifact, and only acknowledged
        rows are read. Exactly one ``runtime_wake_received`` for this wake is
        joined to at most one ``WORK_CREATED`` carrying the same wake id and
        this Runtime's scope. A missing Work is uncertainty, not success, and a
        duplicated or foreign Work is a Hold rather than a receipt. This call
        creates no Wake/Task/grant/schema, sends nothing, and issues no
        permission; the returned object is registered to this exact Runtime.
        """
        c=self.controller
        if type(ctx) is not AuthContext:raise ValueError('ORIGINAL_AUTH_CONTEXT_REQUIRED')
        if type(wake_id) is not str or not wake_id:raise ValueError('WAKE_ID_REQUIRED')
        if (type(expected_payload_hash) is not str or len(expected_payload_hash)!=64
                or any(ch not in '0123456789abcdef' for ch in expected_payload_hash)):
            raise ValueError('EXACT_PAYLOAD_HASH_REQUIRED')
        # Reject a stale/cross-scope context before taking the Workspace lock.
        self.require_context(ctx,'READ')
        scope_sha256=digest(self.scope.key)
        with c.lock:
            self.require_context(ctx,'READ')
            origin=self._wake_origin_ref(ctx)
            if origin is None and RuntimeScope.from_context(ctx)!=self.scope:raise ValueError('RUNTIME_SCOPE_MISMATCH')
            if digest(c._integration_scope)!=scope_sha256:
                raise ValueError('RUNTIME_SCOPE_IDENTITY_MISMATCH')
            journal=c.journal
            rows=journal.committed_ingress_view()['events']
            received=[r for r in rows if r['kind']=='runtime_wake_received'
                      and r.get('wake_id')==wake_id]
            if len(received)>1:raise ValueError('WAKE_RECEIPT_CONFLICT')
            receipt=received[0] if received else None
            artifact=receipt.get('receipt') if receipt is not None else None
            # A pre-SI-02 received-only row did not record the Origin. Its
            # exact old receipt can still explain UNKNOWN, but cannot resume Work.
            legacy_internal = receipt is not None and origin is not None and 'owner_operation_ref' not in receipt
            if receipt is not None:
                if receipt.get('owner_operation_ref')!=origin and not legacy_internal:
                    raise PermissionError('WAKE_ORIGIN_MISMATCH')
                if receipt.get('payload_hash')!=expected_payload_hash:
                    raise ValueError('WAKE_PAYLOAD_CONFLICT')
                if (type(receipt.get('event_id')) is not str or type(receipt.get('seq')) is not int
                        or type(artifact) is not dict or type(artifact.get('ref')) is not str
                        or type(artifact.get('sha256')) is not str):
                    raise ValueError('WAKE_RECEIPT_ANCHOR_REQUIRED')
                # Original artifact verification (scope + exact sha256), no repair.
                journal.verify_artifacts([receipt])
            created=[r for r in rows if r['kind']=='WORK_CREATED' and r.get('wake_id')==wake_id]
            if receipt is None:status='ABSENT'
            elif not created:status='RECEIVED_NO_WORK'
            elif (legacy_internal or len(created)!=1 or created[0].get('scope_ref')!=scope_sha256
                    or type(created[0].get('work_id')) is not str or not created[0]['work_id']):
                status='HOLD'
            else:status='WORK_CREATED'
            work=created[0] if status=='WORK_CREATED' else None
            identity=self._wake_journal_identity()
            evidence=WakeJournalEvidence(status=status,wake_id=wake_id,
                runtime_scope_sha256=scope_sha256,expected_payload_hash=expected_payload_hash,
                runtime_receipt_event_id=receipt['event_id'] if receipt is not None else None,
                runtime_receipt_seq=receipt['seq'] if receipt is not None else None,
                work_id=work['work_id'] if work is not None else None,
                work_created_event_id=work.get('event_id') if work is not None else None,
                work_created_seq=work['seq'] if work is not None else None,
                receipt_artifact_ref=artifact['ref'] if artifact is not None else None,
                receipt_artifact_sha256=artifact['sha256'] if artifact is not None else None,
                journal_identity=identity,issuer_ref='RuntimeAssembly/'+identity)
            # Registration by object identity is the issuer proof; fields alone
            # never authorize. The strong reference also prevents id reuse.
            self._wake_evidence_issued()[id(evidence)]=evidence
            return evidence

    def verify_wake_outcome(self,ctx,evidence,*,wake_id,expected_payload_hash,
                            expected_scope_sha256):
        """Pure identity/binding check of a proof this exact Runtime issued.

        Deliberately acquires no controller/Journal/Work lock and reads no
        event row, so an M11 settlement may call it inside its own transaction.
        A forged dict, an equal-field clone, another Runtime's proof, any status
        other than WORK_CREATED, or a scope/wake/hash mismatch returns False.
        """
        if type(evidence) is not WakeJournalEvidence:return False
        registry=getattr(self,'_wake_evidence_registry',None)
        if type(registry) is not dict or registry.get(id(evidence)) is not evidence:return False
        if type(ctx) is not AuthContext:return False
        try:ctx_scope=digest(RuntimeScope.from_context(ctx).key)
        except Exception:return False
        if evidence.status!='WORK_CREATED':return False
        if type(evidence.work_id) is not str or not evidence.work_id:return False
        if evidence.wake_id!=wake_id:return False
        if evidence.expected_payload_hash!=expected_payload_hash:return False
        if evidence.runtime_scope_sha256!=expected_scope_sha256:return False
        if ctx_scope!=expected_scope_sha256:return False
        if digest(self.scope.key)!=expected_scope_sha256:return False
        if evidence.journal_identity!=self._wake_journal_identity():return False
        return True

    # -- W19-WORK-05: bounded Summary Wake request + verification ---------
    @staticmethod
    def _summary_wake_id(source_work_id,closed_revision):
        """Stable identity; a clock or a new attempt never changes it."""
        return digest(dict(source_work_id=source_work_id,
            closed_revision=closed_revision,purpose=WORK_PURPOSE_SUMMARY))

    @reads_trace_v2
    def _summary_source_cut(self,source_work_id,source_closed_revision,ctx=None):
        """Re-derive the closed-source cut from the original Owners only.

        Every read goes through the original Controller/Journal lock and the
        original ``WorkRecordsV2.read_work`` authorization callback, so a
        revoked, superseded or foreign scope is refused before any fact is
        built. DONE (model/host output) and CLOSED (Owner close event) stay
        distinct: only the acknowledged WORK_CLOSED event qualifies.
        """
        c=self.controller;trace=c.work_trace_bridge
        if trace is None:raise ValueError('EXPLICIT_WORK_TRACE_REQUIRED')
        store=getattr(self,'work_store',None)
        if store is None or not callable(getattr(store,'read_work',None)):
            raise ValueError('ORIGINAL_WORK_PROJECTION_REQUIRED')
        scope_ref=digest(c._integration_scope)
        if digest(self.scope.key)!=scope_ref:raise ValueError('RUNTIME_SCOPE_IDENTITY_MISMATCH')
        try:
            record=store.read_work(source_work_id,authorize=trace.authorize_work)
        except Exception as held:
            # The original projection must be at the acknowledged cut. Catch it
            # up through its own replay once; if the cut still cannot be
            # projected, the original hold is the answer, not an invented row.
            from xcsoa_runtime.workspace.work_records import ProjectionHeldError
            if type(held) is not ProjectionHeldError or getattr(self,'_validating_checkpoints',False):raise
            store.ensure_projected()
            record=store.read_work(source_work_id,authorize=trace.authorize_work)
        if record is None:raise ValueError('SOURCE_WORK_NOT_FOUND')
        state=trace.trace.state(source_work_id)
        if state is None:raise ValueError('SOURCE_WORK_NOT_FOUND')
        identity=state['identity']
        if (identity.get('purpose_kind')=='SUMMARIZATION'
                or identity.get('summary_target_work_id') is not None):
            raise ValueError('SUMMARY_OF_SUMMARY_REJECTED')
        if identity.get('scope_ref')!=scope_ref:raise ValueError('SUMMARY_SOURCE_SCOPE_MISMATCH')
        work=record['work']
        if work.get('state')!='CLOSED' or state['state']!='CLOSED':
            raise ValueError('SOURCE_WORK_NOT_CLOSED')
        closed=state.get('closed_event')
        if (closed is None or type(closed.get('event_id')) is not str
                or not closed['event_id'] or type(closed.get('seq')) is not int):
            raise ValueError('SOURCE_CLOSE_EVENT_REQUIRED')
        if (state.get('work_revision')!=source_closed_revision
                or work.get('work_revision')!=source_closed_revision):
            raise ValueError('SOURCE_CLOSED_REVISION_MISMATCH')
        if (work.get('closed_at')!=closed.get('utc_at')
                or work.get('outcome')!=closed.get('outcome')
                or work.get('close_reason_ref')!=closed.get('reason_ref')):
            raise ValueError('SOURCE_CLOSE_PROJECTION_DRIFT')
        ctx = self.sources.context() if ctx is None else ctx
        self.require_context(ctx, 'READ')
        # P005's first committed platform input is the immutable goal, including
        # for a CLOSED Work which never produced an Output part.
        view = c.journal.committed_ingress_view(closed['seq'])
        inputs = [(row['seq'],row['checkpoint_ref']) for row in view['events']
                  if row['kind'] == 'runtime_ingress_handled' and row.get('work_id') == source_work_id
                  and row.get('checkpoint_ref')]
        inputs.extend((item['commit_seq'], item['checkpoint_ref']) for item in view['selections']
                      if item['work_id'] == source_work_id and item['checkpoint_ref'])
        if inputs:
            checkpoint = c.journal._ingress_artifact(min(inputs,key=lambda item:item[0])[1])
            anchors = checkpoint.get('inputs') or []
            if (not anchors or checkpoint.get('id') != source_work_id or
                    checkpoint.get('authenticated_scope') != scope_ref):
                raise ValueError('HISTORICAL_GOAL_SOURCE_REQUIRED')
            anchor = anchors[0]
            source = self.sources.read_message(ctx, 'chat-current', anchor['message_ref'])
            goal = checkpoint.get('goal')
            if (not isinstance(goal,str) or not goal.strip() or digest(goal) != anchor.get('input_sha256') or
                    not source or source['content'] != goal or source['message_revision'] != anchor.get('message_revision')
                    or not 1 <= anchor['source_version_at_ingest'] <= source['source_version']):
                raise ValueError('HISTORICAL_GOAL_SOURCE_CHANGED')
        else:
            wake = next((row for row in view['events'] if row['kind'] == 'runtime_wake_received'
                         and row['wake_id'] == identity.get('wake_id')),None)
            if not wake or not callable(self.wake_verifier):
                raise ValueError('HISTORICAL_GOAL_SOURCE_REQUIRED')
            body = c.journal._ingress_artifact(wake['receipt'])
            if digest(body) != wake['payload_hash'] or self.wake_verifier(ctx,body['owner_receipt']) is not True:
                raise PermissionError('CURRENT_WAKE_RECEIPT_REQUIRED')
            goal = body['goal']
        return record,state,scope_ref,closed,goal

    @staticmethod
    def _summary_facts(*,source_work_id,closed_revision,close_event_ref,
                       scope_ref,goal,record,state):
        """Deterministic bounded facts; no model context, prompt or Raw body."""
        gaps=[dict(gap_id=gap_id,reason_ref=row.get('reason_ref'),
                   source_refs=list(row.get('source_refs') or []))
              for gap_id,row in sorted(state['gaps'].items())]
        tools=sorted((dict(tool_ref=call.get('tool_ref'),status=call.get('stage'))
                      for call in state['tools'].values()
                      if call.get('stage') in TERMINAL),
                     key=lambda item:(str(item['tool_ref']),str(item['status'])))
        work=record['work']
        return dict(schema='SUMMARY_WAKE_FACTS_V1',purpose=WORK_PURPOSE_SUMMARY,
            source_work_id=source_work_id,source_closed_revision=closed_revision,
            source_close_event_ref=close_event_ref,scope_ref=scope_ref,goal=goal,
            outcome=work.get('outcome'),close_reason_ref=work.get('close_reason_ref'),
            gaps=gaps,tools=tools)

    def build_summary_request(self,ctx,*,source_work_id,source_closed_revision,policy_ref):
        """Build one bounded Summary Wake request from a CLOSED source Work.

        Uses the same original Controller/Journal lock window as submission:
        the current context is required before and after the read, the source
        must be CLOSED at exactly ``source_closed_revision`` with an
        acknowledged close event, and it must not itself be a SUMMARIZATION
        Work. Facts <=8192 UTF-8 bytes are published as one original Journal
        artifact and bound by its hash; an over-budget request is an explicit
        hold with no artifact, never a silent truncation. No Wake, Task, model
        call, Raw row, permission or Outbox effect is created here.
        """
        c=self.controller
        if type(ctx) is not AuthContext:raise ValueError('ORIGINAL_AUTH_CONTEXT_REQUIRED')
        if type(source_work_id) is not str or not source_work_id:
            raise ValueError('SOURCE_WORK_ID_REQUIRED')
        if type(source_closed_revision) is not int or source_closed_revision<1:
            raise ValueError('CLOSED_SOURCE_REVISION_REQUIRED')
        if type(policy_ref) is not str or not policy_ref.strip():
            raise ValueError('BOUNDED_SUMMARY_POLICY_REQUIRED')
        self.require_context(ctx,'READ')
        with c.lock:
            self.require_context(ctx,'READ')
            if RuntimeScope.from_context(ctx)!=self.scope:
                raise ValueError('RUNTIME_SCOPE_MISMATCH')
            record,state,scope_ref,closed,goal=self._summary_source_cut(
                source_work_id,source_closed_revision,ctx)
            wake_id=self._summary_wake_id(source_work_id,source_closed_revision)
            facts=self._summary_facts(source_work_id=source_work_id,
                closed_revision=source_closed_revision,close_event_ref=closed['event_id'],
                scope_ref=scope_ref,goal=goal,record=record,state=state)
            raw=canonical(facts).encode()
            if len(raw)>SUMMARY_FACTS_MAX_BYTES:
                raise ValueError('SUMMARY_FACTS_OVER_BUDGET')
            expected=hashlib.sha256(raw).hexdigest()
            name='work_summaries/'+wake_id+'-facts.json'
            journal=c.journal;path=journal.root/name
            if path.exists():
                if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=expected:
                    raise ValueError('SUMMARY_FACTS_ARTIFACT_CONFLICT')
                reference=dict(ref=name,sha256=expected)
            else:
                reference=journal.artifact(name,facts)
            # Bind the exact bytes to the original Journal; the event id is the
            # artifact hash prefix, so a rebuild acknowledges instead of appends.
            journal.bind_artifact(reference)
            # Leave the original projection at this acknowledged cut; replay is
            # idempotent and appends no fact of its own.
            self.work_store.ensure_projected()
            self.require_context(ctx,'READ')
            return SummaryWakeRequestV1(source_work_id=source_work_id,
                source_closed_revision=source_closed_revision,
                source_close_event_ref=closed['event_id'],scope_ref=scope_ref,
                purpose=WORK_PURPOSE_SUMMARY,facts_manifest_ref=reference['ref'],
                facts_sha256=reference['sha256'],policy_ref=policy_ref,
                wake_id=wake_id,facts=facts)

    def _summary_wake_delegate(self):
        """Original Task/Card verifier for every non-Summary Wake receipt."""
        delegate=getattr(self,'_summary_wake_previous_verifier',None)
        if delegate is None:delegate=getattr(self,'wake_verifier',None)
        if delegate is None:return None
        if getattr(delegate,'__func__',None) is RuntimeAssembly.verify_summary_wake:
            return None
        return delegate

    @reads_trace_v2
    def verify_summary_wake(self,ctx,owner_receipt):
        """Re-verify one Summary Wake request against the current source.

        Each call returns to the original Work projection, the original
        Journal close event and the current authorization, then re-derives the
        facts and compares them with the recorded artifact bytes. A revoked
        scope, a different/superseded close revision, a forged artifact or
        hash, a summary-of-summary source and any other-purpose receipt return
        False without raising. Never appends, never sends, never re-executes.
        """
        if type(owner_receipt) is not dict or owner_receipt.get('purpose')!=WORK_PURPOSE_SUMMARY:
            delegate=self._summary_wake_delegate()
            if not callable(delegate):return False
            try:return delegate(ctx,owner_receipt) is True
            except Exception:return False
        if type(ctx) is not AuthContext:return False
        c=self.controller
        try:self.require_context(ctx,'READ')
        except Exception:return False
        with c.lock:
            try:
                self.require_context(ctx,'READ')
                origin=self._wake_origin_ref(ctx)
                if origin is None and RuntimeScope.from_context(ctx)!=self.scope:return False
                if origin is not None and ctx.purpose!=WORK_PURPOSE_SUMMARY:return False
                if owner_receipt.get('schema')!=SUMMARY_WAKE_REQUEST_SCHEMA:return False
                # The receipt shape is fixed: an extra or missing field is a
                # different request, not an accepted extension.
                if set(owner_receipt)!={ 'schema','source_work_id','source_closed_revision',
                        'source_close_event_ref','scope_ref','purpose','facts_manifest_ref',
                        'facts_sha256','policy_ref','wake_id','facts'}:
                    return False
                source_work_id=owner_receipt.get('source_work_id')
                closed_revision=owner_receipt.get('source_closed_revision')
                if type(source_work_id) is not str or not source_work_id:return False
                if type(closed_revision) is not int or closed_revision<1:return False
                if owner_receipt.get('wake_id')!=self._summary_wake_id(source_work_id,closed_revision):
                    return False
                if owner_receipt.get('scope_ref')!=digest(c._integration_scope):return False
                policy_ref=owner_receipt.get('policy_ref')
                if type(policy_ref) is not str or not policy_ref.strip():return False
                record,state,scope_ref,closed,goal=self._summary_source_cut(
                    source_work_id,closed_revision,ctx)
                if owner_receipt.get('source_close_event_ref')!=closed['event_id']:
                    return False
                facts=self._summary_facts(source_work_id=source_work_id,
                    closed_revision=closed_revision,close_event_ref=closed['event_id'],
                    scope_ref=scope_ref,goal=goal,record=record,state=state)
                sha=hashlib.sha256(canonical(facts).encode()).hexdigest()
                if (owner_receipt.get('facts_sha256') != sha or
                        canonical(owner_receipt['facts']) != canonical(facts)):
                    return False
                reference=owner_receipt.get('facts_manifest_ref')
                if type(reference) is not str or not reference:return False
                if Path(reference).is_absolute() or '..' in Path(reference).parts:
                    return False
                path=c.journal.root/reference
                if not path.is_file() or path.is_symlink():return False
                if hashlib.sha256(path.read_bytes()).hexdigest()!=sha:return False
                if json.loads(path.read_text(encoding='utf-8'))!=facts:return False
                return True
            except Exception:return False

    @staticmethod
    def _summary_work_goal(summary_request):
        """Deterministic bounded goal: the frozen facts, never a history dump."""
        return SUMMARY_WORK_GOAL+'\n'+canonical(summary_request['facts'])

    def _install_summary_wake_verifier(self):
        """Compose the Owner-side summary verifier with the existing Wake chain.

        The original Controller re-verifies a Wake receipt on *every* context
        admission of the created Work, not only at submission, so the summary
        receipt cannot be trusted for one call window. Installing the composed
        verifier adds a branch only: summary receipts are re-derived from the
        original source cut by ``verify_summary_wake``, and every other receipt
        is delegated to the verifier that was already installed, unchanged.
        Idempotent; returns the verifier now in force.
        """
        current=getattr(self,'wake_verifier',None)
        if getattr(current,'__func__',None) is RuntimeAssembly.verify_summary_wake:
            return current
        self._summary_wake_previous_verifier=current
        self.wake_verifier=self.verify_summary_wake
        return self.wake_verifier

    def submit_summary_work(self,envelope=None,*,source_work_id,ctx=None,summary_request=None):
        if envelope is None:
            return self._submit_internal_summary(source_work_id=source_work_id,
                ctx=ctx,summary_request=summary_request)
        if ctx is not None or summary_request is not None:
            raise ValueError('SUMMARY_ENVELOPE_AND_INTERNAL_REQUEST_EXCLUSIVE')
        c=self.controller
        with c.lock:
            trace=c.work_trace_bridge
            if trace is None or not trace.authorize_work(source_work_id) or not trace.is_closed(source_work_id):raise PermissionError('CURRENT_CLOSED_SOURCE_WORK_REQUIRED')
            c._pending_purpose=dict(kind='SUMMARIZATION',source_work_id=source_work_id)
            try:result=self.submit(envelope)
            finally:c._pending_purpose=None
            if result['status']=='HANDLED':
                trace.trace.link_work(work_id=result['work_id'],old_work_id=source_work_id,edge_id='summary-of:'+result['work_id'],relation='DERIVED_FROM',source_refs=['work:'+source_work_id],authority_check_ref='CURRENT_ORIGINAL_AUTH_CONTEXT',authorize=trace.authorize_work,event_id='summary-lineage:'+result['work_id'])
            return result

    def _submit_internal_summary(self,*,source_work_id,ctx,summary_request):
        """Create the one derived summary Work through the original Wake.

        The internal branch replaces the platform envelope with the context and
        the frozen W19-WORK-03 receipt; the two are never mixed. Every identity
        is re-derived here (Wake id, scope, closed source), the original Wake
        admission and its verifier still decide, and the same receipt replayed
        returns the stored Work instead of a second one. No new Task, loop,
        store, permission or send is created.
        """
        if type(ctx) is not AuthContext:raise ValueError('ORIGINAL_AUTH_CONTEXT_REQUIRED')
        self.require_context(ctx,'READ')
        if self._wake_origin_ref(ctx) is not None and ctx.purpose!=WORK_PURPOSE_SUMMARY:
            raise PermissionError('CURRENT_SUMMARY_OWNER_PURPOSE_REQUIRED')
        if type(summary_request) is not SummaryWakeRequestV1:
            raise ValueError('FROZEN_SUMMARY_WAKE_REQUEST_REQUIRED')
        if type(source_work_id) is not str or not source_work_id:
            raise ValueError('SOURCE_WORK_ID_REQUIRED')
        request=summary_request.to_dict()
        if request.get('source_work_id')!=source_work_id:
            raise ValueError('SUMMARY_REQUEST_SOURCE_MISMATCH')
        if request.get('purpose')!=WORK_PURPOSE_SUMMARY:
            raise ValueError('SUMMARY_PURPOSE_REQUIRED')
        # The goal is built from these inline facts, so they must be exactly the
        # bytes the recorded hash covers; the Wake verifier then proves that hash
        # is the original source cut. Either check alone would let a caller bind
        # a different bounded payload to the same identity.
        facts=request.get('facts')
        if type(facts) is not dict:
            raise ValueError('SUMMARY_FACTS_REQUIRED')
        if hashlib.sha256(canonical(facts).encode()).hexdigest()!=request.get('facts_sha256'):
            raise ValueError('SUMMARY_FACTS_DIGEST_MISMATCH')
        revision=request.get('source_closed_revision')
        if type(revision) is not int or revision<1:
            raise ValueError('CLOSED_SOURCE_REVISION_REQUIRED')
        if request.get('wake_id')!=self._summary_wake_id(source_work_id,revision):
            raise ValueError('SUMMARY_WAKE_ID_MISMATCH')
        c=self.controller;trace=c.work_trace_bridge
        if trace is None:raise ValueError('EXPLICIT_WORK_TRACE_REQUIRED')
        if request.get('scope_ref')!=digest(c._integration_scope):
            raise ValueError('SUMMARY_SOURCE_SCOPE_MISMATCH')
        if not trace.is_closed(source_work_id):
            raise PermissionError('CURRENT_CLOSED_SOURCE_WORK_REQUIRED')
        goal=self._summary_work_goal(request)
        with c.lock:
            self._install_summary_wake_verifier()
            c._pending_purpose=dict(kind='SUMMARIZATION',source_work_id=source_work_id)
            try:
                result=self.submit_wake(ctx,wake_id=request['wake_id'],
                    goal=goal,owner_receipt=request)
            finally:c._pending_purpose=None
            if result['status']=='HANDLED':
                trace.trace.link_work(work_id=result['work_id'],old_work_id=source_work_id,edge_id='summary-of:'+result['work_id'],relation='DERIVED_FROM',source_refs=['work:'+source_work_id],authority_check_ref='CURRENT_ORIGINAL_AUTH_CONTEXT',authorize=trace.authorize_work,event_id='summary-lineage:'+result['work_id'])
            return result

    def close(self):
        from threading import current_thread
        if current_thread() is not self._resource_thread:
            raise RuntimeError('RUNTIME_RESOURCE_OWNER_THREAD_REQUIRED')
        loop = self.controller.execution_loop
        if not loop._entry.acquire(blocking=False):
            raise RuntimeError('LOCAL_CALL_STILL_RUNNING')
        try:
            host = self._schema_host
            binding = host._bindings.get(self.scope) if host is not None else None
            jobs = binding.preprocessing_binding if binding is not None else None
            if jobs is not None:
                jobs.close()
                # cancel() cannot stop an already running user of the borrowed connections.
                if jobs.future is not None and not jobs.future.done():
                    raise RuntimeError('LOCAL_CALL_STILL_RUNNING')
            self._close_resources()
        finally:
            loop._entry.release()

    def _close_resources(self):
        error=None
        attached=getattr(self,'_owner_ports',None)
        closers=[self.controller.close]
        for name,owner in (('sources',self.sources),('journal',self.controller.journal),
                           ('work_store',getattr(self,'work_store',None))):
            if attached is None or name in attached.owned_resources:
                closers.append(getattr(owner,'close',lambda:None))
        for closer in closers:
            try:closer()
            except BaseException as exc:
                if error is None:error=exc
        with self.controller.journal._mutex:
            if self.controller.journal._schema_runtime is self:
                bridge=self.controller.work_trace_bridge
                if (error is None and self.controller.journal._receipt_bridge is bridge
                        and bridge is not None and bridge.controller is self.controller
                        and bridge.journal is self.controller.journal
                        and bridge.store is getattr(self,'work_store',None)):
                    # The original coordinator has closed under its Loop entry
                    # exclusion. Borrowed Journal/Store owners survive, while
                    # this retired Bridge loses its exclusive writer registration.
                    self.controller.journal._receipt_bridge = None
                self.controller.journal._schema_runtime = None
        if attached is not None:
            if getattr(self.sources,'trace_observer',None)==self.controller.work_trace_bridge.observe_source:
                self.sources.trace_observer=self._previous_trace_observer
            if getattr(self.sources,'_attached_runtime',None) is self:
                del self.sources._attached_runtime
        try:
            if self._writer is not None:
                try:release_file_lock(self._writer.fileno())
                finally:self._writer.close()
        finally:self._writer=None
        if error is not None:raise error


_REGISTERED_TASK_READERS = (RuntimeAssembly.task_obligation_basis, RuntimeAssembly.reviewable_result)
_M11_VISIBLE_READER=RuntimeAssembly.read_m11_visible_result
_M11_CLARIFICATION_READER = RuntimeAssembly.read_m11_clarification

_TASK_OUTCOME_CONTROLLER_READERS = (
    Controller.accept_task_outcome, Controller.task_outcome_view, Controller.work_listener_view,
    Controller.restore_checkpoint, Controller.current_task_obligations)
_TASK_OUTCOME_JOURNAL_READERS = (
    Journal._load, Journal.event, Journal.committed_ingress_view, Journal._validate_task_outcome_history)
_TASK_OUTCOME_PURE_READERS = tuple((n, getattr(_next_call_controller_module, n))
    for n in ('validate_task_outcome_row', 'fold_task_outcomes', '_task_time_ms'))
_TASK_OUTCOME_RUNTIME_READER = RuntimeAssembly.require_task_outcome_readers
_SELECTED_CONTEXT_READER = RuntimeAssembly.refresh_selected_input_context
_TASK_LISTENER_RUNTIME_READERS = (
    RuntimeAssembly._work_listener_origin, RuntimeAssembly._work_listener_inputs,
    RuntimeAssembly.current_incremental_admission, RuntimeAssembly._require_incremental_claim)
_TASK_LISTENER_POSITION_READER = RuntimeAssembly._listener_position

_COMPLETION_CONTROLLER_READERS=(Controller._completion_state,Controller.completion_view,
    Controller.accept_business_completion,Controller.view,Controller.restore_checkpoint)
_COMPLETION_JOURNAL_READERS=(Journal._load,Journal.event,Journal.committed_ingress_view,Journal._validate_completion_history)
_COMPLETION_LOOP_READERS=(_TaskExecutionLoop._step,)
_COMPLETION_PURE_READERS=tuple((n,getattr(_next_call_controller_module,n))
    for n in ('_completion_relative_ref','_completion_sha','validate_completion_task_ref','validate_completion_item','_completion_identity','evaluate_completion','completion_items','validate_completion_row','deliverable_reference','fold_completions'))
_COMPLETION_RUNTIME_READER=RuntimeAssembly.require_completion_readers

_CURRENT_READ_CONTROLLER_READERS=(Controller.current_read_view,Controller.view,Controller.restore_checkpoint)
_CURRENT_READ_JOURNAL_READERS=(Journal._load,Journal.event,Journal.committed_ingress_view,Journal._validate_current_read_history)
_CURRENT_READ_LOOP_READERS=(_TaskExecutionLoop._step,)
_CURRENT_READ_RUNTIME_READER=RuntimeAssembly.require_current_read_readers

_PLAN_CONTROL_CONTROLLER_READERS=(
    Controller.current_plan,Controller.accept_light_plan,Controller.bind_plan_call,
    Controller.accept_typed_stop,Controller.apply_stop_fences,Controller.restore_checkpoint,
    Controller.view,Controller._projected_input_dependencies)
_PLAN_CONTROL_JOURNAL_READERS=(
    Journal._load,Journal.event,Journal.committed_ingress_view,Journal._validate_plan_control_history)
_PLAN_CONTROL_LOOP_READERS=(_TaskExecutionLoop._step,)
_PLAN_CONTROL_PURE_READERS=tuple((n,getattr(_next_call_controller_module,n))
    for n in ('validate_light_plan_proposal','validate_plan_reference','plan_reference',
              'validate_stop_command','validate_plan_control_row','fold_plan_controls'))

_PLAN_CONTROL_RUNTIME_READER=RuntimeAssembly.require_plan_control_readers
_CALL_CLAIM_RUNTIME_READER=RuntimeAssembly.require_call_claim_readers
_NEXT_CALL_RUNTIME_READER=RuntimeAssembly.require_next_call_readers

def make_runtime(root,*,authority,adapter,scope,initial_context,provider,directory_factory,executor_factory=None,reopen=False,decision_protocol=None,dependency_validators=None,work_trace=False,context_compiler_factory=None,wake_verifier=None,episode_verifier=None,borrowed_shard_store=None,source_receipt_authority=None,prepare_source_context=None,checkpoint_wake_owner=None):
    """Borrow the original Authority/Governance connection; caller closes it.

    Runtime root is a host-selected isolated capture archive, never the legacy
    production database. No live SDK/event listener or provider is constructed.
    """
    if episode_verifier is not None and not callable(episode_verifier):raise ValueError('ORIGINAL_HOST_OUTCOME_VERIFIER_REQUIRED')
    if type(scope) is not RuntimeScope or scope!=RuntimeScope.from_context(initial_context):raise ValueError('EXACT_RUNTIME_SCOPE_REQUIRED')
    if (adapter.binding!=authority.binding or not adapter.owns(initial_context.envelope)
            or initial_context.principal_id!=initial_context.envelope.sender_id
            or initial_context.member_id!=initial_context.envelope.sender_id
            or initial_context.conversation_ref!=initial_context.envelope.chat_id
            or initial_context.audience_ref!=initial_context.conversation_ref
            or initial_context.chat_type!=initial_context.envelope.chat_type
            or initial_context.request_id!=initial_context.envelope.event_id):
        raise ValueError('ADAPTER_AUTHORITY_MISMATCH')
    d=authority.authorize(initial_context,'READ',initial_context.conversation_ref)
    if not authority.valid_decision(d,initial_context,'READ',initial_context.conversation_ref) or d.effective_decision!='ALLOW':raise ValueError('CURRENT_INITIAL_CONTEXT_REQUIRED')
    root=Path(root)
    if not root.is_absolute() or '..' in root.parts:raise ValueError('ISOLATED_ABSOLUTE_ROOT_REQUIRED')
    for part in [root,*root.parents]:
        if part.is_symlink():raise ValueError('RUNTIME_SYMLINK_REJECTED')
    # Existing capture admission is checked before mkdir/lock open. An existing
    # Workspace or its parent is never silently converted to a capture archive.
    descriptor=dict(scope=list(scope.key),policy_hash=authority.policy.fingerprint)
    if borrowed_shard_store is not None:
        from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore
        if type(borrowed_shard_store) is not ChatShardStore:
            raise ValueError('ORIGINAL_BORROWED_CHAT_SHARD_OWNER_REQUIRED')
        descriptor['borrowed_source']=dict(root=str(borrowed_shard_store.root.resolve()),
            namespace=list(borrowed_shard_store.namespace.key),source_ref='chat-current',
            chat_id=initial_context.conversation_ref)
    if reopen:
        path=root/'runtime_scope.json'
        if not root.is_dir() or not path.is_file():raise ValueError('EXISTING_CAPTURE_SCOPE_REQUIRED')
        if path.is_symlink() or path.stat().st_nlink!=1:raise ValueError('RUNTIME_SCOPE_SUBSTITUTION_HOLD')
        if json.loads(path.read_text())!=descriptor:raise ValueError('RECOVERY_SCOPE_MISMATCH')
    for name in ('.writer.lock','journal','journal/events.jsonl','journal/checkpoints','journal/observations'):
        path=root/name
        if path.is_symlink() or path.is_file() and path.stat().st_nlink!=1:
            raise ValueError('RUNTIME_SYMLINK_OR_HARDLINK_REJECTED')
    root.mkdir(parents=True,exist_ok=reopen)
    for name in ('.writer.lock','runtime_scope.json','journal','journal/events.jsonl','journal/checkpoints','journal/observations'):
        if (root/name).is_symlink():raise ValueError('RUNTIME_SYMLINK_REJECTED')
    writer=(root/'.writer.lock').open('a+b')
    try:
        acquire_file_lock(writer.fileno(), non_blocking=True)
        path=root/'runtime_scope.json'
        if reopen:
            if json.loads(path.read_text())!=descriptor:raise ValueError('RECOVERY_SCOPE_MISMATCH')
            journal=Journal(root/'journal',resume=True)
        else:
            durable_publish(path,canonical(descriptor).encode());journal=Journal(root/'journal')
        sources=RuntimeSources(root/'sources',authority=authority,adapter=adapter,initial_context=initial_context,reopen=reopen,
            borrowed_shard_store=borrowed_shard_store,source_receipt_authority=source_receipt_authority,
            prepare_source_context=prepare_source_context)
        for ref,validator in (dependency_validators or {}).items():sources.bind_result_domain(ref,validator)
        directory=directory_factory(sources)
        executor=executor_factory(sources,directory,journal) if executor_factory else ReadExecutor(sources,directory,journal)
        c=Controller(sources,directory,executor,provider,journal)
        if context_compiler_factory is not None:c.context_compiler=context_compiler_factory(sources)
        if work_trace:
            from xcsoa_runtime.workspace.work_records import WorkRecordsV2
            from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
            work_store=WorkRecordsV2(root/'Workspace',journal,candidate_label='R3_M1_ISOLATED')
            c.work_trace_bridge=WorkTraceBridge(c,work_store,recover=False)
            executor.work_trace_bridge=c.work_trace_bridge
            sources.trace_observer=c.work_trace_bridge.observe_source
        runtime=RuntimeAssembly();runtime.scope=scope;runtime.authority=authority;runtime.adapter=adapter
        runtime.sources=sources;runtime.controller=c;runtime._writer=writer
        runtime.work_store=work_store if work_trace else None
        runtime.wake_verifier=wake_verifier
        runtime.episode_verifier=episode_verifier
        c._runtime=runtime;c._integration_scope=scope.key;c._shared_budget=True
        runtime._bind_origin_projection()
        c.protocol=decision_protocol if decision_protocol is not None else DecisionProtocol('WP3-C0');c.protocol.usage=c.usage
        journal._schema_runtime = runtime
        runtime._task_reader_structural_replay = True  # cold construction, never dispatch
        runtime.require_schema(read_only=True)
        if work_trace and not journal._has_ingress:
            c.work_trace_bridge.recover()
        if reopen:
            view=_projection_view(journal, borrowed=journal._mutex._is_owned())
            if journal._has_ingress:
                progress=work_store.ensure_projected(cut=view['cut'])
                if progress['status']=='PROJECTION_PENDING':raise ProjectionPending(progress['reason'])
            for ref in runtime._platform_checkpoints(view,journal).values():
                c._restore_checkpoint(ref,initial_context,checkpoint_wake_owner=checkpoint_wake_owner)
        if reopen and work_trace and not journal._has_ingress:work_store.ensure_projected()
        runtime._task_reader_structural_replay = False
        return runtime
    except BaseException:
        # Preserve the construction error while releasing every acquired Owner.
        for name in ('work_store','sources','journal'):
            if name in locals():
                try:locals()[name].close()
                except BaseException:pass
        try:release_file_lock(writer.fileno())
        finally:writer.close()
        raise


def _is_legacy_session_oneliner_file(journal_root, path):
    """Admit only pre-fix 02:00 SESSION_ONELINER_V1 sidecars without relaxing journal integrity."""
    try:
        rel = path.relative_to(journal_root)
    except ValueError:
        return False
    if (len(rel.parts) != 2 or rel.parts[0] != 'oneliners'
            or not rel.parts[1].startswith('work-') or not rel.parts[1].endswith('.json')):
        return False
    if path.is_symlink():
        return False
    try:
        st = path.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not (0 < st.st_size <= 4096):
            return False
        doc = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return False
    expected_wid = rel.parts[1][:-5]
    return (
        type(doc) is dict
        and set(doc.keys()) == {'schema', 'work_id', 'date_key', 'one_line_summary', 'turns'}
        and doc.get('schema') == 'SESSION_ONELINER_V1'
        and doc.get('work_id') == expected_wid
        and isinstance(doc.get('date_key'), str) and bool(doc['date_key'])
        and isinstance(doc.get('one_line_summary'), str)
        and type(doc.get('turns')) is int and doc['turns'] >= 1
    )


def _verify_work_archive(root, journal, store, candidate_label, stream_id, pins, qualify=None):
    allowed={'work_records.sqlite','work_gaps.sqlite','work_relations.sqlite','CANDIDATE_MANIFEST.json','journal'}
    if (root/'output.sqlite').exists():
        # An arbitrary additional database remains a rejection. Only this
        # stream's original Output Owner can qualify its immutable body store.
        store.open_output_records(create=False)
        allowed.add('output.sqlite')
    if (type(pins) is not tuple or len(pins)>1 or any(type(pin) is not ExternalMetadataPin
            or pin.name!='.DS_Store' for pin in pins)):
        raise ValueError('EXPLICIT_EXTERNAL_METADATA_PIN_REQUIRED')
    for pin in pins:
        path=root/pin.name
        if not path.exists() or path.is_symlink():raise ValueError('EXTERNAL_METADATA_CHANGED_HOLD')
        st=path.stat()
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1
                or (st.st_size,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)!=(pin.size,pin.mode,pin.uid,pin.gid)
                or hashlib.sha256(path.read_bytes()).hexdigest()!=pin.sha256):
            raise ValueError('EXTERNAL_METADATA_CHANGED_HOLD')
        allowed.add(pin.name)
    if {x.name for x in root.iterdir()}!=allowed:raise ValueError('UNKNOWN_OR_MISSING_WORKSPACE_ENTRY_HOLD')
    for path in root.rglob('*'):
        if path.is_symlink() or not (path.is_dir() or path.is_file()) or path.is_file() and path.stat().st_nlink!=1:
            raise ValueError('OWNER_PATH_SUBSTITUTION_HOLD')
    binding=store.binding
    if (binding['schema']!='work-storage.v2' or binding['phase']!='READY'
            or binding['candidate_label']!=candidate_label or binding['stream_id']!=stream_id
            or binding['active_root']!=str(root) or binding['journal_root']!=str(journal.root)
            or json.loads((root/'CANDIDATE_MANIFEST.json').read_text())!=binding):
        raise ValueError('OWNER_MANIFEST_BINDING_HOLD')
    view=_projection_view(journal, borrowed=journal._mutex._is_owned())
    rows=view['events']
    if qualify is not None:
        qualify(rows)
    referenced={'events.jsonl','writer.lock'}
    def references(value):
        if isinstance(value,dict):
            if {'ref','sha256'}<=value.keys():referenced.add(value['ref'])
            for item in value.values():references(item)
        elif isinstance(value,(list,tuple)):
            for item in value:references(item)
    # File inventory includes immutable proposals, independently of their semantic effect.
    references(journal._rows)
    if any(str(x.relative_to(journal.root)) not in referenced
           and not _is_legacy_session_oneliner_file(journal.root, x)
           for x in journal.root.rglob('*') if x.is_file()):
        raise ValueError('UNKNOWN_JOURNAL_ENTRY_HOLD')
    # Original Owner validates prefix/schema/content/artifacts. This opens no
    # new Writer and performs no replay or repair on a rejected attachment.
    store._verify_prefixes(journal._rows,view)
    return dict(cut=view['cut'], prefix_sha256=view['prefix_sha256'],
                work_scopes=frozenset((r.get('scope_ref'), r.get('member_id'))
                                      for r in rows if r['kind'] == 'WORK_CREATED'),
                has_summary=any(r['kind'] == 'WORK_CREATED' and r.get('purpose_kind') == 'SUMMARIZATION'
                                for r in rows),
                checkpoints=tuple((wid, ref['ref'], ref['sha256'])
                                  for wid, ref in RuntimeAssembly._platform_checkpoints(view, journal).items()))


def _archive_stamp(root):
    marks = []
    for path in (root, *root.rglob('*')):
        info = path.lstat()
        marks.append((path.relative_to(root), info.st_dev, info.st_ino, info.st_mode,
                      info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    return frozenset(marks)


@dataclass(frozen=True)
class _PreparedWorkArchive:
    root: Path
    label: str
    stream_id: str
    binding_sha256: str
    owner: int
    files: frozenset
    facts: MappingProxyType


def prepare_work_archive(root, journal, store, *, candidate_label):
    """Verify already-open Work storage before any authenticated stream can deliver."""
    from threading import get_ident
    from xcsoa_runtime.workspace.work_records import WorkRecordsV2

    root = Path(root)
    if (type(journal) is not Journal or type(store) is not WorkRecordsV2 or store.journal is not journal
            or store.root != root or journal.root != root/'journal' or root != root.resolve()
            or journal._work_records is not store or journal._schema_runtime is not None):
        raise ValueError('EXACT_EXISTING_WORK_ARCHIVE_REQUIRED')
    with journal._mutex:
        stream_id = store.binding['stream_id']
        before = _archive_stamp(root)
        facts = _verify_work_archive(root, journal, store, candidate_label, stream_id, ())
        # Keep the verified Work owner and its disposable fold together. A
        # post-restore append can then project from the existing durable offset.
        offsets = store._checked_offsets()
        store._start_fold(min(offsets.values()))
        if before != _archive_stamp(root):
            raise ValueError('PREPARED_WORK_ARCHIVE_CHANGED')
        prepared = _PreparedWorkArchive(root, candidate_label, stream_id, digest(store.binding),
                                        get_ident(), before, MappingProxyType(facts))
        store._prepared_archive = prepared
        return prepared


def _confirm_prepared_archive(p, root):
    from threading import get_ident

    prepared, journal, store = p.prepared_archive, p.journal, p.work_store
    if (type(prepared) is not _PreparedWorkArchive or getattr(store, '_prepared_archive', None) is not prepared
            or prepared.owner != get_ident() or prepared.root != root or prepared.label != p.candidate_label
            or prepared.stream_id != p.stream_id or p.external_metadata or journal._work_records is not store
            or journal._schema_runtime is not None):
        raise ValueError('EXACT_PREPARED_WORK_ARCHIVE_REQUIRED')
    with journal._mutex:
        journal._verify_disk_prefix()
        if (prepared.facts['cut'] != len(journal._rows)
                or prepared.facts['prefix_sha256'] != journal._prefix_hashes[-1]
                or prepared.binding_sha256 != digest(store.binding)
                or prepared.files != _archive_stamp(root)):
            raise ValueError('PREPARED_WORK_ARCHIVE_CHANGED')
    return prepared.facts


def attach_runtime(root,*,authority,adapter,scope,initial_context,provider,
                   directory_factory,owner_ports,executor_factory=None,
                   decision_protocol=None,context_compiler_factory=None,
                   wake_verifier=None,episode_verifier=None,checkpoint_wake_owner=None):
    """Attach one bounded coordinator to already open, explicitly bound Owners.

    root is the Workspace itself. All identity/path/scope checks precede any
    factory, replay, checkpoint or callback installation. This is not a Writer
    opener or a production activation API. The host owns port qualification.
    """
    from xcsoa_runtime.workspace.work_records import WorkRecordsV2
    from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
    p=owner_ports;root=Path(root)
    if episode_verifier is not None and not callable(episode_verifier):raise ValueError('ORIGINAL_HOST_OUTCOME_VERIFIER_REQUIRED')
    if type(p) is not RuntimeOwnerPorts or type(scope) is not RuntimeScope:
        raise ValueError('EXPLICIT_ORIGINAL_OWNER_PORTS_REQUIRED')
    if type(p.sources) is not RuntimeSources or type(p.journal) is not Journal or type(p.work_store) is not WorkRecordsV2:
        raise ValueError('EXACT_EXISTING_OWNER_TYPES_REQUIRED')
    if (scope!=RuntimeScope.from_context(initial_context) or p.scope!=scope
            or p.sources.authority is not authority or p.sources.adapter is not adapter
            or adapter.binding!=authority.binding):raise ValueError('OWNER_SCOPE_BINDING_MISMATCH')
    if (type(p.owned_resources) is not tuple or len(set(p.owned_resources))!=len(p.owned_resources)
            or not set(p.owned_resources)<={'sources','journal','work_store'}):
        raise ValueError('EXPLICIT_CLOSE_OWNERSHIP_REQUIRED')
    if not root.is_absolute() or '..' in root.parts or root!=root.resolve() or root!=Path(p.workspace_root):
        raise ValueError('EXACT_WORKSPACE_ROOT_REQUIRED')
    if not root.is_dir() or any(x.is_symlink() for x in (root,*root.parents)):
        raise ValueError('EXISTING_WORKSPACE_ROOT_REQUIRED')
    store=p.work_store;journal=p.journal
    if (store.journal is not journal or store.root!=root or journal.root!=root/'journal'
            or getattr(p.sources,'_attached_runtime',None) is not None):
        raise ValueError('OWNER_ROOT_OR_ATTACHMENT_MISMATCH')
    def qualify_source():
        p.sources.require(initial_context)
        if RuntimeSources.scope_key(p.sources.context()) != scope.key:
            raise ValueError('SOURCE_CURRENT_SCOPE_REQUIRED')

    scope_identity = (digest(scope.key), initial_context.member_id)
    if p.prepared_archive is None:
        def qualify_unprepared(rows):
            if any((r.get('scope_ref'), r.get('member_id')) != scope_identity
                   for r in rows if r['kind'] == 'WORK_CREATED'):
                raise ValueError('EXISTING_WORK_SCOPE_BINDING_HOLD')
            qualify_source()

        facts = _verify_work_archive(root, journal, store, p.candidate_label, p.stream_id,
                                    p.external_metadata, qualify=qualify_unprepared)
    else:
        facts = _confirm_prepared_archive(p, root)
        if facts['work_scopes'] - {scope_identity}:
            raise ValueError('EXISTING_WORK_SCOPE_BINDING_HOLD')
        qualify_source()
    p.sources.require(initial_context)
    directory=directory_factory(p.sources)
    executor=executor_factory(p.sources,directory,journal) if executor_factory else ReadExecutor(p.sources,directory,journal)
    c=Controller(p.sources,directory,executor,provider,journal)
    if context_compiler_factory is not None:c.context_compiler=context_compiler_factory(p.sources)
    runtime=RuntimeAssembly();runtime.scope=scope;runtime.authority=authority;runtime.adapter=adapter
    runtime.sources=p.sources;runtime.controller=c;runtime._writer=None
    runtime.work_store=store;runtime.wake_verifier=wake_verifier;runtime._owner_ports=p
    runtime.episode_verifier=episode_verifier
    runtime._previous_trace_observer=getattr(p.sources,'trace_observer',None)
    c._runtime=runtime;c._integration_scope=scope.key;c._shared_budget=True
    if getattr(authority, "has_registered_replies", False):
        c.task_obligation_owner = runtime
    runtime._bind_origin_projection()
    c.protocol=decision_protocol if decision_protocol is not None else DecisionProtocol('WP3-C0');c.protocol.usage=c.usage
    c.work_trace_bridge=WorkTraceBridge(c,store,recover=False)

    try:
        runtime.require_trace_readers()
        latest = {wid: dict(ref=ref, sha256=sha) for wid, ref, sha in facts['checkpoints']}
        restore_cache = {}
        runtime._archive_restore_projection = restore_cache
        if facts['has_summary']:
            runtime._install_summary_wake_verifier()
        # Validate resumable checkpoints while the coordinator is detached.
        # CLOSED goals are read through their committed input without caching a Work.
        runtime._validating_checkpoints=True
        restore_cache['_attach_runtime_pass1']=True
        try:
            with _open_restore_shard_snapshot(p.sources, journal, initial_context, latest):
                for wid,ref in latest.items():
                    checkpoint=c._restore_checkpoint(ref,initial_context,_validate_only=True,checkpoint_wake_owner=checkpoint_wake_owner)
                    if checkpoint['id']!=wid:raise ValueError('CHECKPOINT_WORK_ID_MISMATCH')
                    c.works[wid]=checkpoint
        finally:
            restore_cache.pop('_attach_runtime_pass1', None)
            c.works.clear()
            runtime._validating_checkpoints=False
        p.sources.require(initial_context)
        del runtime._archive_restore_projection
        if p.prepared_archive is not None:
            _confirm_prepared_archive(p, root)
            del store._prepared_archive
        elif journal.committed_ingress_view()['prefix_sha256'] != facts['prefix_sha256']:
            raise ValueError('OWNER_CUT_CHANGED_DURING_ATTACH_ADMISSION')
        journal._schema_runtime = runtime
        runtime.require_schema(read_only=True)
        if journal._has_ingress:
            progress=store.ensure_projected(cut=facts['cut'])
            if progress['status']=='PROJECTION_PENDING':raise ProjectionPending(progress['reason'])
        else:c.work_trace_bridge.recover()
        executor.work_trace_bridge=c.work_trace_bridge
        p.sources.trace_observer=c.work_trace_bridge.observe_source;p.sources._attached_runtime=runtime
        runtime._archive_restore_projection = restore_cache
        try:
            with _open_restore_shard_snapshot(p.sources, journal, initial_context, latest):
                for ref in latest.values():
                    c._restore_checkpoint(ref,initial_context,checkpoint_wake_owner=checkpoint_wake_owner)
        finally:
            del runtime._archive_restore_projection
        if not journal._has_ingress:store.ensure_projected()
        return runtime
    except BaseException:
        # Ports were accepted; release only the coordinator and callbacks here.
        # The original host retains handles and any acknowledged uncertainty.
        with journal._mutex:
            if journal._schema_runtime is runtime:journal._schema_runtime=None
            if journal._receipt_bridge is c.work_trace_bridge:journal._receipt_bridge=None
        c.close()
        if getattr(p.sources,'trace_observer',None)==c.work_trace_bridge.observe_source:
            p.sources.trace_observer=runtime._previous_trace_observer
        if getattr(p.sources,'_attached_runtime',None) is runtime:del p.sources._attached_runtime
        raise

RuntimeAssembly._background_readers = (RuntimeAssembly._background_basis, RuntimeAssembly.issue_background, RuntimeAssembly.require_background_identity,)


@contextmanager
def _open_restore_shard_snapshot(sources, journal, ctx, latest):
    """Share one read-only L1 SQLite snapshot across multi-checkpoint cold attach when pre-authorized."""
    shard_store = getattr(sources, 'shard_store', None)
    if (
        len(latest) < 2
        or shard_store is None
        or not hasattr(shard_store, '_read_release_anchors')
        or ctx is None
    ):
        yield
        return
    sem = getattr(journal, '_semantic', None)
    by_kind = sem.get('by_kind', {}) if isinstance(sem, dict) else {}
    refs = {
        r['message_ref']
        for k in ('input', 'SUPPLEMENT_RECEIVED', 'WORK_CREATED')
        for r in by_kind.get(k, ())
        if isinstance(r.get('message_ref'), str) and r['message_ref']
    }
    if not refs:
        yield
        return
    try:
        shard_store.authorize(ctx, 'chat-current', 'metadata')
        shard_store.authorize(ctx, 'chat-current', 'content')
        cm = shard_store._read_release_anchors(ctx, 'chat-current', refs)
    except (PermissionError, ValueError, OSError, sqlite3.Error):
        yield
        return
    try:
        ctx_entered = cm.__enter__()
    except (PermissionError, ValueError, OSError, sqlite3.Error):
        yield
        return
    try:
        yield ctx_entered
    finally:
        cm.__exit__(None, None, None)
