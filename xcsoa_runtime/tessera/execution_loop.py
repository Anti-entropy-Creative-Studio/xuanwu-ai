"""Bounded Tessera coordinator over one original Workspace Controller.

Workspace retains Work identity, state, locks, Source gates and persistence.
This object owns only entry serialization and the existing decision transition.
It has no model client, persistent store, retry service or background task.
"""
import copy
import hashlib
import json
import math
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from contextvars import Context, ContextVar, copy_context
from xcsoa_runtime.evaluation import component_meter
from xcsoa_runtime.auth import current_outbound_restriction, _with_outbound_restriction, external_io_context
from dataclasses import dataclass
import threading
import time
from xcsoa_runtime.workspace.storage import PLAN_CONTROL_SCHEMA, PLAN_CONTROL_KINDS, NEXT_CALL_SCHEMA, LIGHT_NEXT_CALL_SCHEMA, ESTIMATE_SCHEMA, TASK_SCHEMA, digest
from xcsoa_runtime.workspace.controller import (SYSTEM, ProtocolError, awaiting_clarification, direct_relation_reply,
    pending_private_relation_allows, parse, frozen_decision_contract)


def _handles_clarification(controller, ctx):
    rt = getattr(controller, '_runtime', None)
    authority = getattr(rt, 'authority', None)
    return (getattr(controller, '_assistant_live', False)
            or ((getattr(ctx, 'chat_type', None) == 'p2p' or getattr(rt, '_group_topic_drawer', False))
                and getattr(authority, 'has_registered_replies', False)))


@dataclass(frozen=True)
class _Attempt:
    work_id: str
    revision: int
    generation: int
    call: str
    cancel: threading.Event


# Only the original Loop binds a phase. Standalone provider callers stay synchronous.
_current_attempt = ContextVar('tessera_owner_attempt', default=None)
_foreground_intake_resume = ContextVar('tessera_foreground_intake_resume', default=None)


@contextmanager
def foreground_intake():
    """Pause cooperative witness work only while an original live intake executes."""
    resume = _foreground_intake_resume.get()
    paused_here = resume is not None and resume.is_set()
    if paused_here:
        resume.clear()
    try:
        yield
    finally:
        if paused_here:
            resume.set()


_background_call = ContextVar('tessera_background_call', default=None)
_f0_embedding_cut = ContextVar('tessera_f0_embedding_cut', default=None)


@contextmanager
def f0_embedding_external_io(lock, *connections):
    """Release the borrowed lock only around the existing transport waits."""
    token = _f0_embedding_cut.set((lock, connections))
    try:
        yield
    finally:
        _f0_embedding_cut.reset(token)


@dataclass
class _BackgroundCall:
    runtime: object
    identity: object
    provider: object
    stop: object
    worker: object
    turn: object = None
    final: object = None
    admission: object = None
    raw_slot_held: bool = False
    terminal: object = None

    @property
    def call_ref(self):
        return 'background-call:' + digest(self.identity.as_dict())

    @property
    def input_bound(self):
        return self.admission['admitted_input_bound']

    def attempt(self):
        from xcsoa_runtime.workspace.storage import SHARED_SERVICE_BUDGET_SCHEMA, budget_root_ref
        origin = {}
        if self.provider.budget._schema == SHARED_SERVICE_BUDGET_SCHEMA:
            origin['origin_root_ref'] = budget_root_ref(self.runtime.controller.journal.root)
        return dict(origin, kind='BACKGROUND', schema='BACKGROUND_ATTEMPT_V1', job_id=self.identity.job_id,
                    identity_sha256=digest(self.identity.as_dict()), call_ref=self.call_ref)

    def wait(self, operation, *args):
        loop = self.runtime.controller.execution_loop
        return loop.wait_native(lambda: operation(*args), worker=self.worker)

    def check(self):
        loop = self.runtime.controller.execution_loop
        if threading.current_thread() is not self.runtime._resource_thread:
            # The transport's pre-write check returns to the exact SQLite owner.
            receipt = loop.offer_to_owner(self.check)
            if receipt is None:
                raise ValueError('BACKGROUND_SCOPE_RESOURCE_OWNER_REQUIRED')
            return receipt.result()
        with owner_read_cut(self.runtime.controller):
            if self.stop.is_set():
                raise ValueError('BACKGROUND_CANCELLED')
            self.runtime.controller.check_execution_authority()
            self.runtime.require_background_identity(self.identity)
        return True


def require_background_consumers_ready(runtime):
    from scripts.tessera_token_admission import OfflineTokenAdmission
    from xcsoa_runtime.execution.outbox import require_background_outbox_ready
    from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider, RunBudget
    from xcsoa_runtime.workspace.output_records import OutputRecords
    from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
    from xcsoa_runtime.tessera.tessera_context import ContextCompiler
    from xcsoa_runtime.workspace.live_pipeline_host import LivePipelineHost
    c = runtime.controller
    host = runtime._schema_host
    provider = getattr(c.provider, 'provider', c.provider)
    trace = c.work_trace_bridge
    if (type(host) is not LivePipelineHost or host._bindings.get(runtime.scope) is None
            or host._bindings[runtime.scope].runtime is not runtime or c._runtime is not runtime
            or type(c.context_compiler) is not ContextCompiler or type(c.context_compiler.token_admission) is not OfflineTokenAdmission
            or type(provider) is not P3NativeProvider or type(provider.budget) is not RunBudget
            or not provider.budget.owns_service_controller(c)
            or type(trace) is not WorkTraceBridge or trace.journal is not c.journal or c.journal._receipt_bridge is not trace
            or type(trace.store.output_records) is not OutputRecords or trace.store.output_records.journal is not c.journal
            or not callable(getattr(getattr(host, '_member_calls', None), 'turn', None))):
        raise ValueError('BACKGROUND_CONSUMER_NOT_READY')
    bound = (runtime, c.execution_loop, c.context_compiler, c.context_compiler.token_admission,
             provider, provider.budget, trace, trace.store.output_records)
    for owner in bound:
        readers = type(owner).__dict__.get('_background_readers')
        if not readers or any(getattr(getattr(owner, m.__name__, None), '__func__', None) is not m for m in readers):
            raise ValueError('BACKGROUND_CONSUMER_NOT_READY')
    require_background_outbox_ready(host.outbox)
    trace.store.output_records.require_readers()
    provider.budget._journal.require_budget_readers(provider.budget)
    return host, provider, trace


def wait_external(phase, operation, *args):
    active = _current_attempt.get()
    if active is None:
        background = _background_call.get()
        if (background is not None and background.turn is not None and background.turn.active
                and phase in ('WAIT_RESOURCE', 'WAIT_CONNECT')):
            if not background.raw_slot_held:
                raise RuntimeError('BACKGROUND_COMPUTE_SLOT_REQUIRED')
            background.provider.budget.compute_slot.release()
            background.raw_slot_held = False
            background.turn.release()
            result = background.wait(operation, *args)
            background.turn.acquire()
            background.raw_slot_held = background.provider.budget.compute_slot.acquire(blocking=False)
            if not background.raw_slot_held:
                raise RuntimeError('LOCAL_CALL_STILL_RUNNING')
            return result
        if background is not None:
            return background.wait(operation, *args)
        cut = _f0_embedding_cut.get()
        if cut is not None:
            lock, connections = cut
            if not any(connection.in_transaction for connection in connections):
                lock.release()
                try:
                    return operation(*args)
                finally:
                    lock.acquire()
        return operation(*args)
    loop, attempt, worker = active
    return loop._wait_external(attempt, worker, phase, operation, args)



def owner_read_cut(controller):
    """Serialize borrowed M03/L1 access with this scope's original F0 owner."""
    runtime = getattr(controller, '_runtime', None)
    host = getattr(runtime, '_schema_host', None)
    return host._bindings[runtime.scope].io_lock if host is not None else nullcontext()


class MemberCallQueue:
    """Host serializes compute, while each scope's original thread retains its own SQLite."""
    def __init__(self):
        self._condition = threading.Condition()
        self._members = {}
        self._turn = 0
        self._previous = None
        self._holder = None
        self._provider_users = {}

    def turn(self, member, provider, check):
        return _CallTurn(self, member, provider, check)

    def _candidate(self):
        # A shared P3 object has mutable receipt/lease state. Another scope
        # may use the compute slot while it waits only with its own provider
        # object. This gate owns no budget, lease, identity or SQL connection.
        heads = []
        for member, waiting in self._members.items():
            for entered, ticket in waiting:
                user = self._provider_users.get(ticket.provider)
                if user is None or user is ticket:
                    heads.append((member, entered, ticket))
                    break
        if not heads:
            return None
        oldest = min(heads, key=lambda item: item[1])
        if self._turn - oldest[1] >= 4:
            return oldest[2]
        return next((ticket for member, _, ticket in heads if member != self._previous), heads[0][2])

    def acquire(self, ticket):
        with self._condition:
            row = (self._turn, ticket)
            self._members.setdefault(ticket.member, deque()).append(row)
        try:
            while True:
                # Pump original Owner Stop/ingress while waiting, never under
                # the scheduler lock, shared SQLite lock or a DB transaction.
                ticket.check()
                with self._condition:
                    if self._holder is None and self._candidate() is ticket:
                        # Advance the round-robin cursor beyond this winner.
                        # Merely moving the winner to the tail would unfairly
                        # bring skipped members forward when a burst arrives.
                        while next(iter(self._members)) != ticket.member:
                            skipped = next(iter(self._members))
                            self._members[skipped] = self._members.pop(skipped)
                        waiting = self._members.pop(ticket.member)
                        waiting.remove(row)
                        if waiting:
                            self._members[ticket.member] = waiting
                        self._turn += 1
                        self._previous = ticket.member
                        self._holder = ticket
                        self._provider_users[ticket.provider] = ticket
                        return
                    self._condition.wait(timeout=0.05)
        except BaseException:
            with self._condition:
                waiting = self._members[ticket.member]
                waiting.remove(row)
                if not waiting:
                    del self._members[ticket.member]
                self._condition.notify_all()
            raise

    def release(self, ticket, *, terminal):
        with self._condition:
            if self._holder is ticket:
                self._holder = None
            if terminal and self._provider_users.get(ticket.provider) is ticket:
                del self._provider_users[ticket.provider]
            self._condition.notify_all()


class _CallTurn:
    def __init__(self, queue, member, provider, check):
        self.queue = queue
        self.member = member
        self.provider = provider
        self.check = check
        self.active = False
        self.owner = threading.get_ident()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.release(terminal=True)

    def acquire(self):
        if self.owner != threading.get_ident() or self.active:
            raise RuntimeError("HOST_CALL_TURN_OWNER_REQUIRED")
        self.queue.acquire(self)
        self.active = True

    def release(self, *, terminal=False):
        if self.owner != threading.get_ident():
            raise RuntimeError("HOST_CALL_TURN_OWNER_REQUIRED")
        self.queue.release(self, terminal=terminal)
        self.active = False


class OwnerInbox:
    """A serial Owner can accept Stop/ingress while a pure native IO operation waits."""
    def __init__(self):
        self._entry = threading.Lock()
        self._condition = threading.Condition()
        self._inbox = deque()
        self._owner = self._attempt = None
        self.workspace = None

    def offer_to_owner(self, operation, *, attempt=None):
        """A foreign arrival waits only for the real Owner's result. No receipt at enqueue."""
        with self._condition:
            if attempt is not None and self._attempt is not attempt:
                raise ValueError('PHASE_STALE')
            if self._owner is None or self._owner == threading.get_ident():
                return None
            receipt = Future()
            self._inbox.append((operation, receipt, attempt, current_outbound_restriction()))
            self._condition.notify()
            return receipt

    def _drain_arrivals(self):
        while True:
            with self._condition:
                if not self._inbox:
                    return
                arrival = self._inbox.popleft()
            self._apply_arrival(arrival)

    def service_pending_arrival(self):
        """Allow one waiting arrival at a safe boundary on the active Owner."""
        with self._condition:
            if self._owner != threading.get_ident():
                raise RuntimeError('CURRENT_INBOX_OWNER_REQUIRED')
            if not self._inbox:
                return False
            arrival = self._inbox.popleft()
        self._apply_arrival(arrival)
        return True

    def _apply_arrival(self, arrival):
        operation, receipt, attempt, restricted = arrival
        trace = self.workspace.work_trace_bridge if self.workspace is not None else None
        previous = None
        if attempt is None and trace:
            previous = vars(trace.local).copy()
            vars(trace.local).clear()
        try:
            # A separately authenticated arrival inherits its own outbound restriction.
            # A background job's mutable call, lease or authority cut must never leak
            # into a newer foreground event running on the same owner thread.
            parent = Context() if attempt is None else copy_context()
            context = _with_outbound_restriction(parent, restricted)
            resume = _foreground_intake_resume.get()
            if resume is not None:
                context.run(_foreground_intake_resume.set, resume)
            receipt.set_result(context.run(operation))
        except BaseException as exc:
            receipt.set_exception(exc)
        finally:
            if previous is not None:
                vars(trace.local).clear()
                vars(trace.local).update(previous)

    @contextmanager
    def _running(self, *, defer_pending=None):
        if not self._entry.acquire(blocking=False):
            raise ValueError('EXECUTION_LOOP_BUSY')
        with self._condition:
            self._owner = threading.get_ident()
        try:
            yield
        finally:
            if defer_pending is not None:
                with self._condition:
                    pending = tuple(self._inbox)
                    self._inbox.clear()
                    self._owner = None
                    self._entry.release()
                for arrival in pending:
                    try:
                        defer_pending(self._apply_arrival, arrival)
                    except RuntimeError as exc:
                        arrival[1].set_exception(exc)
            else:
                # Take arrivals already handed to this Owner before releasing entry.
                while True:
                    with self._condition:
                        if not self._inbox:
                            self._owner = None
                            self._entry.release()
                            break
                        arrival = self._inbox.popleft()
                    self._apply_arrival(arrival)

    def wait_guarded(self, result, *, admission_cut, owner_worker):
        """Reuse the original owner only while a borrower yields its transaction cut."""
        if result.done():
            return result.result()

        def wake(_):
            with self._condition:
                self._condition.notify_all()

        with self._running(defer_pending=owner_worker.submit):
            result.add_done_callback(wake)
            while True:
                with self._condition:
                    self._condition.wait_for(lambda: result.done() or self._inbox)
                    if result.done():
                        break
                with admission_cut() as allowed:
                    if allowed:
                        with self._condition:
                            arrival = self._inbox.popleft()
                        self._apply_arrival(arrival)
                        continue
                with self._condition:
                    # The existing RLock has no wake port for an unlocked span.
                    self._condition.wait_for(result.done, timeout=.01)
        return result.result()

    @property
    def is_running(self):return self._entry.locked()

    def wait_native(self, operation, *, worker=None, foreground_resume=None, after_submit=None):
        """Wait off-thread while the original SQLite Owner can service arrivals."""
        if not callable(operation):
            raise TypeError("NATIVE_OPERATION_REQUIRED")
        original = nullcontext() if self._owner == threading.get_ident() else self._running()
        owned_pool = worker is None
        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="tessera-native") if owned_pool else worker
        with original:
            resume_token = _foreground_intake_resume.set(foreground_resume)
            result = None
            try:
                result = pool.submit(external_io_context().run, operation)
                def wake(_):
                    with self._condition:
                        self._condition.notify_all()
                result.add_done_callback(wake)
                if after_submit is not None:
                    # Drain already-queued arrivals before running the post-submit hook
                    # so owner _inbox is never starved before a status PATCH.
                    self._drain_arrivals()
                    # SQLite and outbound authority stay on the original owner.
                    after_submit()
                    self._drain_arrivals()
                while True:
                    with self._condition:
                        self._condition.wait_for(lambda: result.done() or self._inbox)
                        if not self._inbox:
                            break
                        arrival = self._inbox.popleft()
                    self._apply_arrival(arrival)
                return result.result()
            finally:
                _foreground_intake_resume.reset(resume_token)
                if owned_pool:
                    if result is not None and not result.done():
                        result.cancel()
                        # Never deadlock __exit__ on a hung native thread if after_submit
                        # or an arrival raised while self._entry is still held.
                        pool.shutdown(wait=False, cancel_futures=True)
                    else:
                        pool.shutdown(wait=True)


FIRST_TURN_GATE_TABLE = {
    ('final', 'USER_VISIBLE'): {'gate_action': 'OPEN_DIRECT', 'expose_to_feishu': True, 'record_in_context_history': True, 'bill_to_work_ledger': True},
    ('clarify', 'USER_VISIBLE'): {'gate_action': 'PAUSE_CLARIFY', 'expose_to_feishu': True, 'record_in_context_history': True, 'bill_to_work_ledger': True},
    ('clarify', 'INTERNAL_HIDDEN_ROUTE'): {'gate_action': 'PAUSE_CLARIFY', 'expose_to_feishu': True, 'record_in_context_history': False, 'bill_to_work_ledger': True},
    ('stop', 'USER_VISIBLE'): {'gate_action': 'STOP_WORK', 'expose_to_feishu': True, 'record_in_context_history': True, 'bill_to_work_ledger': True},
    ('read', 'INTERNAL_HIDDEN_ROUTE'): {'gate_action': 'HIDDEN_ROUTE_COMMIT', 'expose_to_feishu': False, 'record_in_context_history': False, 'bill_to_work_ledger': True},
    ('discover', 'INTERNAL_HIDDEN_ROUTE'): {'gate_action': 'HIDDEN_ROUTE_COMMIT', 'expose_to_feishu': False, 'record_in_context_history': False, 'bill_to_work_ledger': True},
    ('describe', 'INTERNAL_HIDDEN_ROUTE'): {'gate_action': 'HIDDEN_ROUTE_COMMIT', 'expose_to_feishu': False, 'record_in_context_history': False, 'bill_to_work_ledger': True},
    ('plan', 'INTERNAL_HIDDEN_ROUTE'): {'gate_action': 'HIDDEN_ROUTE_COMMIT', 'expose_to_feishu': False, 'record_in_context_history': False, 'bill_to_work_ledger': True},
    ('intent', 'INTERNAL_HIDDEN_ROUTE'): {'gate_action': 'HIDDEN_ROUTE_COMMIT', 'expose_to_feishu': False, 'record_in_context_history': False, 'bill_to_work_ledger': True},
    ('work_memory', 'INTERNAL_HIDDEN_ROUTE'): {'gate_action': 'HIDDEN_ROUTE_COMMIT', 'expose_to_feishu': False, 'record_in_context_history': False, 'bill_to_work_ledger': True},
}

EXECUTION_BUDGET_TABLE = {
    'STANDARD_TURN_MAX_STEPS': 6,
    'MAP_TURN_MAX_STEPS': 8,
    'DEEP_WEB_MAP_MAX_STEPS': 12,
    'MAX_PROTOCOL_REPAIR_PER_STEP': 1,
    'MAX_SAME_TOOL_RETRY': 1,
    'MAX_CONSECUTIVE_ZERO_PROGRESS': 2,
    'FAST_TO_DEEP_MIN_STEPS': 3,
    'FAST_TO_DEEP_COMPLETION_THRESHOLD': 0.45,
}

_BUDGET_ACTION_TABLE = {
    (True, False): 'CONVERGE_NOW',
    (True, True): 'CONVERGE_NOW',
    (False, True): 'ESCALATE_FAST_TO_DEEP',
    (False, False): 'CONTINUE',
}


def evaluate_first_turn_gate(decision, *, work=None):
    """FSM-5 FirstTurnGateAndRouteCommitTable: OPEN_DIRECT vs PAUSE_CLARIFY vs HIDDEN_ROUTE_COMMIT."""
    dec = decision if isinstance(decision, dict) else {}
    kind = str(dec.get('kind') or 'read')
    nc = dec.get('next_call') if isinstance(dec.get('next_call'), dict) else {}
    default_vis = 'USER_VISIBLE' if kind in ('final', 'clarify', 'stop') else 'INTERNAL_HIDDEN_ROUTE'
    vis = str(nc.get('route_visibility') or dec.get('route_visibility') or default_vis)
    spec = dict(FIRST_TURN_GATE_TABLE.get((kind, vis), {
        'gate_action': 'HIDDEN_ROUTE_COMMIT' if vis == 'INTERNAL_HIDDEN_ROUTE' else 'OPEN_DIRECT',
        'expose_to_feishu': vis != 'INTERNAL_HIDDEN_ROUTE',
        'record_in_context_history': vis != 'INTERNAL_HIDDEN_ROUTE',
        'bill_to_work_ledger': True,
    }))
    spec['visibility_class'] = vis
    if isinstance(work, dict):
        work['_current_route_visibility'] = vis
        _record_route_visibility_by_rev(work, vis, kind)
        _sync_next_call_to_cognitive_hinge(work, nc)
    return spec


def _record_route_visibility_by_rev(work, vis, kind):
    by_rev = work.setdefault('_route_visibility_by_rev', {})
    key = str(int(work.get('revision') or 1))
    if kind in ('final', 'clarify', 'stop'):
        by_rev[key] = 'USER_VISIBLE'
        return
    if by_rev.get(key) != 'USER_VISIBLE':
        by_rev[key] = vis


def _sync_next_call_to_cognitive_hinge(work, nc):
    if not isinstance(nc, dict) or not any(k in nc for k in ('spotlight_drawers', 'future_calls', 'erase_future_ids')):
        return
    from xcsoa_runtime.tessera.plugin_bus import CognitiveHingeWorkbench
    CognitiveHingeWorkbench.calibrate(
        work,
        op='sync',
        future_calls=nc.get('future_calls'),
        erase_future_ids=nc.get('erase_future_ids'),
        spotlight_drawers=nc.get('spotlight_drawers'),
        focus_label=str(nc.get('purpose') or ''),
    )
    work['_cognitive_hinge_workbench_md'] = CognitiveHingeWorkbench.render(work)


def _extract_doc_dicts(work, proj):
    items = []
    if isinstance(work, dict):
        items.extend(work.get('observations') or ())
        md = work.get('mounted_documents')
        if isinstance(md, dict):
            items.extend(md.values())
    if isinstance(proj, dict):
        pmd = proj.get('mounted_documents')
        if isinstance(pmd, dict):
            items.extend(pmd.values())
        if isinstance(pmd, (list, tuple)):
            items.extend(pmd)
    return items


def _safe_doc_chunk_count(doc):
    raw_c = doc.get('chunk_count')
    if isinstance(raw_c, int):
        return raw_c
    ch = doc.get('chunks')
    if isinstance(ch, int):
        return ch
    if isinstance(ch, (list, tuple, dict)):
        return len(ch)
    ol = doc.get('outline')
    return len(ol) if isinstance(ol, (list, tuple, dict)) else 0


def _count_mounted_doc_chunks(work, proj=None):
    max_chunks = 0
    for item in _extract_doc_dicts(work, proj):
        if not isinstance(item, dict):
            continue
        res = item.get('result')
        docs = res.get('documents') if isinstance(res, dict) else (item,)
        for doc in (docs or ()):
            if isinstance(doc, dict):
                max_chunks = max(max_chunks, _safe_doc_chunk_count(doc))
    return max_chunks


def _is_deep_web_map_tier_active(w, p):
    if str(w.get('_public_web_tier') or p.get('_public_web_tier') or '').upper() == 'DEEP_WEB_MAP':
        return True
    try:
        from xcsoa_ext_public_web_kb.route_gate_and_taint import get_active_public_web_turn
        active = get_active_public_web_turn()
        return bool(active is not None and active.grant is not None and str(active.grant.tier or '').upper() == 'DEEP_WEB_MAP')
    except Exception:
        return False


def _is_public_web_active_for_work(work):
    if not isinstance(work, dict):
        return False
    if str(work.get('_public_web_tier') or '').upper() in ('QUICK', 'DEEP', 'DEEP_WEB_MAP'):
        return True
    try:
        from xcsoa_ext_public_web_kb.route_gate_and_taint import get_active_public_web_turn
        active = get_active_public_web_turn()
        return bool(active is not None and active.grant is not None)
    except Exception:
        return False


def _has_any_active_cognitive_map(w, p=None):
    proj = p if isinstance(p, dict) else {}
    return bool(
        w.get('active_plan_ref')
        or w.get('_ephemeral_cognitive_map')
        or proj.get('active_plan_ref')
        or proj.get('_ephemeral_cognitive_map')
        or ((proj.get('active_plan') or {}).get('mode') == 'MAP')
    )


def resolve_turn_step_budget(work, proj=None):
    """FIX-43.1-4/7: Resolve FSM-7 tiered step cap (DEEP_WEB_MAP=12, MAP/doc=8, standard=6; 0 elif)."""
    w = work if isinstance(work, dict) else {}
    p = proj if isinstance(proj, dict) else {}
    if _is_deep_web_map_tier_active(w, p):
        return int(EXECUTION_BUDGET_TABLE['DEEP_WEB_MAP_MAX_STEPS'])
    is_ext = _has_any_active_cognitive_map(w, p) or _count_mounted_doc_chunks(w, p) >= 3
    return int(EXECUTION_BUDGET_TABLE['MAP_TURN_MAX_STEPS'] if is_ext else EXECUTION_BUDGET_TABLE['STANDARD_TURN_MAX_STEPS'])


def _extract_work_root_spotlight_bounds(work):
    from xcsoa_runtime.workspace.work_root_envelope import get_work_root_envelope
    env = get_work_root_envelope(work)
    if env is None:
        return None, None
    return env.tool_mask.allowed_drawers, env.tool_mask.allowed_tool_refs


def _refresh_v1043_spotlight_on_work(work):
    if not isinstance(work, dict):
        return
    has_map = _has_any_active_cognitive_map(work)
    chunks = _count_mounted_doc_chunks(work)
    has_web = _is_public_web_active_for_work(work)
    if not (has_map or chunks >= 2 or has_web or work.get('_turn_query_vec_768') or work.get('_b2_precompile_red_radar_meta') or work.get('_spotlight_desk_md')):
        return
    from xcsoa_runtime.workspace.progressive_recall_state_machine import (
        get_exhausted_recall_channels_for_work,
        get_grayed_tools_for_work,
    )
    from xcsoa_runtime.workspace.triage_desk_protocol import project_spotlight_desk
    allow_drawers, allow_tools = _extract_work_root_spotlight_bounds(work)
    spot = project_spotlight_desk(
        turn_query_vec=work.get('_turn_query_vec_768'),
        main_llm_drawers=(work.get('_cognitive_hinge_state') or {}).get('spotlight_drawers') or (),
        b2_radar_meta=work.get('_b2_precompile_red_radar_meta'),
        grayed_tools=get_grayed_tools_for_work(work),
        exhausted_lanes=get_exhausted_recall_channels_for_work(work),
        has_active_map=has_map,
        mounted_doc_chunks=chunks,
        has_public_web_active=has_web,
        allowed_drawers=allow_drawers,
        allowed_tools=allow_tools,
    )
    work['_spotlight_desk_md'] = spot['markdown']


def _emit_v1043_precompile_status(c, target_wid):
    """FIX-43.1-3: Push `loading_l5_prefs` on step 0 without stealing initial `status-created` lock."""
    w = c.works.get(target_wid) if hasattr(c, 'works') else None
    if not isinstance(w, dict) or w.get('state') not in ('NEW', 'READY') or w.get('input_pending'):
        return
    rev = int(w.get('revision') or 1)
    if w.get('_v1043_prelude_emitted_rev') == rev:
        return
    w['_v1043_prelude_emitted_rev'] = rev
    _refresh_v1043_spotlight_on_work(w)
    status = getattr(c, 'processing_status', None)
    if callable(status):
        status(w['id'], 'loading_l5_prefs')


def _emit_v1043_postcompile_status(c, w):
    """FIX-43.1-3: Push `context_compiled` -> `injecting_model` on step 0, or `model` on follow-up steps."""
    status = getattr(c, 'processing_status', None)
    if not callable(status):
        return
    rev = int(w.get('revision') or 1)
    if w.get('_v1043_postcompile_emitted_rev') != rev:
        w['_v1043_postcompile_emitted_rev'] = rev
        status(w['id'], 'context_compiled')
        status(w['id'], 'injecting_model')
        return
    status(w['id'], 'model')


def _try_short_circuit_grayed_tool_pre_dispatch(c, ctx, w, decision):
    """FIX-43.1-2: Pre-dispatch 0-I/O soft short-circuit when model retries an already-grayed tool."""
    import uuid
    from xcsoa_runtime.workspace.progressive_recall_state_machine import check_grayed_tool_short_circuit
    tname = str(decision.get('tool_ref') or decision.get('tool_name') or '')
    targs = decision.get('arguments') if isinstance(decision.get('arguments'), dict) else {}
    receipt = check_grayed_tool_short_circuit(w, tname, targs)
    if receipt is None:
        return None
    call_id = 'call-gray-' + uuid.uuid4().hex[:12]
    ob_ref = f"obs-gray-{w.get('revision', 1)}-{uuid.uuid4().hex[:8]}"
    result = dict(
        status='GRAYED_SHORT_CIRCUIT',
        tool_ref=tname,
        short_circuited=True,
        physical_io_calls=0,
        message='该一次性工具本轮已执行完毕并置灰，请勿重复调用，直接基于既有结果推进或收口。',
        notice=str(receipt.get('notice') or ''),
    )
    row = dict(
        observation_ref=ob_ref,
        call_id=call_id,
        work_id=w['id'],
        revision=w['revision'],
        output_type='GrayedShortCircuitNotice',
        result=result,
    )
    proof = c.journal.artifact('observations/' + ob_ref + '.json', row)
    c.journal.event('tool_result', **row, artifact=proof, grayed_short_circuit=True)
    w.setdefault('observations', []).append(dict(row, artifact=proof))
    return row


def _try_short_circuit_root_envelope_pre_dispatch(c, ctx, w, decision):
    """FIX-43.2-3: Pre-dispatch 0-I/O hard lock when decision violates WorkRootEnvelope.tool_mask."""
    import uuid
    from xcsoa_runtime.workspace.work_root_envelope import check_root_tool_decision_allowed
    tname = str(decision.get('tool_ref') or decision.get('tool_name') or '')
    targs = decision.get('arguments') if isinstance(decision.get('arguments'), dict) else {}
    ok, code, detail = check_root_tool_decision_allowed(w, tname, targs, kind=str(decision.get('kind') or 'read'))
    if ok:
        return None
    call_id = 'call-rootlock-' + uuid.uuid4().hex[:12]
    ob_ref = f"obs-rootlock-{w.get('revision', 1)}-{uuid.uuid4().hex[:8]}"
    result = dict(
        status='ROOT_CAPABILITY_LOCKED',
        reason_code=code or 'ROOT_CAPABILITY_LOCKED',
        tool_ref=tname,
        short_circuited=True,
        physical_io_calls=0,
        message=detail or '当前 WorkID 根权限信封物理封锁该工具调用，严禁重试，请基于已授权工具或已有证据推进。',
    )
    row = dict(
        observation_ref=ob_ref,
        call_id=call_id,
        work_id=w['id'],
        revision=w['revision'],
        output_type='RootCapabilityLockedNotice',
        result=result,
    )
    proof = c.journal.artifact('observations/' + ob_ref + '.json', row)
    c.journal.event('tool_result', **row, artifact=proof, root_capability_locked=True)
    w.setdefault('observations', []).append(dict(row, artifact=proof))
    return row


def _dispatch_read_with_grayed_short_circuit(c, ctx, w, decision, current, next_request, next_ref, request_ref, model_end, decision_row):
    root_ob = _try_short_circuit_root_envelope_pre_dispatch(c, ctx, w, decision)
    if root_ob is not None:
        return root_ob
    short_ob = _try_short_circuit_grayed_tool_pre_dispatch(c, ctx, w, decision)
    if short_ob is not None:
        return short_ob
    if next_request and next_request.get('node_id') and next_request.get('plan_ref'):
        from xcsoa_runtime.workspace.capabilities import plan_read_call
        binding = dict(accepted_ref=next_ref, input_ref=request_ref,
                       model_end_ref=model_end['event_id'], decision_ref=decision_row['event_id'])
        with plan_read_call(c.executor, decision, binding):
            return c.executor.dispatch(ctx, w, decision, current)
    return c.executor.dispatch(ctx, w, decision, current)


def _on_v1043_nonread_plan_or_memory(c, ctx, w, k, decision, status):
    """FIX-43.1-5: Push Schema 2.0 status card and re-render cognitive hinge immediately on plan.map / memory.save."""
    if k not in ('plan', 'work_memory'):
        return
    from xcsoa_runtime.tessera.plugin_bus import CognitiveHingeWorkbench
    from xcsoa_runtime.workspace.live_status_card_trace import record_pre_tool_status_trace
    record_pre_tool_status_trace(c, ctx, w, decision)
    w['_cognitive_hinge_workbench_md'] = CognitiveHingeWorkbench.render(w)
    _refresh_v1043_spotlight_on_work(w)
    if callable(status):
        status(w['id'], 'tool')


def _effective_turn_step_count(w: dict) -> int:
    raw_steps = int((w.get('_live_tool_status_trace') or {}).get('step_count') or len(w.get('_v1043_tool_history') or ()))
    exempt = int(w.get('_triage_exempt_step_offset') or 0)
    return max(0, raw_steps - max(0, exempt))


def evaluate_step_budget_and_escalation(
    work,
    *,
    is_map_turn=False,
    requested_role='',
    completion_score=None,
    has_evidence_conflict=False,
    controller=None,
):
    """FSM-7 fixed step/retry budget & state-preserving FAST->DEEP escalation (0 elif, <=6 ifs)."""
    w = work if isinstance(work, dict) else {}
    max_steps = EXECUTION_BUDGET_TABLE['MAP_TURN_MAX_STEPS'] if is_map_turn else resolve_turn_step_budget(w)
    step_count = _effective_turn_step_count(w)
    no_prog = int(w.get('_no_progress_streak') or 0)
    cur_role = str(w.get('_active_model_role') or 'FAST').upper()
    must_converge = step_count >= max_steps or no_prog >= EXECUTION_BUDGET_TABLE['MAX_CONSECUTIVE_ZERO_PROGRESS']
    low_score = completion_score is not None and float(completion_score) < EXECUTION_BUDGET_TABLE['FAST_TO_DEEP_COMPLETION_THRESHOLD']
    should_escalate = cur_role == 'FAST' and (
        str(requested_role or '').upper() == 'DEEP'
        or (step_count >= EXECUTION_BUDGET_TABLE['FAST_TO_DEEP_MIN_STEPS'] and (bool(has_evidence_conflict) or low_score))
    )
    action = _BUDGET_ACTION_TABLE[(must_converge, should_escalate)]
    if action == 'ESCALATE_FAST_TO_DEEP' and isinstance(work, dict):
        work['_active_model_role'] = 'DEEP'
        work['_forced_next_model_role'] = 'DEEP'
        work['_forced_role_rev'] = (int(work.get('revision') or 1), 'DEEP')
        if controller is not None:
            from xcsoa_runtime.workspace.foreground_slot_scheduler import mark_work_queue_entered
            mark_work_queue_entered(controller, str(work.get('id') or ''), work_revision=int(work.get('revision') or 1))
    return {
        'action': action,
        'max_steps': max_steps,
        'step_count': step_count,
        'remaining_steps': max(0, max_steps - step_count),
        'active_model_role': str(w.get('_active_model_role') or cur_role),
        'forced_next_model_role': str(w.get('_forced_next_model_role') or ''),
        'preserved_hinge_state': bool(w.get('_cognitive_hinge_state')),
    }


def _record_tool_step_and_check_gray(work, tname, targs, ob):
    from xcsoa_runtime.workspace.progressive_recall_state_machine import (
        check_grayed_tool_short_circuit,
        mark_grayed_tool_consumed,
    )
    res = ob.get('result') if isinstance(ob, dict) and isinstance(ob.get('result'), dict) else {}
    pre_short = str(res.get('status') or '') in ('GRAYED_SHORT_CIRCUIT', 'ROOT_CAPABILITY_LOCKED')
    grayed_hit = pre_short or bool(check_grayed_tool_short_circuit(work, tname, targs))
    mark_grayed_tool_consumed(work, tname, targs)
    hist = work.setdefault('_v1043_tool_history', [])
    empty_yield = grayed_hit or str(res.get('status') or '') in ('EMPTY', 'NOT_FOUND', 'NO_MATCH', 'ROOT_CAPABILITY_LOCKED')
    hist.append({'tool': tname, 'args_fingerprint': digest(targs)[:12], 'empty_yield': empty_yield, 'grayed_hit': grayed_hit})
    work['_no_progress_streak'] = (int(work.get('_no_progress_streak') or 0) + 1) if empty_yield else 0
    return hist, grayed_hit


def _post_tool_v1043_supervise_and_update_hinge(controller, work, decision, ob, cid, correlation):
    from xcsoa_ext_overwatch.harness_port import evaluate_live_chain_supervision
    from xcsoa_runtime.tessera.plugin_bus import CognitiveHingeWorkbench
    from xcsoa_runtime.workspace.progressive_recall_state_machine import (
        get_exhausted_recall_channels_for_work,
        get_grayed_tools_for_work,
    )
    from xcsoa_runtime.workspace.triage_desk_protocol import project_spotlight_desk
    tname = str(decision.get('tool_ref') or decision.get('tool_name') or '')
    targs = decision.get('arguments') if isinstance(decision.get('arguments'), dict) else {}
    hist, grayed_hit = _record_tool_step_and_check_gray(work, tname, targs, ob)
    budget = evaluate_step_budget_and_escalation(
        work,
        is_map_turn=(resolve_turn_step_budget(work) == EXECUTION_BUDGET_TABLE['MAP_TURN_MAX_STEPS']),
        controller=controller,
    )
    if budget.get('action') == 'ESCALATE_FAST_TO_DEEP' and callable(getattr(controller, 'processing_status', None)):
        controller.processing_status(work['id'], 'escalating_deep')
    mcid = str((correlation or {}).get('model_call_id') or '') if isinstance(correlation, dict) else ''
    sup = evaluate_live_chain_supervision(
        work_id=str(work.get('id') or ''),
        context_id=str(cid or ''),
        step_index=len(hist),
        max_steps=int(budget['max_steps']),
        tool_history=hist,
        no_progress_streak=int(work.get('_no_progress_streak') or 0),
        grayed_hit=grayed_hit,
        work_revision=int(work.get('revision') or 1),
        model_call_id=mcid,
    )
    work['_overwatch_supervisor_tail_feedback'] = str(sup.get('tail_feedback') or '')
    allow_drawers, allow_tools = _extract_work_root_spotlight_bounds(work)
    spot = project_spotlight_desk(
        turn_query_vec=work.get('_turn_query_vec_768'),
        main_llm_drawers=(work.get('_cognitive_hinge_state') or {}).get('spotlight_drawers') or (),
        b2_radar_meta=work.get('_b2_precompile_red_radar_meta'),
        grayed_tools=get_grayed_tools_for_work(work),
        exhausted_lanes=get_exhausted_recall_channels_for_work(work),
        has_active_map=_has_any_active_cognitive_map(work),
        mounted_doc_chunks=_count_mounted_doc_chunks(work),
        has_public_web_active=_is_public_web_active_for_work(work),
        allowed_drawers=allow_drawers,
        allowed_tools=allow_tools,
    )
    work['_spotlight_desk_md'] = spot['markdown']
    work['_cognitive_hinge_workbench_md'] = CognitiveHingeWorkbench.render(work, spotlight_summary=spot['markdown'])


class ExecutionLoop(OwnerInbox):
    def run_background(self, runtime, identity, *, lifecycle, stop):
        from xcsoa_runtime.auth import background_outbound_scope
        from xcsoa_runtime.model_provider.provider_health import NativeLifecycle
        from xcsoa_runtime.tessera.tessera_context import BACKGROUND_SYSTEM
        if (self.workspace is not runtime.controller or self.workspace.execution_loop is not self
                or threading.current_thread() is not runtime._resource_thread or self._attempt is not None
                or not getattr(runtime, '_background_running', False) or _background_call.get() is not None):
            raise ValueError('BACKGROUND_ORIGINAL_LOOP_REQUIRED')
        with self._running(), background_outbound_scope(identity), ThreadPoolExecutor(
                max_workers=1, thread_name_prefix='tessera-background-io') as worker:
            host, provider, trace = require_background_consumers_ready(runtime)
            if type(lifecycle) is not NativeLifecycle or not provider.config.configured_role:
                raise ValueError('BACKGROUND_CONFIGURED_NATIVE_LIFECYCLE_REQUIRED')
            call = _BackgroundCall(runtime, identity, provider, stop, worker)
            token = _background_call.set(call)
            try:
                call.check()
                compiler = self.workspace.context_compiler
                if 'attempt:' + digest(call.attempt()) in provider.budget.refresh()['reservations']:
                    # Repeat and recovery both project only a settled original receipt.
                    return trace.persist_background(call)
                expectation, _ = call.wait(lambda: lifecycle.observe_warm_profile(provider.config, provider.config.configured_role,
                    owner_epoch=identity.policy_epoch, lease_ref=call.call_ref, sponsor_ref=identity.sponsor_account_ref,
                    queue_grant_ref=None, waiter_ref=identity.job_id, absolute_deadline=identity.deadline))
                lease = call.wait(lambda: lifecycle.acquire_ready_lease(attempt_ref=call.call_ref, profile_expectation=expectation))
                try:
                    call.final = compiler.compile_final(controller=self.workspace, system=BACKGROUND_SYSTEM,
                        background_identity=identity, lifecycle=lifecycle, ready_lease=lease,
                        profile_binding=lease.profile_binding, profile_expectation=expectation)
                    compiled = call.final.compiled
                    call.admission = compiler.admit_final(call.final)
                    call.check()
                    def poll():
                        self._drain_arrivals()
                        call.check()
                    call.turn = host._member_calls.turn(identity.member_id, provider, poll)
                    with call.turn:
                        provider.bind_ready_lease(lifecycle, lease, attempt_ref=call.call_ref, profile_expectation=expectation)
                        body = provider.generate(BACKGROUND_SYSTEM, compiled.model_projection, stop,
                            model_projection=compiled.model_projection, wire_guard=compiled.wire_guard,
                            wall_deadline=identity.deadline)
                        call.terminal = provider.last_evidence
                    return trace.persist_background(call, body)
                finally:
                    lifecycle.cancel_unused_ready_lease(lease, attempt_ref=call.call_ref, provider=provider)
            finally:
                _background_call.reset(token)

    def __init__(self,workspace):
        if getattr(workspace,'execution_loop',None) is not None:
            raise ValueError('ONE_EXECUTION_LOOP_PER_WORKSPACE')
        super().__init__()
        self.workspace = workspace
        self.poll_control = None
        self._phase = self._host_turn = None
        self._actual_contexts = {}

    @contextmanager
    def _phases(self, attempt):
        # The pool is local to this attempt. Its one thread owns only external I/O.
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix='tessera-io') as worker:
            with self._condition:
                self._attempt = attempt
            context = _current_attempt.set((self, attempt, worker))
            try:
                yield
            finally:
                _current_attempt.reset(context)
                while True:
                    with self._condition:
                        if not self._inbox:
                            self._attempt = self._phase = None
                            break
                        arrival = self._inbox.popleft()
                    self._apply_arrival(arrival)

    def _wait_external(self, attempt, worker, phase, operation, args):
        turn = self._host_turn
        # WAIT_TRANSPORT includes the backend generation. Its permit must stay
        # held until generation returns, including a slow SSE response.
        release = (turn is not None and turn.active
                   and phase in ('WAIT_RESOURCE', 'WAIT_CONNECT', 'WAIT_TOOL_CONNECT', 'WAIT_TOOL_RESPONSE', 'WAIT_BULKHEAD'))
        if release:
            turn.release()
        with component_meter.span(phase):
            result = self._external_result(attempt, worker, phase, operation, args)
        if release:
            turn.acquire()
        return result

    def _external_result(self, attempt, worker, phase, operation, args):
        # publish and consume the completion against the exact phase invocation
        stamp = (attempt, phase, object())
        self._phase = stamp
        if self.poll_control is not None:
            self.poll_control()
        result = worker.submit(external_io_context().run, operation, *args)
        def completed(_):
            with self._condition:
                self._condition.notify()
        result.add_done_callback(completed)
        while True:
            with self._condition:
                self._condition.wait_for(lambda: self._inbox or result.done())
                if not self._inbox:
                    break
                arrival = self._inbox.popleft()
            self._apply_arrival(arrival)
        if self._phase is not stamp or self._attempt is not attempt:
            raise ValueError('PHASE_STALE')
        self._phase = None
        return result.result()

    def step(self,wid=None, *, accepted_ref=None, call_claim=None, entry_mode='EXPLICIT'):
        with self._running():
            return self._step(wid, accepted_ref=accepted_ref, call_claim=call_claim, entry_mode=entry_mode)

    def drive(self,wid=None, *, accepted_ref=None, call_claim=None, entry_mode='EXPLICIT'):
        with self._running():
            while True:
                previous = self.workspace.works[wid or self.workspace.focus]
                before = (previous['revision'], previous['model_calls'])
                w=self._step(wid, accepted_ref=accepted_ref, call_claim=call_claim, entry_mode=entry_mode)
                # A supplied grant belongs only to this accepted request. Each later
                # round must acquire its own claim from the current durable acceptance.
                accepted_ref=call_claim=None
                if w['state'] not in ('NEW','READY') or w.get('input_pending'):return w
                if self.workspace._next_call_enabled() and before == (w['revision'],w['model_calls']):return w

    def prepare_final_context(self, provider, attempt, system, reservation):
        """Original attempt preparation: PRE_ADJUST → actual lease/READY → sole L2."""
        from xcsoa_runtime.tessera.tessera_context import ContextCompiler
        c=self.workspace;runtime=getattr(c,'_runtime',None)
        selected=getattr(runtime,'_selected_provider_profile',None)
        if (self._attempt is not attempt or not callable(getattr(provider,'bind_ready_lease',None))
                or not isinstance(c.context_compiler,ContextCompiler) or selected is None
                or selected[:3]!=(attempt.work_id,attempt.revision,c.provider)):
            raise ValueError('FINAL_CONTEXT_SELECTED_READY_REQUIRED')
        _,_,selected_provider,lifecycle,expectation,_=selected
        actual_provider=getattr(selected_provider,'provider',selected_provider)
        if actual_provider is not provider:
            raise ValueError('FINAL_CONTEXT_PROVIDER_OWNER_MISMATCH')
        with owner_read_cut(c), c.lock:
            w=c.works[attempt.work_id]
            if (w['revision']!=attempt.revision or w.get('prepare_generation',0)!=attempt.generation
                    or c.tokens[w['id']] is not attempt.cancel or attempt.cancel.is_set() or w.get('input_pending')):
                raise ValueError('FINAL_CONTEXT_ATTEMPT_STALE')
            c.check_execution_authority();c.sources.require(c._context_for(w),'READ')
        # The external observation never runs while holding the Controller lock.
        # Foreground callers wait boundedly on model.lease rather than fail-fast
        # rejecting peer accounts under concurrent multi-chat load.
        _exp_dl = getattr(expectation, 'absolute_deadline', None)
        lease_wait = (
            max(0.0, min(120.0, float(_exp_dl) - time.time()))
            if _exp_dl is not None else 30.0
        )
        _wait_started = [None]
        _wait_notified = [False]
        def _on_lease_wait():
            if _wait_started[0] is None:
                _wait_started[0] = time.monotonic()
            if not _wait_notified[0] and (time.monotonic() - _wait_started[0]) >= 0.15:
                _wait_notified[0] = True
                status_fn = getattr(c, 'processing_status', None)
                if callable(status_fn):
                    try:
                        fut = self.offer_to_owner(
                            lambda: status_fn(attempt.work_id, 'queued'),
                            attempt=attempt,
                        )
                        if fut is not None:
                            fut.result(timeout=2.0)
                    except Exception:
                        pass
        lease=wait_external('WAIT_RESOURCE',lambda:lifecycle.acquire_ready_lease(
            attempt_ref=attempt.call,profile_expectation=expectation,
            wait_seconds=lease_wait,stop_event=attempt.cancel,on_wait=_on_lease_wait))
        provider.bind_ready_lease(lifecycle,lease,attempt_ref=attempt.call,profile_expectation=expectation)
        with owner_read_cut(c), c.lock:
            c.check_execution_authority();c.sources.require(c._context_for(w),'READ')
            if (self._attempt is not attempt or c.works.get(w['id']) is not w or w['revision']!=attempt.revision
                    or c.tokens[w['id']] is not attempt.cancel or attempt.cancel.is_set() or w.get('input_pending')):
                raise ValueError('FINAL_CONTEXT_ATTEMPT_STALE')
            # Controller remains the snapshot owner. The early model-input ref
            # records logical preparation; this artifact records actual input.
            snapshot=copy.deepcopy(c.view(w))
            logical={key:copy.deepcopy(snapshot[key]) for key in
                     ('context_request_ref','accepted_next_call_ref') if snapshot.get(key) is not None}
            context_ref = logical.get('context_request_ref')
            if context_ref is not None:
                # The request artifact belongs to the origin Work Journal. Prove
                # its current bytes there before a shared budget ledger records
                # the logical reference; never resolve it under the ledger root.
                request_ref = context_ref['request_ref']
                c.journal.verify_artifacts([request_ref])
                from xcsoa_runtime.workspace.storage import budget_root_ref
                origin_root = budget_root_ref(c.journal.root)
                if origin_root != reservation['root_ref']:
                    logical['origin_root_ref'] = origin_root
                    context_ref['request_ref'] = dict(
                        origin_ref=request_ref['ref'], sha256=request_ref['sha256'])
            if not logical:logical=dict(call_ref=attempt.call)
            with component_meter.span("ContextCompiler.final"):
                final=c.context_compiler.compile_final(controller=c,work=w,snapshot=snapshot,system=system,
                    lifecycle=lifecycle,profile_binding=lease.profile_binding,profile_expectation=expectation,
                    reservation=reservation,attempt_ref=reservation['attempt_ref'],logical_request_ref=logical)
            if snapshot.get('next_call_request', {}).get('purpose') == 'INTENT_PROBE':
                if final.model_projection.get('intent_probe_contract') != c.protocol.probe_instruction():
                    raise ValueError('INTENT_PROBE_MISSING_FROM_FINAL_INPUT')
            self._actual_contexts[attempt.call]=final
            final.artifact_ref=c.journal.artifact('final_contexts/'+final.receipt['actual_ref'].split(':')[1]+'.json',
                dict(system=system,snapshot=snapshot,model_projection=final.model_projection,
                     context_projection=final.compiled.evidence,final_context=final.sidecar(),payload=final.payload),bind=True)
            return final

    def _repair_scope(self, w):
        """The existing budget domain; a new kind/revision cannot mint a repair."""
        c = self.workspace
        return dict(domain='SHARED_WORKSPACE' if c._shared_budget and not c._per_work_budget else 'WORK',
                    scope_binding_ref=w.get('authenticated_scope'),
                    work_id=None if c._shared_budget and not c._per_work_budget else w['id'])

    def _reconcile_repairs(self):
        """Monotonic cache repair from the original failure family, never resume."""
        c = self.workspace
        spent = set()
        terminals = {}
        usage_witnesses = []
        # The committed failure index has already applied ingress selection.
        # Only detached failure rows can contribute to protocol-repair spending.
        with c.journal._mutex:
            c.journal._borrow_committed_view()
            failures = tuple(c.journal._semantic_state()['by_kind'].get('failure', ()))
        for row in failures:
            code = row.get('code')
            if (row['kind'] == 'failure' and type(code) is str
                    and code.startswith(('ProtocolError:', 'RuntimeProposalRejected:', 'SchemaNotExpandedRejected:'))):
                # Legacy failures lack a causal feedback envelope. Conservatively
                # retain expenditure, but do not invent a feedback or new quota.
                if 'protocol_repair' in row:
                    meta = row['protocol_repair']
                    if type(meta) is not dict or type(meta.get('granted')) is not bool:
                        raise ValueError('PROTOCOL_REPAIR_LEDGER')
                    if 'protocol_usage' in row:
                        usage_witnesses.append((row.get('work_id'),row['protocol_usage']))
                    if meta.get('terminal') is True:
                        terminals[row.get('work_id'), row.get('revision')] = row
                    if meta['granted'] is False:
                        continue
                spent.add(row.get('work_id'))
        for wid, work in c.works.items():
            count = work.get('protocol_repairs', 0)
            if type(count) is not int or count < 0:
                raise ValueError('PROTOCOL_REPAIR_COUNTER')
            if wid in spent:
                work['protocol_repairs'] = max(count, 1)
            terminal = terminals.get((wid, work['revision']))
            if terminal and work['state'] in ('NEW','READY','RUNNING','WINDOW','PAUSED'):
                # A crash may leave the first pending feedback in a checkpoint
                # after the second failure was committed. Restore the stricter
                # original outcome; never reopen its spent repair window.
                work['state']='HOLD';work['error']=terminal['code']
                work.pop('protocol_error',None);work.pop('protocol_repair_ref',None)
        for wid, usage in usage_witnesses:
            work = c.works.get(wid)
            if work is None:
                continue  # This repair reader cannot manufacture a missing Work.
            if (type(usage) is not dict or set(usage) != {'model_calls','tool_calls','host_active_seconds','repair_scope'}
                    or any(type(usage.get(key)) is not int or usage[key] < 0 for key in ('model_calls','tool_calls'))
                    or type(usage.get('host_active_seconds')) not in (int,float)
                    or not math.isfinite(usage['host_active_seconds']) or usage['host_active_seconds'] < 0
                    or digest(usage['repair_scope']) != digest(self._repair_scope(work))):
                raise ValueError('PROTOCOL_USAGE_WITNESS')
            # This is the original host counter, not backend token/fee telemetry
            # and not a new reservation ledger. Never reduce an existing count.
            work['model_calls']=max(work['model_calls'],usage['model_calls'])
            work['tool_calls']=max(work['tool_calls'],usage['tool_calls'])
            work['active_seconds']=max(work['active_seconds'],usage['host_active_seconds'])

    def repair_feedback(self, w, contract):
        """Read the same Controller's durable call/failure chain, no new authority."""
        c = self.workspace
        error = w.get('protocol_error')
        if error is None:
            return None
        ref = w.get('protocol_repair_ref')
        if (type(error) is not str or type(ref) is not dict
                or set(ref) != {'failure_seq', 'failure_sha256'}
                or type(ref['failure_seq']) is not int):
            raise ValueError('PROTOCOL_FEEDBACK_UNBOUND')
        rows = c.journal.committed_ingress_view()['events']
        failures = [x for x in rows if x['kind'] == 'failure' and x['seq'] == ref['failure_seq']]
        if len(failures) != 1 or digest(failures[0]) != ref['failure_sha256']:
            raise ValueError('PROTOCOL_FEEDBACK_FAILURE')
        failure = failures[0]
        meta = failure.get('protocol_repair')
        if (type(meta) is not dict or meta.get('granted') is not True
                or type(meta.get('work_revision')) is not int
                or meta.get('work_id') != w['id']
                or failure.get('work_id') != w['id'] or type(failure.get('revision')) is not int
                or failure['revision'] != meta['work_revision']
                or meta.get('error') != error
                or failure.get('code') != meta.get('exception_type', '') + ':' + error
                or digest(meta.get('repair_scope')) != digest(self._repair_scope(w))
                or digest(meta.get('decision_contract')) != digest(contract)
                or meta.get('decision_contract_sha256') != digest(contract)):
            raise ValueError('PROTOCOL_FEEDBACK_BINDING')
        if type(w['revision']) is not int or meta['work_revision'] > w['revision']:
            raise ValueError('PROTOCOL_FEEDBACK_BINDING')
        if meta['work_revision'] < w['revision']:
            # Genuine superseded feedback is withheld. A signed successor input
            # keeps the original spent counter, but does not inherit old advice.
            return None
        ends = [x for x in rows if x['kind'] == 'model_end' and x['seq'] == meta.get('model_end_seq')]
        if (type(meta.get('model_end_seq')) is not int or len(ends) != 1
                or ends[0]['seq'] >= failure['seq'] or ends[0].get('work_id') != w['id']
                or type(ends[0].get('revision')) is not int or ends[0]['revision'] != w['revision']
                or digest(ends[0].get('output')) != digest(meta.get('model_output_ref'))):
            raise ValueError('PROTOCOL_FEEDBACK_MODEL_END')
        starts = [x for x in rows if x['kind'] == 'model_start' and x.get('work_id') == w['id']
                  and x['seq'] < ends[0]['seq'] and digest(x.get('input')) == digest(meta.get('model_input_ref'))]
        if len(starts) != 1 or type(starts[0].get('revision')) is not int or starts[0]['revision'] != w['revision']:
            raise ValueError('PROTOCOL_FEEDBACK_MODEL_START')
        c.journal.verify_artifacts([meta['model_input_ref'], meta['model_output_ref']])
        input_bytes = (c.journal.root / meta['model_input_ref']['ref']).read_bytes()
        output_bytes = (c.journal.root / meta['model_output_ref']['ref']).read_bytes()
        if (hashlib.sha256(input_bytes).hexdigest() != meta['model_input_ref']['sha256']
                or hashlib.sha256(output_bytes).hexdigest() != meta['model_output_ref']['sha256']):
            raise ValueError('PROTOCOL_FEEDBACK_ARTIFACT')
        model_input = json.loads(input_bytes)
        raw = json.loads(output_bytes)
        snapshot = model_input.get('snapshot', {})
        if (snapshot.get('work_id') != w['id'] or type(snapshot.get('revision')) is not int
                or snapshot['revision'] != w['revision']
                or digest(snapshot.get('decision_contract', frozen_decision_contract())) != digest(contract)
                or type(raw) is not str or hashlib.sha256(raw.encode('utf-8')).hexdigest() != meta.get('raw_sha256')):
            raise ValueError('PROTOCOL_FEEDBACK_RAW')
        # RuntimeReadExecutor still validates current tool/ACL/schema semantics;
        # this is the additional immutable causal link, not a replacement gate.
        if meta.get('exception_type') in ('RuntimeProposalRejected', 'SchemaNotExpandedRejected'):
            feedback = json.loads(error)
            if not any(x['kind'] == 'tool_proposal_rejected' and x.get('work_id') == w['id']
                       and type(x.get('revision')) is int and x['revision'] == w['revision']
                       and starts[0]['seq'] < x['seq'] < failure['seq']
                       and digest(x.get('feedback')) == digest(feedback) for x in rows):
                raise ValueError('PROTOCOL_FEEDBACK_TOOL_CAUSE')
        if any(x['kind'] in ('decision','failure') and x.get('work_id') == w['id']
               and type(x.get('revision')) is int and x['revision'] == w['revision']
               and x['seq'] > failure['seq'] for x in rows):
            # A later parsed decision or failure consumed this pending repair.
            # A retry's own model_start/end is allowed until its parse outcome,
            # because the original wire guard rechecks the input before disclosure.
            return None
        return copy.deepcopy(ref)

    def _step(self,wid=None, *, accepted_ref=None, call_claim=None, entry_mode='EXPLICIT'):
        with component_meter.measurement_batch():
            return self._metered_step(wid, accepted_ref=accepted_ref, call_claim=call_claim, entry_mode=entry_mode)

    def _metered_step(self, wid, *, accepted_ref, call_claim, entry_mode):
        c = self.workspace
        runtime = getattr(c.journal, "_schema_runtime", None)
        host = getattr(runtime, "_schema_host", None)
        target = wid or c.focus
        if target in c._restored_checkpoints and c.works[target]['state'] == 'PAUSED':
            if accepted_ref is None and entry_mode == 'AUTO':
                accepted_ref = c.works[target].get('accepted_next_call_ref')
            if accepted_ref is not None:
                c._prepare_reentry(target, accepted_ref)
        queue = getattr(host, "_member_calls", None)
        if queue is None:
            return self._run_call(wid, accepted_ref=accepted_ref, call_claim=call_claim, entry_mode=entry_mode)
        work = c.works[wid or c.focus]
        # This context was issued and attached by admission. It is used only
        # for fair ordering; existing claim/consume/bind still check authority.
        binding = host._bindings[runtime.scope]
        ctx = c._external_contexts.get(work["id"])
        if ctx is not None and ctx.member_id != binding.member_id:
            raise PermissionError("HOST_CALL_MEMBER_SCOPE_MISMATCH")
        if work['state'] not in ('NEW', 'READY') or work.get('input_pending'):
            return self._run_call(wid, accepted_ref=accepted_ref, call_claim=call_claim, entry_mode=entry_mode)
        token = c.tokens[work["id"]]
        _queue_notified = [False]
        if getattr(queue, "_holder", None) is not None:
            status_fn = getattr(c, "processing_status", None)
            if callable(status_fn):
                _queue_notified[0] = True
                try:
                    status_fn(work["id"], "queued")
                except Exception:
                    pass
        def poll():
            self._drain_arrivals()
            if not _queue_notified[0] and getattr(queue, "_holder", None) is not None:
                _queue_notified[0] = True
                status_fn = getattr(c, "processing_status", None)
                if callable(status_fn):
                    try:
                        status_fn(work["id"], "queued")
                    except Exception:
                        pass
            if token.is_set():
                raise ValueError("HOST_CALL_TURN_CANCELLED")
            if ctx is not None and host.clock_ms() >= ctx.expires_at:
                raise PermissionError("HOST_CALL_TURN_EXPIRED")
        turn = queue.turn(binding.member_id, getattr(c.provider, "provider", c.provider), poll)
        self._host_turn = turn
        try:
            with component_meter.span("member_queue"):
                turn.acquire()
            return self._run_call(wid, accepted_ref=accepted_ref, call_claim=call_claim, entry_mode=entry_mode)
        finally:
            turn.release(terminal=True)
            self._host_turn = None

    def _run_call(self,wid=None, *, accepted_ref=None, call_claim=None, entry_mode='EXPLICIT'):
        if entry_mode not in ('AUTO','EXPLICIT'):
            raise ValueError('NEXT_CALL_ENTRY_MODE')
        c=self.workspace
        runtime = getattr(c.journal, '_schema_runtime', None)
        host = getattr(runtime, '_schema_host', None)
        scope_lock = host._bindings[runtime.scope].io_lock if host is not None else nullcontext()
        _emit_v1043_precompile_status(c, wid or c.focus)
        with scope_lock, c.lock:
            w=c.works[wid or c.focus]
            if any(r['kind'] in PLAN_CONTROL_KINDS for r in c.journal._rows):
                c.apply_stop_fences(w)
            if c.pending_material(w):
                return w
            self._reconcile_repairs()
            if c.protocol is not None and hasattr(c.protocol, 'bind_repair_owner'):
                c.protocol.bind_repair_owner(c)
            if w['state'] not in ('NEW','READY') or w.get('input_pending'):return w
            if c._shared_budget and not c._per_work_budget:
                usage = c.usage()
            else:
                if getattr(c, '_unlimited_chat_budget', False):
                    w['_per_revision_step_budget'] = True
                _cu = c.current_usage(w) if w.get('_per_revision_step_budget') else None
                usage = dict(models=w['model_calls'], active_seconds=_cu['rev_active_seconds'] if _cu else w['active_seconds'])
            if c.remaining_model_calls(w)<=0 or usage['active_seconds']>=c.active_limit_seconds:
                w['state']='HOLD';w['error']='BUDGET_EXHAUSTED';c.journal.checkpoint(w);return w
            compiled=None
            trace=c.work_trace_bridge
            estimate_scope = c._estimate_scope(w)
            initial_ref = None
            next_ref = next_request = None
            cid = trace.begin_context(w) if trace and not estimate_scope else None
            try:
                from xcsoa_runtime.model_provider.provider_health import require_provider_port
                require_provider_port(c.provider,context_projection=c.context_compiler is not None,trace=trace is not None)
                snap=copy.deepcopy(c.prepare_task_request(w))
                decision_contract=frozen_decision_contract(snap.get('decision_contract'))
                if estimate_scope:
                    c.journal.require_schema(ESTIMATE_SCHEMA, hosted=True)
                    cid = trace.begin_context(w)
                    prior = c.journal._estimate_states.get(w['id'])
                    expected = c.current_initial_estimate(w['id'])
                    if prior and expected is None:
                        from xcsoa_runtime.workspace.controller import _estimate_ref
                        expected = _estimate_ref(prior['accepted'])
                    initial_ref = c.record_estimate(w, expected_revision=w['revision'], expected_current=expected)
                    if initial_ref is None:
                        if not (prior and prior['ended'] and prior['accepted']['estimate']['execution_identity'] == c._estimate_identity(w)):
                            raise ValueError('ESTIMATE_CURRENT_REF_REQUIRED')
                    elif c.current_initial_estimate(w['id']) != initial_ref:
                        raise ValueError('ESTIMATE_CURRENT_REF_REQUIRED')
                if c._next_call_enabled():
                    next_ref=c.ensure_next_call(w)
                    if accepted_ref is not None and accepted_ref != next_ref:
                        raise ValueError('NEXT_CALL_ACCEPTED_REFERENCE_STALE')
                    accepted=c.current_next_call(w['id'])
                    if accepted is None or accepted['reference'] != next_ref:
                        raise ValueError('NEXT_CALL_CURRENT_REQUIRED')
                    next_request=accepted['request']
                    c.refine_resources(w, accepted)
                    claim=getattr(c,'claim_next_call',None)
                    consume=getattr(c,'consume_call_claim',None)
                    if callable(claim) or call_claim is not None:
                        if not callable(claim) or not callable(consume):
                            raise ValueError('NEXT_CALL_CLAIM_CONSUMER_UNAVAILABLE')
                        if call_claim is None:
                            call_claim=claim(w['id'],accepted_ref=next_ref,entry_mode=entry_mode)
                        if type(call_claim) is not dict or call_claim.get('status') != 'GRANTED':
                            return w
                        consume(w['id'],next_ref,call_claim)
                    # The Controller is the only projection owner. SourcePurposeGate
                    # compares this exact snapshot with Controller.view(work).
                    snap=copy.deepcopy(c.view(w))
                    decision_contract=frozen_decision_contract(snap.get('decision_contract'))
                elif accepted_ref is not None or call_claim is not None:
                    raise ValueError('NEXT_CALL_PROTOCOL_NOT_NEGOTIATED')
                dependencies=c._projection_dependencies(w,snap)
                task_limit = (min(c.model_deadline_seconds, c.active_limit_seconds - usage['active_seconds'])
                              if snap.get('task_obligation_ref') else None)
                if next_request is not None:
                    from xcsoa_runtime.workspace.foreground_slot_scheduler import effective_work_deadline
                    remaining=effective_work_deadline(c, w['id'], next_request['finite_deadline'], work_revision=w['revision'])-time.time()
                    if remaining <= 0:raise ValueError('NEXT_CALL_DEADLINE')
                    task_limit=min(task_limit,remaining) if task_limit is not None else remaining
                system=c.protocol.system_prompt if c.protocol is not None else SYSTEM
                if c.context_compiler is not None:
                    # Keep the original complete control view for Provider guards.
                    snap=copy.deepcopy(snap)
                    from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider
                    actual_provider=getattr(c.provider,'provider',c.provider)
                    if isinstance(actual_provider, P3NativeProvider):
                        # Logical preparation only. The same Compiler freezes
                        # actual input after the original reservation and READY.
                        with component_meter.span("ContextCompiler.logical"):
                            compiled=c.context_compiler._compile(controller=c,work=w,snapshot=snap,
                                system=system,defer_admission=True)
                    else:
                        with component_meter.span("ContextCompiler.compile"):
                            compiled=c.context_compiler.compile(controller=c,work=w,snapshot=snap,system=system)
            except Exception as exc:
                if cid is not None:trace.context_failed(w,cid,exc)
                w['state']='HOLD';w['error']='CONTEXT_ADMISSION:'+str(exc)
                c.journal.event('failure',work_id=w['id'],revision=w['revision'],code=w['error'],phase='before_model_submission', **component_meter.event_fields())
                c.journal.checkpoint(w);return w
            revision=w['revision'];token=c.tokens[w['id']]
            w['model_calls']+=1;c.journal.checkpoint(w)
            model_input=dict(system=system,snapshot=snap)
            if compiled is not None:
                model_input.update(model_projection=compiled.model_projection,
                    context_projection=compiled.evidence)
                for anchor in compiled.evidence.get('work_memory_source_anchors', ()):
                    if anchor not in dependencies:
                        dependencies.append(anchor)
            request_ref=c.journal.artifact('model_inputs/'+w['id']+'-'+str(w['model_calls'])+'.json',model_input)
            if trace:trace.compiled(w,cid,compiled,snap,request_ref)
            if initial_ref is not None:
                try:
                    c.start_estimated_call(w, initial_ref, cid, request_ref)
                except Exception as exc:
                    w['state']='HOLD'
                    w['error']='ESTIMATE_FIRST_ADMISSION:'+str(exc)
                    c.journal.event('failure',work_id=w['id'],revision=revision,code=w['error'],phase='before_model_submission', **component_meter.event_fields())
                    c.journal.checkpoint(w)
                    return w
            else:
                c.journal.event('model_start',work_id=w['id'],revision=revision,call_number=w['model_calls'],input=request_ref)
        from xcsoa_runtime.workspace.foreground_slot_scheduler import (
            effective_work_deadline as _eff_work_deadline,
            pump_active_owner_ingress_if_safe as _pump_owner_ingress,
        )
        _pump_owner_ingress(controller=c)
        status = getattr(c, 'processing_status', None)
        _emit_v1043_postcompile_status(c, w)
        start=time.monotonic()
        accounted=False
        correlation=None
        provider=c.provider
        rawref=model_end=None
        repair_phase=None
        try:
            with c.model_lock:
                with scope_lock, c.lock:
                    if (token.is_set() or w['revision']!=revision or w.get('input_pending')
                            or w['state'] not in ('NEW','READY')):
                        raise ValueError('WORK_INPUT_NOT_CURRENT_BEFORE_MODEL')
                    c.check_execution_authority()
                    c._projected_input_dependencies(w,snap)
                    c.sources.validate_dependencies(c._context_for(w),
                        [x for x in dependencies if 'message_ref' in x])
                with scope_lock:
                    kwargs={}
                    provider=c.provider  # Per-call freeze; legacy swaps apply to the next call.
                    require_provider_port(provider,context_projection=compiled is not None,trace=trace is not None)
                    if compiled is not None:
                        if compiled.wire_guard.validate('before_send',system,snap,compiled.model_projection) is not True:
                            raise ValueError('HOLD_CONTEXT_GUARD_REQUIRED')
                        kwargs=dict(model_projection=compiled.model_projection,wire_guard=compiled.wire_guard)
                    if trace:
                        correlation=trace.model_attempt(w,cid,provider=provider)
                        kwargs.update(correlation=correlation,receipt_sink=trace.provider_sink)
                    limit=min(c.model_deadline_seconds,c.active_limit_seconds-usage['active_seconds'])
                    if task_limit is not None:
                        limit = min(limit, task_limit)
                    if trace:kwargs['wall_deadline']=time.time()+limit
                try:
                    attempt = _Attempt(w['id'], revision, w.get('prepare_generation', 0),
                        correlation['model_call_id'] if correlation else request_ref['ref'], token)
                    with self._phases(attempt):
                        with scope_lock, c.lock:
                            c.bind_plan_call(w,request_ref,attempt.call)
                        if next_ref is not None:
                            with scope_lock, c.lock:
                                c.bind_accepted_next_call(w['id'],next_ref,request_ref,attempt.call)
                                bind=getattr(c,'bind_next_call_claim',None)
                                if call_claim is not None:
                                    if not callable(bind):raise ValueError('NEXT_CALL_CLAIM_BIND_UNAVAILABLE')
                                    bind(w['id'],call_claim,model_call_id=attempt.call,request_ref=request_ref)
                        if initial_ref is not None:
                            with scope_lock, c.lock:
                                if next_ref is not None:
                                    # The two bindings above follow the model-attempt trace ACK.
                                    # Publish their original WorkRecords delta before the bounded
                                    # reader verifies the current cut for this selected input.
                                    projection = trace.store.ensure_projected()
                                    if projection['status'] != 'CAUGHT_UP':
                                        raise ValueError('ESTIMATE_CURRENT_METADATA_REQUIRED:PROJECTION_PENDING')
                                basis = c._check_first_estimate(w, initial_ref, call=attempt.call)
                                kwargs['wall_deadline'] = min(kwargs['wall_deadline'], _eff_work_deadline(c, w['id'], basis['finite_deadline'], work_revision=w['revision']))
                        with component_meter.span("ModelProvider.generate"):
                            raw=provider.generate(system,snap,token,limit_seconds=limit,**kwargs)
                        if self._host_turn is not None:
                            self._host_turn.release()
                        final=self._actual_contexts.get(attempt.call)
                        if final is not None:
                            compiled=final.compiled;snap=copy.deepcopy(final.snapshot)
                    if trace:trace.require_success_receipt(correlation)
                    if trace and trace.trace.state(correlation['work_id'])['calls'][correlation['model_call_id']]['stage']!='SUCCESS':
                        raise ValueError('HOLD_PROVIDER_SUCCESS_TERMINAL_REQUIRED')
                except BaseException as error:
                    if trace and correlation:
                        try:trace.provider_failed_without_terminal(correlation,error)
                        except BaseException as sink_error:error.add_note('Host receipt persistence failed: '+type(sink_error).__name__)
                    raise
                finally:
                    if trace and correlation:trace.model_finished(correlation)
            rawref=c.journal.artifact('model_outputs/'+w['id']+'-'+str(w['model_calls'])+'.json',raw)
            with scope_lock, c.lock, c.execution_scope():
                w['active_seconds']+=time.monotonic()-start
                accounted=True
                model_end=c.journal.event('model_end',work_id=w['id'],revision=revision,output=rawref,
                    host_active_seconds=w['active_seconds'],
                    provider_evidence=getattr(provider,'last_evidence',{}),
                    **component_meter.event_fields(final, getattr(provider,'last_evidence',{})))
                if token.is_set() or w['revision']!=revision or w.get('input_pending') or c.pending_material(w):
                    c.journal.event('stale_model_output',work_id=w['id'],revision=revision)
                    return c.works[w['id']]
                if compiled is not None:
                    if compiled.wire_guard.validate('before_disclosure',system,snap,compiled.model_projection) is not True:
                        raise ValueError('HOLD_CONTEXT_GUARD_REQUIRED')
                is_probe = next_request is not None and next_request['purpose'] == 'INTENT_PROBE'
                if is_probe:
                    if (trace is None or final is None or not final.input_admission or correlation is None
                            or final.model_projection.get('intent_probe_contract') != c.protocol.probe_instruction()):
                        raise ValueError('INTENT_PROBE_ACTUAL_INPUT_RECEIPT_REQUIRED')
                    # One physical probe: malformed/unknown outputs never enter protocol repair.
                    decision = parse(raw, decision_contract=decision_contract)
                    c.protocol.admit_probe_output(decision)
                else:
                    repair_phase='parser'
                    decision=parse(raw, decision_contract=decision_contract)
                    from xcsoa_runtime.workspace.controller import explicit_source_purpose_error
                    purpose_error = (None if final is None else explicit_source_purpose_error(
                        w, snap, final.model_projection, decision))
                    if purpose_error is not None:
                        raise ProtocolError(purpose_error)
                repair_phase=None
                provenance = dict(decision_sha256=digest(decision), dependencies=dependencies,
                                  input_digest=digest(w['inputs']), revision=revision)
                decision_row = c.journal.event('decision',work_id=w['id'],revision=revision,value=decision,
                                               decision_provenance=provenance)
                ctx=c._context_for(w)
                c.sources.validate_dependencies(ctx,dependencies)
                current=lambda:c.check_execution_authority() and w['revision']==revision and not token.is_set() and not w.get('input_pending') and w['state'] in ('NEW','READY')
                k=decision['kind']
                _dual_group_rel = (
                    not w.get('relation_checked', True)
                    and getattr(c.sources, '_dual_track_pre_expand', False) is True
                    and getattr(ctx, 'chat_type', None) == 'group'
                    and (
                        k in ('discover', 'describe', 'clarify', 'plan', 'work_memory')
                        or (k == 'read' and decision.get('tool_ref') in (
                            'find-work-archive', 'read-work-archive', 'read-current-thread-source',
                            'clock.reveal_timeline', 'search-file-knowledge', 'subtasks.split',
                            'mount-native-document', 'read-native-document', 'search-native-documents',
                            'read-document-method', 'run-current-source', 'read-code-attachment', 'read-run-output',
                        ))
                        or (k == 'final' and not {'task_interaction', 'archive_proposal', 'menu_proposal'}.intersection(decision))
                    )
                )
                if _dual_group_rel:
                    w['relation_checked'] = True
                    _p_rel = c.works.get(w.get('parent'))
                    if isinstance(_p_rel, dict) and _p_rel.get('input_pending'):
                        _p_rel.pop('input_pending', None)
                        c.journal.checkpoint(_p_rel)
                plain_reply = not w.get('relation_checked',True) and direct_relation_reply(snap, decision)
                if not w.get('relation_checked',True) and k!='intent' and not plain_reply:
                    if k in ('discover','describe','read'):
                        # A proposed action cannot resolve which work owns new
                        # input. Discard it and use the existing explicit switch
                        # gate; confirmation never dispatches this proposal.
                        w['state']='SWITCH_CONFIRM'
                        c.card(w,'新输入的工作归属尚未确认。是否切换到新工作？')
                        c.journal.checkpoint(w);return w
                    if not pending_private_relation_allows(snap, decision):
                        repair_phase='protocol'
                        raise ProtocolError('WORK_RELATION_REQUIRED_BEFORE_ANY_NEW_WORK_ACTION')
                    if (compiled is not None and not pending_private_relation_allows(compiled.model_projection, decision)):
                        raise ValueError('PRIVATE_RELATION_PROJECTION_CHANGED')
                    _cold_paused_parent = (
                        w.get('parent') in getattr(c, '_restored_checkpoints', {})
                        and (c.works.get(w.get('parent')) or {}).get('state') == 'PAUSED'
                        and not getattr(getattr(c, '_runtime', None), '_unified_1work_ncontexts', False)
                    )
                    if not _cold_paused_parent:
                        plain_reply = (k == 'final' and not decision.get('task_interaction')
                                       and not decision.get('menu_proposal')
                                       and decision.get('purpose_resolution', 'SELF_CONTAINED') == 'SELF_CONTAINED')
                if c.protocol is not None:
                    repair_phase='protocol'
                    c.protocol.admit(w,decision)
                    repair_phase=None
                w.setdefault('decision_history',[]).append(decision)
                w.setdefault('decision_provenance',[]).append(provenance)
                if w['parent'] and not w.get('relation_checked',True) and k=='intent':
                    relation=decision['work_relation']
                    if relation in ('new','unclear'):
                        w['intent']=decision;w['intent_revision']=revision;w['intent_input_digest']=digest(w['inputs']);w['state']='SWITCH_CONFIRM'
                        c.card(w,'这看起来是另一项工作。是否切换？输入 /switch yes 或 /switch no。')
                        c.journal.checkpoint(w);return w
                    parent=c.works[w['parent']]
                    if trace:
                        trace.supplement(parent,w['inputs'][0]['message_ref'],
                                         relation_decision_ref=decision_row['event_id'])
                    parent.pop('input_pending',None)
                    parent['revision']+=1;parent['inputs'].extend(w['inputs'])
                    if w['id'] in c._external_contexts:c._external_contexts[parent['id']]=c._external_contexts[w['id']]
                    c.tokens[parent['id']].set();c.tokens[parent['id']]=threading.Event()
                    if awaiting_clarification(parent):
                        parent['state']='READY';parent.pop('wait_reason',None)
                    w['state']='MERGED';c.focus=parent['id']
                    if trace:trace.finish_episode(w,outcome='PARTIAL',reason_ref='INPUT_LINKED_TO_PARENT')
                    c.journal.checkpoint(parent);c.journal.checkpoint(w);return parent
                reused = []
                evaluate_first_turn_gate(decision, work=w)
                if k == 'discover':
                    from xcsoa_runtime.workspace.runtime_registry import RuntimeDirectory
                    arguments = (ctx, decision['goal'], decision.get('input_type',''), decision.get('output_type',''))
                    known = decision.get('known_tool_refs', ())
                    if isinstance(c.directory, RuntimeDirectory) and c.directory.registry.semantic_discovery:
                        refs = tuple(dict.fromkeys([*known, *w['schemas']]))[:16]
                        if refs:
                            reused = c.directory.known_for_goal(*arguments, refs)
                if k in ('discover','describe'):
                    fingerprint=digest([decision,digest(w['inputs']),w['revision'],c.sources.scope_view(ctx)]) if c._shared_budget else digest(decision)
                    if w.get('last_metadata')==fingerprint:raise ValueError('NO_PROGRESS_METADATA')
                    _eff_tools = max(0, w['tool_calls'] - w.get('_rev_tool_base', 0)) if w.get('_per_revision_step_budget') else w['tool_calls']
                    if not reused and _eff_tools >= resolve_turn_step_budget(w):raise ValueError('TOOL_BUDGET')
                    w['last_metadata']=fingerprint
                    if c._shared_budget and not reused:w['tool_calls']+=1
                if k=='intent':
                    previous_intent=w.get('intent')
                    repeated=(previous_intent is not None and (w.get('intent_revision')==revision or
                        w.get('intent_input_digest')==digest(w['inputs'])))
                    correcting_missing_successor=(
                        repeated and w.get('protocol_error')=='NEXT_CALL_SUCCESSOR_PROPOSAL_REQUIRED'
                        and w.get('protocol_repair_ref') is not None and 'next_call' in decision
                        and type(previous_intent) is dict and 'next_call' not in previous_intent
                        and digest({key:value for key,value in previous_intent.items() if key!='next_call'})
                            ==digest({key:value for key,value in decision.items() if key!='next_call'}))
                    if repeated and not correcting_missing_successor:
                        raise ValueError('NO_PROGRESS_REPEATED_INTENT')
                    w['intent']=decision;w['intent_revision']=revision;w['intent_input_digest']=digest(w['inputs'])
                    if decision['wait']:
                        w['state']='WINDOW';w['wait_until']=c.logical_time+c.window_seconds
                        c.card(w,'可以继续补充消息或文件，默认10秒后继续；稍等/⏳可暂停，发完了可提前继续。')
                    else:w['state']='READY'
                elif k=='work_memory':
                    # The original successor acceptance atomically commits the proposed editions.
                    w['state']='READY'
                elif k=='plan':
                    c.accept_light_plan(w,decision,model_end,model_input_ref=request_ref,
                        model_call_id=attempt.call)
                    w['state']='READY'
                elif k=='discover':
                    if reused:
                        w['candidates'] = reused
                    elif known and isinstance(c.directory, RuntimeDirectory):
                        w['candidates'] = c.directory.discover(*arguments, known_tool_refs=known)
                    else:
                        w['candidates'] = c.directory.discover(*arguments)
                        for ref in known:
                            if ref not in [row['tool_ref'] for row in w['candidates']]:
                                row = c.directory.describe(ctx, ref)
                                row.pop('argument_contract')
                                w['candidates'].append(row)
                    if not reused:
                        c._admit_metadata_progress(w,ctx,'discover',w['candidates'])
                    w['state']='READY'
                    if not c._shared_budget and not reused:w['tool_calls']+=1
                    c.journal.event('capability_discovery',work_id=w['id'],revision=revision,candidates=w['candidates'],
                        tool_calls=w['tool_calls'], last_metadata=fingerprint, **({'reused':True} if reused else {}))
                    w['last_host_observation']=dict(kind='capability_discovery',status='CANDIDATES_RETURNED',candidates=w['candidates'],next_interface='describe selected tool_refs, not executable permission')
                elif k=='describe':
                    for ref in decision['tool_refs']:w['schemas'][ref]=c.directory.describe(ctx,ref)
                    c._admit_metadata_progress(w,ctx,'describe',[w['schemas'][ref] for ref in decision['tool_refs']])
                    w['state']='READY'
                    if not c._shared_budget:w['tool_calls']+=1
                    extra={}
                    if c._progress_enabled(w['id'],revision):
                        from xcsoa_runtime.workspace.controller import progress_schema_bindings
                        extra['progress_schema_bindings']=progress_schema_bindings(w['schemas'],decision['tool_refs'])
                    c.journal.event('schema_expanded',work_id=w['id'],revision=revision,schemas=decision['tool_refs'],
                        descriptions=[w['schemas'][ref] for ref in decision['tool_refs']], tool_calls=w['tool_calls'], last_metadata=fingerprint, **extra)
                    w['last_host_observation']=dict(kind='schema_expansion',status='SCHEMAS_RETURNED',schemas=[w['schemas'][x] for x in decision['tool_refs']],next_interface='read with exact arguments')
                elif k=='read':
                    if trace:trace.local.active=dict(work_id=w['id'],context_id=cid,context_revision=1,model_call_id=correlation['model_call_id'])
                elif k=='final':
                    available={x['observation_ref'] for x in w['observations']}
                    if not set(decision['observation_refs'])<=available:
                        repair_phase='protocol'
                        raise ProtocolError('FABRICATED_EVIDENCE_REFERENCE')
                    from xcsoa_runtime.tessera.tessera_wire import document_reference_error
                    error = document_reference_error(w['observations'], decision['observation_refs'],
                        model_end['provider_evidence'], dict(system=system, snapshot=snap))
                    if error:
                        repair_phase='protocol'
                        raise ProtocolError(error)
                    for ob in w['observations']:
                        if ob['observation_ref'] in decision['observation_refs']:c.sources.validate_result(ctx,ob['result'])
                    if not current():raise ValueError('STALE_FINAL')
                    from xcsoa_runtime.channels.feishu.p6_feishu_read import prefinal_current_read
                    self._current_read_candidate=(w['id'],revision,model_end['seq'],digest(decision))
                    try:
                        runtime=getattr(c,'_runtime',None)
                        if runtime is None:
                            # Original prototype DIRECT has no assembled business
                            # Runtime. Stored Task/read duties must never use this
                            # short path merely because that Owner is unavailable.
                            obligations=bool(snap.get('task_obligation_ref')) or any(
                                r.get('work_id')==w['id'] and r['kind'] in
                                ('task_obligations_accepted','current_read_required','current_read_satisfied')
                                for r in c.journal._rows)
                            if obligations:raise ValueError('CURRENT_READ_RUNTIME_REQUIRED')
                            read_check=None
                        else:read_check=prefinal_current_read(runtime,w,decision,model_end,request_ref)
                    finally:self._current_read_candidate=None
                    if read_check is not None and read_check['status']=='NEEDS_REREAD':
                        prior=[r for r in c.journal.committed_ingress_view()['events']
                               if r['kind']=='current_read_required' and r.get('work_id')==w['id'] and r['revision']==revision]
                        if read_check['reason'] in ('CURRENT_READ_ORIGINAL_PROVIDER_RECEIPT_REQUIRED','ACTUAL_TRANSPORT_WRITE_REQUIRED'):
                            w['state']='HOLD';w['error']='CURRENT_READ_PRODUCER_UNQUALIFIED:'+read_check['reason']
                        elif next_ref is not None:
                            w['state']='HOLD';w['error']='CURRENT_READ_SUCCESSOR_REQUEST_REQUIRED'
                        elif len(prior)>1 or c.remaining_model_calls(w)<=0 or w['tool_calls']>=12:
                            w['state']='HOLD';w['error']='CURRENT_READ_GAP:'+read_check['reason']
                        else:w['state']='READY'
                        c.journal.checkpoint(w);return w
                    completion = {}
                    if snap.get('task_obligation_ref'):
                        completion = c.task_obligation_owner.reviewable_result(w, snap, decision, rawref)
                        # Binding a captured final to the actual finite Task is
                        # a body fact even when its domain Capture is still UNKNOWN.
                        completion.setdefault('task_obligation_ref',snap['task_obligation_ref'])
                    captured=c.journal.event('captured_result',work_id=w['id'],revision=revision,value=decision,
                        external_send=False,calendar_write=False,before_commit=current,**completion)
                    w['result']=decision
                    if snap.get('task_obligation_ref'):
                        try:
                            # The original NEW/READY state remains while the
                            # body fact becomes durable. No checkpoint or DONE view
                            # precedes the finite business decision.
                            if trace is not None and getattr(trace.store,'output_records',None) is not None:
                                trace.persist_visible_output(w)
                            result=c.accept_business_completion(w['id'],capture_event_ref=captured['event_id'])
                            # Explicit three-state consumer; P040 TaskOutcome
                            # and HR03 Work close remain with their original owners.
                            if result is not None and result['status']=='SATISFIED':w['state']='DONE'
                            elif result is not None and result['status']=='UNSATISFIED':
                                w['state']='HOLD';w['error']='TASK_OBLIGATIONS_UNSATISFIED'
                            else:
                                w['state']='HOLD';w['error']='TASK_COMPLETION_UNKNOWN:'+(result or {}).get('unknown_reason','CURRENT_VIEW_UNAVAILABLE')
                        except Exception:
                            w['state']='READY'
                            raise
                    else:w['state']='DONE'
                    if plain_reply and w['state']=='DONE':
                        w['relation_checked']=True
                        parent=c.works[w['parent']]
                        parent.pop('input_pending',None)
                        c.journal.checkpoint(parent)
                elif k=='clarify':
                    w['state']='PAUSED'
                    if _handles_clarification(c, ctx):
                        w['wait_reason'] = 'CLARIFY'
                    c.card(w,decision['question'])
                else:w['state']='STOPPED';c.card(w,decision['reason'])
                if k!='read':
                    if next_ref is not None and (w['state'] in ('NEW','READY') or w['state']=='WINDOW' and 'next_call' in decision):
                        repair_phase='protocol'
                        c.accept_model_next_call(w,decision,model_end,final_input=final)
                        repair_phase=None
                    w.pop('protocol_error',None)
                    w.pop('protocol_repair_ref',None)
                    c.journal.checkpoint(w)
                    _on_v1043_nonread_plan_or_memory(c, ctx, w, k, decision, status)
                    return w
            if status is not None:
                from xcsoa_runtime.workspace.live_status_card_trace import record_pre_tool_status_trace
                record_pre_tool_status_trace(c, ctx, w, decision)
                stage = 'retrieval' if decision['tool_ref'] in ('tool-retrieve-candidates', 'tool-expand-candidate') else 'tool'
                status(w['id'], stage)
            with c.execution_scope(), self._phases(attempt):
                repair_phase='tool'
                ob = _dispatch_read_with_grayed_short_circuit(
                    c, ctx, w, decision, current, next_request, next_ref, request_ref, model_end, decision_row,
                )
                repair_phase=None
            if status is not None:
                from xcsoa_runtime.workspace.live_status_card_trace import record_post_tool_status_trace
                record_post_tool_status_trace(c, ctx, w, decision, ob)
                status(w['id'], 'organizing')
            _post_tool_v1043_supervise_and_update_hinge(c, w, decision, ob, cid, correlation)
            with scope_lock, c.lock:
                if not current():return c.works[w['id']]
                w['state']='READY'
                w['last_host_observation']=dict(observation_ref=ob['observation_ref'],status=ob['result']['status'],output_type=ob['output_type'])
                if next_ref is not None:
                    c.accept_model_next_call(w,decision,model_end,final_input=final)
                w.pop('protocol_error',None)
                w.pop('protocol_repair_ref',None)
                c.journal.checkpoint(w);return w
        except Exception as exc:
            with scope_lock, c.lock:
                if not accounted:w['active_seconds']+=time.monotonic()-start
                code=type(exc).__name__+':'+str(exc)
                current_error=(not token.is_set() and w['revision']==revision and not w.get('input_pending') and not c.pending_material(w)
                               and w['state'] in ('NEW','READY'))
                authorized=False
                if current_error:
                    try:
                        c.check_execution_authority()
                        c.sources.validate_dependencies(c._context_for(w),dependencies)
                        authorized=True
                    except Exception:
                        pass
                from xcsoa_runtime.workspace.runtime_registry import RuntimeProposalRejected, SchemaNotExpandedRejected
                format_error=(type(exc) is ProtocolError and repair_phase in ('parser','protocol')
                              or type(exc) in (RuntimeProposalRejected,SchemaNotExpandedRejected) and repair_phase=='tool')
                repairable=(format_error
                            and model_end is not None and type(raw) is str)
                granted=(repairable and current_error and authorized and w['protocol_repairs']<1
                         and (c.protocol is None or c.protocol.can_repair()))
                detail={}
                if repairable:
                    detail['protocol_repair']=dict(work_id=w['id'],work_revision=revision,
                        repair_scope=self._repair_scope(w),decision_contract=decision_contract,
                        decision_contract_sha256=digest(decision_contract),
                        raw_sha256=hashlib.sha256(raw.encode('utf-8')).hexdigest(),
                        model_input_ref=request_ref,model_output_ref=rawref,model_end_seq=model_end['seq'],
                        exception_type=type(exc).__name__,error=str(exc),granted=granted,
                        terminal=current_error and not granted)
                elif isinstance(exc,ProtocolError):
                    # A modern Provider/handler exception with this class is
                    # explicitly hard; it must not look like an untyped legacy
                    # repair grant to the conservative recovery reader.
                    detail['protocol_repair']=dict(granted=False,terminal=current_error,classification='HARD_BOUNDARY',
                                                  repair_scope=self._repair_scope(w))
                if 'protocol_repair' in detail:
                    detail['protocol_usage']=dict(model_calls=w['model_calls'],tool_calls=w['tool_calls'],
                        host_active_seconds=w['active_seconds'],repair_scope=self._repair_scope(w))
                failure=c.journal.event('failure',work_id=w['id'],revision=revision,code=code,
                    **(component_meter.event_fields() if model_end is None else {}),
                    first_failure=not any(x['kind']=='failure' and x.get('work_id')==w['id'] for x in c.journal.committed_ingress_view()['events']),
                    provider_evidence=getattr(provider,'last_evidence',{}),**detail)
                if 'protocol_repair' in detail:
                    try:
                        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
                        _pr_meta = detail['protocol_repair']
                        _ow_tap(
                            tap_id=8,
                            layer_enum=5,
                            origin_db_family="WORKSPACE_JOURNAL_JSONL",
                            origin_db_relpath="workspace/journal/events.jsonl",
                            origin_table_or_stream="protocol_repair_causal_pair",
                            origin_primary_key=f"{w['id']}:r{revision}:seq{failure['seq']}",
                            origin_rowid_or_offset=int(failure['seq']),
                            origin_revision_or_gen=int(revision),
                            primary_keys={"work_id": str(w['id']), "work_revision": int(revision)},
                            payload={
                                "code": str(code)[:160],
                                "raw_sha256": str(_pr_meta.get("raw_sha256") or ""),
                                "granted": bool(_pr_meta.get("granted", False)),
                                "terminal": bool(_pr_meta.get("terminal", False)),
                            },
                            fact_plane_bitmap=0b100100,
                        )
                    except Exception:
                        pass
                if not current_error:return c.works[w['id']]
                if granted:
                    w['protocol_repairs']+=1;w['protocol_error']=str(exc)
                    w['protocol_repair_ref']=dict(failure_seq=failure['seq'],failure_sha256=digest(failure))
                    w['state']='NEW' if not w.get('relation_checked',True) else 'READY'
                else:
                    w.pop('protocol_error',None);w.pop('protocol_repair_ref',None)
                    w['state']='HOLD';w['error']=code
                c.journal.checkpoint(w);return w
        finally:
            if c.work_trace_bridge:c.work_trace_bridge.local.active=None

    _step.next_call_schema = NEXT_CALL_SCHEMA
    _step.light_next_call_schema = LIGHT_NEXT_CALL_SCHEMA
    _step.call_claim_schema = 'TESSERA_CALL_CLAIM_V1'
    _step.initial_estimate_schema = ESTIMATE_SCHEMA
    _step.completion_schema = 'TESSERA_COMPLETION_V1'
    _step.current_read_schema = 'TESSERA_CURRENT_READ_V1'
    _step.task_obligation_schema = TASK_SCHEMA
    _step.plan_control_schema = PLAN_CONTROL_SCHEMA

ExecutionLoop._background_readers = (ExecutionLoop.run_background,)


def wait_external_bulkhead(operation, *args):
    """Run an isolated bulkhead wait off `studio-runtime_0`, releasing any active host turn permit."""
    from xcsoa_runtime.execution.fault_bulkhead import get_default_bulkhead_pool

    pool = get_default_bulkhead_pool()
    active = _current_attempt.get()
    if active is None:
        return pool.submit(operation, *args).result()
    loop, attempt, _ = active
    return loop._wait_external(attempt, pool.executor, 'WAIT_BULKHEAD', operation, args)
