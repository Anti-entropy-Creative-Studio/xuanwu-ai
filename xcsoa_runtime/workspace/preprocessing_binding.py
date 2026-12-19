"""Original Workspace executor/timer binding; no scheduler, process or DB."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import threading

from xcsoa_runtime.auth import AccessDenied
from xcsoa_runtime.context.derived.preprocessing import (
    clear_preprocessing_failure,
    preprocessing_failure_stage,
)


_SAFE_ERROR_CODES = frozenset({
    'CURRENT_AUTHORIZATION_REQUIRED', 'CURRENT_SCOPE_EXPIRED',
    'SUMMARY_LAYOUT_SCOPE_MISMATCH', 'BOUNDED_PREPROCESS_TICK_REQUIRED',
    'COMPLETE_ORIGINAL_SOURCE_REQUIRED', 'IDENTITY_SOURCE_EVENT_V2_REQUIRED',
    'ORIGINAL_SOURCE_RECEIPT_REQUIRED', 'CURRENT_ORIGINAL_SOURCE_DENIED',
    'CURRENT_OWNER_SOURCE_REQUIRED', 'ASSESSMENT_SOURCE_NOT_AUTHORIZED',
    'SOURCE_CHANGE_MAPPING_REQUIRED', 'SOURCE_CHANGE_METADATA_ONLY',
    'SOURCE_CHANGE_METADATA_VALUE_REQUIRED', 'SOURCE_CHANGE_SCHEMA_UNSUPPORTED',
    'SOURCE_RESOURCE_PROOF_BINDING_REQUIRED', 'SOURCE_RESOURCE_PROOF_DOWNGRADE_REJECTED',
    'SOURCE_CHANGE_OBSERVATION_BINDING_REQUIRED', 'SOURCE_CHANGE_OBSERVATION_DOWNGRADE_REJECTED',
    'SOURCE_CHANGE_BATCH_INVALID', 'SOURCE_CHANGE_CURSOR_INVALID', 'SOURCE_CHANGE_CURSOR_RACE',
    'PREPROCESS_METADATA_REQUIRED', 'PREPROCESS_REVISION_REQUIRED',
    'PREPROCESS_SOURCE_HASH_REQUIRED', 'PREPROCESS_JOB_REQUIRED',
    'PREPROCESS_LEASE_REQUIRED', 'PREPROCESS_STATE_INVALID',
    'PREPROCESS_ERROR_CODE_REQUIRED', 'PREPROCESS_TIME_REQUIRED',
    'COMMITTED_SOURCE_EVENT_REQUIRED', 'DERIVED_PUBLICATION_UNAVAILABLE',
    'SOURCE_NOT_AVAILABLE', 'SOURCE_CHANGED', 'SOURCE_READ_BUDGET_EXHAUSTED',
    'SOURCE_READ_ROW_LIMIT', 'SOURCE_READ_DEADLINE', 'SOURCE_READ_WORK_LIMIT',
    'SOURCE_READ_METADATA_UNAVAILABLE', 'SOURCE_READ_METADATA_INCOMPLETE',
    'SOURCE_READ_INTEGRITY_FAILURE', 'SOURCE_READ_SNAPSHOT_CHANGED',
    'SOURCE_READ_BATCH_FALLBACK', 'SOURCE_PAGE_RELEASE_DENIED',
    'DENIED', 'UNAVAILABLE', 'INCOMPLETE', 'INVALIDATED', 'REJECTED',
})


def _safe_error_code(value):
    return value if type(value) is str and value in _SAFE_ERROR_CODES else None


def _error_details(exc, stage):
    """Whitelisted diagnostics only: no bodies, paths, tokens or raw exception text."""
    cause = exc.__cause__
    raw_code = exc.args[0] if len(exc.args) == 1 else None
    code = _safe_error_code(raw_code)
    cause_code = (_safe_error_code(cause.args[0])
                  if cause is not None and len(cause.args) == 1 else None)
    subcode = _safe_error_code(getattr(exc, 'outcome', None))
    category = ('AUTH' if (isinstance(exc, (AccessDenied, PermissionError))
                or isinstance(cause, (AccessDenied, PermissionError))
                or code == 'CURRENT_AUTHORIZATION_REQUIRED') else 'RUNTIME')
    return dict(category=category, error_type=type(exc).__name__,
                error_code=code or 'UNCLASSIFIED', error_stage=stage,
                cause_type=type(cause).__name__ if cause is not None else None,
                cause_code=cause_code, error_subcode=subcode)


def _signature(details):
    return tuple(details[key] for key in (
        'category', 'error_type', 'error_code', 'cause_type',
        'error_stage', 'cause_code', 'error_subcode',
    ))


def _error_signature(exc, stage='TICK_PREPROCESSING'):
    """Stable non-PII signature for deduplicating consecutive identical F0 errors."""
    return _signature(_error_details(exc, stage))


class ExistingWorkspacePreprocessingBinding:
    def __init__(self, ports, *, current_context, executor, defer_initial_tick=False):
        if (not callable(current_context) or type(executor) is not ThreadPoolExecutor
                or executor._max_workers != 1 or ports.owner.runtime is None):
            raise ValueError('EXISTING_SERIAL_WORKSPACE_EXECUTOR_AND_CURRENT_CONTEXT_REQUIRED')
        self.ports,self.current_context,self.executor=ports,current_context,executor
        self.controller=ports.owner.runtime.controller
        self.configured_fast = getattr(getattr(ports.preprocessing_jobs, 'service', None), 'configured_fast', False)
        if self.configured_fast:
            ports.preprocessing_jobs.worker.runtime = ports.owner.runtime
        self.lock=threading.Lock();self.future=None;self.closed=False
        self.resident_idle = False
        self.needs_quiet_retry = False
        self._idle_drain_chain = 0
        self.max_idle_drain_chain = 2
        self.yield_requested_fn = None
        self.wake_generation=1;self.processed_generation=0
        self.next_poll_ms=0;self.next_due_ms=None
        self._idle_poll_backoff_ms=0
        self._error_backoff_ms=0;self._error_until_ms=0
        self._waiting_for_read = False
        self._last_error_signature = None
        self._consecutive_error_count = 0
        self.controller.register_host_tick_job('F0_PREPROCESS:'+ports.preprocessing_jobs.feed_id,
            self.on_tick,on_close=self.close)
        if not defer_initial_tick:
            self.on_tick()
        # A resident product host services the same durable cursor on its first poll.

    def on_tick(self, *, scheduled=False):
        with self.lock:
            if self.closed:
                return
            if self.future is not None and not self.future.done():
                return self.future
            now=self.ports.preprocessing_jobs.clock_ms()
            due=min(self.next_poll_ms,self.next_due_ms) if self.next_due_ms is not None else self.next_poll_ms
            due=max(due,self._error_until_ms)
            if now<due and (scheduled or self.wake_generation<=self.processed_generation):
                return
            self.future=self.executor.submit(self._run_one_batch,self.wake_generation)
            return self.future

    def service_due(self, *, inbox=None, owner_worker=None, non_blocking=False):
        future = self.on_tick(scheduled=True)
        if future is None or self.configured_fast or non_blocking:
            return
        if inbox is None:
            future.result()
            return
        # The shared connection belongs to the existing M03 fence. Keeping its
        # original lock through intake serializes the whole durable admission.
        connection = self.ports.preprocessing_jobs.governance_fence.connection
        lock = self.ports.io_lock

        @contextmanager
        def admission_cut():
            acquired = lock.acquire(blocking=False)
            try:
                yield acquired and not connection.in_transaction and not self.closed
            finally:
                if acquired:
                    lock.release()

        inbox.wait_guarded(future, admission_cut=admission_cut, owner_worker=owner_worker)

    def _run_one_batch(self,generation):
        if self.closed:
            return
        resolving_context = True
        failure_stage = 'CURRENT_READ_CONTEXT'
        clear_preprocessing_failure()
        try:
            # One bounded job per dispatch yields the existing executor to
            # foreground Work/query requests between background batches.
            options = {"already_queued": True} if self.resident_idle else {}
            with getattr(self.ports, 'io_lock', nullcontext()):
                context = self.current_context()
                resolving_context = False
            failure_stage = 'TICK_PREPROCESSING'
            result=self.ports.tick_preprocessing(context,max_jobs=1,max_batches=1, **options)
        except Exception as exc:
            # A resident scope may outlive the READ grant of its last message or hit
            # repeated authorization/runtime failures. Deduplicate consecutive identical
            # error signatures so Journal never floods with workspace_preprocessing_error.
            stage = preprocessing_failure_stage(failure_stage)
            clear_preprocessing_failure()
            details = _error_details(exc, stage)
            sig = _signature(details)
            durable_progress = getattr(exc, '_f0_durable_progress', ())
            if (type(durable_progress) is not tuple or any(
                    status not in ('DONE', 'HELD', 'RETRY', 'LEASE_LOST')
                    for status in durable_progress)):
                durable_progress = ()
            waiting = resolving_context and sig[0] == 'AUTH'
            with self.lock:
                if sig == self._last_error_signature:
                    self._consecutive_error_count += 1
                else:
                    self._last_error_signature = sig
                    self._consecutive_error_count = 1
                if waiting:
                    record_error = (self._consecutive_error_count == 1) and not self._waiting_for_read
                else:
                    # Preserve initial backoff visibility while suppressing repeated Journal floods.
                    record_error = self._consecutive_error_count <= 2
                self._waiting_for_read = waiting
            if record_error:
                with self.controller.lock:
                    self.controller.journal.event(
                        'workspace_preprocessing_error',
                        **{key: value for key, value in details.items() if key != 'category'},
                    )
            result=None
        with getattr(self.ports, 'io_lock', nullcontext()), self.lock:
            now_after = self.ports.preprocessing_jobs.clock_ms()
            if result is None:
                if durable_progress:
                    # Feed admission failed, but an already durable job really
                    # finished an attempt. Drain the old queue without turning
                    # that progress into an exponentially increasing outage.
                    self._error_backoff_ms = 1000
                    self._error_until_ms = now_after + 1000
                    self.needs_quiet_retry = 'RETRY' in durable_progress
                else:
                    self._error_backoff_ms = min(60_000, max(1000, self._error_backoff_ms * 2))
                    self._error_until_ms = now_after + self._error_backoff_ms
                    self.needs_quiet_retry = False
            else:
                self._error_backoff_ms = 0
                self._error_until_ms = 0
                self._last_error_signature = None
                self._consecutive_error_count = 0
                self._waiting_for_read = False
                outcomes = result.get("outcomes", ())
                if "RETRY" in outcomes:
                    self.needs_quiet_retry = True
                elif outcomes:
                    self.needs_quiet_retry = False
            self.processed_generation=max(self.processed_generation,generation)
            row=self.ports.preprocessing_jobs.queue.conn.execute("SELECT min(due) FROM ("
                "SELECT min(next_ms) due FROM jobs WHERE state='PENDING' UNION ALL "
                "SELECT min(lease_until_ms) due FROM jobs WHERE state='RUNNING')").fetchone()
            self.next_due_ms=row[0]
            if (result is not None and not result.get("queued") and not result.get("outcomes")
                    and self.next_due_ms is None and not self.needs_quiet_retry):
                self._idle_poll_backoff_ms = min(30_000, max(2_000, self._idle_poll_backoff_ms * 2))
                self.next_poll_ms = now_after + self._idle_poll_backoff_ms
            else:
                self._idle_poll_backoff_ms = 0
                self.next_poll_ms = now_after + 1000
            should_chain_idle = (
                result is not None
                and self.resident_idle
                and not self.closed
                and self.next_due_ms is not None
                and self.next_due_ms <= now_after
                and getattr(getattr(self.controller, 'execution_loop', None), '_attempt', None) is None
                and not (callable(self.yield_requested_fn) and self.yield_requested_fn())
                and self._idle_drain_chain < self.max_idle_drain_chain
            )
            if should_chain_idle:
                self._idle_drain_chain += 1
                self.wake_generation += 1
                self.future = self.executor.submit(self._run_one_batch, self.wake_generation)
            else:
                self._idle_drain_chain = 0
        return result

    def consume_authenticated(self, ctx):
        with self.lock:
            if self.closed:raise RuntimeError('PREPROCESSING_HOST_BINDING_CLOSED')
        # No summary/model/FTS work or Future wait is allowed on this path.
        result=self.ports.preprocessing_jobs.source.ingest_authenticated(ctx)
        with self.lock:
            self._error_backoff_ms=0;self._error_until_ms=0
            self._idle_poll_backoff_ms=0;self.next_poll_ms=0
            self._last_error_signature=None;self._consecutive_error_count=0;self._waiting_for_read=False
            self.wake_generation+=1
        self.on_tick()
        return result

    def notify_committed(self):
        """Wake the existing serial executor when M4/L1 already committed Source."""
        with self.lock:
            if self.closed:raise RuntimeError('PREPROCESSING_HOST_BINDING_CLOSED')
            resident = self.resident_idle
        queued = 0
        if resident:
            # Enqueue and commit the original cursor before returning. A crash
            # after this point is handled by the existing leased queue on reopen.
            queued = self.ports.queue_committed(self.current_context())
        with self.lock:
            self._error_backoff_ms=0;self._error_until_ms=0
            if not resident:
                self._idle_poll_backoff_ms = 0
                self.next_poll_ms = 0
            elif queued:
                self._idle_poll_backoff_ms = 0
                now_wake = self.ports.preprocessing_jobs.clock_ms()
                self.next_poll_ms = min(self.next_poll_ms, now_wake + 1000)
                if self.ports.preprocessing_jobs.queue_stale_publications is not None:
                    self.next_due_ms = now_wake
            self.wake_generation+=1
            gen=self.wake_generation
        if not resident:
            self.on_tick()
        return dict(status='QUEUED' if resident else 'WOKEN',wake_generation=gen)

    def flush(self, *, timeout_s: float = 5.0):
        """Wait deterministically for queued F0 preprocessing batches on the serial executor."""
        import time
        deadline=time.monotonic()+timeout_s
        batches=0
        while time.monotonic()<deadline:
            with self.lock:
                if self.closed:return dict(status='CLOSED',batches=batches)
                fut=self.future
                pending=self.wake_generation>self.processed_generation
            if fut is not None and not fut.done():
                rem=max(0.05,deadline-time.monotonic())
                fut.result(timeout=rem)
                batches+=1
            elif pending:
                self.on_tick()
                with self.lock:fut=self.future
                if fut is None:break
                rem=max(0.05,deadline-time.monotonic())
                fut.result(timeout=rem)
                batches+=1
            else:
                now=self.ports.preprocessing_jobs.clock_ms()
                with self.lock:
                    if now < self._error_until_ms:
                        return dict(status='BACKOFF',batches=batches,retry_after_ms=self._error_until_ms)
                    row=self.ports.preprocessing_jobs.queue.conn.execute(
                        "SELECT count(*) FROM jobs WHERE state='PENDING' AND next_ms<=?",(now,)).fetchone()
                    due_count=row[0] if row else 0
                if due_count<=0:break
                with self.lock:self.wake_generation+=1
                self.on_tick()
        return dict(status='FLUSHED',batches=batches)

    def close(self):
        with self.lock:
            self.closed=True
            if self.future is not None:self.future.cancel()
        stop=getattr(self.ports.preprocessing_jobs.service.summarizer,'stop_event',None)
        if isinstance(stop,threading.Event):stop.set()
