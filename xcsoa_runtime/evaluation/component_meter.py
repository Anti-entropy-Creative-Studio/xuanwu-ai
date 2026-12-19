"""Request-local observations. Attach one bounded summary to an existing Owner ACK."""
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from time import monotonic_ns
from uuid import uuid4

_ACTIVE = ContextVar("component_meter", default=None)
_PARENT = ContextVar("component_parent", default=None)
_PROFILE = ContextVar("component_profile", default=False)
SCHEMA = "COMPONENT_SPANS_V1"


def _wall():
    return datetime.now(timezone.utc).isoformat()


def self_duration(start, end, children):
    """Subtract the union of direct child intervals clipped to their parent."""
    occupied = 0
    cursor = start
    for left, right in sorted(children):
        left, right = max(left, cursor), min(right, end)
        if right > left:
            occupied += right - left
            cursor = right
    return end - start - occupied


@contextmanager
def detailed_profile():
    """Opt in to a bounded CPU profile for calls in this host context only."""
    token = _PROFILE.set(True)
    try:
        yield
    finally:
        _PROFILE.reset(token)


class Batch:
    def __init__(self):
        self.rows = []
        self.lost = 0
        self.prefix = uuid4().hex
        self.profiler = None
        if _PROFILE.get():
            import cProfile
            self.profiler = cProfile.Profile()
            self.profiler.enable()

    def begin(self, component):
        if len(self.rows) >= 128:
            self.lost += 1
            return None
        parent = _PARENT.get()
        row = dict(span_id=f"{self.prefix}:{len(self.rows)}",
                   parent_span_id=parent["span_id"] if parent else None,
                   component=component, component_version=SCHEMA, started_at=_wall(),
                   start_ns=monotonic_ns(), metered_sql_execute_calls=0)
        self.rows.append(row)
        return row

    def pack(self):
        complete = [r for r in self.rows if "end_ns" in r]
        result = []
        for row in complete:
            children = [(s["start_ns"], s["end_ns"]) for s in complete
                        if s["parent_span_id"] == row["span_id"]]
            result.append(dict(row, duration_ns=row["end_ns"] - row["start_ns"],
                self_ns=self_duration(row["start_ns"], row["end_ns"], children),
                fanout=len(children)))
        value = dict(sample_schema=SCHEMA, collection_mode="LIGHT", spans=result,
                     dropped_spans=self.lost, sql_scope="SourceReadCursor.execute invocations")
        if self.profiler is not None:
            stats = sorted(self.profiler.getstats(), key=lambda x: x.inlinetime, reverse=True)[:24]
            value.update(collection_mode="DEEP", functions=[
                dict(function=getattr(s.code, "co_qualname", str(s.code))[:160],
                     calls=s.callcount, self_seconds=s.inlinetime) for s in stats])
        return value


@contextmanager
def measurement_batch():
    try:
        batch = Batch()
    except Exception:
        batch = None
    token = _ACTIVE.set(batch)
    parent = _PARENT.set(None)
    try:
        yield
    finally:
        if batch is not None and batch.profiler is not None:
            try:
                batch.profiler.disable()
            except Exception:
                pass
        _PARENT.reset(parent)
        _ACTIVE.reset(token)


@contextmanager
def span(component):
    batch = _ACTIVE.get()
    try:
        row = batch.begin(component) if batch is not None else None
    except Exception:
        row = None
    if row is None:
        yield
        return
    token = _PARENT.set(row)
    try:
        yield
    except BaseException as exc:
        row["status"] = "ERROR"
        row["error_type"] = type(exc).__name__
        raise
    finally:
        _PARENT.reset(token)
        try:
            row.update(ended_at=_wall(), end_ns=monotonic_ns())
            row.setdefault("status", "OK")
        except Exception:
            batch.lost += 1


def collecting():
    return _PARENT.get() is not None


def note_sql():
    """One in-memory increment. Never request SQL text or bind parameters."""
    parent = _PARENT.get()
    if parent is not None:
        parent["metered_sql_execute_calls"] += 1


def event_fields(final=None, provider_evidence=None):
    try:
        batch = _ACTIVE.get()
        if batch is None:
            return {}
        fields = {"component_measurements": batch.pack()}
        wire = (provider_evidence or {}).get("final_wire") or {}
        if final and wire.get("actual_ref") == final.receipt["actual_ref"]:
            projection = final.model_projection
            plan = projection.get("active_plan_ref") or {}
            memory = projection.get("call_memory") or {}
            fields["actual_memory_refs"] = dict(
                call_id=wire["correlation"]["model_call_id"],
                wire_ref=wire["actual_ref"],
                plan_ref={k: plan[k] for k in ("work_id", "work_revision", "plan_id", "plan_revision", "plan_hash", "event_ref") if k in plan},
                work_memory=[{k: item[k] for k in ("work_id", "name", "version")}
                             for item in projection.get("work_memory", ())],
                call_memory=[r["model_call_id"] for r in memory.get("metering_refs", ())],
                observations=[r["observation_ref"] for r in projection.get("observations", ())
                              if r.get("observation_ref")])
        return fields
    except Exception:
        return {}
