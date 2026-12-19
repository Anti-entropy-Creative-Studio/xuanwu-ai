"""Derive one Task fact's schedule revision from the original L1 message.

Why this module exists
----------------------
``ApprovedRecurrenceV1`` requires ``task_schedule_revision: int >= 1`` and
``runtime_context`` rejects an occurrence whose ``approved_task_revision``
differs from the rule's value. Nothing in the product ever *produced* that
integer: the committed Task snapshot carries no schedule field, no rule
persistence table exists, and ``issue_task_wake_context`` has no caller. That
hole (D08-E1) is why TASK-07 and REC-03 could only be written by inventing a
number, which the frozen contract forbids three ways (no ``source_version``, no
``work_revision``, no constant 1).

What this module does instead
-----------------------------
It reads the fact the original L1 writer already committed and derives two
facts from it, with no new table, no write, no authority and no default:

``schedule_revision``
    The fact's own logical message revision - the count of ``APPLIED``
    ``message_versions`` rows the original writer already maintains. The writer
    inserts one such row for every accepted rewrite of that message
    (``ChatShardStore._commit_task_snapshot``), so the value advances exactly
    when the fact is rewritten, and does not advance when an unrelated message
    in the same shard is written.

    One consequence the consumer must know: a *status* transition is also a
    rewrite, so ``CONFIRMED -> READY`` advances this integer without touching
    the schedule. The fingerprint below is what separates the two; the plan
    integer alone cannot.

``schedule_fingerprint``
    ``sha256`` over the schedule-relevant view of the snapshot only. This is
    what lets a consumer distinguish "the schedule changed" from "something
    else on the task changed": the revision alone cannot tell the two apart.

The caller must still choose a policy, so the module states both explicitly
rather than hiding a decision: ``accepts`` returns a reason code and
``require`` raises. Neither writes anything.

Deliberate limits
-----------------
- No ``LEGACY_NORMALIZED_ONLY`` message is assigned a revision: the reader
  would have to synthesise ``1`` and that is exactly the fabricated default
  this producer exists to prevent.
- A snapshot without any schedule field has no schedule, so it has no
  revision; it is a HOLD, not a ``1``.
- The fingerprint covers schedule fields only. Identity (``task_ref``,
  ``purpose``, ``audience_ref``) is validated by the owning rule and is not
  re-decided here.
- The fingerprint has **no carrier** in the frozen rule type:
  ``ApprovedRecurrenceV1`` has 20 fields and none of them can hold it. The rule
  can carry the integer; ``accepts``/``require`` are for callers that do hold
  the fingerprint (a receipt, a binding record, a D09-amended rule). Making the
  rule itself carry it is a D09 interface decision, not something this module
  can do without changing a frozen contract.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping

from xcsoa_runtime.workspace.storage import canonical

#: The exact snapshot keys that describe *when* a task happens. Anything else
#: in the snapshot (title, assignee, acceptance criteria) is real, but it is
#: not schedule, and must not invalidate an approved occurrence by itself.
SCHEDULE_FIELDS = (
    "temporal",
    "recurrence_kind",
    "frequency",
    "timezone",
    "local_time",
    "weekdays",
    "effective_from",
    "effective_until",
    "occurrence_count",
    "quiet_window",
    "catchup_grace_ms",
)

PROVENANCE = "L1_TASK_FACT_MESSAGE_VERSION"
TASK_KIND = "task_snapshot"
LEGACY_REPRESENTATION = "LEGACY_NORMALIZED_ONLY"

EXACT = "TASK_SCHEDULE_EXACT"
REVISION_ADVANCED = "TASK_SCHEDULE_UNCHANGED_REVISION_ADVANCED"
CHANGED = "TASK_SCHEDULE_CHANGED"
REGRESSED = "TASK_SCHEDULE_REVISION_REGRESSED"


class TaskScheduleRevisionHold(PermissionError):
    """The fact cannot answer, so no revision is issued."""


@dataclass(frozen=True)
class TaskScheduleRevision:
    """One issued revision; identity is the (task, message, revision) triple."""

    task_ref: str
    message_ref: str
    source_ref: str
    schedule_revision: int
    schedule_fingerprint: str
    message_revision: int
    store_source_version: int
    representation: str
    provenance: str = PROVENANCE

    def rule_fields(self) -> dict[str, Any]:
        """Exactly the keys ``ApprovedRecurrenceV1`` accepts from this producer.

        That dataclass has no ``source_ref``, ``message_ref`` or fingerprint
        field, so a "binding" that returned those would be rejected by the
        constructor. The rest of the evidence is returned separately and is for
        storage/audit only.
        """
        return dict(task_ref=self.task_ref,
                    task_schedule_revision=self.schedule_revision)

    def evidence_fields(self) -> dict[str, Any]:
        """The provenance a receipt may store; not accepted by the rule type."""
        return dict(task_ref=self.task_ref, source_ref=self.source_ref,
                    message_ref=self.message_ref,
                    task_schedule_revision=self.schedule_revision,
                    task_schedule_fingerprint=self.schedule_fingerprint,
                    representation=self.representation, provenance=self.provenance)

    def accepts(self, *, approved_revision: Any,
                approved_fingerprint: Any) -> tuple[bool, str]:
        """Does an approval made at (revision, fingerprint) still hold?

        ``REVISION_ADVANCED`` is a true "the schedule is unchanged, the fact
        was edited for another reason" - the caller may rebind or refuse, but
        it is not a silent retry: the code says which happened.
        """
        if type(approved_revision) is not int or approved_revision < 1:
            return False, "APPROVED_REVISION_NOT_A_POSITIVE_INT"
        if type(approved_fingerprint) is not str or len(approved_fingerprint) != 64:
            return False, "APPROVED_FINGERPRINT_NOT_A_SHA256"
        if approved_fingerprint != self.schedule_fingerprint:
            return False, CHANGED
        if self.schedule_revision < approved_revision:
            return False, REGRESSED
        if self.schedule_revision == approved_revision:
            return True, EXACT
        return True, REVISION_ADVANCED

    def require(self, *, approved_revision: Any,
                approved_fingerprint: Any) -> None:
        """Fail closed unless the approval still matches this exact schedule."""
        ok, code = self.accepts(approved_revision=approved_revision,
                                approved_fingerprint=approved_fingerprint)
        if ok and code is EXACT:
            return
        raise TaskScheduleRevisionHold(code)


def schedule_view(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Only the schedule-bearing keys that the snapshot actually carries."""
    if not isinstance(snapshot, Mapping):
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_SNAPSHOT_NOT_AN_OBJECT")
    view = {name: snapshot[name] for name in SCHEDULE_FIELDS if name in snapshot}
    if not view:
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_FIELDS_ABSENT")
    return view


def fingerprint_of_snapshot(snapshot: Mapping[str, Any]) -> str:
    """Deterministic hash of the schedule view; no clock, no caller input."""
    return hashlib.sha256(canonical(schedule_view(snapshot)).encode()).hexdigest()


def read_task_schedule_revision(store: Any, ctx: Any, *,
                                source_ref: str,
                                message_ref: str) -> TaskScheduleRevision:
    """Read one committed Task fact and issue its schedule revision.

    ``store`` is the original L1 store (``ChatShardStore``); only its public
    ``read_message`` entry is used, so this producer cannot become a second
    writer or a second source of truth.
    """
    reader = getattr(store, "read_message", None)
    if not callable(reader):
        raise TaskScheduleRevisionHold("ORIGINAL_L1_STORE_REQUIRED")
    row = reader(ctx, source_ref, message_ref)
    if row is None:
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_SOURCE_MISSING")
    if row.get("representation") == LEGACY_REPRESENTATION:
        # read_message would hand back a synthetic 1 here; refuse instead.
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_REVISION_NOT_DERIVABLE")
    revision = row.get("message_revision")
    if type(revision) is not int or revision < 1:
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_REVISION_HISTORY_LOST")
    try:
        snapshot = json.loads(row.get("content") or "")
    except (TypeError, ValueError):
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_CONTENT_NOT_JSON") from None
    if not isinstance(snapshot, dict) or snapshot.get("kind") != TASK_KIND:
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_NOT_A_TASK_FACT")
    task_ref = snapshot.get("task_ref")
    if type(task_ref) is not str or not task_ref.strip():
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_TASK_REF_MISSING")
    source_version = row.get("source_version")
    if type(source_version) is not int or source_version < 0:
        raise TaskScheduleRevisionHold("TASK_SCHEDULE_STORE_VERSION_INVALID")
    return TaskScheduleRevision(
        task_ref=task_ref,
        message_ref=row.get("message_ref", message_ref),
        source_ref=row.get("source_ref", source_ref),
        schedule_revision=revision,
        schedule_fingerprint=fingerprint_of_snapshot(snapshot),
        message_revision=revision,
        store_source_version=source_version,
        representation=str(row.get("representation")),
    )
