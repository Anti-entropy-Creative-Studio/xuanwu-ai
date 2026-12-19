"""One canonical runtime-scope digest, and the check nobody currently makes.

The product derives a "scope digest" in four places from the same
``AuthContext``, and they are not the same value:

===========  =========================================================  ====  ===
producer     members (in order)                                         n     used by
===========  =========================================================  ====  ===
A canonical  provider, binding_id, tenant_id, app_id, version,          10    Host wake port,
             principal_id, member_id, conversation_ref, chat_type,           production task host,
             audience_ref                                                    L1 task creation
B adapter    provider, binding_id, tenant_id, app_id, version,           9    task_command_adapter
             principal_id, member_id, conversation_ref, audience_ref          (TASK-06 candidate)
C outbox     provider, tenant_id, app_id, binding_id, version,           8    OutboxOwner.owner_scope
             principal_id, member_id, audience_ref
D scheduler  provider, tenant_id, app_id, binding_id, version,          13    occurrence identity
             principal_id, member_id, conversation_ref, audience_ref,         (WAKE/occurrence_scope)
             purpose, policy_ref, policy_version, policy_hash
===========  =========================================================  ====  ===

This module designates **A** as canonical and says why, without reimplementing
it: ``canonical_scope_key`` delegates to ``RuntimeSources.scope_key``, the
projection of the M03-issued ``AuthContext`` that ``RuntimeScope.from_context``
already returns and that the Host, the production task host and the L1 task
creation all consume.

A is canonical because it is the only form that keeps ``chat_type`` (a p2p
message and a group message must never share a scope) and ``conversation_ref``,
and because it is the exact object the wake port is bound to
(``live_pipeline_host`` passes ``digest(RuntimeScope.from_context(ctx).key)``).

What this module adds is only the missing comparison: an occurrence stores a
``runtime_scope_sha256``, and the Outbox never compares it back to the current
context - it compares ``owner_scope`` (form C) on re-reservation. So a fact
reserved under a previous binding version can be read as current. That check is
offered here as a pure function so the Outbox/Host owner can wire it in one
line rather than re-derive the digest a fifth time.

One correction to "four forms": the *stored* column has two live writers, and
they store different values (see ``OCCURRENCE_SCOPE_FORMS``). The Host
re-qualification path passes form A; the Scheduler projection path passes the
digest of the occurrence namespace's own key list, which is form D minus its
last member. Both are exact digests of the same context, so neither is wrong -
but a single-form comparison would refuse half the real rows, and that is a
fact the D09 owner has to decide on rather than something this module can pick.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from xcsoa_runtime.context.runtime_sources import RuntimeSources
from xcsoa_runtime.workspace.storage import digest

CANONICAL_PRODUCER = "M03_RUNTIME_SOURCES_SCOPE_KEY"
CANONICAL_MEMBERS = (
    "provider", "binding_id", "tenant_id", "app_id", "binding_version",
    "principal_id", "member_id", "conversation_ref", "chat_type", "audience_ref",
)


class ScopeDigestHold(PermissionError):
    """The scope cannot be established, or the fact belongs to another one."""


#: The two digests the product really writes into
#: ``wake_occurrences.runtime_scope_sha256``. They are not the same value and
#: both are live:
#:
#: ``RUNTIME_SCOPE``
#:     ``digest(RuntimeScope.from_context(ctx).key)`` - the Host path, which
#:     re-creates the occurrence at ``live_pipeline_host.tick_task_wakes`` and
#:     passes this digest into ``build_occurrence``.
#: ``SCHEDULER_OCCURRENCE``
#:     ``occurrence_scope(ctx)[1]`` - the Scheduler path, which projects slots
#:     from the original context itself and stores that value.
#:
#: A check that assumes one of them refuses half the real rows, which is why
#: the form is reported rather than guessed.
OCCURRENCE_SCOPE_FORMS = ("RUNTIME_SCOPE", "SCHEDULER_OCCURRENCE")


@dataclass(frozen=True)
class ScopeDigestRegister:
    """The four measured forms for one context, plus the canonical one."""

    canonical: str
    adapter: str
    outbox_owner: str
    scheduler_occurrence: str

    def distinct(self) -> dict[str, str]:
        return dict(canonical=self.canonical, adapter=self.adapter,
                    outbox_owner=self.outbox_owner,
                    scheduler_occurrence=self.scheduler_occurrence)

    def all_distinct(self) -> bool:
        return len(set(self.distinct().values())) == 4


def canonical_scope_key(ctx: Any) -> tuple:
    """The canonical key: delegated, never copied."""
    return tuple(RuntimeSources.scope_key(ctx))


def canonical_scope_sha256(ctx: Any) -> str:
    return digest(list(canonical_scope_key(ctx)))


def require_canonical_scope(ctx: Any) -> str:
    """The canonical digest, or a refusal naming the exact reason.

    Three things are checked, in the order that a consumer needs them:

    1. the value really is an ``AuthContext`` (a copy, a dict or a
       ``SimpleNamespace`` is not the issued identity);
    2. ``RuntimeScope.from_context`` still projects the same key this module
       hashes - if the runtime ever changes its projection, a digest computed
       here would silently stop matching the Host's;
    3. all ten members are present. An empty ``chat_type`` or
       ``conversation_ref`` is not "close enough": it is a context that cannot
       name a scope, and hashing it would make two different thing
       indistinguishable instead of one thing unprovable.
    """
    from xcsoa_runtime.auth import AuthContext
    from xcsoa_runtime.workspace.runtime_assembly import RuntimeScope

    if type(ctx) is not AuthContext:
        raise ScopeDigestHold("ORIGINAL_AUTH_CONTEXT_REQUIRED")
    try:
        projected = tuple(RuntimeScope.from_context(ctx).key)
    except ValueError:
        raise ScopeDigestHold("ORIGINAL_AUTH_CONTEXT_REQUIRED") from None
    key = canonical_scope_key(ctx)
    if projected != key:
        raise ScopeDigestHold("CANONICAL_SCOPE_PROJECTION_DRIFT")
    missing = [name for name, value in zip(CANONICAL_MEMBERS, key)
               if value is None or (type(value) is str and not value.strip())]
    if missing:
        raise ScopeDigestHold("CANONICAL_SCOPE_MEMBER_MISSING:" + ",".join(missing))
    return digest(list(key))


def measure_scope_digests(ctx: Any) -> ScopeDigestRegister:
    """Compute all four forms with the product's own functions."""
    from xcsoa_runtime.business.coordination import task_coordination as coordination
    from xcsoa_runtime.business.coordination.task_command_adapter import _scope_sha256
    from xcsoa_runtime.execution.outbox import OutboxOwner

    # ``OutboxOwner._scope`` is a pure function of ``ctx``; called through the
    # class so the measurement cannot depend on a constructed owner.
    owner_scope = OutboxOwner.__dict__["_scope"]
    return ScopeDigestRegister(
        canonical=canonical_scope_sha256(ctx),
        adapter=_scope_sha256(ctx),
        outbox_owner=owner_scope(None, ctx),
        scheduler_occurrence=coordination.occurrence_scope(ctx)[1],
    )


def occurrence_scope_digest(ctx: Any) -> str:
    """The digest the Scheduler stores: delegated to the occurrence producer."""
    from xcsoa_runtime.business.coordination.task_coordination import occurrence_scope

    return occurrence_scope(ctx)[1]


@dataclass(frozen=True)
class ScopeMatch:
    """Which producer's digest a stored value matched, and that digest."""

    form: str
    digest: str


def require_occurrence_scope(ctx: Any, occurrence: Any) -> ScopeMatch:
    """Return the matching form, or refuse a fact from another scope.

    Fail-closed on every unprovable input: a missing digest is not "the same
    scope", and a binding version change is not "close enough" (both forms
    carry the binding version, so a bump moves both).
    """
    stored = getattr(occurrence, "runtime_scope_sha256", None)
    if type(stored) is not str or len(stored) != 64:
        raise ScopeDigestHold("OCCURRENCE_SCOPE_DIGEST_MISSING")
    candidates = dict(
        RUNTIME_SCOPE=require_canonical_scope(ctx),
        SCHEDULER_OCCURRENCE=occurrence_scope_digest(ctx),
    )
    for form in OCCURRENCE_SCOPE_FORMS:
        if stored == candidates[form]:
            return ScopeMatch(form=form, digest=stored)
    raise ScopeDigestHold("OCCURRENCE_SCOPE_MISMATCH")


def require_binding_version(*, stored_version: Any, current_version: Any) -> None:
    """A binding version change is a scope change, even before any digest moves."""
    if type(stored_version) is not str or not stored_version:
        raise ScopeDigestHold("BINDING_VERSION_MISSING")
    if stored_version != current_version:
        raise ScopeDigestHold("BINDING_VERSION_CHANGED")
