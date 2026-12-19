"""Authorization ports for the derived cache.

The synthetic policy is an explicit test double. The M03 adapter checks a real
current FeishuCaptureAuthority decision before any cache row is read. Current
M03 is chat/scope based; per-message source authorization remains the original
L1 gate and is marked PENDING_INTERFACE_REVIEW for cache-level filtering.
"""
from contextlib import contextmanager
import threading

from xcsoa_runtime.auth import Verdict
from xcsoa_runtime.context.derived.fence import SourceEpochSnapshot
from xcsoa_runtime.context.derived.util import digest_value
from xcsoa_runtime.context.derived.util import identifier


class SyntheticCachePolicy:
    """Test-only policy; never a production ACL or a second identity store."""

    synthetic_only = True
    publication_fence_qualification = "SYNTHETIC_ONLY_PROCESS_LOCAL_FENCE"

    def __init__(self, epoch=1):
        if type(epoch) is not int or epoch < 1:
            raise ValueError("SYNTHETIC_EPOCH_REQUIRED")
        self._epoch = epoch
        self._grants = set()
        self._denied_sources = set()
        self._m03_project_scopes = {"project:english-art"}
        self._lock = threading.RLock()

    def register_m03_project(self, scope):
        with self._lock:
            self._m03_project_scopes.add(scope)

    def unregister_m03_project(self, scope):
        with self._lock:
            self._m03_project_scopes.discard(scope)

    def verify_m03_project_backing(self, subject, scope):
        with self._lock:
            return scope in self._m03_project_scopes

    @property
    def epoch(self):
        with self._lock:
            return self._epoch

    def permit(self, subject, scope):
        if not identifier(subject) or not identifier(scope):
            raise ValueError("SYNTHETIC_SUBJECT_SCOPE_REQUIRED")
        with self._lock:
            self._grants.add((subject, scope))
            self._epoch += 1

    def revoke(self, subject, scope):
        with self._lock:
            self._grants.discard((subject, scope))
            self._epoch += 1

    def bump_epoch(self):
        with self._lock:
            self._epoch += 1

    def block_source(self, subject, scope, message_ref):
        if not identifier(message_ref):
            raise ValueError("SYNTHETIC_SOURCE_REF_REQUIRED")
        with self._lock:
            self._denied_sources.add((subject, scope, message_ref))
            self._epoch += 1

    def unblock_source(self, subject, scope, message_ref):
        with self._lock:
            self._denied_sources.discard((subject, scope, message_ref))
            self._epoch += 1

    def authorize_scope(self, subject, scope):
        with self._lock:
            return (subject, scope) in self._grants

    def authorize_sources(self, subject, scope, message_refs, anchors=None):
        with self._lock:
            return (self.authorize_scope(subject, scope) and type(message_refs) is tuple
                    and bool(message_refs) and all((subject, scope, ref) not in self._denied_sources
                                                   for ref in message_refs))

    @contextmanager
    def publication_fence(self, subject, scope, message_refs, *, anchors=None):
        """Serialize synthetic revocation with one complete publication section.

        This is deliberately a process-local test double. It is not evidence
        that the real M03/L1 owners provide an equivalent cross-store lease.
        """
        with self._lock:
            if type(message_refs) is not tuple or not message_refs:
                raise PermissionError("SYNTHETIC_FENCE_REFS_REQUIRED")
            if type(anchors) is not tuple or len(anchors) != len(message_refs):
                raise PermissionError("SYNTHETIC_FENCE_ANCHORS_REQUIRED")
            if tuple(anchor.get("message_ref") for anchor in anchors) != message_refs:
                raise PermissionError("SYNTHETIC_FENCE_ANCHOR_MISMATCH")
            if not self.authorize_sources(subject, scope, message_refs, anchors=anchors):
                raise PermissionError("SYNTHETIC_FENCE_SOURCE_DENIED")
            snapshot = SourceEpochSnapshot(subject, scope, message_refs,
                tuple(dict(anchor) for anchor in anchors), self._epoch,
                self.publication_fence_qualification)
            yield snapshot

    def policy_epoch(self, subject, scope):
        with self._lock:
            return self._epoch


class M03CacheAuthorization:
    """Adapter over one current original AuthContext; no cached grant.

    The caller supplies the context issued by FeishuCaptureAuthority. Every
    check re-runs authority.authorize and valid_decision. If the original
    governance changes (for example member deactivation), the adapter denies
    without consulting the cache.
    """

    synthetic_only = False
    per_source_qualification = "PENDING_INTERFACE_REVIEW"
    publication_fence_qualification = "PENDING_CROSS_OWNER_INTERFACE"

    def __init__(self, authority, context, *, subject=None, scope=None,
                 per_source_authorizer=None, source_epoch_fence_factory=None):
        self.authority = authority
        self.context = context
        self.subject = subject or context.member_id
        self.scope_ref = scope or context.conversation_ref
        self.per_source_authorizer = per_source_authorizer
        self.source_epoch_fence_factory = source_epoch_fence_factory
        if not identifier(self.subject) or not identifier(self.scope_ref):
            raise ValueError("M03_SUBJECT_SCOPE_REQUIRED")
        if self.subject != context.member_id or self.scope_ref != context.conversation_ref:
            raise ValueError("M03_CONTEXT_SCOPE_MISMATCH")
        if per_source_authorizer is not None and not callable(per_source_authorizer):
            raise ValueError("PER_SOURCE_AUTHORIZER_INVALID")
        if source_epoch_fence_factory is not None and not callable(source_epoch_fence_factory):
            raise ValueError("SOURCE_EPOCH_FENCE_FACTORY_INVALID")
        if per_source_authorizer is not None:
            self.per_source_qualification = "HOST_SUPPLIED_PER_SOURCE_AUTHORIZER"
        if source_epoch_fence_factory is not None:
            self.publication_fence_qualification = "HOST_SUPPLIED_SOURCE_EPOCH_FENCE"

    def _decision(self):
        try:
            decision = self.authority.authorize(self.context, "READ",
                                                self.context.conversation_ref)
            return (decision.decision is Verdict.ALLOW
                    and self.authority.valid_decision(decision, self.context,
                        "READ", self.context.conversation_ref))
        except Exception:
            return False

    def authorize_scope(self, subject, scope):
        return (subject == self.subject and scope == self.scope_ref
                and self._decision())

    def authorize_sources(self, subject, scope, message_refs, anchors=None):
        if not self.authorize_scope(subject, scope):
            return False
        if type(message_refs) is not tuple or not message_refs:
            return False
        if anchors is None or not anchors:
            return False
        if self.per_source_authorizer is None:
            # Scope is NOT per-message authorization. Without an original
            # M03/Source owner capability the cache must fail closed.
            return False
        try:
            return self.per_source_authorizer(self.context, message_refs, anchors=anchors) is True
        except Exception:
            return False

    def publication_fence(self, subject, scope, message_refs, *, anchors=None):
        if subject != self.subject or scope != self.scope_ref:
            raise PermissionError("M03_SUBJECT_SCOPE_MISMATCH")
        if not self._decision():
            raise PermissionError("M03_READ_DENIED_AT_FENCE")
        if self.source_epoch_fence_factory is None:
            raise PermissionError("PENDING_CROSS_OWNER_INTERFACE:SOURCE_EPOCH_FENCE_REQUIRED")
        # The factory must belong to the original M03/L1 owner. F0 neither
        # manufactures a lease nor treats the returned object as an ACL grant.
        return self.source_epoch_fence_factory(self.context, message_refs, anchors=anchors)

    def policy_epoch(self, subject, scope):
        if subject != self.subject or scope != self.scope_ref:
            raise ValueError("M03_SUBJECT_SCOPE_MISMATCH")
        ctx = self.context
        value = digest_value(["F0_M03_EPOCH_V1", ctx.binding.provider,
            ctx.binding.binding_id, ctx.binding.version, ctx.binding.tenant_id,
            ctx.policy_ref, ctx.policy_version, ctx.policy_hash,
            ctx.member_id, ctx.conversation_ref])
        return int(value[:12], 16)
