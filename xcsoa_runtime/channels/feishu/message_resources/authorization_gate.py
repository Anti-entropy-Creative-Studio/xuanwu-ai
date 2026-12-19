"""M03-bound authorisation gate for Feishu resource downloads.

This module adds **no** registry, ACL, role table or policy store. It is a thin
verifier in front of the existing ``xcsoa_runtime.auth.InboundAuthority``: the
same object that already issues ``AuthContext`` and re-snapshots identity, chat
binding, policy fingerprint and expiry on every call.

Two facts make a caller-supplied boolean unacceptable and an owner-issued proof
sufficient:

* ``AuthContext`` can only be produced by ``InboundAuthority.begin()`` and is
  tracked in a private ``WeakValueDictionary`` keyed by object identity, so a
  copied or hand-built context fails ``UNTRUSTED_AUTH_CONTEXT``.
* ``attachment_cache_provenance()`` returns the tuple the *platform adapter*
  authenticated into the envelope: the carrier ``message_id`` and the exact
  ``(type, file_key)`` resources. That is the message/resource binding, and it
  cannot be supplied by the download caller.

The gate therefore answers exactly one question - "may this principal read this
message's resource in this scope right now" - and every negative answer is a
closed door, never a warning.
"""
from dataclasses import dataclass
from typing import Optional


class SourceAuthorizationDenied(PermissionError):
    """Raised when the M03 owner does not currently authorise the download."""

    def __init__(self, reason_code: str, *, detail: str = ""):
        super().__init__(reason_code)
        self.reason_code = reason_code
        self.detail = detail


@dataclass(frozen=True)
class DownloadGrant:
    """Ephemeral receipt of one M03 check. Never a durable permission object.

    Holding a grant lets the caller finish *this* download. It cannot be
    serialised, reused across messages, or used after the source changes,
    because ``SourceAuthorizationGate.reauthorize`` always re-queries the owner.
    """
    principal_id: str
    chat_id: str
    message_id: str
    resource_type: str
    file_key: str
    policy_ref: str
    policy_version: int
    policy_hash: str
    checked_at: int
    expires_at: int
    binding_scope: tuple
    _issuer: object = None


@dataclass(frozen=True)
class ReadGrant:
    """Ephemeral receipt of one M03 READ decision for one conversation."""
    principal_id: str
    chat_id: str
    policy_ref: str
    policy_version: int
    policy_hash: str
    checked_at: int
    expires_at: int
    binding_scope: tuple
    _issuer: object = None


@dataclass(frozen=True)
class IngestGrant:
    """Ephemeral receipt of one M03 INGEST decision for one L1 source binding.

    It authorizes *writing* into the bound chat's source and nothing else. It
    is not a read grant, cannot be exchanged for one and carries no member
    scope: a capture-only writer must never acquire the member READ view just
    to commit its own message.
    """
    principal_id: str
    chat_id: str
    source_ref: str
    capture_only: bool
    policy_ref: str
    policy_version: int
    policy_hash: str
    checked_at: int
    expires_at: int
    binding_scope: tuple
    _issuer: object = None


class SourceAuthorizationGate:
    """Verifies read/download authority against the existing M03 owner."""

    def __init__(self, authority):
        from xcsoa_runtime.auth import InboundAuthority

        # isinstance, not `type(...) is`: the module may legitimately be imported
        # twice (e.g. a test harness that puts two roots on sys.path), and an
        # identity check on the class would reject a genuine InboundAuthority.
        if not isinstance(authority, InboundAuthority):
            raise ValueError("EXPLICIT_M03_INBOUND_AUTHORITY_REQUIRED")
        self._authority = authority
        self._issuer = object()

    @property
    def authority(self):
        return self._authority

    # -- internal ---------------------------------------------------------
    def _decision(self, context, operation="ATTACHMENT_DOWNLOAD"):
        """Fresh M03 decision, keeping the owner's exact reason code."""
        from xcsoa_runtime.auth import AccessDenied, Verdict

        try:
            decision = self._authority.authorize(context, operation, context.conversation_ref)
        except AttributeError:
            raise SourceAuthorizationDenied("UNTRUSTED_AUTH_CONTEXT") from None
        except AccessDenied as exc:
            raise SourceAuthorizationDenied(getattr(exc, "reason_code", "AUTHORITY_UNKNOWN")) from None
        except Exception:
            raise SourceAuthorizationDenied("AUTHORITY_UNAVAILABLE") from None
        if (decision.decision is not Verdict.ALLOW
                or not self._authority.valid_decision(decision, context, operation,
                                                      context.conversation_ref)):
            raise SourceAuthorizationDenied(decision.reason_code or "AUTHORITY_UNKNOWN")
        return decision

    def _provenance(self, context):
        from xcsoa_runtime.auth import AccessDenied

        try:
            return self._authority.attachment_cache_provenance(context)
        except AccessDenied as exc:
            raise SourceAuthorizationDenied(getattr(exc, "reason_code", "AUTHORITY_UNKNOWN")) from None
        except SourceAuthorizationDenied:
            raise
        except Exception:
            # Unknown authority is DENY-equivalent. No fallback path exists.
            raise SourceAuthorizationDenied("AUTHORITY_UNAVAILABLE") from None

    @staticmethod
    def _require_context(context):
        from xcsoa_runtime.auth import AuthContext

        if type(context) is not AuthContext:
            raise SourceAuthorizationDenied("UNTRUSTED_AUTH_CONTEXT")
        return context

    # -- public -----------------------------------------------------------
    def authorize(self, context, *, message_id: str, file_key: str,
                  resource_type: str) -> DownloadGrant:
        """Return a grant or raise ``SourceAuthorizationDenied``.

        Checks, in order: issuer-owned context, current ALLOW decision (which
        re-reads members/chat bindings/policy and therefore notices revocation),
        then message and resource binding from the authenticated envelope.
        """
        context = self._require_context(context)
        self._decision(context)
        provenance = self._provenance(context)

        if provenance.source_message_id != message_id:
            raise SourceAuthorizationDenied(
                "MESSAGE_NOT_AUTHORIZED",
                detail=f"granted message {provenance.source_message_id!r} != requested {message_id!r}",
            )
        if (resource_type, file_key) not in provenance.source_resources:
            raise SourceAuthorizationDenied(
                "RESOURCE_NOT_AUTHORIZED",
                detail=f"({resource_type}, {file_key}) not in authenticated resources",
            )

        policy_ref, policy_version, policy_hash = provenance.policy
        return DownloadGrant(
            principal_id=context.principal_id,
            chat_id=context.conversation_ref,
            message_id=provenance.source_message_id,
            resource_type=resource_type,
            file_key=file_key,
            policy_ref=policy_ref,
            policy_version=policy_version,
            policy_hash=policy_hash,
            checked_at=provenance.cached_at,
            expires_at=context.expires_at,
            binding_scope=provenance.scope,
            _issuer=self._issuer,
        )

    def reauthorize(self, grant: DownloadGrant, context) -> None:
        """Re-query the owner immediately before durable bytes are committed.

        This is the *staging* fence: it runs after the bytes have been fetched
        into a private staging object and before anything is published. Kimi's
        B_REVOKE_AFTER_REAUTHORIZE probe patches this method, so the name and
        signature are part of the tested contract.
        """
        self._refetch(grant, context, "AUTHORIZATION_CHANGED_DURING_DOWNLOAD")

    def verify_publish(self, grant: DownloadGrant, context) -> None:
        """Publish-time fence: re-query the owner after the bytes exist on disk.

        Two reads are not atomicity. The download path therefore publishes with
        a single no-clobber link and then calls this again; a revocation seen
        here causes the just-published object to be removed and the result to
        stay HOLD rather than DOWNLOADED_VERIFIED. The residual window is one
        syscall, and it is documented rather than claimed away.
        """
        self._refetch(grant, context, "AUTHORIZATION_CHANGED_AT_PUBLISH")

    def _refetch(self, grant, context, changed_reason: str) -> None:
        if not isinstance(grant, DownloadGrant) or grant._issuer is not self._issuer:
            raise SourceAuthorizationDenied("UNTRUSTED_DOWNLOAD_GRANT")
        context = self._require_context(context)
        self._decision(context)
        provenance = self._provenance(context)

        # Re-verify the *current* source binding. Copying resource_type/file_key
        # out of the old grant and comparing them to themselves proves nothing:
        # a caller holding an A-grant could keep downloading A after the
        # authenticated envelope had been narrowed to B. Both fields must still
        # be members of the provenance we just fetched from the owner.
        if provenance.source_message_id != grant.message_id:
            raise SourceAuthorizationDenied("MESSAGE_BINDING_CHANGED")
        if (grant.resource_type, grant.file_key) not in provenance.source_resources:
            raise SourceAuthorizationDenied("RESOURCE_NOT_IN_CURRENT_PROVENANCE")

        current = DownloadGrant(
            principal_id=context.principal_id,
            chat_id=context.conversation_ref,
            message_id=provenance.source_message_id,
            resource_type=grant.resource_type,
            file_key=grant.file_key,
            policy_ref=provenance.policy[0],
            policy_version=provenance.policy[1],
            policy_hash=provenance.policy[2],
            checked_at=provenance.cached_at,
            expires_at=context.expires_at,
            binding_scope=provenance.scope,
            _issuer=self._issuer,
        )
        # ``checked_at`` is a clock reading, not authority, so it is excluded.
        if (current.principal_id, current.chat_id, current.message_id,
                current.resource_type, current.file_key,
                current.policy_ref, current.policy_version, current.policy_hash,
                current.expires_at, current.binding_scope) != (
                grant.principal_id, grant.chat_id, grant.message_id,
                grant.resource_type, grant.file_key,
                grant.policy_ref, grant.policy_version, grant.policy_hash,
                grant.expires_at, grant.binding_scope):
            raise SourceAuthorizationDenied(changed_reason)

    # -- read authority ---------------------------------------------------
    def check_registered_download(self, context, *, receipt_authority,
                                  source_ref, message_id, resource_ordinal):
        """Recheck DOWNLOAD for one sealed, retained original resource.

        Recovery has a fresh request context, not the old source envelope.
        The current action comes only from M03; source identity/order comes
        only from the original keyed issuer's persisted registration.
        No caller resource list or historical permission grant is consumed.
        """
        from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
        from xcsoa_runtime.evidence.l1 import source_message_resources

        context = self._require_context(context)
        self._decision(context)
        if (type(receipt_authority) is not L1ReceiptAuthority
                or receipt_authority._resource_authority is not self._authority):
            raise SourceAuthorizationDenied("ORIGINAL_RESOURCE_RECEIPT_OWNER_REQUIRED")
        registered = source_message_resources.read(receipt_authority._store,
            context, source_ref, message_id, issuer=receipt_authority)
        metadata = registered["metadata"]
        if (metadata["member_id"] != context.member_id
                or metadata["chat_id"] != context.conversation_ref
                or metadata["chat_type"] != context.chat_type):
            raise SourceAuthorizationDenied("ORIGINAL_RESOURCE_AUTHOR_AND_SCOPE_REQUIRED")
        if (type(resource_ordinal) is not int
                or not 0 <= resource_ordinal < len(registered["resources"])):
            raise SourceAuthorizationDenied("RESOURCE_NOT_AUTHORIZED")
        return registered, registered["resources"][resource_ordinal]

    def authorize_historical_occurrence(self, request_ctx, *, source_ctx,
                                        source_owner, selection, purpose,
                                        destination_ref, max_bytes):
        """Produce one historical occurrence decision under *this* owner.

        The W19-RES-15 producer lives in ``m03_registration.historical_resource``
        because the decision is an M03-owned object, but the authority it may
        speak for is the one this gate was built with. Binding that here stops a
        caller from handing over a facts port that belongs to a different
        InboundAuthority (the module refuses a foreign authority, and so does
        this method, before the module is even reached).

        Nothing is cached: every call re-queries the owner, and the returned
        decision is an ephemeral fence with no renewal path.
        """
        from m03_registration.historical_resource import (
            authorize_historical_occurrence,
        )

        if getattr(source_owner, "authority", None) is not self._authority:
            raise SourceAuthorizationDenied("HISTORICAL_SOURCE_OWNER_AUTHORITY_REQUIRED")
        return authorize_historical_occurrence(
            request_ctx, source_ctx=source_ctx, source_owner=source_owner,
            selection=selection, purpose=purpose,
            destination_ref=destination_ref, max_bytes=max_bytes)

    def authorize_ingest(self, context, *, source_ref: str) -> "IngestGrant":
        """Return a write grant for one L1 source binding, or raise.

        This is the *writer* branch of the same M03 owner. It exists because a
        capture-only context has no member READ scope by construction: asking
        it for ``authorize_read`` would deny a commit the owner already allowed
        as INGEST. The checks below are the write-side equivalent, never a
        relaxation of READ:

        * issuer-owned context, current INGEST decision (the owner re-reads
          members, chat bindings, policy, epoch and capture admission);
        * the authenticated envelope still belongs to the same active binding,
          chat, sender and chat type as the context (no p2p capture);
        * the context window is still inside the envelope's admission window;
        * the caller-declared source_ref is the bounded L1 binding name the
          writer is about to mutate, not a caller-controlled path component.

        ``READ``, ``REPLY``, ``ATTACHMENT_DOWNLOAD`` and ``STATE_COMMAND`` stay
        denied for a capture-only context by the owner itself.
        """
        context = self._require_context(context)
        if (type(source_ref) is not str or not source_ref or len(source_ref) > 128
                or any(not (c.isascii() and (c.isalnum() or c in "._:-"))
                       for c in source_ref)):
            raise SourceAuthorizationDenied("SOURCE_BINDING_REQUIRED")

        envelope = getattr(context, "envelope", None)
        binding = getattr(self._authority, "binding", None)
        if (envelope is None or binding is None
                or context.binding != binding
                or getattr(envelope, "binding", None) != binding
                or binding.status != "ACTIVE"):
            raise SourceAuthorizationDenied("BINDING_NOT_CURRENT")
        if (envelope.chat_id != context.conversation_ref
                or envelope.sender_id != context.member_id
                or envelope.sender_id != context.principal_id
                or envelope.chat_type != context.chat_type):
            raise SourceAuthorizationDenied("INGEST_SOURCE_SCOPE_MISMATCH")
        if context.chat_type == "p2p":
            raise SourceAuthorizationDenied("CAPTURE_CHAT_TYPE_UNSUPPORTED")

        decision = self._decision(context, "INGEST")
        if (decision.checked_at < context.authenticated_at
                or decision.checked_at >= envelope.valid_until
                or decision.expires_at > envelope.valid_until):
            raise SourceAuthorizationDenied("STALE_CAPTURE_ADMISSION")

        return IngestGrant(
            principal_id=context.principal_id,
            chat_id=context.conversation_ref,
            source_ref=source_ref,
            capture_only=bool(getattr(context, "ingest_only", False)),
            policy_ref=context.policy_ref,
            policy_version=context.policy_version,
            policy_hash=context.policy_hash,
            checked_at=decision.checked_at,
            expires_at=decision.expires_at,
            binding_scope=context.membership_snapshot,
            _issuer=self._issuer,
        )

    def authorize_read(self, context) -> "ReadGrant":
        """Return a read grant for the context's own conversation, or deny.

        Callers must pass an issuer-owned ``AuthContext``; there is no
        set/callable fallback here. The chat is the context's conversation_ref,
        so a caller cannot widen the scope by naming a different chat.
        """
        context = self._require_context(context)
        decision = self._decision(context, "READ")
        return ReadGrant(
            principal_id=context.principal_id,
            chat_id=context.conversation_ref,
            policy_ref=context.policy_ref,
            policy_version=context.policy_version,
            policy_hash=context.policy_hash,
            checked_at=decision.checked_at,
            expires_at=decision.expires_at,
            binding_scope=context.disclosure_snapshot or context.membership_snapshot,
            _issuer=self._issuer,
        )


def storage_scope_for(grant: DownloadGrant) -> str:
    """The only scope component this adapter is allowed to put into a path.

    It is the M03-bound chat identifier, not a caller string.
    """
    return grant.chat_id


def envelope_create_time_ms(context) -> Optional[int]:
    """Carrier creation time from the authenticated envelope, if present."""
    message = getattr(context, "envelope", None)
    message = getattr(message, "message", None)
    value = getattr(message, "create_time", None)
    return value if type(value) is int and value >= 0 else None
