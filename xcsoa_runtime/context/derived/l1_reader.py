"""Candidate L1 evidence reader over the existing ChatShardStore.

No new source registry and no direct SQLite access. Every enumeration and body
read goes through ChatShardStore, whose authorize callback is the original P4
authority. The reader is O(messages) because the existing store exposes no
public thread index; that index is a PENDING_INTERFACE_REVIEW difference.
"""
from xcsoa_runtime.context.derived.bundle import EvidenceMessage
from xcsoa_runtime.context.derived.bundle import ResourceRef
from xcsoa_runtime.context.derived.source_receipt import SourceReceiptError
from xcsoa_runtime.context.derived.source_receipt import SourceReceiptResolver


class L1EvidenceUnavailable(ValueError):
    pass


class MultiAttachmentOwnerSchemaPending(PermissionError):
    """Raised when an evidence message carries multiple attachments whose owner schema is not yet determined."""
    pass


def _matches_source_anchor(row, anchor, *, source_ref, watermark):
    if not isinstance(row, dict) or not isinstance(anchor, dict):
        return False
    if not source_ref or row.get('source_ref') != source_ref or anchor.get('source_ref') != source_ref:
        return False
    message_ref = anchor.get('message_ref')
    if not isinstance(message_ref, str) or not message_ref or row.get('message_ref') != message_ref:
        return False
    if row.get('deleted') or row.get('archival_status', 'STORED') != 'STORED':
        return False
    live = row.get('source_version')
    issued = anchor.get('source_version')
    revision = row.get('message_revision', row.get('source_revision'))
    if any(type(v) is not int or v < 1 for v in (live, issued, revision, anchor.get('message_revision'))):
        return False
    if issued > live or (not watermark and issued != live) or anchor['message_revision'] != revision:
        return False
    content_hash = anchor.get('content_sha256')
    if (type(content_hash) is not str or len(content_hash) != 64
            or content_hash != row.get('content_sha256')
            or any(c not in '0123456789abcdef' for c in content_hash)):
        return False

    owner_fields = (
        ('author_id', 'member_id'),
        ('binding_id', 'binding_id'),
        ('app_id', 'app_id'),
        ('tenant_id', 'tenant_id'),
        ('provider', 'provider'),
        ('artifact_ref', 'artifact_ref'),
        ('chat_id', 'chat_id'),
    )
    for anchor_field, row_field in owner_fields:
        claimed = anchor.get(anchor_field)
        if claimed is None:
            continue
        if row.get(row_field) != claimed:
            return False

    return True


def _verify_anchors(reader, ctx, message_refs, anchors, *, watermark):
    if not isinstance(message_refs, tuple) or not message_refs or not isinstance(anchors, (tuple, list)):
        return False
    by_ref = {}
    for anchor in anchors:
        if not isinstance(anchor, dict) or not isinstance(anchor.get('message_ref'), str):
            return False
        ref = anchor['message_ref']
        if ref in by_ref and by_ref[ref] != anchor:
            return False
        by_ref[ref] = anchor
    for ref in message_refs:
        anchor = by_ref.get(ref)
        if anchor is None or anchor.get('source_ref') != reader.source_ref:
            return False
        try:
            row = reader.store.read_message(ctx, reader.source_ref, ref)
            sealed = reader.resolver is not None and bool(anchor.get('source_receipt_id'))
            if not _matches_source_anchor(row, anchor, source_ref=reader.source_ref,
                    watermark=not reader.require_exact_version and (watermark or sealed)):
                return False
            if sealed and reader.resolver.revalidate_anchor(
                    anchor, ctx=ctx, scope_ref=row.get('chat_id'),
                    require_exact_version=reader.require_exact_version) is not True:
                return False
        except Exception:
            return False
    return True


class L1SourceAuthorizer:
    """Per-source gate backed by the original L1 owner, not a second ACL.

    Verifies all 6 dimensions against L1:
    - message_ref
    - source_ref
    - source_version (watermark: live >= anchor, anti-rollback)
    - message_revision
    - content_sha256
    - current deleted / recalled status (deleted == 0)
    Plus optional receipt revalidation, artifact_ref and namespace binding.
    """

    def __init__(self, target, source_ref="chat-current", *,
                 resolver=None, require_exact_version=False,
                 watermark_version_check=False):
        if hasattr(target, "verify_sources") and callable(target.verify_sources):
            self._verifier = target.verify_sources
            self.store = getattr(target, "store", None)
        elif hasattr(target, "read_message") and callable(target.read_message):
            self._verifier = None
            self.store = target
        elif hasattr(target, "store") and hasattr(target.store, "read_message"):
            self._verifier = None
            self.store = target.store
        else:
            raise ValueError("ORIGINAL_CHAT_SHARD_STORE_REQUIRED")
        self.source_ref = source_ref
        self.resolver = resolver
        self.require_exact_version = bool(require_exact_version)
        self.watermark_version_check = bool(watermark_version_check)

    def __call__(self, context, message_refs, anchors=None):
        return self.verify_sources(context, message_refs, anchors=anchors)

    def verify_sources(self, ctx, message_refs, *, anchors=None):
        if self._verifier is not None:
            return self._verifier(ctx, message_refs, anchors=anchors)
        return _verify_anchors(self, ctx, message_refs, anchors, watermark=self.watermark_version_check)


class ChatShardEvidenceReader:
    """Read one authenticated thread from an existing ChatShardStore."""

    def __init__(self, store, source_ref="chat-current", *,
                 resolver=None, receipt_authority=None,
                 require_exact_version=False):
        if store is None or (not callable(getattr(store, "message_refs", None))
                             and not callable(getattr(store, "read_thread_evidence", None))):
            raise ValueError("ORIGINAL_CHAT_SHARD_STORE_REQUIRED")
        self.store = store
        self.source_ref = source_ref
        self.resolver = resolver
        self.receipt_authority = receipt_authority
        self.require_exact_version = bool(require_exact_version)

    def verify_sources(self, ctx, message_refs, *, anchors=None):
        return _verify_anchors(self, ctx, message_refs, anchors, watermark=True)

    def load_thread_page(self, ctx, *, scope_ref, thread_ref, window):
        reader = ChatShardS4ThreadReader(self.store, self.source_ref,
            resolver=self.resolver, receipt_authority=self.receipt_authority,
            require_exact_version=self.require_exact_version)
        return reader.load_thread_page(ctx,scope_ref=scope_ref,thread_ref=thread_ref,window=window)

    def validate_page(self,ctx,page):
        return self.store.metadata(ctx,self.source_ref)['version']==page['source_version']

    @staticmethod
    def _matches(thread_ref, message_ref, origin):
        return (message_ref == thread_ref
                or origin.get("thread_id") == thread_ref
                or origin.get("root_id") == thread_ref)

    def load_thread(self, ctx, *, scope_ref, thread_ref):
        if type(thread_ref) is not str or not thread_ref:
            raise ValueError("THREAD_REF_REQUIRED")

        # Delegate to S4 batch reader if store exposes read_thread_evidence
        if hasattr(self.store, "read_thread_evidence") and callable(self.store.read_thread_evidence):
            s4_reader = ChatShardS4ThreadReader(
                self.store, self.source_ref,
                resolver=self.resolver,
                receipt_authority=self.receipt_authority,
                require_exact_version=self.require_exact_version,
            )
            return s4_reader.load_thread(ctx, scope_ref=scope_ref, thread_ref=thread_ref)

        meta = self.store.message_refs(ctx, self.source_ref)
        rows = list(meta["rows"])
        origins = {row["message_ref"]: (self.store.message_origin(
            ctx, self.source_ref, row["message_ref"]) or {}) for row in rows}
        matching = [row for row in rows
                    if self._matches(thread_ref, row["message_ref"],
                                     origins[row["message_ref"]])]
        # A Thread reply names a root message that itself has no thread_id. The
        # root belongs to the same Topic segment; include it by exact ref.
        matched_refs = {row["message_ref"] for row in matching}
        root_refs = {origins[row["message_ref"]].get("root_id")
                     for row in matching}
        root_refs.discard(None)
        selected_rows = [row for row in rows
                         if row["message_ref"] in matched_refs
                         or row["message_ref"] in root_refs]
        selected = []
        for row in selected_rows:
            message_ref = row["message_ref"]
            origin = origins[message_ref]
            full = self.store.read_message(ctx, self.source_ref, message_ref)
            if full is None:
                continue
            raw_resources = origin.get("resources") or []
            if len(raw_resources) >= 2:
                raise MultiAttachmentOwnerSchemaPending("MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING")
            resources = []
            for ordinal, resource in enumerate(raw_resources):
                if type(resource) is not dict:
                    raise L1EvidenceUnavailable("L1_RESOURCE_SHAPE_INVALID")
                resources.append(ResourceRef(
                    carrier_message_ref=message_ref,
                    resource_key=resource.get("file_key"),
                    resource_type=resource.get("type"),
                    ordinal=ordinal,
                    download_state="REFERENCE_ONLY_NOT_DOWNLOADED",
                    resource_name=resource.get("file_name", "") or ""))
            claim_status = ("OBSERVED_EVENT"
                if origin.get("raw_content_type") in ("file", "image")
                else "SPEAKER_CLAIM_NOT_WORLD_FACT")
            selected.append(EvidenceMessage(
                message_ref=message_ref, source_ref=full["source_ref"],
                author_id=full["member_id"], text=full["content"],
                source_version=full["source_version"],
                revision=full.get("message_revision") or 1,
                created_at_ms=row.get("event_time_ms") or 0,
                thread_id=origin.get("thread_id"), root_id=origin.get("root_id"),
                parent_id=origin.get("parent_id"), resource_refs=tuple(resources),
                claim_key=None, claim_value=None, claim_status=claim_status))
        if not selected:
            raise L1EvidenceUnavailable("THREAD_NOT_FOUND_OR_NOT_AUTHORIZED")
        return tuple(sorted(selected, key=lambda m: (m.created_at_ms, m.message_ref)))


class ChatShardS4ThreadReader:
    """Formal F0 consumer adapter for Flash D S4 read_thread_evidence batch contract.

    Defensively inspects topology, validates receipt anchors fail-closed,
    downgrades coverage on missing parent/root even if upstream claims COMPLETE,
    and preserves MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING.
    """

    def __init__(self, store, source_ref="chat-current", *,
                 resolver=None, receipt_authority=None,
                 require_exact_version=False,
                 allow_synthetic=False):
        if store is None or (not callable(getattr(store, "read_thread_evidence", None))
                             and not callable(getattr(store, "load_thread", None))):
            raise ValueError("S4_CAPABLE_STORE_REQUIRED")
        self.store = store
        self.source_ref = source_ref
        self.resolver = resolver
        self.receipt_authority = receipt_authority
        self.require_exact_version = bool(require_exact_version)
        self.allow_synthetic = bool(allow_synthetic)
        self.last_coverage = None
        self.last_notes = ()
        self.last_evidence_status = None

    def _assert_trusted_resolver(self):
        """Formal reader and resolver must share the owner-bound store."""
        if type(self.resolver) is not SourceReceiptResolver:
            raise L1EvidenceUnavailable(
                "L1_TRUSTED_ASSEMBLY_PORT_REQUIRED: RESOLVER_NOT_TRUSTED")
        if self.resolver.is_trusted() is not True:
            raise L1EvidenceUnavailable(
                "L1_TRUSTED_ASSEMBLY_PORT_REQUIRED: RESOLVER_NOT_OWNER_BOUND")
        if self.resolver.assert_store(self.store) is not True:
            raise L1EvidenceUnavailable(
                "L1_TRUSTED_ASSEMBLY_PORT_REQUIRED: STORE_AUTHORITY_MISMATCH")

    def load_thread_page(self, ctx, *, scope_ref, thread_ref, window):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import source_read_window
        with source_read_window(window) as reads:
            messages, page = self.load_thread(ctx,scope_ref=scope_ref,
                thread_ref=thread_ref,_read_window=window)
            return dict(page,messages=messages,actual_cost=reads.snapshot())

    def validate_page(self,ctx,page):
        return self.store.metadata(ctx,self.source_ref)['version']==page['source_version']

    def load_thread(self, ctx, *, scope_ref, thread_ref, _read_window=None) -> tuple[EvidenceMessage, ...]:
        if not thread_ref or type(thread_ref) is not str:
            raise ValueError("THREAD_REF_REQUIRED")

        # A test double must say so explicitly. allow_synthetic alone must not
        # turn an arbitrary production store into an unproven source.
        if self.allow_synthetic and getattr(self.store, "synthetic_only", False) is not True:
            raise L1EvidenceUnavailable(
                "L1_SOURCE_PROOF_REQUIRED: SYNTHETIC_STORE_NOT_DECLARED")

        if hasattr(self.store, "read_thread_evidence") and callable(self.store.read_thread_evidence):
            if not self.allow_synthetic and self.resolver is None:
                raise L1EvidenceUnavailable("L1_SOURCE_PROOF_REQUIRED: RESOLVER_MANDATORY")

            if _read_window is not None:
                port = getattr(self.store,'read_thread_page',None)
                if not callable(port):
                    raise L1EvidenceUnavailable('SOURCE_BOUNDED_PAGE_UNAVAILABLE')
                result = port(ctx,self.source_ref,thread_ref,window=_read_window,
                              authority=self.receipt_authority)
                page = {k:v for k,v in result.items() if k!='messages'}
                if result.get('status')=='NO_MATCH':
                    return (),page
            else:
                result = self.store.read_thread_evidence(
                    ctx, self.source_ref, thread_ref, authority=self.receipt_authority
                )
            if not isinstance(result, dict) or result.get("status") != "FOUND":
                raise L1EvidenceUnavailable("THREAD_NOT_FOUND_OR_NOT_AUTHORIZED")

            raw_messages = result.get("messages", [])
            if not raw_messages:
                raise L1EvidenceUnavailable("THREAD_NOT_FOUND_OR_NOT_AUTHORIZED")

            source_version = result.get("source_version", 1)
            upstream_coverage = result.get("coverage", "UNKNOWN")

            # Defensive Topology & Broken Chain Verification
            known_refs = {m.get("message_ref") for m in raw_messages if isinstance(m, dict)}
            has_root = (thread_ref in known_refs)
            missing_parent = False

            for m in raw_messages:
                mid = m.get("message_ref")
                pid = m.get("parent_id")
                rid = m.get("root_id")
                if rid and rid not in known_refs:
                    has_root = False
                if pid and mid != thread_ref:
                    if pid != thread_ref and pid not in known_refs:
                        missing_parent = True

            # Downgrade if broken chain detected
            final_coverage = upstream_coverage
            notes = []
            if not has_root and _read_window is None:
                final_coverage = "PARTIAL_ROOT_MISSING"
                notes.append("D_S4_CROSS_OWNER_HOLD:ROOT_MISSING")
            elif missing_parent and _read_window is None:
                final_coverage = "PARTIAL_PARENT_MISSING"
                notes.append("D_S4_CROSS_OWNER_HOLD:PARENT_MISSING")

            evidence_messages = []
            for m in raw_messages:
                mid = m["message_ref"]
                receipt = m.get("source_receipt")
                resources = m.get("resources") or []

                # Scope boundary verification
                msg_chat_id = m.get("chat_id")
                if msg_chat_id and msg_chat_id != scope_ref:
                    raise L1EvidenceUnavailable(f"L1_SCOPE_MISMATCH: {msg_chat_id} != {scope_ref}")

                if not self.allow_synthetic and receipt is None:
                    raise L1EvidenceUnavailable(f"L1_SOURCE_PROOF_REQUIRED: MISSING_RECEIPT: {mid}")

                if (receipt is None or self.resolver is None) and not self.allow_synthetic:
                    final_coverage = "UNPROVEN_NO_RECEIPT"

                # Multi-attachment policy check
                if len(resources) >= 2:
                    raise MultiAttachmentOwnerSchemaPending("MULTI_ATTACHMENT_OWNER_SCHEMA_PENDING")

                res_refs = []
                for ordinal, r in enumerate(resources):
                    if isinstance(r, dict):
                        res_refs.append(ResourceRef(
                            carrier_message_ref=mid,
                            resource_key=r.get("file_key"),
                            resource_type=r.get("type"),
                            ordinal=ordinal,
                            download_state="REFERENCE_ONLY_NOT_DOWNLOADED",
                            resource_name=r.get("file_name", "") or "",
                        ))

                # Revalidate receipt anchor if resolver configured
                if (receipt is not None and self.resolver is not None
                        and not self.allow_synthetic):
                    self._assert_trusted_resolver()
                if receipt is not None and self.resolver is not None:
                    rcpt_id = getattr(receipt, "receipt_id", receipt.get("receipt_id") if isinstance(receipt, dict) else str(receipt))
                    author_id = (m.get("author_id") or m.get("member_id") or
                                 getattr(receipt, "author_id", "") or getattr(receipt, "member_id", "") or
                                 (receipt.get("author_id") if isinstance(receipt, dict) else "") or
                                 (receipt.get("member_id") if isinstance(receipt, dict) else ""))
                    anchor = {
                        "message_ref": mid,
                        "source_ref": m.get("source_ref", self.source_ref),
                        "scope_ref": scope_ref,
                        "chat_id": scope_ref,
                        "author_id": author_id,
                        "member_id": author_id,
                        "source_version": m.get("source_version", source_version),
                        "message_revision": m.get("message_revision", 1),
                        "content_sha256": m.get("content_sha256"),
                        "source_receipt_id": rcpt_id,
                        "deleted": m.get("deleted", 0),
                    }
                    if hasattr(receipt, "seal_hmac") and receipt.seal_hmac:
                        anchor["seal_hmac"] = receipt.seal_hmac
                    elif isinstance(receipt, dict) and receipt.get("seal_hmac"):
                        anchor["seal_hmac"] = receipt["seal_hmac"]
                    if hasattr(receipt, "expires_at_ms"):
                        anchor["expires_at_ms"] = receipt.expires_at_ms
                    elif isinstance(receipt, dict) and receipt.get("expires_at_ms"):
                        anchor["expires_at_ms"] = receipt["expires_at_ms"]
                    if hasattr(receipt, "policy_epoch"):
                        anchor["policy_epoch"] = receipt.policy_epoch
                    elif isinstance(receipt, dict) and receipt.get("policy_epoch"):
                        anchor["policy_epoch"] = receipt["policy_epoch"]

                    ok = self.resolver.revalidate_anchor(
                        anchor, ctx=ctx, scope_ref=scope_ref,
                        require_exact_version=self.require_exact_version
                    )
                    if ok is not True:
                        raise L1EvidenceUnavailable(f"L1_ANCHOR_VERIFICATION_FAILED: {mid}")

                claim_status = "SPEAKER_CLAIM_NOT_WORLD_FACT"
                if m.get("representation") in ("file", "image"):
                    claim_status = "OBSERVED_EVENT"

                msg_obj = EvidenceMessage(
                    message_ref=mid,
                    source_ref=m.get("source_ref", self.source_ref),
                    author_id=m.get("author_id") or m.get("member_id"),
                    text=m.get("content", ""),
                    source_version=m.get("source_version", source_version),
                    revision=m.get("message_revision", 1),
                    created_at_ms=m.get("event_time_ms") or 0,
                    thread_id=m.get("thread_id") or thread_ref,
                    root_id=m.get("root_id"),
                    parent_id=m.get("parent_id"),
                    resource_refs=tuple(res_refs),
                    source_receipt=receipt,
                    claim_key=None,
                    claim_value=None,
                    claim_status=claim_status,
                )
                evidence_messages.append(msg_obj)

            self.last_coverage = final_coverage
            self.last_notes = tuple(notes)
            self.last_evidence_status = (
                "UNPROVEN_SYNTHETIC" if self.allow_synthetic
                else "FORMAL_S4_PATH")
            evidence_messages.sort(key=lambda x: (x.created_at_ms, x.message_ref))
            if _read_window is not None:
                return tuple(evidence_messages),page
            return tuple(evidence_messages)

        # Legacy load_thread returns no receipt and no owner revalidation. It is
        # never a formal source-proof interface. Only an explicitly declared
        # synthetic store may use it, and its output stays labelled UNPROVEN.
        if callable(getattr(self.store, "load_thread", None)):
            if _read_window is not None:
                raise L1EvidenceUnavailable('SOURCE_BOUNDED_PAGE_UNAVAILABLE')
            if not self.allow_synthetic:
                raise L1EvidenceUnavailable(
                    "L1_SOURCE_PROOF_REQUIRED: S4_READ_THREAD_EVIDENCE_REQUIRED")
            messages = self.store.load_thread(
                ctx, scope_ref=scope_ref, thread_ref=thread_ref)
            self.last_coverage = "UNPROVEN_SYNTHETIC_FALLBACK"
            self.last_notes = ("SYNTHETIC_UNPROVEN", "LEGACY_LOAD_THREAD")
            self.last_evidence_status = "UNPROVEN_SYNTHETIC"
            return messages

        raise L1EvidenceUnavailable("S4_READ_THREAD_EVIDENCE_NOT_IMPLEMENTED")


class SyntheticEvidenceReader:
    """Explicit test double; never used by a production service."""

    synthetic_only = True

    def __init__(self, threads=None):
        self.threads = dict(threads or {})
        self.calls = 0
        self.fail = False

    def load_thread(self, ctx, *, scope_ref, thread_ref):
        self.calls += 1
        if self.fail:
            raise L1EvidenceUnavailable("SYNTHETIC_L1_UNAVAILABLE")
        rows = self.threads.get((scope_ref, thread_ref))
        if not rows:
            for (s_ref, t_ref), ms in self.threads.items():
                if s_ref == scope_ref and any(m.message_ref == thread_ref for m in ms):
                    return tuple(ms)
            raise L1EvidenceUnavailable("THREAD_NOT_FOUND_OR_NOT_AUTHORIZED")
        return tuple(rows)
