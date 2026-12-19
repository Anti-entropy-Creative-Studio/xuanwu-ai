"""Thin freeze06 reader over exact original B ports and A observation format.

No discovery index, resolver, source registry or permission is created here.
Historical observations remain source metadata. B re-reads current M03/A
Registry/Raw/Receipt before returning each record, including validation reads.
"""
from dataclasses import replace

from xcsoa_runtime.context.derived.cache import CacheDenied
from xcsoa_runtime.context.derived.identity_observation import canonical_identity_observation
from xcsoa_runtime.context.derived.util import digest_bytes
from xcsoa_runtime.context.derived.util import digest_value


class RegistryObservedEvidenceReader:
    def __init__(self, source, *, resource_set_proofs=False):
        if not all(callable(getattr(source,n,None)) for n in
                   ('load_thread','load_thread_observations','read_observation','find_observations')):
            raise ValueError('ORIGINAL_REGISTRY_SOURCE_READER_REQUIRED')
        from integration.business_b.five_type_storage import FiveTypeStorage
        if type(source) is not FiveTypeStorage:
            raise ValueError('ORIGINAL_REGISTRY_SOURCE_OWNER_REQUIRED')
        if (type(resource_set_proofs) is not bool or (resource_set_proofs and
                (not source.resource_set_proofs or not callable(getattr(source, "load_thread_resource_records", None))))):
            raise ValueError("ORIGINAL_RESOURCE_READER_OPTIN_REQUIRED")
        self.resource_set_proofs = resource_set_proofs
        self.source = source

    def prepare_context(self, ctx):
        # Original B public read validates current M03/Registry/namespace and
        # binds its existing request-scoped source authorizer. No grant is
        # created and none of this metadata becomes a tool result.
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        publication = getattr(current_source_read_meter(), "published_retrieval", None)
        refs = publication.message_refs() if publication is not None else ()
        if refs:
            self.source.find_observations(ctx, message_id=refs[0], limit=1)
        else:
            self.source.find_observations(ctx, limit=1)

    @staticmethod
    def observation_json(record):
        import json
        value = record.get('source_observation') if type(record) is dict else None
        if type(value) is not dict or value.get('schema') != 'L1_SOURCE_OBSERVATION_V1':
            raise CacheDenied('COMMITTED_SOURCE_OBSERVATION_REQUIRED')
        return canonical_identity_observation(json.dumps(value,ensure_ascii=False,allow_nan=False))

    @staticmethod
    def validate_record(ctx,record, *, expected_anchor=None, expected_observation_sha256=None):
        from m03_registration.registry_resolver import canonical_registry_digest
        from m03_registration.contracts import digest_value
        value = RegistryObservedEvidenceReader.observation_json(record)
        import json
        historical=json.loads(value)
        registry=historical.get('registry_observation')
        if (historical.get('resolution_state')!='RESOLVED' or type(registry) is not dict
                or registry.get('facts',{}).get('resolution_state')!='RESOLVED'
                or registry.get('facts_sha256')!=canonical_registry_digest(registry['facts'])
                or registry.get('observation_sha256')!=digest_value(dict(
                    facts=registry['facts'],observed_at_ms=registry['observed_at_ms']))):
            raise CacheDenied('HISTORICAL_REGISTRY_OBSERVATION_NOT_RESOLVED_OR_CHANGED')
        if (expected_observation_sha256 is not None
                and digest_bytes(value.encode('utf-8')) != expected_observation_sha256):
            raise CacheDenied('SOURCE_OBSERVATION_DIGEST_CHANGED')
        current = record.get('current_registry_observation')
        if type(current) is not dict or set(current) != {
                'facts','observed_at_ms','facts_sha256','observation_sha256'}:
            raise CacheDenied('CURRENT_ORIGINAL_REGISTRY_OBSERVATION_REQUIRED')
        facts = current['facts']
        if (type(facts) is not dict or facts.get('schema') != 'M03_REGISTRY_FACTS_V1'
                or facts.get('resolution_state') != 'RESOLVED'
                or current['facts_sha256'] != canonical_registry_digest(facts)
                or current['observation_sha256'] != digest_value(dict(
                    facts=facts,observed_at_ms=current['observed_at_ms']))):
            raise CacheDenied('CURRENT_REGISTRY_UNRESOLVED_OR_CHANGED')
        provider,member,chat = (facts.get(k,{}) for k in ('provider','member','chat'))
        if (provider.get('runtime_provider') != ctx.binding.provider
                or provider.get('app_id') != ctx.binding.app_id
                or provider.get('tenant_id') != ctx.binding.tenant_id
                or provider.get('provider_binding_id') != ctx.binding.binding_id
                or provider.get('provider_id') != ctx.member_id
                or member.get('authorization_member_id') != ctx.member_id
                or not member.get('internal_member_id')
                or chat.get('chat_id') != ctx.conversation_ref or chat.get('chat_type') != ctx.chat_type):
            raise CacheDenied('CURRENT_REGISTRY_NAMESPACE_OR_SCOPE_CHANGED')
        if expected_anchor is not None:
            anchor = record.get('source_receipt')
            if type(anchor) is not dict or any(anchor.get(k) != expected_anchor[k] for k in (
                    'source_ref','message_ref','source_version','message_revision','content_sha256')):
                raise CacheDenied('OBSERVATION_SOURCE_RECEIPT_CHANGED')
            origin=historical.get('origin',{})
            if (origin.get('message_id')!=expected_anchor['message_ref']
                    or origin.get('source_ref')!=expected_anchor['source_ref']
                    or origin.get('sender_id')!=expected_anchor.get('author_id')
                    or origin.get('chat_id')!=ctx.conversation_ref
                    or origin.get('app_id')!=ctx.binding.app_id
                    or origin.get('tenant_id')!=ctx.binding.tenant_id):
                raise CacheDenied('HISTORICAL_OBSERVATION_SOURCE_BINDING_CHANGED')
        return value

    def _records(self, ctx, *, scope_ref, thread_ref):
        records = self.source.load_thread_observations(ctx,scope_ref=scope_ref,thread_ref=thread_ref)
        if type(records) not in (tuple,list) or len(records)>256:
            raise CacheDenied('BOUNDED_ORIGINAL_OBSERVATIONS_REQUIRED')
        by_message = {}
        for record in records:
            message = record.get('message_id') if type(record) is dict else None
            if type(message) is not str or not message or message in by_message:
                raise CacheDenied('UNIQUE_ORIGINAL_OBSERVATION_REQUIRED')
            by_message[message] = record
        return by_message

    def _read_resource_thread(self, ctx, *, scope_ref, thread_ref, deferred=False, owner_lock=None):
        from integration.business_b.five_type_storage import StorageHold
        from xcsoa_runtime.evidence.l1.raw_storage_contract import IntegrityVerificationError
        from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptMismatch
        try:
            kwargs = {}
            if owner_lock is not None:
                # F0 enters with the shared runtime lock. Each original member read
                # is independent. Recheck membership at the original final cut.
                owner_lock.__exit__(None, None, None)
                try:
                    records = self.source.load_thread_resource_records(ctx, scope_ref=scope_ref,
                        thread_ref=thread_ref, _owner_lock=owner_lock)
                finally:
                    owner_lock.__enter__()
                kwargs['_records'] = records
            return self._load_resource_thread(ctx, scope_ref=scope_ref, thread_ref=thread_ref,
                                              _defer_plain_validation=deferred, **kwargs)
        except (StorageHold, IntegrityVerificationError, SourceReceiptMismatch) as exc:
            if owner_lock is not None and type(exc) is StorageHold and str(exc) == "CURRENT_THREAD_MEMBERS_CHANGED":
                # A newly committed sibling invalidates this attempted cut. The
                # same durable job must retry against the new complete source.
                raise RuntimeError("PREPROCESS_SOURCE_SET_MOVED") from None
            raise CacheDenied('ORIGINAL_RESOURCE_THREAD_UNAVAILABLE') from None

    def load_thread(self, ctx, *, scope_ref, thread_ref):
        if self.resource_set_proofs:
            return self._read_resource_thread(ctx, scope_ref=scope_ref, thread_ref=thread_ref)
        from integration.business_b.five_type_storage import StorageHold
        try:
            messages = tuple(self.source.load_thread(ctx,scope_ref=scope_ref,thread_ref=thread_ref))
        except StorageHold as exc:
            if str(exc) != 'THREAD_HAS_PENDING_CAPTURE':
                raise
            # Original B explicitly withholds the entire incomplete thread.
            # Only its independently gated reference metadata can be exposed;
            # no text, Receipt or partial body is promoted into evidence.
            self.pending_thread(ctx,scope_ref=scope_ref,thread_ref=thread_ref)
            return ()
        records = self._records(ctx,scope_ref=scope_ref,thread_ref=thread_ref)
        if set(records) != {m.message_ref for m in messages}:
            raise CacheDenied('SOURCE_AND_OBSERVATION_SET_CHANGED')
        return tuple(replace(message,identity_observation_json=self.validate_record(ctx,
            records[message.message_ref],expected_anchor=message.anchor())) for message in messages)

    def load_thread_page(self, ctx, *, scope_ref, thread_ref, window):
        """Propagate the same original Source allowance through every proof read."""
        from xcsoa_runtime.evidence.l1.l1_chat_shards import source_read_window
        from xcsoa_runtime.context.derived.l1_reader import L1EvidenceUnavailable
        with source_read_window(window) as reads:
            if self.resource_set_proofs:
                port=getattr(self.source,'load_thread_resource_page',None)
                if not callable(port):
                    raise L1EvidenceUnavailable('SOURCE_BOUNDED_RESOURCE_PAGE_UNAVAILABLE')
                page=port(ctx,scope_ref=scope_ref,thread_ref=thread_ref,window=window)
                records=page.pop('records')
                messages=self._load_resource_thread(ctx,scope_ref=scope_ref,
                    thread_ref=thread_ref,_records=records) if records else ()
            else:
                port=getattr(self.source,'load_thread_page',None)
                if not callable(port):
                    raise L1EvidenceUnavailable('SOURCE_BOUNDED_PAGE_UNAVAILABLE')
                page=port(ctx,scope_ref=scope_ref,thread_ref=thread_ref,window=window)
                messages=tuple(replace(message,identity_observation_json=self.validate_record(ctx,
                    self._page_record(ctx,message.message_ref),expected_anchor=message.anchor()))
                    for message in page['messages'])
            return dict(page,messages=messages,actual_cost=reads.snapshot())

    def _page_record(self,ctx,message_ref):
        # The original Source performs current-latest, Source and resource
        # checks. It is keyed; it never reopens every sibling in the thread.
        return self.source.read(ctx,message_ref)

    def validate_page(self,ctx,page):
        self.source._finish_thread_page(ctx,page)
        return True

    def validate(self, ctx, item):
        if self.resource_set_proofs:
            return self._validate_resource_item(ctx, item)
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        if current_source_read_meter() is not None:
            record=self._page_record(ctx,item.message_ref)
        else:
            records = self._records(ctx,scope_ref=ctx.conversation_ref,
                thread_ref=item.thread_id or item.root_id or item.message_ref)
            record = records.get(item.message_ref)
        if record is None:
            return False
        return self.validate_record(ctx,record,expected_anchor=item.anchor()) == item.identity_observation_json

    def validate_bundle(self, ctx, bundle, *, authorization=None):
        """One fresh original read per thread per boundary, without memoization."""
        records_by_thread = {}
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        if self.resource_set_proofs:
            return self._validate_resource_items(ctx, bundle.items, authorization=authorization)
        for item in bundle.items:
            if current_source_read_meter() is not None:
                record=self._page_record(ctx,item.message_ref)
                if self.validate_record(ctx,record,expected_anchor=item.anchor())!=item.identity_observation_json:
                    return False
                continue
            thread = item.thread_id or item.root_id or item.message_ref
            if thread not in records_by_thread:
                records_by_thread[thread] = self._records(ctx,
                    scope_ref=ctx.conversation_ref,thread_ref=thread)
            record = records_by_thread[thread].get(item.message_ref)
            if (record is None or self.validate_record(ctx,record,expected_anchor=item.anchor())
                    != item.identity_observation_json):
                return False
        return bool(bundle.items)

    def matches_plain_relation_thread(self, ctx, bundle):
        """Compare one published text-only thread with current physical B and L1.

        The original source checks the latest operation, component bytes, typed
        index, current registry, receipts and both manifests. The membership
        check also sees added siblings and pending captures. Changed datasets
        take the ordinary scorer path with newly issued source anchors.
        """
        verify = getattr(self.source, "_current_plain_source", None)
        if not self.resource_set_proofs or any(item.resources for item in bundle.items) or not callable(verify):
            return False
        from integration.business_b.five_type_storage import StorageHold
        from xcsoa_runtime.evidence.l1.raw_storage_contract import IntegrityVerificationError
        from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptMismatch
        import json
        operations = {}
        try:
            for item in bundle.items:
                saved = json.loads(item.identity_observation_json)
                try:
                    op, _, message, live, registry = verify(ctx, item.message_ref, saved)
                except StorageHold as exc:
                    if str(exc) in ("CURRENT_TEXT_COMPONENT_REQUIRED", "CURRENT_SOURCE_OBSERVATION_CHANGED",
                                    "CURRENT_COMPLETE_OPERATION_REQUIRED"):
                        return False
                    raise
                anchor = item.anchor()
                if (message.msg_type != "text" or message.content_text != item.text
                        or any(live.get(k) != anchor[k] for k in (
                            "source_ref", "message_ref", "source_version", "message_revision",
                            "content_sha256", "author_id"))):
                    return False
                record = dict(source_observation=saved, current_registry_observation=registry,
                              source_receipt=live)
                if self.validate_record(ctx, record, expected_anchor=anchor) != item.identity_observation_json:
                    return False
                operations[item.message_ref] = op["operation_id"]
            current = self.source._thread_operations(ctx, scope_ref=bundle.scope_ref,
                thread_ref=bundle.thread_id)
            return operations == {op["message_id"]: op["operation_id"] for op in current}
        except (StorageHold, IntegrityVerificationError, SourceReceiptMismatch):
            raise CacheDenied("ORIGINAL_RESOURCE_THREAD_UNAVAILABLE") from None

    def require_plain_relation_publication(self, ctx, bundle, *, authorization=None):
        """Observe final current members and typed data under the source publication fence."""
        from integration.business_b.five_type_storage import StorageHold
        from xcsoa_runtime.evidence.l1.raw_storage_contract import IntegrityVerificationError
        from xcsoa_runtime.evidence.l1.l1_source_receipt import SourceReceiptMismatch
        try:
            if not self._validate_resource_items(ctx, bundle.items, check_text_component=True, authorization=authorization):
                raise CacheDenied("CURRENT_RELATION_RESOURCE_SET_CHANGED")
            current = self.source._thread_operations(ctx, scope_ref=bundle.scope_ref,
                thread_ref=bundle.thread_id)
            if {op["message_id"] for op in current} != {item.message_ref for item in bundle.items}:
                raise CacheDenied("CURRENT_RELATION_SOURCE_SET_CHANGED")
        except (StorageHold, IntegrityVerificationError, SourceReceiptMismatch):
            raise CacheDenied("ORIGINAL_RESOURCE_THREAD_UNAVAILABLE") from None

    def pending_thread(self, ctx, *, scope_ref, thread_ref):
        if scope_ref!=ctx.conversation_ref:
            raise CacheDenied('PENDING_OBSERVATION_SCOPE_CHANGED')
        pending=[]
        for record in self.source.find_observations(ctx,limit=100):
            if record.get('coverage')=='COMPLETE':
                continue
            value=self.validate_record(ctx,record)
            import json
            observed=json.loads(value);origin=observed['origin']
            group=origin.get('thread_id') or origin.get('root_id') or origin['message_id']
            if group==thread_ref:
                pending.append(dict(source_observation=observed,
                    source_observation_json=value,coverage=record['coverage']))
        return tuple(pending)

    def _load_resource_thread(self, ctx, *, scope_ref, thread_ref, _records=None, _defer_plain_validation=False):
        """Explicit original V3 port; never fall back after an incomplete read."""
        from xcsoa_runtime.context.derived.bundle import EvidenceMessage
        from xcsoa_runtime.context.derived.bundle import ResourceRef
        from xcsoa_runtime.context.derived.resource_evidence import VERSION
        from xcsoa_runtime.context.derived.resource_evidence import OriginalParentReceiptTransport
        import json
        records = (_records if _records is not None else
            self.source.load_thread_resource_records(ctx, scope_ref=scope_ref, thread_ref=thread_ref))
        if type(records) not in (tuple, list) or not 1 <= len(records) <= 256:
            raise CacheDenied('BOUNDED_ORIGINAL_RESOURCE_RECORDS_REQUIRED')
        result = []
        for record in records:
            if type(record) is not dict or record.get('coverage') != 'COMPLETE':
                raise CacheDenied('COMPLETE_ORIGINAL_RESOURCE_RECORD_REQUIRED')
            m, parent = record.get('authenticated_message'), record.get('source_receipt')
            if type(m) is not dict or type(parent) is not dict:
                raise CacheDenied('AUTHENTICATED_MESSAGE_AND_PARENT_REQUIRED')
            if (m.get('chat_id') != scope_ref or scope_ref != ctx.conversation_ref
                    or m.get('message_id') != record.get('message_id')
                    or m.get('message_id') != parent.get('message_ref')
                    or m.get('sender_open_id') != parent.get('author_id')
                    or digest_bytes(m['content_text'].encode('utf-8')) != parent.get('content_sha256')):
                raise CacheDenied('RESOURCE_PARENT_MESSAGE_CHANGED')
            original = m.get('resources')
            if type(original) is not list or len(original) > 64:
                raise CacheDenied('ORDERED_AUTHENTICATED_RESOURCES_REQUIRED')
            refs = []
            proof_json = None
            if len(original) > 1:
                proofs = record.get('resource_receipts')
                if (record.get('resource_proof_version') != VERSION
                        or parent.get('attachment_coverage') != 'TEXT_ONLY'
                        or type(proofs) not in (list, tuple) or len(proofs) != len(original)):
                    raise CacheDenied('EXACT_ORIGINAL_RESOURCE_PROOFS_REQUIRED')
                proof_json = json.dumps(dict(version=VERSION, anchors=proofs), ensure_ascii=False, allow_nan=False)
                claims = [a.get('attachment_claim') for a in proofs]
            else:
                claims = [parent.get('attachment_claim')] if original else []
                if original and parent.get('attachment_coverage') != 'ATTACHMENT_VERIFIED':
                    raise CacheDenied('SINGLE_RESOURCE_PARENT_PROOF_REQUIRED')
            components = [c for c in record.get('components', ()) if c.get('kind') != 'A']
            if len(components) != len(original):
                raise CacheDenied('RESOURCE_COMPONENT_COUNT_CHANGED')
            for ordinal, (raw, claim, component) in enumerate(zip(original, claims, components)):
                if (type(raw) is not dict or type(claim) is not dict
                        or raw.get('ordinal') != ordinal
                        or raw.get('carrier_message_id') != m['message_id']
                        or raw.get('file_key') != claim.get('file_key')
                        or raw.get('resource_type') != claim.get('resource_type')
                        or component.get('ordinal') != ordinal
                        or component.get('file_key') != claim.get('file_key')
                        or component.get('content_sha256') != claim.get('content_sha256')
                        or component.get('byte_size') != claim.get('byte_size')
                        or component.get('storage_ref_id') != claim.get('storage_ref_id')
                        or component.get('state') != 'APPLIED'
                        or type(component.get('bytes')) is not bytes
                        or digest_bytes(component['bytes']) != claim.get('content_sha256')
                        or len(component['bytes']) != claim.get('byte_size')):
                    raise CacheDenied('ORDERED_RESOURCE_COMPONENT_BINDING_CHANGED')
                refs.append(ResourceRef(m['message_id'], raw['file_key'], raw['resource_type'], ordinal,
                    download_state='DOWNLOADED_VERIFIED', content_sha256=claim['content_sha256'],
                    resource_name=raw['file_name']))
            item = EvidenceMessage(message_ref=m['message_id'], source_ref=parent['source_ref'],
                author_id=m['sender_open_id'], text=m['content_text'], source_version=parent['source_version'],
                revision=parent['message_revision'], created_at_ms=m['create_time_ms'],
                thread_id=m.get('thread_id'), root_id=m.get('root_id'), parent_id=m.get('parent_id'),
                resource_refs=tuple(refs), claim_status=('OBSERVED_EVENT' if m['msg_type'] in ('file', 'image')
                    else 'SPEAKER_CLAIM_NOT_WORLD_FACT'),
                source_receipt=OriginalParentReceiptTransport(json.dumps(parent, allow_nan=False)),
                identity_observation_json=self.validate_record(ctx, record), resource_evidence_json=proof_json)
            # A FiveType full thread read has already checked its operation, registry,
            # components and current membership. The preprocessing consumer validates
            # this exact text again under its publication fence before publishing.
            if (_defer_plain_validation and not original and m['msg_type'] == 'text'):
                result.append(item)
                continue
            if not self._validate_resource_item(ctx, item):
                raise CacheDenied('ORIGINAL_RESOURCE_EVIDENCE_NOT_VERIFIED')
            result.append(item)
        if len({m.message_ref for m in result}) != len(result):
            raise CacheDenied('UNIQUE_ORIGINAL_RESOURCE_MESSAGES_REQUIRED')
        return tuple(result)

    def _validate_resource_items(self, ctx, items, *, check_text_component=False, authorization=None):
        from threading import get_ident
        from m03_registration.registry_resolver import M03RegistryResolver
        from xcsoa_runtime.auth import FeishuCaptureAuthority
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        from integration.business_b.core import SourceFencePolicy
        covered = None
        if (type(authorization) is SourceFencePolicy and authorization.context is ctx
                and authorization.l1_authority is self.source.session.receipt_auth
                and authorization.inbound is self.source.session.authority
                and all(not getattr(item, "resources", ()) and not getattr(item, "resource_refs", ())
                        for item in items)):
            covered = authorization._active_plain_read.get()
        reused = bool(covered and covered(ctx.member_id, ctx.conversation_ref,
            tuple(item.message_ref for item in items), tuple(dict(item.anchor()) for item in items)))
        resolver = self.source.registry_resolver
        owner = resolver.inbound if type(resolver) is M03RegistryResolver else None
        txn = owner._authorization_transaction.get() if type(owner) is FeishuCaptureAuthority else None
        generation = None
        if (3 <= len(items) <= 256 and txn is not None and txn[0] is ctx and txn[1] == get_ident()
                and resolver.connection is owner.archive.connection and resolver.connection.in_transaction
                and current_source_read_meter() is None):
            generation = owner._metadata_generation()
        if generation is None:
            return bool(items) and all(self._validate_resource_item(ctx, item,
                check_text_component=check_text_component) for item in items)

        # This READ-validated registry observation remains private to one existing
        # writer reservation. Each item still reads its own current L1 and manifests.
        db, namespace = resolver.connection, resolver.namespace
        first = resolver.resolve(ctx, operation="READ").to_dict()
        def check_owner():
            if (self.source.registry_resolver is not resolver or resolver.inbound is not owner
                    or resolver.namespace is not namespace or resolver.connection is not db
                    or owner.archive.connection is not db or not db.in_transaction
                    or owner._authorization_transaction.get() is not txn):
                raise CacheDenied("CURRENT_REGISTRY_RESERVATION_CHANGED")
        def current_registry():
            check_owner()
            # The exact source set already has a live READ reservation. Reopen
            # the original registry at the end before any projection is returned.
            if not reused:
                resolver._authorize(ctx, "READ")
            return first
        from contextlib import nullcontext
        from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore
        from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
        authority = self.source.session.receipt_auth
        valid = True
        for start in range(0, len(items), 64):
            group = items[start:start + 64]
            cut = nullcontext()
            if (not reused and len(group) > 1 and type(authority) is L1ReceiptAuthority
                    and type(authority._store) is ChatShardStore
                    and all(item.source_ref == group[0].source_ref for item in group)):
                cut = authority._store._read_release_anchors(ctx, group[0].source_ref,
                    tuple(item.message_ref for item in group))
            from xcsoa_runtime.evidence.l1.five_type_storage import FiveTypeStorage
            physical = (self.source._manifest_connections(check_text_component=check_text_component)
                if reused and type(self.source) is FiveTypeStorage else nullcontext(None))
            with cut, physical as connections:
                valid = all(self._validate_resource_against_registry(ctx, item, current_registry,
                    check_text_component=check_text_component, covered_text=reused,
                    connections=connections) for item in group)
            if not valid:
                break
        check_owner()
        last = resolver.resolve(ctx, operation="READ")
        if owner._metadata_generation() != generation or last.facts_sha256 != first["facts_sha256"]:
            raise CacheDenied("CURRENT_REGISTRY_RESERVATION_CHANGED")
        return valid

    def _validate_resource_item(self, ctx, item, *, check_text_component=False):
        return self._validate_resource_against_registry(ctx, item,
            lambda: self.source.registry_resolver.resolve(ctx, operation="READ").to_dict(),
            check_text_component=check_text_component)

    def _validate_resource_against_registry(self, ctx, item, current_registry, *, check_text_component=False, covered_text=False, connections=None):
        """Read original live owners directly, also inside existing reservations.

        B aggregate reads reserve the same writers themselves. Calling them
        here would nest reservations. The original keyed resource verifier and
        Registry resolver already support this original ambient M03 section.
        """
        import json
        from xcsoa_runtime.context.derived.resource_evidence import VERSION
        if not self.resource_set_proofs:
            return False
        authority = self.source.session.receipt_auth
        parent = item.source_receipt.to_anchor()
        if (not covered_text or any(parent.get(k) != v for k,v in item.anchor().items())):
            authority.revalidate_anchor(parent, ctx=ctx, scope_ref=ctx.conversation_ref)
        historical = json.loads(item.identity_observation_json)
        physical = self.source._verify_observed_manifests(ctx, item.message_ref, historical,
            check_text_component=check_text_component, **({"connections": connections} if connections is not None else {}))
        if check_text_component and physical[2].content_text != item.text:
            raise CacheDenied("CURRENT_TEXT_SOURCE_CHANGED")
        current = current_registry()
        self.validate_record(ctx, dict(source_observation=historical,
            current_registry_observation=current, source_receipt=parent), expected_anchor=item.anchor())
        origin = historical['origin']
        if (item.created_at_ms != origin['message_create_time_ms']
                or any(getattr(item, k) != origin.get(k) for k in ('thread_id', 'root_id', 'parent_id'))):
            raise CacheDenied('HISTORICAL_RESOURCE_MESSAGE_TOPOLOGY_CHANGED')
        refs = getattr(item, 'resource_refs', None)
        if refs is None:
            refs = item.resources
        originals = origin['resources']
        if len(originals) != len(refs):
            raise CacheDenied('HISTORICAL_RESOURCE_SET_CHANGED')
        for ordinal, (ref, raw) in enumerate(zip(refs, originals)):
            if (ref.ordinal != ordinal or ref.resource_key != raw['file_key']
                    or ref.resource_type != raw['type'] or ref.resource_name != raw['file_name']
                    or ref.download_state != 'DOWNLOADED_VERIFIED'):
                raise CacheDenied('HISTORICAL_ORDERED_RESOURCE_BINDING_CHANGED')
        if item.resource_evidence_json is None:
            if len(refs) > 1:
                raise CacheDenied('MULTI_RESOURCE_PROOF_REQUIRED')
            claims = [parent.get('attachment_claim')] if refs else []
        else:
            data = json.loads(item.resource_evidence_json)
            proofs = data['anchors']
            if data['version'] != VERSION or len(proofs) != len(refs) or len(refs) < 2:
                raise CacheDenied('EXACT_ORDERED_RESOURCE_PROOFS_REQUIRED')
            live_origin = self.source.session.store.message_origin(ctx, parent['source_ref'], item.message_ref)
            if (type(live_origin) is not dict
                    or any(live_origin.get(k) != origin.get(k) for k in ('thread_id', 'root_id', 'parent_id'))
                    or live_origin.get('authenticated_payload_hash') != origin.get('authenticated_payload_hash')
                    or live_origin.get('hash_domain') != origin.get('payload_hash_domain')
                    or live_origin.get('resources') != [
                        {k: raw[k] for k in ('type', 'file_key', 'file_name')} for raw in originals]):
                raise CacheDenied('CURRENT_AUTHENTICATED_RESOURCE_ORIGIN_CHANGED')
            origin_sha = digest_value({k: v for k, v in live_origin.items() if k != 'authenticated_at'})
            if any(a.get('authenticated_origin_sha256') != origin_sha for a in proofs):
                raise CacheDenied('RESOURCE_PROOF_AUTHENTICATED_ORIGIN_CHANGED')
            sets = {a.get('resource_set_sha256') for a in proofs}
            if len(sets) != 1 or parent.get('attachment_coverage') != 'TEXT_ONLY':
                raise CacheDenied('RESOURCE_SET_OR_PARENT_COVERAGE_CHANGED')
            for ordinal, anchor in enumerate(proofs):
                if (anchor.get('schema_version') != VERSION or anchor.get('resource_ordinal') != ordinal
                        or any(anchor.get(k) != parent.get(k) for k in
                               ('message_ref', 'source_ref', 'message_revision', 'content_sha256',
                                'author_id', 'provider', 'binding_id', 'tenant_id', 'app_id'))):
                    raise CacheDenied('RESOURCE_PROOF_PARENT_BINDING_CHANGED')
                verified = authority.revalidate_resource_anchor(anchor, ctx=ctx, scope_ref=ctx.conversation_ref)
                if verified.get('basis') != 'SEALED_ORIGINAL_RESOURCE_OWNER':
                    raise CacheDenied('ORIGINAL_RESOURCE_PROOF_REQUIRED')
            claims = [a.get('attachment_claim') for a in proofs]
        for ref, claim in zip(refs, claims):
            if (type(claim) is not dict or claim.get('file_key') != ref.resource_key
                    or claim.get('resource_type') != ref.resource_type
                    or claim.get('content_sha256') != ref.content_sha256):
                raise CacheDenied('RESOURCE_REFERENCE_PROOF_CHANGED')
        return True
