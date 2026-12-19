"""Original M4 commit -> original M2 read-only input admission.

No runtime, Source store, queue, sender or authorization policy is constructed.
Scope-authority INGEST/READ permits input handling; REPLY/Outbox remain separate original
gates. The adapter never steps a model or sends an external reply.
"""
from xcsoa_runtime.evidence.l1.five_type_storage import FiveTypeStorage, StorageHold
from xcsoa_runtime.evidence.l1.raw_storage_contract import RawStorageError
from xcsoa_runtime.model_provider.native_transport import ModelError, VisionAbort
from xcsoa_runtime.auth import AccessDenied
from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly,RuntimeScope,_receipt
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.workspace.work_records import ProjectionPending
from xcsoa_runtime.channels.feishu.feishu_m4_ingress import _DUPLICATE_REPLY_GATE
from xcsoa_runtime.evidence.l1.l1_source_receipt import L1MessageNotStored
from xcsoa_runtime.channels.feishu.feishu_live_ingest import (
    M03MetadataUnavailable, m03_metadata_read)

MODEL_WAIT_MARKERS = ("MODEL_WAIT", "MODEL_STATUS_UNAVAILABLE", "BACKEND_UNAVAILABLE",
                      "EXECUTION_LOOP_BUSY", "COMPUTE_SLOT_BUSY", "SCOPE_BUSY_DEFERRED",
                      "PERSISTENT_OWNER_UNCERTAINTY_HOLD")
SECURITY_MARKERS = ("HOST_INGRESS_COMMIT_MISMATCH", "SAME_ORIGINAL", "GOVERNANCE")


class M4CommittedRuntimeBridge:
    def __init__(self,runtime,storage,*,on_committed_source=None,on_work_admitted=None):
        if (type(runtime) is not RuntimeAssembly or type(storage) is not FiveTypeStorage
                or not runtime.sources._borrowed_shard_store
                or runtime.sources.shard_store is not storage.session.store
                or runtime.sources._source_receipt_authority is not storage.session.receipt_auth
                or runtime.authority is not storage.session.authority):
            raise ValueError('SAME_ORIGINAL_M4_M2_SOURCE_OWNERS_REQUIRED')
        if on_committed_source is not None and not callable(on_committed_source):
            raise ValueError('ON_COMMITTED_SOURCE_CALLABLE_REQUIRED')
        if on_work_admitted is not None and not callable(on_work_admitted):
            raise ValueError('ON_WORK_ADMITTED_CALLABLE_REQUIRED')
        self.runtime=runtime;self.storage=storage
        self.on_committed_source=on_committed_source
        self.on_work_admitted=on_work_admitted
        self._registered_admission=None

    def _issue_receipt(self,ctx):
        """Issue the original L1 receipt for this exact committed message.

        W19-HOST-04: the receipt read is a metadata read of the original L1
        owner. ``L1MessageNotStored`` is a *fact* - the message is genuinely not
        in Raw yet - and stays the caller's ``RAW_SOURCE_NOT_READY``. Any other
        sqlite failure is not that fact: it is reported as a typed
        :class:`M03MetadataUnavailable` so an unreadable store can never be
        mistaken for an unstored message.
        """
        message=ctx.envelope.message
        # ``m03_metadata_read`` converts only ``sqlite3.Error``; the original
        # ``L1MessageNotStored`` fact therefore propagates unchanged and keeps
        # meaning "not stored", exactly as before.
        return m03_metadata_read("M4_RECEIPT_ISSUE",lambda:
            self.storage.session.receipt_auth.issue(
                ctx,self.storage.session.source_ref,message.message_id))

    def _capture_readback(self,ctx):
        inspect=getattr(self.storage,'inspect_application_capture',None)
        if inspect is None:
            return None
        envelope=ctx.envelope
        inspection=m03_metadata_read("M4_CAPTURE_READBACK",lambda:
            inspect(event_id=envelope.event_id,
                payload_hash=envelope.payload_hash,message_id=envelope.message.message_id))
        if not inspection['acknowledged']:
            raise StorageHold('CAPTURE_BODY_MISSING_OR_MISMATCH')
        return inspection['application_ack']

    @staticmethod
    def _is_model_wait(exc):
        text=f"{type(exc).__name__}:{exc}"
        if any(marker in text for marker in SECURITY_MARKERS):
            return False
        if isinstance(exc,(AccessDenied,PermissionError)):
            return False
        if isinstance(exc,(ModelError,VisionAbort)):
            return True
        if getattr(exc,'wait_state',None)=='WAIT':
            return True
        if isinstance(exc,(RuntimeError,ValueError,TimeoutError,OSError)):
            return any(marker in text for marker in MODEL_WAIT_MARKERS)
        return False

    def __call__(self,ctx,intake,reply_gate):
        if intake.get('work_card_control'):
            from xcsoa_runtime.workspace.work_controls import signed_card_action
            action = signed_card_action(ctx)
            if not action or self.runtime._ingress_seal_store(ctx) is not self.storage:
                raise ValueError('ORIGINAL_HOST_CARD_CONTROL_REQUIRED')
            self._capture_readback(ctx)
            self.runtime.require_context(ctx, 'INGEST')
            self.runtime.require_context(ctx, 'READ')
            controller = self.runtime.controller
            # Keep the original candidate's signed member available for the existing seal timer.
            try:
                if action['kind'] == 'request_candidate_card':
                    card = controller.issue_candidate_card(ctx, action['work_id'], action['batch'])
                    outcome = dict(status='CANDIDATE_CARD_OFFERED', card=card)
                else:
                    outcome = controller.confirm_candidate_batch(ctx, action['card'])
            except (ValueError, KeyError) as exc:
                known = ('CANDIDATE_CARD_STALE','CANDIDATE_TARGET_STALE','CANDIDATE_CARD_REQUIRED','CANDIDATE_CARD_CROSS_TOPIC',
                         'INCREMENTAL_WORK_FENCED', 'SIGNED_CANDIDATE_CONFIRMATION_REQUIRED',
                         'WORK_CARD_ALREADY_CONFIRMED','WORK_CARD_CAPTURE_CHANGED')
                reason = str(exc)
                if isinstance(exc, KeyError):
                    reason = 'CANDIDATE_CARD_REQUIRED'
                elif reason not in known:
                    raise
                outcome = dict(status='CARD_CONTROL_REJECTED', reason=reason)
            return dict(outcome, work_requested=False, model_calls=0, outbox_dispatched=False)
        from xcsoa_runtime.workspace.work_lifecycle_and_semantic_recall import prewarm_semantic_recall_outside_locks
        prewarm_semantic_recall_outside_locks(getattr(self, 'runtime', None), ctx=ctx, envelope=getattr(ctx, 'envelope', None))
        if self._registered_admission is None:
            return self._admit_authorized(ctx,intake,reply_gate)
        lock, prepare = self._registered_admission
        with lock:
            decision = prepare(ctx, intake, reply_gate)
            if type(decision) is dict:
                if (decision.get('work_id') is not None or decision.get('model_calls') != 0
                        or decision.get('work_requested') is not False
                        or decision.get('outbox_dispatched') is not False):
                    raise ValueError('REGISTERED_CAPTURE_CANNOT_ADMIT_WORK')
                return decision
            if decision.envelope is not ctx.envelope or decision.ingest_only:
                raise PermissionError('REGISTERED_CURRENT_ENVELOPE_READ_REQUIRED')
            return self._admit_authorized(decision, intake, reply_gate)

    def _admit_authorized(self,ctx,intake,reply_gate):
        if RuntimeScope.from_context(ctx)!=self.runtime.scope:
            return dict(status='NO_BOUND_RUNTIME_FOR_SCOPE',work_id=None,model_calls=0)
        if intake.get('state') == 'WAITING_SEAL' and not getattr(ctx, 'ingest_only', False):
            # This is still only a durable L1 capture, not Work admission. Keep
            # the already issued current member in the original context slot
            # so the original timer can resume its exact seal without signing
            # a replacement envelope or treating retained JSON as a grant.
            capture = self.storage.capture_receipt_for_ingress(ctx, intake)
            application_ack = self._capture_readback(ctx)
            self.runtime.sources.set_context(ctx)
            return dict(_receipt('ADMISSION_PENDING', 'STORED', 'PENDING'), reason='WAITING_SEAL',
                batch_ref=intake.get('batch_ref'), capture_receipt=capture,
                application_ack=application_ack, model_calls=0, outbox_dispatched=False)
        if intake.get('state') not in ('APPLIED','PARTIAL','DUPLICATE'):
            return dict(status='RAW_NOT_READY',work_id=None,model_calls=0)
        # W19-HOST-04 / R3 correction: capture-only is split off BEFORE anything
        # reads. An INGEST-only context has no READ grant, so handing it to
        # `set_context` would either raise or (worse) invite a caller to relax
        # the gate. The Raw commit already happened in the original M4 owner;
        # this seam only notifies the original metadata/derived feed and never
        # submits the capture context to the runtime, so no Work can be created.
        if bool(getattr(ctx,'ingest_only',False)):
            # Check the already captured fact before notifying the metadata feed.
            # This port releases no source content and issues no READ context.
            try:
                m03_metadata_read("M4_CAPTURE_READBACK", lambda:
                    self.storage.verify_capture_notification(ctx.envelope, intake))
                application_ack=self._capture_readback(ctx)
            except (StorageHold, RawStorageError):
                return dict(status='RAW_SOURCE_NOT_READY',work_id=None,model_calls=0)
            payload=dict(status='CAPTURE_ONLY',work_id=None,model_calls=0,
                action='archive_only',work_requested=False,read_attempted=False,
                input_admission='CAPTURE_ONLY_NO_RUNTIME_SUBMISSION',
                application_ack=application_ack,workspace_admission='CAPTURE_ONLY',
                business_completion='NOT_ESTABLISHED_AT_INGRESS',
                reply_allowed=reply_gate.reply_allowed,outbox_dispatched=False)
            if self.on_committed_source is not None:
                self.on_committed_source(ctx,intake,payload,reply_gate)
            return payload
        if self.runtime.signed_stop_input(ctx):
            ack = self.runtime.submit_typed_stop(ctx.envelope)
            return dict(_receipt('ARCHIVED_ONLY','STORED','NOT_REQUESTED'),
                        control=ack,application_ack=self._capture_readback(ctx),
                        capture_receipt=self.storage.capture_receipt_for_ingress(ctx,intake),
                        model_calls=0,outbox_dispatched=False)
        self.runtime.sources.set_context(ctx)
        try:
            receipt=self._issue_receipt(ctx)
        except L1MessageNotStored:
            return dict(status='RAW_SOURCE_NOT_READY',work_id=None,model_calls=0)
        try:
            capture=m03_metadata_read("M4_CAPTURE_READBACK",lambda:
                self.storage.capture_receipt_for_ingress(ctx,intake))
            application_ack=self._capture_readback(ctx)
        except (StorageHold, RawStorageError):
            return dict(status='RAW_SOURCE_NOT_READY',work_id=None,model_calls=0)
        target = revision = None
        try:
            if self.storage._layout.get('seal_schema'):
                # Qualify the bound reader before invoking it; a replacement
                # cannot assert its own success by skipping its internal guard.
                self.runtime.require_task_outcome_readers()
            incremental = self.runtime.current_incremental_admission(ctx, capture['capture_ref'])
        except (ValueError, PermissionError) as exc:
            return dict(_receipt('ADMISSION_PENDING', 'STORED', 'PENDING'), reason=str(exc),
                capture_receipt=capture, application_ack=application_ack, model_calls=0,
                outbox_dispatched=False)
        if incremental is not None:
            from xcsoa_runtime.channels.feishu.feishu_m4_ingress import evaluate_m4_reply_gate
            coordinator = self.runtime._schema_host._bindings[self.runtime.scope].coordinator
            call = coordinator._active_call or {}
            raw = call.get('raw_body') if call.get('source_context') is ctx else None
            inbound_ctx = coordinator.inbound_ctx_provider(ctx) if coordinator.inbound_ctx_provider else None
            reply_gate = evaluate_m4_reply_gate(ctx.envelope, ctx, coordinator.authority,
                coordinator.reply_policy, raw, inbound_authority=coordinator.inbound_authority,
                inbound_ctx=inbound_ctx, owner_reply_authority=coordinator.owner_reply_authority,
                capture_adapter=coordinator.capture_adapter, current_work_listener=True)
            if not reply_gate.reply_allowed:
                return dict(_receipt('ADMISSION_PENDING', 'STORED', 'PENDING'),
                    reason='CURRENT_INCREMENTAL_REPLY_REQUIRED', capture_receipt=capture,
                    application_ack=application_ack, model_calls=0, outbox_dispatched=False)
            target = incremental['target_work_id']; revision = incremental['expected_input_revision']
        action='message' if self._wants_work(ctx,reply_gate) else 'archive_only'
        if incremental is not None:
            action = 'supplement'
        if (intake.get('prior_capture_ref') == capture['capture_ref']
                or getattr(reply_gate, 'gate_reason', None) == 'DUPLICATE_EVENT_REPLY_SUPPRESSED'):
            key=digest([self.runtime.scope.key,ctx.envelope.event_id])
            try:
                batch = None
                if self.storage._layout.get('seal_schema'):
                    batch = self.storage._member_seal(ctx, self.storage._observation(capture['observation_ref']))
                view,prior=self.runtime._ingress_outcome(batch['batch_ref'] if batch else key)
            except (ProjectionPending, OSError) as exc:
                # This read precedes submission. The prior action is still unknown.
                status='PROJECTION_PENDING' if isinstance(exc,ProjectionPending) else 'ADMISSION_PENDING'
                return dict(_receipt(status,'STORED','PENDING',journal=dict(event_key=key)),
                    reason=str(exc),capture_receipt=capture,application_ack=application_ack,
                    workspace_admission='UNKNOWN',business_completion='NOT_ESTABLISHED_AT_INGRESS',
                    outbox_dispatched=False,model_calls=0)
            selected=prior.get('selected') if prior else None
            received=next((row for row in view['events']
                if row['kind']=='runtime_ingress_received' and row['event_key']==key
                and row['payload_hash']==ctx.envelope.payload_hash
                and row['message_ref']==ctx.envelope.message.message_id),None)
            if selected and (batch or prior['payload_hash']==ctx.envelope.payload_hash):
                action=selected['envelope']['action']
                if action == 'supplement':
                    target = selected['envelope']['work_id']; revision = selected['expected_previous_revision']
            elif received:
                action=received['action']
        result=self.runtime.submit_committed(ctx,source_receipt=receipt,action=action,
            target_work_id=target,expected_input_revision=revision)
        if result.get('reason') == 'CURRENT_READ_REQUIRED':
            return result
        if result.get('status') == 'DUPLICATE':
            reply_gate=_DUPLICATE_REPLY_GATE
        workspace=('ADMITTED_WORK' if result.get('work_id') else
                   'UNKNOWN' if result.get('status') in ('ADMISSION_PENDING','PROJECTION_PENDING','HANDLING_UNKNOWN') else
                   'ARCHIVED_ONLY' if result.get('status') in ('HANDLED','ARCHIVED_ONLY','DUPLICATE') else
                   'UNADMITTED')
        payload=dict(result,capture_receipt=capture,application_ack=application_ack,
            workspace_admission=workspace,
            business_completion='NOT_ESTABLISHED_AT_INGRESS',
            input_admission='ORIGINAL_M03_INGEST_READ_ONLY',
            reply_allowed=reply_gate.reply_allowed,outbox_dispatched=False,model_calls=0)
        if incremental is not None:
            payload['incremental_admission'] = incremental
        try:
            if self.on_committed_source is not None:
                self.on_committed_source(ctx,intake,payload,reply_gate)
            selected_replay = payload.get('status') == 'DUPLICATE' and (payload.get('journal_ref') or {}).get('selected_generation')
            if self.on_work_admitted is not None and payload.get('work_id') and (payload.get('status')=='HANDLED' or selected_replay):
                try:
                    self.on_work_admitted(ctx,payload,reply_gate)
                except Exception as exc:
                    if not self._is_model_wait(exc):
                        raise
                    # Compute backpressure: a model/compute wait is downstream of durable
                    # capture and Work admission. It must never turn a legitimate
                    # inbound into a failed delivery or block the next one.
                    payload['dispatch']={'status':'DEFERRED_MODEL_WAIT',
                        'work_id':payload['work_id'],'error_type':type(exc).__name__,
                        'reason':str(exc)}
                    payload['business_completion']='DEFERRED_MODEL_WAIT'
        except Exception as exc:
            if (result.get('journal_ref') or {}).get('selected_generation'):
                try:
                    with self.runtime.authority.read_release_fence(ctx):
                        self.runtime.require_context(ctx, 'READ')
                except (PermissionError,ValueError):
                    return dict(_receipt('REJECTED','STORED','NOT_REQUESTED'), reason='CURRENT_READ_REQUIRED')
            exc.m4_committed_runtime_receipt = payload
            raise
        return payload

    def resume_sealed_batch(self, ctx, batch_ref):
        """Original timer -> current member -> original M4/Workspace consumer.

        The caller is the registered Host's scope ingress, so the existing
        notification queue runs model/Outbox work only after its scope lock is
        released. A different or expired envelope cannot stand in for a batch
        member; its durable pending records remain available for legal reentry.
        """
        self.runtime.require_ingress_readers()
        self.runtime.require_context(ctx, 'INGEST')
        self.runtime.require_context(ctx, 'READ')
        seal = self.runtime._signed_member_seal(ctx, self.storage)
        if seal is None or seal['batch_ref'] != batch_ref:
            return dict(_receipt('ADMISSION_PENDING', 'STORED', 'PENDING'),
                reason='CURRENT_SEALED_MEMBER_CONTEXT_REQUIRED', batch_ref=batch_ref,
                model_calls=0, outbox_dispatched=False)
        capture = self._capture_readback(ctx)
        observation = self.storage._observation(capture['observation_ref'])
        self.storage._authorize_retained_ingest(ctx, observation)
        intake = dict(self.storage._intake_result(observation), prior_capture_ref=capture['capture_ref'])
        from xcsoa_runtime.channels.feishu.feishu_m4_ingress import evaluate_m4_reply_gate
        coordinator = self.runtime._schema_host._bindings[self.runtime.scope].coordinator
        inbound_ctx = coordinator.inbound_ctx_provider(ctx) if coordinator.inbound_ctx_provider else None
        controller = self.runtime.controller
        batch = controller.journal._work_controls.batches.get((controller.focus, batch_ref))
        confirmed = batch and batch['confirmed'] and batch['confirmed']['control']
        member_confirmed = bool(confirmed and confirmed.get('transport') == 'card.action.trigger'
                                and capture['capture_ref'] in confirmed['captures'])
        gate = evaluate_m4_reply_gate(ctx.envelope, ctx, coordinator.authority,
            coordinator.reply_policy, None, inbound_authority=coordinator.inbound_authority,
            inbound_ctx=inbound_ctx, owner_reply_authority=coordinator.owner_reply_authority,
            capture_adapter=coordinator.capture_adapter, current_work_listener=member_confirmed)
        return self(ctx, intake, gate)

    @staticmethod
    def _wants_work(ctx,reply_gate):
        if getattr(ctx,'ingest_only',False):
            return False
        msg=ctx.envelope.message
        text_eligible=(msg.raw_content_type=='text'
                       or (msg.raw_content_type in ('post', 'interactive', 'card')
                           and isinstance(msg.content_text,str)
                           and bool(msg.content_text.strip())))
        image_eligible=(msg.raw_content_type=='image' and 1<=len(msg.resources)<=16 and all(r.type=='image' for r in msg.resources))
        file_eligible=(msg.raw_content_type=='file' and 1<=len(msg.resources)<=16 and all(r.type=='file' for r in msg.resources))
        return bool(reply_gate.reply_allowed and (text_eligible or image_eligible or file_eligible))


_SEALED_RESUME_READER = M4CommittedRuntimeBridge.resume_sealed_batch
