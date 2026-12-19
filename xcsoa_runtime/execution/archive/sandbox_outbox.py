"""Candidate preview adapter over an original P3 Outbox port, never a sender.

No database, queue worker, local idempotency registry or effect-state writer is
created here. Existing P3 owns atomic reserve/UNKNOWN/recovery. No adapter call
can send a message, create a Topic, write Calendar or imply business acceptance.
"""
from dataclasses import dataclass
import hashlib
import json
from xcsoa_runtime.channels.feishu.feishu_sandbox import FeishuBindingRef
from xcsoa_runtime.channels.feishu.feishu_sandbox import EVIDENCE
from xcsoa_runtime.channels.feishu.feishu_sandbox import _id


def _digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,
        separators=(',', ':'),allow_nan=False).encode()).hexdigest()


@dataclass(frozen=True)
class OutboxPreview:
    key: str
    binding: FeishuBindingRef
    principal_ref: str
    chat_id: str
    thread_id: str | None
    work_id: str
    input_revision: int
    audience_ref: str
    purpose: str
    text: str
    source_refs: tuple
    payload_sha256: str
    evidence: str = EVIDENCE
    queue_state: str = 'PREVIEW_ONLY'
    dispatch_allowed: bool = False

    def payload(self):
        b=self.binding
        return dict(provider=b.provider,tenant_id=b.tenant_id,app_id=b.app_id,
            binding_id=b.binding_id,binding_version=b.binding_version,principal_ref=self.principal_ref,
            chat_id=self.chat_id,thread_id=self.thread_id,work_id=self.work_id,
            input_revision=self.input_revision,audience_ref=self.audience_ref,purpose=self.purpose,
            text=self.text,source_refs=self.source_refs,dispatch_allowed=False)


def prepare_preview(*, key, binding, principal_ref, chat_id, thread_id=None, work_id,
                    input_revision, audience_ref, text, source_refs, purpose='SANDBOX_OWNER_PREVIEW'):
    """Prepare a bounded, source-bound candidate. This does not authorize access."""
    if type(binding) is not FeishuBindingRef:
        raise ValueError('BINDING_REFERENCE_REQUIRED')
    binding.validate()
    if (not all(_id(x) for x in (key,principal_ref,chat_id,work_id,audience_ref))
            or (thread_id is not None and not _id(thread_id))
            or type(input_revision) is not int or input_revision < 1
            or audience_ref != chat_id or purpose != 'SANDBOX_OWNER_PREVIEW'
            or type(text) is not str or not 1 <= len(text) <= 16384
            or type(source_refs) is not tuple or not source_refs):
        raise ValueError('PREVIEW_FIELDS_INVALID')
    # Host Observation/Source refs have separate content-version/hash domains.
    for row in source_refs:
        if (type(row) is not tuple or len(row)!=3 or not _id(row[0])
                or type(row[1]) is not int or row[1]<1 or type(row[2]) is not str
                or len(row[2])!=64 or any(c not in '0123456789abcdef' for c in row[2])):
            raise ValueError('SOURCE_VERSION_HASH_REQUIRED')
    draft=OutboxPreview(key,binding,principal_ref,chat_id,thread_id,work_id,input_revision,
                       audience_ref,purpose,text,source_refs,'')
    return OutboxPreview(key,binding,principal_ref,chat_id,thread_id,work_id,input_revision,
                        audience_ref,purpose,text,source_refs,_digest(draft.payload()))


@dataclass(frozen=True)
class OutboxProjection:
    status: str
    reason: str
    key: str
    owner_ref: str | None = None
    queue_state: str = 'NOT_QUEUED'
    send_state: str = 'NOT_ASSEMBLED'
    ack_state: str = 'NOT_OBSERVED'
    business_acceptance: str = 'NOT_EVALUATED'
    evidence: str = EVIDENCE


def _project_record(record, preview):
    if (type(record) is not dict or set(record)!={'key','payload_sha256','status','owner_ref','external_id','ack_ref'}
            or record['key']!=preview.key or record['payload_sha256']!=preview.payload_sha256
            or record['status'] not in ('QUEUED','SENT','ACK','UNKNOWN','REJECTED')
            or not _id(record['owner_ref'])
            or any(record[k] is not None and not _id(record[k]) for k in ('external_id','ack_ref'))):
        raise ValueError('OWNER_RECEIPT_INVALID')
    status=record['status']
    if status in ('SENT','ACK') and not record['external_id']:
        raise ValueError('DELIVERY_RECEIPT_REQUIRED')
    if status=='ACK' and not record['ack_ref']:
        raise ValueError('ACK_RECEIPT_REQUIRED')
    if status in ('QUEUED','REJECTED') and (record['external_id'] or record['ack_ref']):
        raise ValueError('OWNER_RECEIPT_INCONSISTENT')
    return OutboxProjection(status,'ORIGINAL_OWNER_RECEIPT_PROJECTION',preview.key,record['owner_ref'],
        queue_state='QUEUED' if status=='QUEUED' else 'OWNER_RECORDED',
        send_state='SENT' if status in ('SENT','ACK') else 'UNKNOWN' if status=='UNKNOWN' else 'NOT_ASSEMBLED',
        ack_state='ACK' if status=='ACK' else 'NOT_OBSERVED')


def queue_capture_preview(preview, context, *, outbox_port=None):
    """Delegate one preview reservation; no dispatch/retry/reset functionality.

    The original owner's inspect/reserve methods must atomically fence conflicts,
    current revision/source authorization and UNKNOWN. A timeout is unknown even
    if a later read has no match; no retry is performed by this adapter.
    """
    if type(preview) is not OutboxPreview:
        return OutboxProjection('REJECTED','PREVIEW_REQUIRED','unbound')
    try:
        checked = prepare_preview(key=preview.key,binding=preview.binding,principal_ref=preview.principal_ref,
            chat_id=preview.chat_id,thread_id=preview.thread_id,work_id=preview.work_id,
            input_revision=preview.input_revision,audience_ref=preview.audience_ref,text=preview.text,
            source_refs=preview.source_refs,purpose=preview.purpose)
        if (preview.dispatch_allowed is not False or preview.queue_state!='PREVIEW_ONLY'
                or preview.payload_sha256!=checked.payload_sha256):
            raise ValueError('PREVIEW_DRIFT')
    except Exception:
        return OutboxProjection('REJECTED','PREVIEW_DRIFT',preview.key)
    if outbox_port is None:
        return OutboxProjection('CAPABILITY_UNAVAILABLE','ORIGINAL_OUTBOX_PORT_REQUIRED',preview.key)
    attempted=False
    try:
        if outbox_port.authorize_preview(context,preview) is not True:
            return OutboxProjection('REJECTED','CURRENT_PREVIEW_AUTHORIZATION_REQUIRED',preview.key)
        previous=outbox_port.inspect(context,preview.key)
        if previous is not None:
            if type(previous) is not dict or previous.get('payload_sha256')!=preview.payload_sha256:
                return OutboxProjection('REJECTED','OUTBOX_KEY_PAYLOAD_CONFLICT',preview.key)
            # A prior UNKNOWN is a fence. A no-match query cannot erase it; this
            # adapter has no abandonment or retry method.
            return _project_record(previous,preview)
        if outbox_port.authorize_preview(context,preview) is not True:
            return OutboxProjection('REJECTED','CURRENT_PREVIEW_AUTHORIZATION_REQUIRED',preview.key)
        attempted=True
        record=outbox_port.reserve_preview(context,preview)
        return _project_record(record,preview)
    except Exception:
        if attempted:
            return OutboxProjection('UNKNOWN','OWNER_OUTCOME_UNKNOWN_NO_RETRY',preview.key,send_state='UNKNOWN')
        return OutboxProjection('HOLD','OWNER_METADATA_UNAVAILABLE',preview.key)


@dataclass(frozen=True)
class BoundOutboxOwner:
    """Host binding projection for an existing P3 port, never a new grant."""
    binding: FeishuBindingRef
    owner_ref: str
    port: object


def queue_durable_preview(preview,context,*,owner=None,prior_receipt=None):
    """Binding-closed preview handoff with a retained UNKNOWN recovery fence.

    No lookup returning None can erase a caller-retained UNKNOWN. Cross-process
    retention remains the original P3 owner's obligation; no E ledger is added.
    Existing tutor reserve(DISPATCHING) is not automatically a preview port.
    """
    key = preview.key if type(preview) is OutboxPreview else 'unbound'
    if type(preview) is not OutboxPreview or type(owner) is not BoundOutboxOwner:
        return OutboxProjection('CAPABILITY_UNAVAILABLE','BOUND_ORIGINAL_OUTBOX_REQUIRED',key)
    if (type(owner.binding) is not FeishuBindingRef or owner.binding!=preview.binding
            or not _id(owner.owner_ref)):
        return OutboxProjection('REJECTED','OUTBOX_OWNER_BINDING_MISMATCH',key)
    try:
        owner.binding.validate()
        checked=prepare_preview(key=preview.key,binding=preview.binding,principal_ref=preview.principal_ref,
            chat_id=preview.chat_id,thread_id=preview.thread_id,work_id=preview.work_id,
            input_revision=preview.input_revision,audience_ref=preview.audience_ref,text=preview.text,
            source_refs=preview.source_refs,purpose=preview.purpose)
        if (preview.dispatch_allowed is not False or preview.queue_state!='PREVIEW_ONLY'
                or checked.payload_sha256!=preview.payload_sha256):
            return OutboxProjection('REJECTED','PREVIEW_DRIFT',key)
        if owner.port.authorize_preview(context,preview) is not True:
            return OutboxProjection('REJECTED','CURRENT_PREVIEW_AUTHORIZATION_REQUIRED',key)
        if prior_receipt is not None:
            if type(prior_receipt) is not OutboxProjection or prior_receipt.key!=key:
                return OutboxProjection('HOLD','ORIGINAL_RECEIPT_SCOPE_UNAVAILABLE',key)
            if prior_receipt.status=='UNKNOWN' or prior_receipt.send_state=='UNKNOWN':
                return OutboxProjection('UNKNOWN','ORIGINAL_UNKNOWN_FENCE_NO_RETRY',key,
                    owner_ref=prior_receipt.owner_ref,send_state='UNKNOWN')
        # The existing atomic owner port still fences lookup/reservation races.
        return queue_capture_preview(preview,context,outbox_port=owner.port)
    except Exception:
        return OutboxProjection('HOLD','ORIGINAL_OWNER_UNAVAILABLE',key)
