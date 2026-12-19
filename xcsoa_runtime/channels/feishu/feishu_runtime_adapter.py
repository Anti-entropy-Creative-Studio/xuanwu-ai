"""Explicit signed Feishu webhook capture; no transport/secret loader or ACL."""
from dataclasses import dataclass,field
import weakref
from xcsoa_runtime.auth import FeishuCaptureBinding,AuthenticatedEventEnvelope,AccessDenied,Verdict,identifier,utc_ms
from xcsoa_runtime.channels.feishu.feishu_sandbox import FeishuBindingRef
from xcsoa_runtime.channels.feishu.feishu_sandbox import map_feishu_event
from xcsoa_runtime.channels.feishu.feishu_sandbox import verify_webhook_signature


@dataclass(frozen=True)
class CaptureAdmission:
    """Host-held evidence of exact test scope; never construct from event/model."""
    chat_id: str
    approved_senders: tuple
    confirmation_ref: str
    expires_at_ms: int

    def validate(self,now):
        if (not identifier(self.chat_id) or type(self.approved_senders) is not tuple
                or not self.approved_senders or not all(identifier(x) for x in self.approved_senders)
                or type(self.confirmation_ref) is not str or not self.confirmation_ref
                or type(self.expires_at_ms) is not int or now>=self.expires_at_ms):
            raise AccessDenied('CAPTURE_SCOPE_NOT_ADMITTED',Verdict.DENY)


@dataclass(frozen=True)
class FeishuInboundMessage:
    message_id: str
    chat_id: str
    chat_type: str
    sender_id: str
    content_text: str
    body_text: str
    raw_content_type: str
    create_time: int
    mentioned_bot: bool
    resources: tuple=()
    thread_id: str|None=None
    root_id: str|None=None
    parent_id: str|None=None
    platform_update_time_ms: int|None=None
    payload_hash_domain: str="PLATFORM_BODY_BYTES_SHA256"
    raw_content: str|None=None
    # Observed source facts; these are not internal identity or permissions.
    sender_id_type: str="open_id"
    provider_sender_ids: tuple=()
    event_source_time_ms: int|None=None
    source_ref: str|None=None
    message_observation_sha256: str|None=None
    message_observation_hash_domain: str="FEISHU_SIGNED_MESSAGE_PROJECTION_SHA256"
    history_mention_ids: tuple=()
    history_reply_enabled: bool=False
    @property
    def id(self):return self.message_id
    @property
    def event_time_ms(self):return self.event_source_time_ms


class FeishuCaptureAdapter:
    synthetic_only=False
    capture_only=True
    def __init__(self,binding,clock,*,admission,encryption_key,verification_token=None,extended_content=False):
        if type(binding) is not FeishuCaptureBinding or type(admission) is not CaptureAdmission:
            raise ValueError('EXPLICIT_FEISHU_CAPTURE_CONFIGURATION_REQUIRED')
        if type(encryption_key) is not bytes or not encryption_key:
            raise ValueError('EXPLICIT_WEBHOOK_KEY_REQUIRED')
        if type(extended_content) is not bool:
            raise ValueError('EXPLICIT_CONTENT_OPTIN_REQUIRED')
        self.binding=binding;self.clock=clock;self.admission=admission
        self._key=encryption_key;self._token=verification_token;self._issuer=object()
        self.extended_content=extended_content
        self._issued_envelopes=weakref.WeakValueDictionary()
        self._envelope_origin_ms={}
    def owns(self,envelope):
        return (type(envelope) is AuthenticatedEventEnvelope and envelope.issuer is self._issuer
            and self._issued_envelopes.get(id(envelope)) is envelope)
    def sdk_http_dispatcher(self,callback):
        """Original Host configuration builds the real SDK HTTP dispatcher.

        No SDK Client, secret loader, connection or new authority is created.
        Keeping the key here preserves the frozen four-argument C assembly.
        """
        from lark_channel import EventDispatcherHandler
        from lark_channel.core.model.raw_request import RawRequest
        handler=(EventDispatcherHandler.builder(self._key.decode('utf-8'),self._token or '')
            .register_p2_im_message_receive_v1(callback).build())
        return handler,RawRequest
    def accept(self,raw_body,headers):
        now=utc_ms(self.clock);self.admission.validate(now)
        if self.binding.status!='ACTIVE' or not verify_webhook_signature(raw_body,headers,encryption_key=self._key,received_at_ms=now):
            raise AccessDenied('FEISHU_SIGNATURE_OR_FRESHNESS',Verdict.DENY)
        b=self.binding
        dto=map_feishu_event(raw_body,FeishuBindingRef(b.provider,b.tenant_id,b.app_id,b.binding_id,b.version),
            extended_content=self.extended_content)
        if dto.chat_id!=self.admission.chat_id or dto.sender_id not in self.admission.approved_senders:
            raise AccessDenied('CAPTURE_SCOPE_NOT_ADMITTED',Verdict.DENY)
        if self._token is not None:
            import json,hmac
            token=json.loads(raw_body)['header'].get('token')
            if type(token) is not str or not hmac.compare_digest(token,self._token):
                raise AccessDenied('FEISHU_TOKEN_MISMATCH',Verdict.DENY)
        m=FeishuInboundMessage(dto.message_id,dto.chat_id,dto.chat_type,dto.sender_id,dto.text,dto.text,
            dto.message_type,dto.message_create_time_ms,False,resources=dto.resources,
            thread_id=dto.thread_id,root_id=dto.root_id, parent_id=dto.parent_id,
            platform_update_time_ms=dto.platform_update_time_ms,raw_content=dto.raw_content,
            provider_sender_ids=dto.provider_sender_ids,event_source_time_ms=dto.event_time_ms,
            source_ref='feishu-message:'+dto.message_id,
            message_observation_sha256=dto.message_observation_sha256)
        envelope=AuthenticatedEventEnvelope(b,dto.event_id,dto.sender_id,dto.chat_id,dto.chat_type,
            dto.sender_id if dto.chat_type=='p2p' else None,dto.body_sha256,now,
            min(now+300000,self.admission.expires_at_ms),m,self._issuer)
        self._issued_envelopes[id(envelope)]=envelope
        return envelope

    def bind_history_reader(self, reader):
        from .registered_history import RegisteredHistoryReader
        if (type(reader) is not RegisteredHistoryReader
                or (reader.app, reader.tenant) != (self.binding.app_id, self.binding.tenant_id)
                or getattr(self, '_history_reader', reader) is not reader):
            raise PermissionError("REGISTERED_HISTORY_READER_REQUIRED")
        self._history_reader = reader

    def accept_history(self, page, index, *, chat_type, enable_reply):
        from .registered_history import history_message
        reader = getattr(self, '_history_reader', None)
        now = utc_ms(self.clock)
        self.admission.validate(now)
        if (reader is None or not reader.owns(page, now)
                or self.binding.status != 'ACTIVE' or type(enable_reply) is not bool):
            raise PermissionError("AUTHENTICATED_HISTORY_PAGE_REQUIRED")
        message, row_hash = history_message(page, index, chat_type=chat_type, enable_reply=enable_reply)
        if message.chat_id != self.admission.chat_id or message.sender_id not in self.admission.approved_senders:
            raise PermissionError("HISTORY_MEMBER_SCOPE_CHANGED")
        # The API supplies a message ID and no push-event ID. Mint a distinct
        # local observation ID, preserving the exact hash domain in L1.
        import hashlib
        event = 'hist-' + hashlib.sha256((message.chat_id + '/' + message.message_id).encode()).hexdigest()
        envelope = AuthenticatedEventEnvelope(self.binding, event, message.sender_id, message.chat_id,
            chat_type, message.sender_id if chat_type == 'p2p' else None, row_hash, now,
            min(page.received_at_ms + 300000, self.admission.expires_at_ms), message, self._issuer)
        self._issued_envelopes[id(envelope)] = envelope
        return envelope

    def accept_attested_card_origin(self, origin, *, click):
        """Issue a fresh origin envelope for an attested live card click on the same registered scope."""
        from hashlib import sha256
        from xcsoa_runtime.channels.feishu.feishu_sandbox import InboundResource, SandboxRejected
        now = utc_ms(self.clock)
        self.admission.validate(now)
        if self.binding.status != "ACTIVE":
            raise AccessDenied("BINDING_NOT_ACTIVE", Verdict.DENY)
        kind = origin.get("kind") if type(origin) is dict else None
        if (type(origin) is not dict or type(click) is not dict
                or kind not in ("p2p", "group")
                or origin.get("chat") != self.admission.chat_id
                or origin.get("principal") not in self.admission.approved_senders
                or not identifier(origin.get("message_ref"))
                or not identifier(click.get("event_id"))
                or type(click.get("created_at_ms")) is not int
                or not -5_000 <= now - click["created_at_ms"] <= 300_000):
            raise AccessDenied("ATTESTED_CARD_ORIGIN_REQUIRED", Verdict.DENY)
        created = origin.get("created_ms") if type(origin.get("created_ms")) is int else click["created_at_ms"]
        text = origin.get("text") if type(origin.get("text")) is str else ""
        raw_type = origin.get("raw_content_type") if type(origin.get("raw_content_type")) is str and origin.get("raw_content_type") else "text"
        raw_content = origin.get("raw_content") if type(origin.get("raw_content")) is str else None
        hash_domain = origin.get("hash_domain") if type(origin.get("hash_domain")) is str and origin.get("hash_domain") else "FEISHU_CARD_ORIGIN_REFRESH_SHA256"
        res_items = origin.get("resources") if type(origin.get("resources")) in (list, tuple) else ()
        res_tuple = tuple(
            InboundResource(str(r["type"]), str(r["file_key"]), str(r.get("file_name") or ""))
            for r in res_items
            if type(r) is dict and r.get("type") and identifier(r.get("file_key"))
        )
        m = FeishuInboundMessage(
            origin["message_ref"], origin["chat"], kind, origin["principal"],
            text, text, raw_type, created, False,
            resources=res_tuple,
            thread_id=origin.get("thread_id") if identifier(origin.get("thread_id")) else None,
            root_id=origin.get("root_id") if identifier(origin.get("root_id")) else None,
            parent_id=origin.get("parent_id") if identifier(origin.get("parent_id")) else None,
            raw_content=raw_content,
            source_ref="feishu-message:" + origin["message_ref"],
            payload_hash_domain=hash_domain,
        )
        ev_id = (
            origin["event_id"]
            if identifier(origin.get("event_id"))
            else "card-origin-" + sha256(f"{click['event_id']}:{origin['message_ref']}".encode()).hexdigest()[:32]
        )
        payload_hash = click.get("payload_sha256")
        if not isinstance(payload_hash, str) or len(payload_hash) != 64:
            raise SandboxRejected("CARD_ORIGIN_HASH_REQUIRED")
        peer_id = origin["principal"] if kind == "p2p" else None
        envelope = AuthenticatedEventEnvelope(
            self.binding, ev_id, origin["principal"], origin["chat"], kind,
            peer_id, payload_hash, now,
            min(now + 300_000, self.admission.expires_at_ms), m, self._issuer,
        )
        self._issued_envelopes[id(envelope)] = envelope
        return envelope

    def renew_origin_envelope_for_attested_click(self, prior_envelope, *, click):
        """Renew an already-owned origin envelope's lease window upon a freshly attested card click."""
        now = utc_ms(self.clock)
        self.admission.validate(now)
        if self.binding.status != "ACTIVE" or not self.owns(prior_envelope):
            raise AccessDenied("PRIOR_ORIGIN_ENVELOPE_REQUIRED", Verdict.DENY)
        if (type(click) is not dict or not identifier(click.get("event_id"))
                or type(click.get("created_at_ms")) is not int
                or not 0 <= now - click["created_at_ms"] <= 300_000):
            raise AccessDenied("ATTESTED_CARD_FRESHNESS_REQUIRED", Verdict.DENY)
        envelope = AuthenticatedEventEnvelope(
            prior_envelope.binding, prior_envelope.event_id, prior_envelope.sender_id,
            prior_envelope.chat_id, prior_envelope.chat_type, prior_envelope.peer_id,
            prior_envelope.payload_hash, now,
            min(now + 300_000, self.admission.expires_at_ms), prior_envelope.message, self._issuer,
        )
        self._issued_envelopes[id(envelope)] = envelope
        return envelope

    def renew_queued_envelope(self, prior_envelope, *, max_queue_age_ms=1_800_000):
        """Renew an already-owned foreground envelope after bounded multi-account queue wait."""
        now = utc_ms(self.clock)
        self.admission.validate(now)
        if self.binding.status != "ACTIVE" or not self.owns(prior_envelope):
            raise AccessDenied("PRIOR_ORIGIN_ENVELOPE_REQUIRED", Verdict.DENY)
        if (prior_envelope.chat_id != self.admission.chat_id
                or prior_envelope.sender_id not in self.admission.approved_senders):
            raise AccessDenied("QUEUED_ENVELOPE_SCOPE_CHANGED", Verdict.DENY)
        origin_map = getattr(self, "_envelope_origin_ms", None)
        if origin_map is None:
            origin_map = {}
            self._envelope_origin_ms = origin_map
        origin_key = (prior_envelope.event_id, prior_envelope.payload_hash)
        origin_ms = origin_map.setdefault(origin_key, prior_envelope.authenticated_at)
        if len(origin_map) > 2048:
            origin_map.pop(next(iter(origin_map)), None)
        if not 0 <= now - origin_ms <= max_queue_age_ms:
            raise AccessDenied("QUEUED_ENVELOPE_AGE_EXCEEDED", Verdict.DENY)
        envelope = AuthenticatedEventEnvelope(
            prior_envelope.binding, prior_envelope.event_id, prior_envelope.sender_id,
            prior_envelope.chat_id, prior_envelope.chat_type, prior_envelope.peer_id,
            prior_envelope.payload_hash, now,
            min(now + 300_000, self.admission.expires_at_ms), prior_envelope.message, self._issuer,
        )
        self._issued_envelopes[id(envelope)] = envelope
        origin_map[origin_key] = origin_ms
        return envelope

    def accept_transport_card(self, raw_body, attestation):
        """Authenticate a narrowly typed card observation on the existing socket."""
        from hashlib import sha256
        from xcsoa_runtime.channels.feishu.feishu_sandbox import _json, SandboxRejected
        from xcsoa_runtime.channels.feishu.feishu_ws_transport import (
            PROOF_LONG_CONNECTION, SITE_INSTALLED, verify_websocket_attestation,
        )

        now = utc_ms(self.clock)
        self.admission.validate(now)
        verify_websocket_attestation(attestation, binding=self.binding, now_ms=now)
        if (self.binding.status != "ACTIVE" or attestation.proof != PROOF_LONG_CONNECTION
                or attestation.sdk.source != SITE_INSTALLED
                or type(raw_body) is not bytes or not 1 <= len(raw_body) <= 32_768):
            raise AccessDenied("FEISHU_CARD_TRANSPORT_REQUIRED", Verdict.DENY)
        data = _json(raw_body)
        if type(data) is not dict or data.get("schema") != "2.0":
            raise SandboxRejected("FEISHU_CARD_SCHEMA_REQUIRED")
        header, event = data.get("header"), data.get("event")
        if type(header) is not dict or type(event) is not dict:
            raise SandboxRejected("FEISHU_CARD_EVENT_REQUIRED")
        operator, context, action = (event.get(key) for key in ("operator", "context", "action"))
        if any(type(part) is not dict for part in (operator, context, action)):
            raise SandboxRejected("FEISHU_CARD_SOURCE_REQUIRED")
        if (header.get("event_type") != "card.action.trigger"
                or header.get("app_id") != self.binding.app_id
                or header.get("tenant_key") != self.binding.tenant_id
                or operator.get("tenant_key", self.binding.tenant_id) != self.binding.tenant_id
                or operator.get("open_id") not in self.admission.approved_senders
                or context.get("open_chat_id") != self.admission.chat_id):
            raise AccessDenied("FEISHU_CARD_SCOPE_MISMATCH", Verdict.DENY)
        timestamp = header.get("create_time")
        if (type(timestamp) is not str or len(timestamp) not in (13, 16)
                or not timestamp.isascii() or not timestamp.isdecimal()):
            raise AccessDenied("FEISHU_CARD_FRESHNESS_REQUIRED", Verdict.DENY)
        # Feishu v2 callback headers use microseconds. Older SDK fixtures and
        # the existing feedback path also admit millisecond headers.
        created_at_ms = int(timestamp) // (1000 if len(timestamp) == 16 else 1)
        if not 0 <= now - created_at_ms <= 300_000:
            raise AccessDenied("FEISHU_CARD_FRESHNESS_REQUIRED", Verdict.DENY)
        value = action.get("value")
        if (action.get("tag") != "button" or type(value) is not dict
                or not all(identifier(ref) for ref in (header.get("event_id"), context.get("open_message_id")))):
            raise SandboxRejected("FEISHU_CARD_ACTION_INVALID")
        observed = dict(event_id=header["event_id"], payload_sha256=sha256(raw_body).hexdigest(),
                        created_at_ms=created_at_ms, operator_id=operator["open_id"],
                        chat_id=context["open_chat_id"], message_id=context["open_message_id"])
        if value.get("kind") in ("confirm_candidate_batch", "reject_candidate_batch", "typed_stop", "checkpoint"):
            card = value.get("card")
            if set(value) != {"kind", "card"} or type(card) is not dict:
                raise SandboxRejected("FEISHU_CARD_ACTION_INVALID")
            if value["kind"] in ("confirm_candidate_batch", "reject_candidate_batch"):
                task = card.get("task")
                wid = task.get("work_id") if type(task) is dict else None
                revision = card.get("revision")
            else:
                wid, revision = card.get("work_id"), card.get("work_revision")
            if not identifier(wid) or type(revision) is not int or revision < 1:
                raise SandboxRejected("FEISHU_CARD_ACTION_INVALID")
            return dict(observed, kind=value["kind"], card=card, work_id=wid, work_revision=revision)
        if value.get('kind') in ('REGISTERED_MENU_PROPOSAL','REGISTERED_ARCHIVE_PROPOSAL'):
            from xcsoa_runtime.workspace.work_records import valid_memory_reference
            import re
            if (set(value) != {'kind','work_id','work_revision','proposal_id','plan_revision','memory',
                               'parameters_sha256','expires_ms','action'}
                    or value['action'] not in ('confirm','cancel')
                    or not all(identifier(value[k]) for k in ('work_id','proposal_id'))
                    or any(type(value[k]) is not int or value[k] < 1 for k in ('work_revision','plan_revision','expires_ms'))
                    or type(value['parameters_sha256']) is not str
                    or not re.fullmatch(r'[0-9a-f]{64}', value['parameters_sha256'])
                    or not valid_memory_reference(value['memory']) or value['memory']['work_id'] != value['work_id']):
                raise SandboxRejected('MENU_CARD_ACTION_INVALID')
            return dict(observed, **value)
        if value.get('kind') == 'REGISTERED_TASK_ACTION':
            from xcsoa_runtime.business.coordination.registered_task_cards import ACTIONS as task_actions
            required={'kind','object_id','task_id','revision','approval_hash','action'}
            if isinstance(value.get('object_id'),str) and value['object_id'].startswith(('task_proposal_confirm_', 'peer_invite_confirm_')):
                required.add('proposal_binding')
            if 'plan_binding' in value:
                from xcsoa_runtime.workspace.work_records import valid_memory_reference
                p = value['plan_binding']
                if (type(p) is not dict or set(p) != {'work_id','work_revision','proposal_id','plan_revision','memory','parameters_sha256'}
                        or not valid_memory_reference(p['memory']) or p['memory']['work_id'] != p['work_id']
                        or not identifier(p['proposal_id']) or not identifier(p['work_id'])
                        or any(type(p[k]) is not int or p[k]<1 for k in ('work_revision','plan_revision'))
                        or type(p['parameters_sha256']) is not str or len(p['parameters_sha256']) != 64):
                    raise SandboxRejected('TASK_CARD_PLAN_INVALID')
                required.add('plan_binding')
            if (set(value) != required
                    or not all(identifier(value[k]) for k in ('object_id','task_id'))
                    or type(value['revision']) is not int or value['revision'] < 1
                    or type(value['approval_hash']) is not str or len(value['approval_hash']) != 64
                    or type(value['action']) is not str or value['action'] not in task_actions):
                raise SandboxRejected('TASK_CARD_ACTION_INVALID')
            if value['action']=='REVISE':
                form=action.get('form_value') or {}
                note=form.get('review_note') if isinstance(form,dict) else None
                if not isinstance(note,str) or not 1<=len(note.strip())<=800:
                    raise SandboxRejected('TASK_REVIEW_NOTE_REQUIRED')
                observed['review_note']=note.strip()
            return dict(observed, **value)
        if value.get("kind") == "OFFLINE_CATCHUP_ACTION":
            import re
            allowed_keys = {"kind", "code", "choice"}
            optional_keys = {"label"}
            if (not allowed_keys <= set(value) <= (allowed_keys | optional_keys)
                    or type(value.get("code")) is not str
                    or not re.fullmatch(r"[0-9a-f]{16}", value["code"])
                    or value.get("choice") not in ("LATEST", "ALL", "IGNORE")
                    or ("label" in value and (type(value["label"]) is not str or not 1 <= len(value["label"]) <= 64))):
                raise SandboxRejected("OFFLINE_CATCHUP_CARD_ACTION_INVALID")
            return dict(observed, **value)
        from .registered_feedback import ACTIONS
        if value.get("kind") == "L3_CARD_ACTION":
            return _accept_l3_card_action(observed, value, action)
        if value.get("kind") == "REGISTERED_WORK_FEEDBACK":
            if (set(value) != {"kind","outbox_id","work_id","work_revision","feedback"}
                    or type(value["work_revision"]) is not int or value["work_revision"] < 1
                    or not all(identifier(value[k]) for k in ("work_id", "outbox_id"))
                    or not any(value["feedback"] in labels for labels in ACTIONS.values())):
                raise SandboxRejected("FEISHU_CARD_ACTION_INVALID")
            return dict(observed, **value, **_registered_feedback_form_fields(action))
        if (set(value) != {"kind", "outbox_id", "work_id", "work_revision", "feedback"}
                or value["kind"] != "WORK_FEEDBACK"
                or value["feedback"] not in ("解决了", "没解决", "找错了")
                or type(value["work_revision"]) is not int or value["work_revision"] < 1
                or not all(identifier(ref) for ref in (value["outbox_id"], value["work_id"]))):
            raise SandboxRejected("FEISHU_CARD_ACTION_INVALID")
        return dict(observed, work_id=value["work_id"], work_revision=value["work_revision"],
                    outbox_id=value["outbox_id"], feedback=value["feedback"])

    def accept_transport(self,raw_body,attestation):
        """Long-connection (WebSocket) acceptance with its own transport proof.

        A WS frame carries no HTTP signature and no verification token: the SDK
        authenticated the connection once, with the app credentials. Substituting
        `accept` here would be a fabricated signature check, so this path
        requires a live-client attestation instead and records a distinct
        payload-hash domain. Frame-level app/tenant identity is still enforced
        by map_feishu_event against this exact binding.
        """
        from xcsoa_runtime.channels.feishu.feishu_ws_transport import (
            verify_websocket_attestation,WS_BODY_HASH_DOMAIN)
        now=utc_ms(self.clock);self.admission.validate(now)
        if self.binding.status!='ACTIVE':raise AccessDenied('BINDING_NOT_ACTIVE',Verdict.DENY)
        verify_websocket_attestation(attestation,binding=self.binding,now_ms=now)
        b=self.binding
        dto=map_feishu_event(raw_body,FeishuBindingRef(b.provider,b.tenant_id,b.app_id,b.binding_id,b.version),
            extended_content=self.extended_content)
        if dto.chat_id!=self.admission.chat_id or dto.sender_id not in self.admission.approved_senders:
            raise AccessDenied('CAPTURE_SCOPE_NOT_ADMITTED',Verdict.DENY)
        m=FeishuInboundMessage(dto.message_id,dto.chat_id,dto.chat_type,dto.sender_id,dto.text,dto.text,
            dto.message_type,dto.message_create_time_ms,False,resources=dto.resources,
            thread_id=dto.thread_id,root_id=dto.root_id,parent_id=dto.parent_id,
            platform_update_time_ms=dto.platform_update_time_ms,raw_content=dto.raw_content,
            provider_sender_ids=dto.provider_sender_ids,event_source_time_ms=dto.event_time_ms,
            source_ref='feishu-message:'+dto.message_id,
            payload_hash_domain=WS_BODY_HASH_DOMAIN,
            message_observation_sha256=dto.message_observation_sha256)
        envelope=AuthenticatedEventEnvelope(b,dto.event_id,dto.sender_id,dto.chat_id,dto.chat_type,
            dto.sender_id if dto.chat_type=='p2p' else None,dto.body_sha256,now,
            min(now+300000,self.admission.expires_at_ms),m,self._issuer)
        self._issued_envelopes[id(envelope)]=envelope
        return envelope


class GovernanceFileFence:
    """No-copy, empty-WAL file witness around original metadata queries.

    The host must open any production connection with immutable readonly mode;
    this witness grants nothing and cannot make an old copy a current authority.
    Any original-family change requires a new original-owner admission snapshot.
    """
    def __init__(self,path):
        from pathlib import Path
        from xcsoa_runtime.channels.feishu.p3_readonly_metadata import _safe_path
        from xcsoa_runtime.channels.feishu.p3_readonly_metadata import _family
        from xcsoa_runtime.channels.feishu.p3_readonly_metadata import _empty_wal
        self.path=_safe_path(Path(path));self.before=_family(self.path)
        if not _empty_wal(self.before):raise ValueError('GOVERNANCE_WAL_NOT_EMPTY')
    def __call__(self):
        from xcsoa_runtime.channels.feishu.p3_readonly_metadata import _family
        from xcsoa_runtime.channels.feishu.p3_readonly_metadata import _empty_wal
        try:
            current=_family(self.path)
            return current==self.before and _empty_wal(current)
        except Exception:return False


# ---------------------------------------------------------------------------
# v1.0.33.9: DEF-03 form_value routing + L3 card actions + 5s pure-attachment PassGate wake.
# ---------------------------------------------------------------------------
L3_CARD_ACTION_KINDS = frozenset({
    "l3_commit_obligation",
    "l3_cancel_draft",
    "l3_cancel_obligation",
    "l3_refresh_group_board",
    "l3_member_ack",
    "l3_leader_approve",
    "l3_leader_return",
})


def _registered_feedback_form_fields(action):
    """DEF-03: carry the inline ``feedback_supplement`` as the click ``text`` consumed by ``record``."""
    from xcsoa_runtime.channels.feishu.feishu_m4_ingress import normalize_card_action_envelope
    supplement = normalize_card_action_envelope(action).feedback_supplement
    return {"text": supplement, "feedback_source_detail": "CARD_FORM_INPUT"} if supplement else {}


def _accept_l3_card_action(observed, value, action):
    """Validate an ``L3_CARD_ACTION`` click shape and attach its bounded ``form_value``."""
    from xcsoa_runtime.channels.feishu.feishu_sandbox import SandboxRejected
    from xcsoa_runtime.channels.feishu.feishu_m4_ingress import normalize_card_action_envelope
    allowed = {"kind", "action_kind", "draft_id", "obligation_id", "episode_work_id", "board_id"}
    refs = [value.get(k) for k in ("draft_id", "obligation_id", "episode_work_id", "board_id") if value.get(k) is not None]
    if (not set(value) <= allowed or value.get("action_kind") not in L3_CARD_ACTION_KINDS
            or not refs or not all(identifier(r) for r in refs)):
        raise SandboxRejected("L3_CARD_ACTION_INVALID")
    env = normalize_card_action_envelope(action)
    return dict(observed, **value, form_value=dict(env.form_value))


def _extract_post_image_key(content):
    """Extract the first embedded image_key from a Feishu rich-text ``post`` message content dict."""
    if not isinstance(content, dict):
        return None
    blocks = content.get("content")
    if not isinstance(blocks, list):
        zh = content.get("zh_cn")
        blocks = zh.get("content") if isinstance(zh, dict) else None
    for row in blocks or ():
        if not isinstance(row, list):
            continue
        for elem in row:
            if isinstance(elem, dict) and elem.get("tag") == "img" and elem.get("image_key"):
                return str(elem["image_key"])
    return None


def l3_pure_attachment_seal_candidate(decoded):
    """Return ``{sender_open_id, message_id, chat_id, resource_type, file_key, file_name}`` for a private
    image/file/post-with-image message, else None."""
    import json as _json_mod
    event = decoded.get("event") if isinstance(decoded, dict) else None
    msg = event.get("message") if isinstance(event, dict) else None
    mtype = msg.get("message_type") if isinstance(msg, dict) else None
    if not isinstance(msg, dict) or msg.get("chat_type") != "p2p" or mtype not in ("image", "file", "post"):
        return None
    try:
        content = _json_mod.loads(msg.get("content") or "{}")
    except ValueError:
        return None
    key = _extract_post_image_key(content) if mtype == "post" else (content.get("image_key") or content.get("file_key"))
    sender = ((event.get("sender") or {}).get("sender_id") or {}).get("open_id")
    if not key or not sender:
        return None
    res_type = "image" if mtype == "post" else mtype
    return {"sender_open_id": sender, "message_id": msg.get("message_id"), "chat_id": msg.get("chat_id"),
            "resource_type": res_type, "file_key": key,
            "file_name": content.get("file_name") or (str(key) + ".jpg")}


def maybe_wake_l3_pass_gate_on_attachment_seal(kernel, candidate, *, fetch_resource, work_dir):
    """At 5s seal: if the sender holds a pending L3 obligation, fetch the evidence and run PassGate."""
    import pathlib as _pl
    if kernel is None or candidate is None or kernel.pending_obligation_for(candidate["sender_open_id"]) is None:
        return None
    data = fetch_resource(candidate)
    target_dir = _pl.Path(work_dir)
    target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    suffix = _pl.Path(str(candidate.get("file_name") or "")).suffix or (".jpg" if candidate["resource_type"] == "image" else ".bin")
    path = target_dir / (str(candidate["message_id"]) + suffix)
    path.write_bytes(data)
    mime = "image/jpeg" if candidate["resource_type"] == "image" else ""
    return kernel.submit_evidence(sender_open_id=candidate["sender_open_id"], attachments=[{
        "path": str(path), "mime_type": mime, "file_name": candidate.get("file_name"), "message_id": candidate["message_id"]}])
