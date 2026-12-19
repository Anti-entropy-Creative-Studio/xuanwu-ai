"""Original M11 Feishu transport for app-bound message replies and legacy cards."""
from xcsoa_runtime.auth import require_user_outbound
from dataclasses import asdict
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import json
import re
import sqlite3
import threading
import time
import uuid

from xcsoa_runtime.auth import Verdict, utc_ms
from xcsoa_runtime.execution.outbox import ProviderReceipt, digest


FEISHU_UPLOAD_FILE_TYPE_BY_EXT = {
    ".pdf": "pdf",
    ".doc": "doc",
    ".docx": "doc",
    ".xls": "xls",
    ".xlsx": "xls",
    ".csv": "xls",
    ".ppt": "ppt",
    ".pptx": "ppt",
    ".opus": "opus",
    ".mp4": "mp4",
    ".md": "stream",
    ".txt": "stream",
    ".json": "stream",
    ".zip": "stream",
    ".py": "stream",
    ".yaml": "stream",
    ".yml": "stream",
    ".xml": "stream",
    ".html": "stream",
    ".log": "stream",
}


def feishu_upload_file_type(file_name: str) -> str:
    """Resolve Feishu /im/v1/files file_type for common office/text/archive formats."""
    from pathlib import Path as _P
    ext = _P(str(file_name or "")).suffix.lower()
    return FEISHU_UPLOAD_FILE_TYPE_BY_EXT.get(ext, "stream")


def _encode_material_offer(request):
    labels = (("确认补材", "confirm_candidate_batch", "candidate"),
              ("拒绝补材", "reject_candidate_batch", "candidate"),
              ("保存检查点", "checkpoint", "checkpoint"), ("停止", "typed_stop", "stop"))
    buttons = [dict(tag="button", text=dict(tag="plain_text", content=label),
                    behaviors=[dict(type="callback", value=dict(kind=kind, card=request[field]))])
               for label, kind, field in labels]
    return dict(schema="2.0", header=dict(title=dict(tag="plain_text", content="收到任务补充材料")),
                body=dict(elements=buttons))


def encode_card(request, *, outbox_id=None):
    """Render legacy plain cards or the Host-bound R3 feedback offer."""
    if request.get('schema')=='REGISTERED_TASK_CARD_V1' and outbox_id is None:
        from xcsoa_runtime.business.coordination.registered_task_cards import encode_task_card
        return encode_task_card(request['grant'])
    if outbox_id is not None:
        if request.get('schema') == 'XUANWU_UNIFIED_CHOICE_CARD_V1':
            from xcsoa_runtime.channels.feishu.unified_choice_card import encode_feishu_v2_choice_card
            return encode_feishu_v2_choice_card(request, outbox_id=outbox_id)
        from xcsoa_runtime.auth import identifier

        if (request.get("schema") != "R3_WORK_CARD_FEEDBACK_V1"
                or not identifier(outbox_id) or not identifier(request.get("work_id"))
                or type(request.get("work_revision")) is not int or request["work_revision"] < 1
                or type(request.get("text")) is not str or not request["text"].strip()
                or len(request["text"].encode()) > 28_000
                or request.get("feedback_actions") != ["解决了", "没解决", "找错了"]):
            raise ValueError("CURRENT_R3_CARD_OFFER_REQUIRED")
        buttons = [
            dict(tag="button", text=dict(tag="plain_text", content=value), type="default",
                 behaviors=[dict(type="callback", value=dict(
                     kind="WORK_FEEDBACK", work_id=request["work_id"],
                     work_revision=request["work_revision"], outbox_id=outbox_id, feedback=value,
                 ))])
            for value in request["feedback_actions"]
        ]
        return dict(
            schema="2.0",
            header=dict(template="green", title=dict(tag="plain_text", content="处理结果")),
            body=dict(elements=[dict(tag="div", text=dict(tag="plain_text", content=request["text"])), *buttons]),
        )

    # Legacy plain text prevents model-controlled mentions, links and buttons.
    if (request.get('operation') not in ('CREATE_REPLY','UPDATE_CARD') or request.get('format')!='PLAIN_TEXT_CARD'
        or type(request.get('text')) is not str or not 1<=len(request['text'])<=18000
        or type(request.get('title')) is not str or len(request['title'])>80):
        raise ValueError('CURRENT_PRESENTER_CARD_REQUIRED')
    if len(request['text'].encode())>28000:raise ValueError('BOUNDED_PLATFORM_CARD_REQUIRED')
    from xcsoa_runtime.workspace.hold_recovery_and_retry import maybe_build_schema2_status_or_hold_card
    schema2_card = maybe_build_schema2_status_or_hold_card(request)
    if schema2_card is not None:
        return schema2_card
    return dict(config=dict(wide_screen_mode=True),
        header=dict(template='grey' if request.get('kind')=='grey' else 'green' if request.get('kind')=='final' else 'orange' if request.get('kind')=='terminal' else 'blue',title=dict(tag='plain_text',content=request['title'])),
        elements=[dict(tag='div',text=dict(tag='plain_text',content=request['text']))])


# v1.0.33.9 add-on: Feishu CTX fold divider (native system divider -> JSON 2.0 collapsible fallback).
CONTEXT_FOLD_REASON_LABELS: dict[str, str] = {
    "HANDOFF_COMPACTION": "自动上下文压缩",
    "EXPLICIT_TOPIC_SWITCH": "切换新话题",
    "TOPIC_SWITCH": "切换新话题",
    "START_FRESH_WORK": "开启新事项",
}


def _context_fold_marker_fields(marker):
    m = marker if isinstance(marker, dict) else {}
    folded_cid = str(m.get("folded_context_id") or "").strip() or "CTX?"
    active_cid = str(m.get("active_context_id") or "").strip() or "CTX?"
    try:
        turn_count = max(1, int(m.get("turn_count") or 1))
    except (TypeError, ValueError):
        turn_count = 1
    reason = str(m.get("fold_reason") or "HANDOFF_COMPACTION")
    reason_label = CONTEXT_FOLD_REASON_LABELS.get(reason, CONTEXT_FOLD_REASON_LABELS["HANDOFF_COMPACTION"])
    summary = str(m.get("summary_brief") or "").strip()[:180]
    return folded_cid, active_cid, turn_count, reason_label, summary


def context_fold_divider_labels(marker):
    """Return the (zh_label, en_label) pair shown by the native system divider."""
    folded_cid, active_cid, turn_count, _reason, _summary = _context_fold_marker_fields(marker)
    zh_label = f"以上 {turn_count} 轮已压缩归档（{folded_cid}） · 新上下文 {active_cid}"
    en_label = f"Archived {turn_count} turns ({folded_cid}) · New Context {active_cid}"
    return zh_label, en_label


def build_context_fold_collapsible_card(marker):
    """JSON 2.0 grey collapsible_panel (expanded=False) used when system dividers are not granted."""
    folded_cid, active_cid, turn_count, reason_label, summary = _context_fold_marker_fields(marker)
    title = f"上下文已压缩归档（{folded_cid} → {active_cid} · 共 {turn_count} 轮）"
    detail = (
        f"触发方式：{reason_label}\n"
        f"前序摘要：{summary or '（无摘要）'}\n"
        f"回溯方式：追问前序细节时直接提及 {folded_cid} 即可自动展开完整原话。"
    )
    return {
        "schema": "2.0",
        "body": {
            "elements": [
                {
                    "tag": "collapsible_panel",
                    "element_id": "ctx_fold_panel",
                    "expanded": False,
                    "background_color": "grey",
                    "padding": "6px 10px 6px 10px",
                    "header": {
                        "title": {"tag": "markdown", "content": title},
                        "background_color": "grey",
                    },
                    "elements": [{"tag": "markdown", "content": detail}],
                }
            ]
        },
    }


def _feishu_created_message_id(resp):
    """Return om_ message id iff Feishu acknowledged with HTTP 200 + code 0, else None."""
    try:
        data = resp.json()
    except Exception:
        return None
    if not isinstance(data, dict) or getattr(resp, "status_code", None) != 200 or data.get("code") != 0:
        return None
    mid = (data.get("data") or {}).get("message_id")
    if isinstance(mid, str) and re.fullmatch(r"om_[A-Za-z0-9_-]+", mid):
        return mid
    return None


def _safe_feishu_code(resp):
    try:
        data = resp.json()
    except Exception:
        return None
    return data.get("code") if isinstance(data, dict) else None


def _processing_card_bypasses_cancel_token(processing) -> bool:
    if not isinstance(processing, dict):
        return False
    stage = processing.get("stage")
    if stage == "STOPPED":
        return True
    from xcsoa_runtime.workspace.live_pipeline_host import _allows_terminal_processing_card_override
    return _allows_terminal_processing_card_override(True, stage)


class FeishuReplyTransport:
    """One explicit HTTP POST; no redirect or retry; secrets stay in memory."""
    def __init__(self,credential_loader,*,session=None,clock=time.time,presentation='thread_reply',
                 app_id=None, tenant_id=None):
        if presentation not in ('thread_reply','single_card'):raise ValueError('EXPLICIT_CARD_PRESENTATION_REQUIRED')
        if session is None:
            import requests
            session=requests.Session()
            # Bearer-only API client: no ambient .netrc, proxy or CA overrides.
            session.trust_env=False
            from requests.adapters import HTTPAdapter
            session.mount('https://',HTTPAdapter(max_retries=0))
        self.session=session;self.credential_loader=credential_loader;self.clock=clock
        self._token=None;self._until=0;self.last_receipt={};self.prepared=False
        if (app_id is None) != (tenant_id is None):
            raise ValueError("MATCHED_APP_AND_TENANT_REQUIRED")
        self.app_id, self.tenant_id = app_id, tenant_id
        self.presentation=presentation
        self._last_http_used_at = 0.0
        self._status_io_lock = threading.Lock()
        self._status_io_worker = None

    def _evict_stale_keepalive_pool(self, max_idle_s: float = 45.0) -> None:
        """Clear idle urllib3 keep-alive sockets after max_idle_s without altering session or max_retries."""
        if not self._last_http_used_at:
            return
        try:
            now = self.clock()
        except Exception:
            return
        if type(now) not in (int, float) or (now - self._last_http_used_at) < max_idle_s:
            return
        get_adapter = getattr(self.session, "get_adapter", None)
        if not callable(get_adapter):
            return
        try:
            adapter = get_adapter("https://open.feishu.cn")
            pool = getattr(adapter, "poolmanager", None)
            if pool is not None and callable(getattr(pool, "clear", None)):
                pool.clear()
        except Exception:
            return

    def _mark_http_used(self) -> None:
        try:
            now = self.clock()
            if type(now) in (int, float):
                self._last_http_used_at = float(now)
        except Exception:
            pass

    def _status_io_pool(self):
        with self._status_io_lock:
            if self._status_io_worker is None:
                self._status_io_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="feishu-status-io")
            return self._status_io_worker

    def close(self):
        with self._status_io_lock:
            pool, self._status_io_worker = self._status_io_worker, None
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)
    def read_registered_image(self, ctx, *, max_bytes, authorize):
        """Fetch one authenticated attachment via the existing Feishu credential owner."""
        msg = ctx.envelope.message
        if (msg.raw_content_type != 'image' or len(msg.resources) != 1 or msg.resources[0].type != 'image'
                or type(max_bytes) is not int or not 1 <= max_bytes <= 4194304):
            raise ValueError('REGISTERED_SINGLE_IMAGE_REQUIRED')
        item = msg.resources[0]
        return {item.file_key: self.read_registered_resource(ctx, item, max_bytes=max_bytes, authorize=authorize)}

    def read_registered_file(self, ctx, *, resource, max_bytes, authorize):
        if ((ctx.envelope.binding.app_id,ctx.envelope.binding.tenant_id) != (self.app_id,self.tenant_id)
                or resource not in ctx.envelope.message.resources or resource.type != 'file'
                or type(max_bytes) is not int or not 0 < max_bytes <= 100_000_000):
            raise ValueError('REGISTERED_FILE_REQUIRED')
        return {resource.file_key: self.read_registered_resource(ctx, resource, max_bytes=max_bytes, authorize=authorize)}

    def read_registered_resource(self, ctx, resource, *, max_bytes, authorize):
        from xcsoa_runtime.channels.feishu.message_resources.resource_downloader import IngressPolicy, read_bounded, resource_url

        require_user_outbound()
        msg = ctx.envelope.message
        if ((ctx.envelope.binding.app_id, ctx.envelope.binding.tenant_id) != (self.app_id, self.tenant_id)
                or resource not in msg.resources or resource.type not in ('image', 'file')):
            raise ValueError('REGISTERED_RESOURCE_OCCURRENCE_REQUIRED')
        policy = IngressPolicy(max_bytes=max_bytes, authorized_origin=('https', 'open.feishu.cn', 443),
                               allow_same_origin_redirect=False, idle_timeout_s=2)
        authorize()
        self.prepare(timeout=3)
        authorize()
        data = read_bounded(self, resource_url(msg.message_id, resource.file_key, resource.type),
                            policy=policy, environ={} if self.session.trust_env is False else None)
        authorize()
        return data.content

    def read_historical_resource(self, *, app_id, tenant_id, message_id, file_key, resource_type,
                                 max_bytes, authorize, idle_timeout_s=10, deadline_s=30):
        from types import SimpleNamespace
        from xcsoa_runtime.channels.feishu.message_resources.resource_downloader import (
            IngressPolicy, read_bounded, resource_url,
        )

        require_user_outbound()
        if ((app_id, tenant_id) != (self.app_id, self.tenant_id)
                or resource_type not in ('image', 'file')
                or type(message_id) is not str or not message_id or '/' in message_id or '?' in message_id
                or type(file_key) is not str or not file_key or '/' in file_key or '?' in file_key
                or type(max_bytes) is not int or not 0 < max_bytes <= 100_000_000):
            raise ValueError('REGISTERED_RESOURCE_OCCURRENCE_REQUIRED')
        policy = IngressPolicy(
            max_bytes=max_bytes,
            authorized_origin=('https', 'open.feishu.cn', 443),
            allow_same_origin_redirect=False,
            idle_timeout_s=idle_timeout_s,
        )
        opener = SimpleNamespace(
            open=lambda target: self.open(
                target,
                connect_timeout=min(5, idle_timeout_s),
                idle_timeout=idle_timeout_s,
                deadline_s=deadline_s,
            )
        )
        prep_timeout = 3 if deadline_s <= 8 else min(10, int(deadline_s))
        authorize()
        self.prepare(timeout=prep_timeout)
        authorize()
        data = read_bounded(
            opener,
            resource_url(message_id, file_key, resource_type),
            policy=policy,
            environ={} if self.session.trust_env is False else None,
        )
        authorize()
        return data.content

    def open(self, target, *, connect_timeout=2, idle_timeout=2, deadline_s=8):
        """Raw GET transport shared by the SDK resource driver and product receiver."""
        from types import SimpleNamespace
        from urllib.parse import urlsplit
        require_user_outbound()
        parsed = urlsplit(target)
        if (parsed.scheme != 'https' or parsed.netloc != 'open.feishu.cn'
                or not re.fullmatch(r'/open-apis/im/v1/messages/[^/]+/resources/[^/]+', parsed.path)
                or parsed.query not in ('type=image', 'type=file') or parsed.fragment):
            raise ValueError('FEISHU_RESOURCE_ENDPOINT_REQUIRED')
        self.prepare(timeout=3 if deadline_s <= 8 else min(10, int(deadline_s)))
        reply = self.session.get(
            target,
            headers={'Authorization': 'Bearer ' + self._token, 'Accept-Encoding': 'identity'},
            stream=True,
            timeout=(connect_timeout, idle_timeout),
            allow_redirects=False,
        )
        deadline = time.monotonic() + deadline_s
        def read(size):
            if time.monotonic() >= deadline:
                raise TimeoutError('RESOURCE_READ_DEADLINE')
            return reply.raw.read(size)
        return SimpleNamespace(status=reply.status_code, headers=reply.headers, read_chunk=read, close=reply.close)

    def prepare(self,*,timeout=20):
        require_user_outbound()
        if self._token and self.clock()<self._until:self.prepared=True;return
        self.prepared=False
        creds=self.credential_loader()
        app_id = self.app_id
        if app_id is None:
            from scripts.studio_owner_reply import APP_ID
            app_id = APP_ID
        if not app_id or creds.get('LARK_APP_ID')!=app_id or not creds.get('LARK_APP_SECRET'):
            raise ValueError('EXACT_EXISTING_APP_CREDENTIAL_REQUIRED')
        self._evict_stale_keepalive_pool()
        try:
            response=self.session.post('https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal',
                json=dict(app_id=app_id,app_secret=creds['LARK_APP_SECRET']),timeout=timeout,allow_redirects=False)
        finally:
            self._mark_http_used()
        data=response.json()
        if (response.status_code!=200 or data.get('code')!=0
            or type(data.get('tenant_access_token')) is not str or not data['tenant_access_token']
            or type(data.get('expire')) is not int or data['expire']<60):
            raise RuntimeError('APP_AUTHENTICATION_UNAVAILABLE')
        self._token=data['tenant_access_token'];self._until=self.clock()+min(data['expire']-30,3600)
        self.prepared=True

    def attachment_request(self,*,operation,request,admit):
        """Reuse this prepared token/session for one gated attachment POST.

        No prepare/auth refresh/retry/redirect, arbitrary endpoint, lookup or
        new credential owner is introduced. Call only through the host-bound
        C13 adapter; original M03/approval/Outbox owns admission.
        """
        require_user_outbound()
        from workers.feishu_attachment import ClientRequestNotIssued
        if operation not in ('UPLOAD','SEND'):
            raise ClientRequestNotIssued('unsupported-attachment-operation')
        return self._prepared_request(operation=operation,request=request,admit=admit)

    @staticmethod
    def _resolve_operation_endpoint(operation, request):
        from urllib.parse import quote
        from workers.feishu_attachment import ClientRequestNotIssued
        if operation == "SHARED_CALENDAR_CREATE":
            return "post", "https://open.feishu.cn/open-apis/calendar/v4/calendars"
        cal_ops = {
            "SHARED_CALENDAR_PATCH": ("patch", ""),
            "CALENDAR_ACL_CREATE": ("post", "/acls"),
            "CALENDAR_CREATE": ("post", "/events"),
            "CALENDAR_INVITE": ("post", "/events/{eid}/attendees"),
            "CALENDAR_RESCHEDULE": ("patch", "/events/{eid}"),
            "CALENDAR_CANCEL": ("delete", "/events/{eid}"),
        }
        if operation in cal_ops:
            calendar_id = request.get("calendar_id")
            if not isinstance(calendar_id, str) or not re.fullmatch(r"[A-Za-z0-9._@-]{1,255}", calendar_id):
                raise ClientRequestNotIssued("invalid-calendar-id")
            verb, tail = cal_ops[operation]
            if "{eid}" in tail:
                eid = request.get("event_id")
                if not isinstance(eid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", eid):
                    raise ClientRequestNotIssued("invalid-calendar-event-id")
                tail = tail.replace("{eid}", eid)
            return verb, "https://open.feishu.cn/open-apis/calendar/v4/calendars/" + quote(calendar_id, safe="") + tail
        url = "https://open.feishu.cn/open-apis/im/v1/" + ("files" if operation == "UPLOAD" else "messages")
        msg_suffixes = {"MESSAGE_REPLY": "/reply", "STATUS_REPLY": "/reply", "CARD_PATCH": "", "MESSAGE_REACTION": "/reactions"}
        if operation in msg_suffixes:
            message = request["message_id"]
            if type(message) is not str or not re.fullmatch(r"om_[A-Za-z0-9_-]+", message):
                raise ClientRequestNotIssued("invalid-origin-message-id")
            url += "/" + message + msg_suffixes[operation]
        return ("patch" if operation == "CARD_PATCH" else "post"), url

    def _prepared_request(self,*,operation,request,admit,before_post=None,timeout=20,native_wait=None):
        require_user_outbound()
        from io import BytesIO
        import math
        from workers.feishu_attachment import ClientRequestNotIssued,ClientRequestUncertain
        session=self.session;token=self._token;until=self._until
        verb, url = self._resolve_operation_endpoint(operation, request)
        def isolated_environment():
            try:
                isolated=(session.trust_env is False and session.auth is None
                    and len(session.cookies)==0 and len(session.proxies)==0
                    and all(type(name) is str and name.lower() not in ('cookie','proxy-authorization')
                            for name in session.headers))
            except Exception:
                raise ClientRequestNotIssued('client-environment-policy-unverified') from None
            if not isolated:
                raise ClientRequestNotIssued('client-environment-not-isolated')
        def current_client():
            if (self.session is not session or self.prepared is not True
                    or type(token) is not str or not token or self._token!=token
                    or self._until!=until or type(until) not in (int,float) or not math.isfinite(until)):
                raise ClientRequestNotIssued('existing-feishu-client-changed-before-post')
            isolated_environment()
            try:now=self.clock()
            except Exception:raise ClientRequestNotIssued('client-clock-unverified') from None
            if type(now) not in (int,float) or not math.isfinite(now) or now>=until:
                raise ClientRequestNotIssued('existing-feishu-client-not-prepared')
            try:retries=session.get_adapter(url).max_retries.total
            except Exception:raise ClientRequestNotIssued('client-retry-policy-unverified') from None
            if type(retries) is not int or retries!=0:
                raise ClientRequestNotIssued('client-retry-policy-not-zero')
            isolated_environment()
            if self.session is not session or self.prepared is not True or self._token!=token or self._until!=until:
                raise ClientRequestNotIssued('existing-feishu-client-changed-before-post')
        current_client()
        if not callable(admit) or admit() is not True:
            raise ClientRequestNotIssued('original-call-admission-denied')
        current_client()
        headers={'Authorization':'Bearer '+token}
        session_post = getattr(session, verb)
        def post(**kwargs):
            require_user_outbound()
            current_client()
            if before_post is not None and before_post() is not True:
                raise ClientRequestNotIssued('operator-window-changed-before-post')
            self._evict_stale_keepalive_pool()
            try:
                if native_wait is not None:
                    return native_wait(lambda: session_post(url, **kwargs))
                return session_post(url, **kwargs)
            except Exception as exc:raise ClientRequestUncertain(type(exc).__name__) from None
            finally:
                self._mark_http_used()
        if operation == 'CALENDAR_CANCEL':
            return post(headers=headers, params=dict(request.get('query', {})), timeout=timeout, allow_redirects=False)
        if operation=='UPLOAD':
            upload_fields = dict(request['fields'])
            if not upload_fields.get('file_type') or upload_fields.get('file_type') == 'auto':
                upload_fields['file_type'] = feishu_upload_file_type(upload_fields.get('file_name', ''))
            with BytesIO(request['file_bytes']) as stream:
                return post(headers=headers,data=upload_fields,
                    files={'file':(upload_fields['file_name'],stream,'application/octet-stream')},
                    timeout=timeout,allow_redirects=False)
        return post(headers=headers,params=dict(request.get('query', {})),
            json=dict(request['body']),timeout=timeout,allow_redirects=False)
    def send_registered_text(self, *, outbox, token, runtime, work_id, answer, payload, io_lock, clarification=False):
        """Use the original M11 attempt and address the actual inbound message."""
        require_user_outbound()
        from workers.feishu_attachment import ClientRequestNotIssued
        from xcsoa_runtime.execution.outbox import AttemptToken, OutboxOwner
        from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly

        if (not isinstance(outbox, OutboxOwner) or not isinstance(token, AttemptToken)
                or not isinstance(runtime, RuntimeAssembly) or type(answer) is not str):
            return ProviderReceipt("PROVEN_NOT_SENT")
        authority, ctx = runtime.authority, token.context
        fence = (token.outbox_id, token.fencing_token)
        payload_hash = digest(payload)
        try:
            processing = payload.get("processing_card")
            with io_lock:
                target = authority.registered_reply_target(ctx)
                expected = {"work_id": work_id, "answer": answer, "chat_id": target.chat_id,
                            "reply_target": asdict(target)}
                if processing is not None:
                    # This preflight also reads the original shared M03 connection.
                    from xcsoa_runtime.workspace.adaptive_delivery import (
                        is_initial_terminal_status_stage,
                        registered_status_card,
                    )
                    _allow_init_term = (
                        processing.get('operation') == 'CREATE_REPLY'
                        and is_initial_terminal_status_stage(processing.get('stage'))
                    )
                    expected["processing_card"] = registered_status_card(
                        runtime, outbox, ctx, work_id, processing['stage'],
                        allow_initial_terminal=_allow_init_term,
                    )
            wait = partial(runtime.controller.execution_loop.wait_native, worker=self._status_io_pool()) if processing is not None else runtime.controller.execution_loop.wait_native
            candidate = payload.get("candidate")
            if candidate is not None:
                expected.update(candidate=candidate, stop=payload["stop"], checkpoint=payload["checkpoint"])
            offer = payload.get("registered_offer")
            if offer is not None:
                from .registered_feedback import render, require_offer
                require_offer(runtime.controller, ctx, offer)
                expected["registered_offer"] = offer
            code_card = payload.get("code_card")
            if candidate is None and code_card is not None:
                expected["code_card"] = runtime.read_m11_visible_result(ctx, work_id).get("code_card")
            display_card = payload.get("display_card")
            if display_card is not None and candidate is None and offer is None and processing is None and not clarification:
                expected["display_card"] = runtime.read_m11_visible_result(ctx, work_id).get("display_card")
            feishu_reaction = payload.get("feishu_reaction")
            if feishu_reaction is not None and candidate is None and offer is None and processing is None and not clarification:
                expected["feishu_reaction"] = runtime.read_m11_visible_result(ctx, work_id).get("feishu_reaction")
            if clarification:
                expected['clarification_ref'] = payload['clarification_ref']
                if 'clarification_card' in payload:
                    expected['clarification_card'] = runtime.read_m11_clarification(ctx, work_id)['payload'].get('clarification_card')
            if (target.app_id, target.tenant_id) != (self.app_id, self.tenant_id) or payload != expected:
                return ProviderReceipt("PROVEN_NOT_SENT")
            if processing is None:
                self.prepare(timeout=15)
            else:
                wait(lambda: self.prepare(timeout=5))
        except Exception:
            return ProviderReceipt("PROVEN_NOT_SENT")

        def current_send():
            started = utc_ms(authority.clock)
            decision = authority.authorize_send(ctx, target.chat_id, payload_hash, fence)
            if candidate is not None:
                current = runtime.controller.issue_candidate_card(ctx, work_id, candidate["batch"])
                if current != candidate:
                    return False
            if offer is not None:
                require_offer(runtime.controller, ctx, offer)
            elif processing is not None:
                _allow_init_term = (
                    processing.get('operation') == 'CREATE_REPLY'
                    and is_initial_terminal_status_stage(processing.get('stage'))
                )
                if registered_status_card(
                    runtime, outbox, ctx, work_id, processing['stage'],
                    allow_initial_terminal=_allow_init_term,
                ) != processing:
                    return False
            elif candidate is None and code_card is None:
                runtime.registered_disclosure_dependencies(ctx, runtime.controller.works[work_id])
            if display_card is not None and runtime.read_m11_visible_result(ctx, work_id).get("display_card") != display_card:
                return False
            if feishu_reaction is not None and runtime.read_m11_visible_result(ctx, work_id).get("feishu_reaction") != feishu_reaction:
                return False
            if code_card is not None and runtime.read_m11_visible_result(ctx, work_id).get("code_card") != code_card:
                return False
            return (decision.access.decision is Verdict.ALLOW
                    and (not runtime.controller.tokens[work_id].is_set() or _processing_card_bypasses_cancel_token(processing)
                         or offer and offer['stage'] == 'correction_choice'
                         and runtime.controller.work_trace_bridge.is_closed(work_id))
                    and runtime.current_context(work_id).envelope is ctx.envelope
                    and authority.registered_reply_target(ctx) == target
                    and authority.valid_send_decision(decision, ctx, target.chat_id, payload_hash, fence, started))

        def admit():
            try:
                with io_lock, runtime.controller.lock, authority.authorization_fence(ctx, "READ"):
                    if not current_send():
                        return False
                    if processing is not None:
                        outbox.enter_processing_provider(token, runtime, work_id, payload)
                    elif offer is not None:
                        outbox.enter_registered_feedback_provider(token, runtime, work_id, payload)
                    elif candidate is not None:
                        outbox.enter_registered_material_provider(token, runtime, work_id, payload)
                    elif clarification:
                        outbox.enter_clarification_provider(token, runtime=runtime, work_id=work_id, payload=payload)
                    else:
                        outbox.enter_visible_result_provider(token, runtime=runtime, work_id=work_id,
                                                             answer=answer, payload=payload)
                return True
            except (ValueError, PermissionError, KeyError, sqlite3.Error):
                return False

        def before_post():
            # Re-read M03 at the client boundary without holding the scope lock during network I/O.
            try:
                with io_lock, runtime.controller.lock, authority.authorization_fence(ctx, "READ"):
                    if not current_send():
                        return False
                    if clarification:
                        return (runtime.read_m11_clarification(ctx, work_id)['payload'] == payload
                                and outbox.current_clarification_attempt(token, payload_hash=payload_hash))
                    return True
            except (ValueError, PermissionError, KeyError, sqlite3.Error):
                return False

        from xcsoa_runtime.channels.feishu.composed_card import FEISHU_CARD_MAX_UTF8_BYTES, _truncate_utf8, enforce_card_byte_limit
        clarification_card = payload.get("clarification_card") if clarification else None
        is_interactive = offer is not None or candidate is not None or code_card is not None or display_card is not None or clarification_card is not None
        if is_interactive:
            rendered_card = (
                render(offer, token.outbox_id) if offer is not None
                else _encode_material_offer(payload) if candidate is not None
                else encode_card(clarification_card, outbox_id=token.outbox_id) if clarification_card is not None
                else display_card or code_card
            )
            rendered_card = enforce_card_byte_limit(rendered_card, max_bytes=FEISHU_CARD_MAX_UTF8_BYTES)
            serialized_content = json.dumps(rendered_card, ensure_ascii=False)
        else:
            bounded_answer = answer if len(answer.encode('utf-8')) <= FEISHU_CARD_MAX_UTF8_BYTES else _truncate_utf8(answer, FEISHU_CARD_MAX_UTF8_BYTES)
            serialized_content = json.dumps({"text": bounded_answer}, ensure_ascii=False)
        request = dict(message_id=target.reply_to_message_id, body=dict(
            msg_type="interactive" if is_interactive else "text",
            content=serialized_content,
            reply_in_thread=ctx.chat_type == "group" and bool(target.thread_id or target.root_id),
            uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, token.outbox_id))))
        reaction_emoji = feishu_reaction.get("emoji_type") if isinstance(feishu_reaction, dict) else None
        reaction_mode = feishu_reaction.get("reply_mode") if isinstance(feishu_reaction, dict) else None
        reaction_request = (
            dict(
                message_id=target.reply_to_message_id,
                body=dict(reaction_type=dict(emoji_type=reaction_emoji)),
            )
            if isinstance(reaction_emoji, str) and reaction_emoji
            else None
        )
        if reaction_request is not None and reaction_mode == "REACT_ONLY" and processing is None:
            try:
                response = self._prepared_request(
                    operation="MESSAGE_REACTION",
                    request=reaction_request,
                    admit=admit,
                    before_post=before_post,
                    timeout=10,
                )
            except ClientRequestNotIssued:
                return ProviderReceipt("PROVEN_NOT_SENT")
            except Exception:
                return ProviderReceipt("UNKNOWN")
            try:
                data = response.json()
                if response.status_code == 200 and type(data.get("code")) is int and data["code"] == 0:
                    obj = data.get("data") or {}
                    raw_rid = str(obj.get("reaction_id") or "").strip()
                    clean_rid = re.sub(r"[^A-Za-z0-9._:-]", "_", raw_rid)[:96]
                    ext_id = f"reaction:{clean_rid}" if clean_rid else f"reaction:{digest(reaction_request)[:32]}"
                    return ProviderReceipt("CONFIRMED_SENT", ext_id, 0, http_status=200)
                if type(data.get("code")) is int and data.get("code") != 0:
                    fb_req = dict(request)
                    fb_req["body"] = dict(request["body"], msg_type="text", content=json.dumps({"text": "已记下。"}, ensure_ascii=False))
                    fb_resp = self._prepared_request(
                        operation="MESSAGE_REPLY",
                        request=fb_req,
                        admit=lambda: True,
                        before_post=before_post,
                        timeout=10,
                    )
                    fb_data = fb_resp.json()
                    fb_obj = fb_data.get("data") or {}
                    fb_mid = fb_obj.get("message_id")
                    if (fb_resp.status_code == 200 and fb_data.get("code") == 0
                            and fb_obj.get("chat_id") == target.chat_id
                            and isinstance(fb_mid, str) and re.fullmatch(r"om_[A-Za-z0-9_-]+", fb_mid)):
                        return ProviderReceipt("CONFIRMED_SENT", fb_mid, 0, http_status=200)
            except Exception:
                pass
            return ProviderReceipt("UNKNOWN")
        try:
            operation, options = "MESSAGE_REPLY", dict(timeout=15)
            if processing is not None:
                content = json.dumps(enforce_card_byte_limit(encode_card(processing), max_bytes=FEISHU_CARD_MAX_UTF8_BYTES), ensure_ascii=False)
                options = dict(timeout=5, native_wait=wait)
                if processing['operation'] == 'UPDATE_CARD':
                    operation = 'CARD_PATCH'
                    request = dict(message_id=processing['update_message_id'], body=dict(content=content))
                else:
                    adopted_mid = None
                    pre_map = getattr(self, '_precreated_supplement_cards', None)
                    if isinstance(pre_map, dict) and work_id in pre_map:
                        pre_entry = pre_map.get(work_id)
                        if (isinstance(pre_entry, dict)
                                and pre_entry.get('reply_to_message_id') == target.reply_to_message_id
                                and isinstance(pre_entry.get('provider_message_id'), str)
                                and re.fullmatch(r'om_[A-Za-z0-9_-]+', pre_entry['provider_message_id'])):
                            adopted_mid = pre_entry['provider_message_id']
                            pre_map.pop(work_id, None)
                        elif isinstance(pre_entry, dict) and pre_entry.get('reply_to_message_id') != target.reply_to_message_id:
                            pre_map.pop(work_id, None)
                    if adopted_mid is not None:
                        operation = 'CARD_PATCH'
                        request = dict(message_id=adopted_mid, body=dict(content=content))
                    else:
                        operation = 'STATUS_REPLY'
                        request['body'].update(msg_type='interactive', content=content)
            response = self._prepared_request(operation=operation, request=request,
                                              admit=admit, before_post=before_post, **options)
        except ClientRequestNotIssued:
            return ProviderReceipt("PROVEN_NOT_SENT")
        except Exception:
            return ProviderReceipt("UNKNOWN")
        try:
            data = response.json()
            if operation == 'CARD_PATCH' and response.status_code == 200 and type(data.get('code')) is int and data['code'] == 0:
                return ProviderReceipt("CONFIRMED_SENT", request['message_id'], 0, http_status=200)
            obj = data.get("data") or {}
            mid = obj.get("message_id")
            if (response.status_code == 200 and type(data.get("code")) is int and data["code"] == 0
                    and obj.get("chat_id") == target.chat_id and type(mid) is str
                    and re.fullmatch(r"om_[A-Za-z0-9_-]+", mid)
                    and (not obj.get("thread_id") or not target.thread_id
                         or obj["thread_id"] == target.thread_id)):
                if reaction_request is not None and reaction_mode == "REACT_AND_REPLY" and processing is None:
                    try:
                        self._prepared_request(
                            operation="MESSAGE_REACTION",
                            request=reaction_request,
                            admit=lambda: True,
                            timeout=5,
                        )
                    except Exception:
                        pass
                return ProviderReceipt("CONFIRMED_SENT", mid, 0, http_status=200)
        except (AttributeError, ValueError, TypeError):
            pass
        return ProviderReceipt("UNKNOWN")

    def send_supplement_handoff_card(
        self,
        *,
        runtime,
        ctx,
        work_id,
        reply_to_message_id,
        prior_card_to_grey=None,
        reply_in_thread=False,
    ):
        """Best-effort immediate blue card under a mid-inference supplement message."""
        require_user_outbound()
        from xcsoa_runtime.channels.feishu.composed_card import FEISHU_CARD_MAX_UTF8_BYTES, enforce_card_byte_limit
        from xcsoa_runtime.workspace.workspace_presenter import PROCESSING_STAGES

        ctx_binding = getattr(ctx, "binding", None) or getattr(getattr(ctx, "envelope", None), "binding", None)
        if (ctx_binding is None
                or (ctx_binding.app_id, ctx_binding.tenant_id) != (self.app_id, self.tenant_id)
                or not isinstance(reply_to_message_id, str)
                or not re.fullmatch(r"om_[A-Za-z0-9_-]+", reply_to_message_id)):
            return None
        try:
            self.prepare(timeout=5)
        except Exception:
            return None
        if isinstance(prior_card_to_grey, str) and re.fullmatch(r"om_[A-Za-z0-9_-]+", prior_card_to_grey):
            try:
                chat_type_val = str(getattr(ctx, "chat_type", "p2p") or "p2p")
                grey_spec = dict(
                    operation="UPDATE_CARD",
                    format="PLAIN_TEXT_CARD",
                    title="处理状态",
                    text=PROCESSING_STAGES["superseded_by_supplement"],
                    kind="grey",
                    stage="superseded_by_supplement",
                    chat_type=chat_type_val,
                )
                grey_content = json.dumps(
                    enforce_card_byte_limit(encode_card(grey_spec), max_bytes=FEISHU_CARD_MAX_UTF8_BYTES),
                    ensure_ascii=False,
                )
                self._prepared_request(
                    operation="CARD_PATCH",
                    request=dict(message_id=prior_card_to_grey, body=dict(content=grey_content)),
                    admit=lambda: True,
                    timeout=5,
                )
            except Exception:
                pass
        new_spec = dict(
            operation="CREATE_REPLY",
            format="PLAIN_TEXT_CARD",
            title="处理状态",
            text=PROCESSING_STAGES["receiving_supplement"],
            kind="status",
            stage="receiving_supplement",
            chat_type=str(getattr(ctx, "chat_type", "p2p") or "p2p"),
        )
        new_content = json.dumps(
            enforce_card_byte_limit(encode_card(new_spec), max_bytes=FEISHU_CARD_MAX_UTF8_BYTES),
            ensure_ascii=False,
        )
        req = dict(
            message_id=reply_to_message_id,
            body=dict(
                msg_type="interactive",
                content=new_content,
                reply_in_thread=bool(reply_in_thread),
                uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, f"supplement-precard:{work_id}:{reply_to_message_id}")),
            ),
        )
        try:
            resp = self._prepared_request(
                operation="STATUS_REPLY",
                request=req,
                admit=lambda: True,
                timeout=5,
            )
            data = resp.json()
            obj = data.get("data") or {}
            mid = obj.get("message_id")
            if (resp.status_code == 200
                    and isinstance(data.get("code"), int)
                    and data["code"] == 0
                    and obj.get("chat_id") == ctx.conversation_ref
                    and isinstance(mid, str)
                    and re.fullmatch(r"om_[A-Za-z0-9_-]+", mid)):
                pre_map = self.__dict__.setdefault("_precreated_supplement_cards", {})
                pre_map[work_id] = dict(
                    reply_to_message_id=reply_to_message_id,
                    provider_message_id=mid,
                )
                return mid
        except Exception:
            return None
        return None

    def send_context_fold_divider(self, *, chat_id, marker, prefer_system_divider=True, timeout=6):
        """Best-effort sidecar: native system divider first, auto-degrade to collapsible card.

        Never raises; the main reply must not be blocked or rolled back by divider failures.
        """
        if not isinstance(chat_id, str) or not re.fullmatch(r"oc_[A-Za-z0-9_-]+", chat_id) or not isinstance(marker, dict):
            return {"emitted": False, "mode": "SKIPPED_INVALID_TARGET"}
        folded_cid, active_cid, _turns, _reason, _summary = _context_fold_marker_fields(marker)
        diag = {}
        if prefer_system_divider:
            mid = self._send_context_fold_system_divider(chat_id, marker, folded_cid, active_cid, timeout, diag)
            if mid:
                return {"emitted": True, "mode": "SYSTEM_DIVIDER", "message_id": mid}
        mid = self._send_context_fold_card(chat_id, marker, folded_cid, active_cid, timeout, diag)
        if mid:
            return {"emitted": True, "mode": "COLLAPSIBLE_CARD_FALLBACK", "message_id": mid, **diag}
        return {"emitted": False, "mode": "SKIPPED_ON_ERROR", **diag}

    def _send_context_fold_system_divider(self, chat_id, marker, folded_cid, active_cid, timeout, diag):
        zh_label, en_label = context_fold_divider_labels(marker)
        sys_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"xuanwu-ctx-sys-divider:{chat_id}:{folded_cid}:{active_cid}"))
        content = json.dumps(
            {"type": "divider", "params": {"divider_text": {"text": zh_label, "i18n_text": {"zh_CN": zh_label, "en_US": en_label}}}},
            ensure_ascii=False,
        )
        try:
            resp = self._prepared_request(
                operation="CONTEXT_DIVIDER_CREATE",
                request={"query": {"receive_id_type": "chat_id"},
                         "body": {"receive_id": chat_id, "msg_type": "system", "content": content, "uuid": sys_uuid}},
                admit=lambda: True,
                timeout=timeout,
            )
        except Exception as exc:
            diag["system_divider_error"] = type(exc).__name__
            return None
        mid = _feishu_created_message_id(resp)
        if mid is None:
            diag["system_divider_status"] = getattr(resp, "status_code", None)
            diag["system_divider_code"] = _safe_feishu_code(resp)
        return mid

    def _send_context_fold_card(self, chat_id, marker, folded_cid, active_cid, timeout, diag):
        from xcsoa_runtime.channels.feishu.composed_card import FEISHU_CARD_MAX_UTF8_BYTES, enforce_card_byte_limit
        card_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"xuanwu-ctx-card-divider:{chat_id}:{folded_cid}:{active_cid}"))
        try:
            card = enforce_card_byte_limit(build_context_fold_collapsible_card(marker), max_bytes=FEISHU_CARD_MAX_UTF8_BYTES)
            resp = self._prepared_request(
                operation="CONTEXT_DIVIDER_CARD",
                request={"query": {"receive_id_type": "chat_id"},
                         "body": {"receive_id": chat_id, "msg_type": "interactive",
                                  "content": json.dumps(card, ensure_ascii=False), "uuid": card_uuid}},
                admit=lambda: True,
                timeout=timeout,
            )
        except Exception as exc:
            diag["card_divider_error"] = type(exc).__name__
            return None
        mid = _feishu_created_message_id(resp)
        if mid is None:
            diag["card_divider_status"] = getattr(resp, "status_code", None)
            diag["card_divider_code"] = _safe_feishu_code(resp)
        return mid

    def send_live01_text(self, *, outbox, token, authority, work_id, answer,
                         live01_run=None, feedback_offer=None, book_phase=None):
        """One R3 reply in the format authorized by the registered GO."""
        require_user_outbound()
        from workers.feishu_attachment import ClientRequestNotIssued
        from xcsoa_runtime.auth import AuthContext,FeishuOwnerReplyAuthority
        from xcsoa_runtime.execution.outbox import AttemptToken,OutboxOwner,ProviderReceipt
        from scripts.studio_owner_reply import APP_ID, TENANT_ID
        from scripts.studio_service_control import BOOK_COMPLETE_CASE, _Live01Run

        if (type(live01_run) is not _Live01Run
            or type(outbox) is not OutboxOwner or type(token) is not AttemptToken
            or type(authority) is not FeishuOwnerReplyAuthority
            or not authority.bound_to_r3_capture(authority._r3_capture_owner)
            or type(answer) is not str or not answer.strip() or len(answer.encode())>28000):
            return ProviderReceipt('PROVEN_NOT_SENT')
        ctx=token.context
        if (type(ctx) is not AuthContext or ctx.chat_type!='p2p' or ctx.audience_ref!=ctx.conversation_ref
            or (ctx.binding.app_id,ctx.binding.tenant_id)!=(APP_ID,TENANT_ID)):
            return ProviderReceipt('PROVEN_NOT_SENT')
        chat=ctx.audience_ref
        book_complete = getattr(live01_run.prepared, "book_complete", False)
        if (book_complete and (book_phase not in ("PROCESSING", "FEEDBACK") or outbox.ordinary_chat_only)
                or not book_complete and book_phase is not None):
            return ProviderReceipt("PROVEN_NOT_SENT")
        card_mode = (getattr(live01_run.prepared, "feedback_window_ms", None) is not None
                     and book_phase != "PROCESSING")
        if card_mode != (feedback_offer is not None):
            return ProviderReceipt("PROVEN_NOT_SENT")
        msg_type = "text"
        content = json.dumps(dict(text=answer), ensure_ascii=False)
        payload=digest(dict(work_id=work_id,answer=answer,chat_id=chat))
        if card_mode:
            from xcsoa_runtime.channels.feishu.feishu_ws_transport import WS_BODY_HASH_DOMAIN

            if (type(feedback_offer) is not dict or not live01_run.prepared.private_trial
                    or live01_run.prepared.go["case"] != (
                        BOOK_COMPLETE_CASE if book_complete else "R3/PRIVATE-TRIAL-CARD")
                    or ctx.envelope.message.payload_hash_domain != WS_BODY_HASH_DOMAIN
                    or any(feedback_offer.get(key) != value for key, value in dict(
                        work_id=work_id, text=answer, app_id=ctx.binding.app_id,
                        tenant_id=ctx.binding.tenant_id, recipient=ctx.member_id,
                        recipient_binding_id=getattr(ctx, "recipient_binding_id", ctx.binding.binding_id),
                        audience_ref=chat, source_message_id=ctx.envelope.message.message_id,
                        source_payload_sha256=ctx.envelope.payload_hash,
                        scope_ref=live01_run.prepared.go["scope_id"],
                        go_sha256=live01_run.prepared.registered["sha256"],
                    ).items())):
                return ProviderReceipt("PROVEN_NOT_SENT")
            try:
                payload = digest(feedback_offer)
                row = outbox.inspect(ctx, token.outbox_id)
                intent = json.loads(row["intent_json"]) if row is not None else {}
                if (row is None or row["state"] != "SENDING" or row["attempt"] != 1
                        or row["subject_id"] != ctx.member_id or row["payload_hash"] != payload
                        or (intent["operation"], intent["object_id"], intent["object_version"],
                            intent["audience_ref"], intent["recipient_binding_id"], intent["payload_ref"])
                        != ("CAPTURE_REPLY", "work_reply_" + work_id, feedback_offer["work_revision"], chat,
                            feedback_offer["recipient_binding_id"], "r3-card-offer:" + payload)):
                    return ProviderReceipt("PROVEN_NOT_SENT")
                content = json.dumps(encode_card(feedback_offer, outbox_id=token.outbox_id),
                                     ensure_ascii=False, separators=(",", ":"))
                if len(content.encode()) > 30_000:
                    return ProviderReceipt("PROVEN_NOT_SENT")
                msg_type = "interactive"
            except (ValueError, KeyError, TypeError, PermissionError, sqlite3.Error):
                return ProviderReceipt("PROVEN_NOT_SENT")
        fence=(token.outbox_id,token.fencing_token)

        def current_reply(*, claim=False):
            if book_complete:
                live01_run.current_book_auxiliary(
                    self, outbox, authority, ctx, work_id, book_phase, claim=claim, outbox_id=token.outbox_id)
            else:
                live01_run.current_reply(self, outbox, authority, ctx, claim=claim)

        def current_send():
            current_reply()
            started=utc_ms(authority.clock)
            decision=authority.authorize_send(ctx,chat,payload,fence)
            return (decision.access.decision is Verdict.ALLOW
                    and authority.valid_send_decision(decision,ctx,chat,payload,fence,started))

        # Authentication is not a reply POST. Still, don't even prepare
        # credentials until the bound first Work and its one FAST call qualify.
        try:
            if not current_send():
                return ProviderReceipt('PROVEN_NOT_SENT')
            self.prepare(timeout=min(20,live01_run.remaining()))
        except Exception:
            return ProviderReceipt('PROVEN_NOT_SENT')

        def admit():
            try:
                if not current_send():
                    return False
                if book_complete:
                    outbox.enter_live01_reply_provider(token, payload_hash=payload,
                        book_run=live01_run, book_phase=book_phase, work_id=work_id)
                else:
                    outbox.enter_live01_reply_provider(token, payload_hash=payload)
                current_reply(claim=True)
                return True
            except (ValueError,PermissionError,sqlite3.Error):
                return False

        def before_post():
            try:
                return current_send()
            except (ValueError,PermissionError,sqlite3.Error):
                return False

        request=dict(query={'receive_id_type':'chat_id'},
            body=dict(receive_id=chat,msg_type=msg_type,content=content,
                uuid=str(uuid.uuid5(uuid.NAMESPACE_URL,token.outbox_id))))
        try:
            response=self._prepared_request(operation='CARD_REPLY' if card_mode else 'TEXT_REPLY',
                request=request,admit=admit,
                before_post=before_post,timeout=min(20,live01_run.remaining()))
        except ClientRequestNotIssued:
            return ProviderReceipt('PROVEN_NOT_SENT')
        except Exception:
            return ProviderReceipt('UNKNOWN')
        try:
            data=response.json();obj=data.get('data') or {};mid=obj.get('message_id')
            if (response.status_code==200 and type(data.get('code')) is int and data['code']==0
                and obj.get('chat_id')==chat and type(mid) is str
                and re.fullmatch(r'om_[A-Za-z0-9_-]+',mid)):
                return ProviderReceipt('CONFIRMED_SENT',mid,0,http_status=200)
        except Exception:
            pass
        return ProviderReceipt('UNKNOWN')

    def __call__(self,request):
        require_user_outbound()
        from scripts.studio_owner_reply import APP_ID, TENANT_ID, OWNER_IDS
        self.last_receipt=dict(outcome='PROVEN_NOT_SENT',endpoint='im.v1.message.reply',platform_calls=0)
        try:
            target=request['target'];message=target['reply_to_message_id'];card=encode_card(request)
        except Exception:return ProviderReceipt('PROVEN_NOT_SENT')
        if (not self.prepared or not self._token or self.clock()>=self._until
            or target.get('app_id')!=APP_ID or target.get('tenant_id')!=TENANT_ID
            or target.get('sender_open_id') not in OWNER_IDS
            or re.fullmatch(r'om_[A-Za-z0-9_-]+',message) is None):
            return ProviderReceipt('PROVEN_NOT_SENT')
        body=dict(msg_type='interactive',content=json.dumps(card,ensure_ascii=False),reply_in_thread=False,
            uuid=str(uuid.uuid5(uuid.NAMESPACE_URL,request['idempotency_key'])))
        update=request.get('operation')=='UPDATE_CARD'
        update_id=request.get('update_message_id')
        if update and (self.presentation!='single_card' or type(update_id) is not str or re.fullmatch(r'om_[A-Za-z0-9_-]+',update_id) is None):
            return ProviderReceipt('PROVEN_NOT_SENT')
        endpoint='im.v1.message.patch' if update else 'im.v1.message.create' if self.presentation=='single_card' else 'im.v1.message.reply'
        self.last_receipt=dict(outcome='UNKNOWN',endpoint=endpoint,platform_calls=1)
        start=time.monotonic()
        try:
            headers={'Authorization':'Bearer '+self._token}
            if update:
                response=self.session.patch('https://open.feishu.cn/open-apis/im/v1/messages/'+update_id,
                    headers=headers,json=dict(content=body['content']),timeout=20,allow_redirects=False)
            elif self.presentation=='single_card':
                response=self.session.post('https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=chat_id',
                    headers=headers,json=dict(receive_id=target['chat_id'],msg_type='interactive',content=body['content'],uuid=body['uuid']),timeout=20,allow_redirects=False)
            else:
                response=self.session.post('https://open.feishu.cn/open-apis/im/v1/messages/'+message+'/reply',
                    headers=headers,json=body,timeout=20,allow_redirects=False)
            data=response.json();obj=data.get('data') or {};mid=obj.get('message_id');chat=obj.get('chat_id')
            self.last_receipt.update(http_status=response.status_code,
                provider_code=data.get('code') if type(data.get('code')) is int else None,
                latency_seconds=round(time.monotonic()-start,6))
            if update and response.status_code==200 and type(data.get('code')) is int and data['code']==0:
                self.last_receipt.update(outcome='CONFIRMED_SENT',message_id=update_id,chat_id=target['chat_id'],
                    acknowledgement='PLATFORM_ACK_FOR_EXISTING_CARD_UPDATE_NOT_NEW_MESSAGE_ID')
                return ProviderReceipt('CONFIRMED_SENT',update_id,0)
            if (response.status_code==200 and type(data.get('code')) is int and data['code']==0
                and type(mid) is str and re.fullmatch(r'om_[A-Za-z0-9_-]+',mid)
                and chat==target['chat_id']):
                self.last_receipt.update(outcome='CONFIRMED_SENT',message_id=mid,chat_id=chat)
                return ProviderReceipt('CONFIRMED_SENT',mid,0)
        except Exception as exc:
            self.last_receipt.update(error_class=type(exc).__name__,latency_seconds=round(time.monotonic()-start,6))
        return ProviderReceipt('UNKNOWN')

    def verify_delivery(self,request,message_id):
        """Read back the exact remote message; unknown representations fail closed.

        This proves accessible bytes in the authenticated target, not human read.
        """
        if (not self.prepared or not self._token or self.clock()>=self._until
                or type(message_id) is not str or re.fullmatch(r'om_[A-Za-z0-9_-]+',message_id) is None):return False
        try:
            r=self.session.get('https://open.feishu.cn/open-apis/im/v1/messages/'+message_id,
                headers={'Authorization':'Bearer '+self._token},timeout=20,allow_redirects=False)
            data=r.json();items=(data.get('data') or {}).get('items',[])
            if r.status_code!=200 or type(data.get('code')) is not int or data['code']!=0 or len(items)!=1:return False
            item=items[0]
            if (item.get('message_id')!=message_id or item.get('chat_id')!=request['target']['chat_id']
                    or item.get('deleted') is not False or item.get('msg_type')!='interactive'):return False
            content=json.loads(item['body']['content'])
            # Accept only the exact sent plain-text card or the explicit
            # rendered plain-text form; an arbitrary nested text token could be
            # hidden metadata and does not prove visible full-page content.
            return (content==encode_card(request) or content==dict(title=request['title'],
                elements=[[dict(tag='text',text=request['text'])]]))
        except Exception:return False

    def verify_file_delivery(
        self,
        chat_id,
        message_id,
        *,
        expected_sha256,
        expected_size,
        expected_file_name=None,
        max_bytes=30_000_000,
        backoff_delays=(0.8, 1.6, 3.2),
        sleep_fn=time.sleep,
    ):
        """Read back remote Feishu file message and verify existence, msg_type=='file', size & SHA-256."""
        from xcsoa_runtime.channels.feishu.file_delivery_verifier import verify_file_delivery_with_backoff

        res = verify_file_delivery_with_backoff(
            self,
            chat_id=str(chat_id or ""),
            message_id=str(message_id or ""),
            expected_sha256=str(expected_sha256 or ""),
            expected_size=int(expected_size or 0),
            expected_file_name=expected_file_name,
            max_bytes=int(max_bytes or 30_000_000),
            backoff_delays=tuple(backoff_delays or ()),
            sleep_fn=sleep_fn,
        )
        self.last_receipt = dict(endpoint="im.v1.message.verify_file", **res)
        return res

    def send_delivery_status_notice(self, *, chat_id, text, timeout=8):
        """Send a concise honest plain-text follow-up notice when partial multi-file delivery fails after retries."""
        require_user_outbound()
        cid = str(chat_id or "").strip()
        msg = str(text or "").strip()
        if not cid or not msg:
            return None
        self.prepare(timeout=5)
        body = {
            "receive_id": cid,
            "msg_type": "text",
            "content": json.dumps({"text": msg[:4000]}, ensure_ascii=False),
        }
        return self._prepared_request(
            operation="SEND",
            request=dict(query={"receive_id_type": "chat_id"}, body=body),
            admit=lambda: True,
            timeout=timeout,
        )
