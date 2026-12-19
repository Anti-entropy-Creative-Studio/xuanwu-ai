"""Official, read-only Feishu history LIST with bounded TLS response intake.

A page is an in-memory capability of the app-bound reader that actually read
the TLS response. A stored cursor, a projected dict and an SDK WS attestation
cannot issue a history envelope.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import time
from weakref import WeakValueDictionary

from .feishu_runtime_adapter import FeishuInboundMessage
from .feishu_sandbox import _id, _json, _millis, parse_authenticated_content
from .message_resources.feishu_sdk_adapter import _history_disposition

PAGE_SIZE = 20
MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_LOOKBACK = 24 * 3600
HISTORY_DOMAIN = "FEISHU_HISTORY_ROW_SHA256"
LIST_URL = "https://open.feishu.cn/open-apis/im/v1/messages"


@dataclass(frozen=True)
class HistoryRequest:
    chat: str
    kind: str
    container: str
    start: int
    end: int
    token: str | None = None

    def params(self):
        if (self.kind not in ("chat", "thread") or not _id(self.chat) or not _id(self.container)
                or self.kind == "chat" and self.chat != self.container
                or type(self.start) is not int or type(self.end) is not int
                or not 0 <= self.start <= self.end <= self.start + MAX_LOOKBACK
                or self.token is not None and (not isinstance(self.token, str) or not 1 <= len(self.token) <= 2048)):
            raise ValueError("BOUNDED_REGISTERED_HISTORY_REQUEST_REQUIRED")
        result = dict(container_id_type=self.kind, container_id=self.container,
                      sort_type="ByCreateTimeAsc", page_size=PAGE_SIZE)
        # The official thread container does not support server time filters.
        # Keep the immutable local window in this request capability, and
        # inspect/crop every actual server page after TLS intake instead.
        if self.kind == "chat":
            result.update(start_time=str(self.start), end_time=str(self.end))
        if self.token:
            result["page_token"] = self.token
        return result


@dataclass(frozen=True, eq=False)
class HistoryPage:
    request: HistoryRequest
    rows: tuple[bytes, ...]
    token: str | None
    received_at_ms: int
    response_sha256: str
    request_id: str | None
    wire_first_created_ms: int | None = None
    wire_last_created_ms: int | None = None
    wire_root: str | None = None
    wire_row_count: int = 0
    excluded_before: int = 0
    excluded_after: int = 0


class HistoryUnavailable(RuntimeError):
    def __init__(self, retryable=False):
        super().__init__("HISTORY_TRANSPORT_UNAVAILABLE" if retryable else "HISTORY_QUERY_DENIED")
        self.retryable = retryable


class RegisteredHistoryReader:
    def __init__(self, credentials, *, app, tenant):
        from .feishu_reply_transport import FeishuReplyTransport
        if not _id(app) or not _id(tenant):
            raise ValueError("EXPLICIT_HISTORY_APP_AND_TENANT_REQUIRED")
        self.app, self.tenant = app, tenant
        self.client = FeishuReplyTransport(credentials, app_id=app, tenant_id=tenant)
        self._pages = WeakValueDictionary()

    def close(self):
        self.client.session.close()
        self._pages.clear()

    def owns(self, page, now):
        return (type(page) is HistoryPage and self._pages.get(id(page)) is page
                and page.received_at_ms <= now < page.received_at_ms + 300_000)

    def fetch(self, req, *, authorize, native_wait=None):
        params = req.params()
        authorize()
        try:
            if native_wait is None:
                self.client.prepare(timeout=4)
            else:
                native_wait(lambda: self.client.prepare(timeout=4))
        except (OSError, TimeoutError) as exc:
            raise HistoryUnavailable(True) from exc
        authorize()
        if self.client.session.trust_env is not False:
            raise PermissionError("HISTORY_NO_AMBIENT_PROXY_REQUIRED")
        # Do not pass credentials through redirects or buffer an unbounded SDK response.
        def receive():
            from urllib3.exceptions import HTTPError
            try:
                reply = self.client.session.get(LIST_URL, params=params, stream=True, allow_redirects=False,
                    timeout=(3, 3), headers={"Authorization": "Bearer " + self.client._token, "Accept-Encoding": "identity"})
                try:
                    if reply.status_code != 200:
                        raise HistoryUnavailable(reply.status_code == 429 or 500 <= reply.status_code < 600)
                    if reply.headers.get("Content-Encoding", "identity").lower() != "identity":
                        raise ValueError("HISTORY_ENCODING_UNSUPPORTED")
                    length = reply.headers.get("Content-Length")
                    if length is not None and not 0 <= int(length) <= MAX_PAGE_BYTES:
                        raise ValueError("HISTORY_PAGE_BYTES_EXCEEDED")
                    body = bytearray()
                    deadline = time.monotonic() + 10
                    while len(body) <= MAX_PAGE_BYTES:
                        if time.monotonic() >= deadline:
                            raise HistoryUnavailable(True)
                        chunk = reply.raw.read(min(65536, MAX_PAGE_BYTES + 1 - len(body)))
                        if not chunk:
                            break
                        body.extend(chunk)
                    if len(body) > MAX_PAGE_BYTES or length is not None and len(body) != int(length):
                        raise ValueError("HISTORY_PAGE_LENGTH_INVALID")
                    request_id = reply.headers.get("X-Tt-Logid")
                    return bytes(body), request_id
                finally:
                    reply.close()
            except (OSError, HTTPError, TimeoutError) as exc:
                raise HistoryUnavailable(True) from exc
        body, request_id = receive() if native_wait is None else native_wait(receive)
        authorize()
        doc = _json(bytes(body))
        if not isinstance(doc, dict) or type(doc.get("code")) is not int or doc["code"] != 0:
            raise HistoryUnavailable(isinstance(doc, dict) and doc.get("code") in (99991400, 99991401))
        data = doc.get("data")
        if not isinstance(data, dict) or type(data.get("has_more")) is not bool:
            raise ValueError("MALFORMED_HISTORY_PAGE")
        items, more = data.get("items"), data["has_more"]
        token = data.get("page_token") or None
        if (type(items) is not list or len(items) > PAGE_SIZE or more and
                (not items or type(token) is not str or not 1 <= len(token) <= 2048 or token == req.token)):
            raise ValueError("MALFORMED_HISTORY_PAGE")
        rows = []
        ids = set()
        last = -1
        first = None
        roots = set()
        before = after = 0
        for row in items:
            if type(row) is not dict or row.get("chat_id") != req.chat or not _id(row.get("message_id")):
                raise PermissionError("HISTORY_CROSS_CHAT_OR_INVALID_ID")
            if req.kind == "thread" and row.get("thread_id") != req.container:
                raise PermissionError("HISTORY_THREAD_MISMATCH")
            for name in ("thread_id", "root_id", "parent_id"):
                if row.get(name) is not None and not _id(row[name]):
                    raise ValueError("HISTORY_TOPOLOGY_INVALID")
            if row.get("parent_id") and not row.get("root_id"):
                raise ValueError("HISTORY_REPLY_ROOT_REQUIRED")
            created = _millis(row.get("create_time"))
            in_window = req.start <= created // 1000 <= req.end
            if created < last or req.kind == "chat" and not in_window:
                raise ValueError("HISTORY_SORT_OR_WINDOW_MISMATCH")
            if first is None:
                first = created
            last = created
            if row["message_id"] in ids:
                raise ValueError("DUPLICATE_MESSAGE_IN_PAGE")
            ids.add(row["message_id"])
            _history_disposition(row)
            sender_tenant = row["sender"].get("tenant_key")
            if sender_tenant is not None and sender_tenant != self.tenant:
                raise PermissionError("HISTORY_SENDER_TENANT_MISMATCH")
            if type(row.get("deleted", False)) is not bool:
                raise ValueError("HISTORY_DELETION_STATE_INVALID")
            if type(row.get("updated", False)) is not bool:
                raise ValueError("HISTORY_UPDATE_STATE_INVALID")
            updated = _millis(row["update_time"]) if row.get("update_time") else created
            if updated < created:
                raise ValueError("HISTORY_UPDATE_TIME_INVALID")
            if req.kind == "thread":
                roots.add(row.get("root_id") or row["message_id"])
                if len(roots) > 1:
                    raise PermissionError("HISTORY_THREAD_ROOT_CHANGED")
                if not in_window:
                    before += int(created // 1000 < req.start)
                    after += int(created // 1000 > req.end)
                    continue
            rows.append(json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())
        page = HistoryPage(req, tuple(rows), token if more else None,
            int(time.time() * 1000), hashlib.sha256(body).hexdigest(), request_id,
            first, last if first is not None else None, next(iter(roots), None), len(items), before, after)
        self._pages[id(page)] = page
        return page


def history_message(page, index, *, chat_type, enable_reply):
    row = _json(page.rows[index])
    sender = row["sender"]
    kind = row["msg_type"]
    if (_history_disposition(row) is not None or row.get("deleted") is True or row.get("updated") is True
            or row.get("update_time") and _millis(row["update_time"]) > _millis(row["create_time"])
            or chat_type not in ("group", "p2p")
            or kind not in ("text", "post", "image", "file", "audio", "media")):
        raise ValueError("HISTORY_USER_MESSAGE_REQUIRED")
    refs = tuple(row.get(name) or None for name in ("thread_id", "root_id", "parent_id"))
    if any(ref is not None and not _id(ref) for ref in refs):
        raise ValueError("HISTORY_TOPOLOGY_INVALID")
    content = row["body"]["content"]
    text, resources = parse_authenticated_content(dict(message_type=kind, content=content))
    mentions = row.get("mentions") or []
    if type(mentions) is not list or len(mentions) > 128:
        raise ValueError("HISTORY_MENTION_METADATA_INVALID")
    ids = []
    for mention in mentions:
        if type(mention) is not dict:
            raise ValueError("HISTORY_MENTION_METADATA_INVALID")
        if mention.get("id_type") == "open_id" and _id(mention.get("id")):
            ids.append(mention["id"])
    digest = hashlib.sha256(page.rows[index]).hexdigest()
    return FeishuInboundMessage(row["message_id"], row["chat_id"], chat_type, sender["id"],
        text, text, kind, _millis(row["create_time"]), False, resources, *refs,
        platform_update_time_ms=_millis(row["update_time"]) if row.get("update_time") else None,
        payload_hash_domain=HISTORY_DOMAIN, raw_content=content, provider_sender_ids=(("open_id", sender["id"]),),
        source_ref="feishu-message:" + row["message_id"], message_observation_sha256=digest,
        message_observation_hash_domain=HISTORY_DOMAIN, history_mention_ids=tuple(ids),
        history_reply_enabled=enable_reply), digest
