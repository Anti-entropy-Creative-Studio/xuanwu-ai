"""Injected Feishu IM SDK codec. No SDK import, client creation or auth loading.

The host supplies SDK request classes (the official builder API) and a prepared
client. Only the offline factory is used in this candidate's harness. A future
real host binding needs its own authorization and qualification; nothing here
constructs it. Resource bytes are bounded before the Raw owner sees them.
"""
from dataclasses import asdict, dataclass
import hashlib
import json
import re


#: What this transport does with a response body, measured rather than chosen.
#: ``requests``/``urllib3`` materialise the whole body before the driver's
#: ``stream.read`` runs, so a byte cap applied here bounds the *copy* handed to
#: L1 and never the network read. Declaring it lets a caller refuse bounded
#: ingress by name instead of claiming a bound it does not have.
INGRESS_CAPABILITY = "BUFFERED_BY_TRANSPORT"


class SDKIdentityScopeError(ValueError):
    """A provider ID namespace mismatch remains a hard identity rejection."""


@dataclass(frozen=True)
class SDKHistoryPage:
    container_id_type: str
    container_id: str
    page_size: int
    request_page_token: str | None
    sort_type: str | None
    start_time: str | None
    end_time: str | None
    http_status: int | None
    request_id: str | None
    response_sha256: str | None
    wire_row_count: int
    admitted_row_count: int
    excluded_row_count: int
    has_more: bool
    next_page_token: str | None
    coverage: str


@dataclass(frozen=True)
class SDKExcludedHistoryRow:
    """An attributed omission, never a member message or permission proof."""
    row_index: int
    reason_code: str
    message_id: str
    chat_id: str
    msg_type: str
    sender_type: str
    sender_id_type: str | None
    sender_id: str | None
    thread_id: str | None
    root_id: str | None
    parent_id: str | None
    page: SDKHistoryPage
    metadata_sha256: str
    hash_domain: str = "FEISHU_MEMBER_HISTORY_ROW_METADATA_V1"


@dataclass(frozen=True)
class SDKResult:
    status_code: int
    items: tuple = ()
    item: dict | None = None
    has_more: bool = False
    page_token: str | None = None
    content: bytes | None = None
    mime_type: str | None = None
    error_code: str | None = None
    retryable: bool = False
    http_status: int | None = None
    coverage: str = "COMPLETE"
    excluded_rows: tuple = ()
    page_provenance: SDKHistoryPage | None = None


def field_value(obj, name, default=None):
    return obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)


def sdk_status(response):
    status = field_value(field_value(response, "raw"), "status_code")
    code = field_value(response, "code")
    valid_http = type(status) is int and 100 <= status <= 599
    if valid_http and 200 <= status < 300 and type(code) is int and code == 0:
        return 200, None, status
    # HTTP 200 with a business error is not transport success. Keep the real
    # status separately, without interpreting unknown business codes as grants.
    return (status if valid_http and status >= 400 else 502,
            "SDK_CODE_" + str(code) if type(code) is int else "MALFORMED_SDK_RESPONSE",
            status if valid_http else None)


def message_projection(item):
    names = ("message_id", "chat_id", "root_id", "parent_id", "thread_id",
             "msg_type", "create_time", "update_time", "deleted", "updated")
    result = {name: field_value(item, name) for name in names
              if field_value(item, name) is not None}
    sender = field_value(item, "sender")
    # Sender.id in the frozen SDK is an external ID, not a display name.
    # Do not relabel a user_id/union_id as an open_id.
    id_type = field_value(sender, "id_type")
    if id_type not in (None, "open_id"):
        raise SDKIdentityScopeError("SDK_SENDER_OPEN_ID_REQUIRED")
    result["sender"] = {"id": field_value(sender, "id"),
                        "sender_type": field_value(sender, "sender_type")}
    result["body"] = {"content": field_value(field_value(item, "body"), "content")}
    if not all(type(result.get(k)) is str and result[k] for k in ("message_id", "chat_id")):
        raise ValueError("SDK_MESSAGE_ID_AND_CHAT_REQUIRED")
    if (not result["sender"]["id"] or not result["body"]["content"]
            or result["sender"]["sender_type"] not in ("user", "app")):
        raise ValueError("SDK_MESSAGE_AUTHOR_AND_BODY_REQUIRED")
    # The official Message has update_time/updated, no revision counter. Leave
    # source_revision unknown; the L1 owner, not this codec, allocates revisions.
    return result


def _system_identity_is_empty_or_app(namespace, ident):
    """v1.0.33.9 add-on: a msg_type=system row (e.g. our own CTX divider) may carry an empty
    identity or the bot's own ``cli_`` app_id; both are safe non-member system rows."""
    if ident in (None, "") and namespace in (None, ""):
        return True
    return (namespace == "app_id" and isinstance(ident, str)
            and re.fullmatch(r"cli_[A-Za-z0-9_-]+", ident) is not None)


def _history_disposition(item):
    """Recognize only the two confirmed non-person sender shapes in LIST.

    Exact GET/resource/send retain their original projection and gates. A
    malformed user, unknown sender or forged ID namespace is never omitted.
    """
    if any(type(field_value(item, k)) is not str or not field_value(item, k)
           for k in ("message_id", "chat_id", "msg_type")):
        raise ValueError("SDK_HISTORY_SOURCE_METADATA_REQUIRED")
    for name in ("thread_id", "root_id", "parent_id"):
        value = field_value(item, name)
        if value is not None and type(value) is not str:
            raise ValueError("SDK_HISTORY_TOPOLOGY_METADATA_INVALID")
    sender = field_value(item, "sender")
    kind, namespace, ident = (field_value(sender, k) for k in ("sender_type", "id_type", "id"))
    if kind == "user":
        if not ident:
            raise ValueError("SDK_MEMBER_AUTHOR_REQUIRED")
        if (namespace != "open_id" or type(ident) is not str
                or re.fullmatch(r"ou_[A-Za-z0-9_-]+", ident) is None):
            raise SDKIdentityScopeError("SDK_SENDER_OPEN_ID_REQUIRED")
        return None
    if kind == "app":
        if not ident or namespace is None:
            raise ValueError("SDK_NON_MEMBER_APP_IDENTITY_REQUIRED")
        if (namespace != "app_id" or type(ident) is not str
                or re.fullmatch(r"cli_[A-Za-z0-9_-]+", ident) is None):
            raise SDKIdentityScopeError("SDK_NON_MEMBER_APP_NAMESPACE_REQUIRED")
        return "NON_MEMBER_APP_APP_ID"
    if kind == "system":
        if field_value(item, "msg_type") == "system" and _system_identity_is_empty_or_app(namespace, ident):
            return "NON_MEMBER_SYSTEM_EMPTY_IDENTITY"
        if ident not in (None, "") or namespace not in (None, ""):
            raise SDKIdentityScopeError("SDK_NON_MEMBER_SYSTEM_IDENTITY_REQUIRED")
        if field_value(item, "msg_type") != "system":
            raise ValueError("SDK_NON_MEMBER_SYSTEM_MESSAGE_TYPE_REQUIRED")
        return "NON_MEMBER_SYSTEM_EMPTY_IDENTITY"
    if (kind == namespace == ident == "" and field_value(item, "msg_type") == "system"):
        return "NON_MEMBER_SYSTEM_EMPTY_IDENTITY"
    raise ValueError("SDK_HISTORY_SENDER_TYPE_UNSUPPORTED")


class FeishuSDKDriver:
    def __init__(self, client, models, *, max_resource_bytes, stream_transport=None):
        if client is None or models is None:
            raise ValueError("EXPLICIT_SDK_CLIENT_AND_MODELS_REQUIRED")
        if type(max_resource_bytes) is not int or not 1 <= max_resource_bytes <= 100_000_000:
            raise ValueError("EXPLICIT_RESOURCE_BYTE_LIMIT_REQUIRED")
        self.stream_transport = stream_transport
        self.client = client
        self.models = models
        self.max_resource_bytes = max_resource_bytes

    def ingress_capability(self):
        """Only the attached streaming HTTP transport bounds ingress before buffering."""
        return "CHUNKED" if self.stream_transport is not None else INGRESS_CAPABILITY

    @classmethod
    def offline(cls, client, models, *, max_resource_bytes):
        if getattr(client, "isolation_mode", None) != "LOCAL_SYNTHETIC_ONLY":
            raise ValueError("OFFLINE_SDK_CLIENT_REQUIRED")
        return cls(client, models, max_resource_bytes=max_resource_bytes)

    def request(self, name, **values):
        builder = getattr(self.models, name).builder()
        for key, value in values.items():
            if value is not None:
                builder = getattr(builder, key)(value)
        return builder.build()

    @staticmethod
    def _no_token(token):
        if token is not None:
            raise ValueError("HOST_OWNED_SDK_OPTIONS_ONLY")

    def list_messages(self, container_id_type, container_id, page_size=20,
                      page_token=None, sort_type="ByCreateTimeAsc",
                      start_time=None, end_time=None, token=None):
        self._no_token(token)
        if (container_id_type not in ("chat", "thread") or not container_id
                or type(page_size) is not int or not 1 <= page_size <= 50):
            raise ValueError("BOUNDED_HISTORY_CONTAINER_REQUIRED")
        req = self.request("ListMessageRequest", container_id_type=container_id_type,
                           container_id=container_id, page_size=page_size,
                           page_token=page_token, sort_type=sort_type,
                           start_time=str(start_time) if start_time is not None else None,
                           end_time=str(end_time) if end_time is not None else None)
        try:
            response = self.client.im.v1.message.list(req)
        except Exception:
            return SDKResult(503, error_code="SDK_LIST_TRANSPORT_UNAVAILABLE", retryable=True, coverage="PARTIAL")
        status, error, http = sdk_status(response)
        if error:
            return SDKResult(status, error_code=error, http_status=http, coverage="PARTIAL")
        data = field_value(response, "data")
        items = field_value(data, "items")
        more = field_value(data, "has_more")
        cursor = field_value(data, "page_token")
        if (not isinstance(items, (list, tuple)) or type(more) is not bool
                or cursor is not None and type(cursor) is not str):
            return SDKResult(502, error_code="MALFORMED_SDK_PAGE", http_status=http, coverage="PARTIAL")
        try:
            projected, omitted = [], []
            identities = {}
            for index, item in enumerate(items):
                reason = _history_disposition(item)
                message_id = field_value(item, "message_id")
                identity = (field_value(field_value(item, "sender"), "sender_type"),
                            field_value(field_value(item, "sender"), "id_type"),
                            field_value(field_value(item, "sender"), "id"))
                if message_id in identities and identities[message_id] != identity:
                    raise ValueError("SDK_HISTORY_CONFLICTING_SENDER_IDENTITIES")
                identities[message_id] = identity
                if reason:
                    omitted.append((index, reason, item))
                else:
                    projected.append(message_projection(item))
        except SDKIdentityScopeError:
            raise
        except (ValueError, TypeError, AttributeError):
            # A malformed later page is incomplete history. Let the existing
            # discovery owner retain earlier pages and report PARTIAL.
            return SDKResult(502, error_code="SDK_MESSAGE_PROJECTION_INVALID", http_status=http, coverage="PARTIAL")
        raw = field_value(response, "raw")
        headers = field_value(raw, "headers", {}) or {}
        request_id = next((v for k, v in headers.items()
                           if k.lower() in ("x-tt-logid", "x-request-id") and type(v) is str), None)
        body = field_value(raw, "content")
        coverage = "PARTIAL" if omitted or more or page_token else "COMPLETE"
        page = SDKHistoryPage(container_id_type, container_id, page_size, page_token,
            field_value(req, "sort_type"), field_value(req, "start_time"), field_value(req, "end_time"),
            http, request_id, hashlib.sha256(body).hexdigest() if type(body) is bytes else None,
            len(items), len(projected), len(omitted), more, cursor, coverage)
        excluded = []
        for index, reason, item in omitted:
            sender = field_value(item, "sender")
            metadata = {k: field_value(item, k) for k in (
                "message_id", "chat_id", "msg_type", "thread_id", "root_id", "parent_id")}
            metadata.update(row_index=index, reason_code=reason,
                sender_type=field_value(sender, "sender_type"), sender_id_type=field_value(sender, "id_type"),
                sender_id=field_value(sender, "id"))
            digest = hashlib.sha256(json.dumps(dict(metadata, page=asdict(page),
                hash_domain="FEISHU_MEMBER_HISTORY_ROW_METADATA_V1"), sort_keys=True,
                ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
            excluded.append(SDKExcludedHistoryRow(**metadata, page=page, metadata_sha256=digest))
        return SDKResult(200, items=tuple(projected), has_more=more, page_token=cursor,
            http_status=http, coverage=coverage, excluded_rows=tuple(excluded), page_provenance=page)

    def get_message(self, message_id, token=None):
        self._no_token(token)
        req = self.request("GetMessageRequest", message_id=message_id)
        try:
            response = self.client.im.v1.message.get(req)
        except Exception:
            return SDKResult(503, error_code="SDK_GET_TRANSPORT_UNAVAILABLE", retryable=True)
        status, error, http = sdk_status(response)
        if error:
            return SDKResult(status, error_code=error, http_status=http)
        items = field_value(field_value(response, "data"), "items")
        if not isinstance(items, (list, tuple)) or len(items) != 1:
            return SDKResult(502, error_code="EXACT_ORIGINAL_MESSAGE_REQUIRED", http_status=http)
        try:
            item = message_projection(items[0])
        except SDKIdentityScopeError:
            raise
        except (ValueError, TypeError, AttributeError):
            return SDKResult(502, error_code="SDK_MESSAGE_PROJECTION_INVALID", http_status=http)
        if item["message_id"] != message_id:
            return SDKResult(502, error_code="ORIGINAL_MESSAGE_ID_MISMATCH", http_status=http)
        return SDKResult(200, item=item, http_status=http)

    def get_message_resource(self, message_id, file_key, resource_type, token=None):
        self._no_token(token)
        if resource_type not in ("image", "file"):
            raise ValueError("SDK_RESOURCE_TYPE_REQUIRED")
        if self.stream_transport is not None:
            from .resource_downloader import BoundedIngressHold, IngressPolicy, read_bounded, resource_url
            policy = IngressPolicy(max_bytes=self.max_resource_bytes, authorized_origin=('https','open.feishu.cn',443),
                                   allow_same_origin_redirect=False)
            try:
                bounded = read_bounded(self.stream_transport, resource_url(message_id, file_key, resource_type),
                    policy=policy, environ={} if self.stream_transport.session.trust_env is False else None)
            except BoundedIngressHold as exc:
                return SDKResult(413 if exc.reason_code in ('BODY_EXCEEDS_CAP','DECLARED_LENGTH_EXCEEDS_CAP') else 503,
                                 error_code=exc.reason_code)
            return SDKResult(200, content=bounded.content, http_status=200)
        req = self.request("GetMessageResourceRequest", message_id=message_id,
                           file_key=file_key, type=resource_type)
        try:
            response = self.client.im.v1.message_resource.get(req)
        except Exception:
            return SDKResult(503, error_code="SDK_RESOURCE_TRANSPORT_UNAVAILABLE", retryable=True)
        status, error, http = sdk_status(response)
        if error:
            return SDKResult(status, error_code=error, http_status=http)
        stream = field_value(response, "file")
        if not callable(getattr(stream, "read", None)):
            return SDKResult(502, error_code="SDK_BINARY_STREAM_REQUIRED", http_status=http)
        # The resource stream is a host-owned handle: close it exactly once on
        # success, empty/oversize, read failure and cancellation alike. A close
        # failure never upgrades the result to success nor masks a read error.
        try:
            try:
                body = stream.read(self.max_resource_bytes + 1)
            except Exception:
                return SDKResult(503, error_code="SDK_RESOURCE_STREAM_READ_FAILED",
                                 http_status=http, retryable=True)
        finally:
            closer = getattr(stream, "close", None)
            if callable(closer):
                try:
                    closer()
                except Exception:
                    pass
        if type(body) is not bytes or not 1 <= len(body) <= self.max_resource_bytes:
            return SDKResult(413, error_code="RESOURCE_EMPTY_OR_OVER_LIMIT", http_status=http)
        headers = field_value(field_value(response, "raw"), "headers", {}) or {}
        mime = next((v for k, v in headers.items() if k.lower() == "content-type"), None)
        return SDKResult(200, content=body, mime_type=mime, http_status=http)
