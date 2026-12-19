"""W10: Feishu SDK WebSocket transport (long connection) for M4 ingress.

Two transports, two different proofs — never one standing in for the other
----------------------------------------------------------------------------
``WEBHOOK``
    The frame arrives as an HTTP POST. ``EventDispatcherHandler.do(RawRequest)``
    verifies the request signature, the verification token and freshness before
    dispatch (see ``lark_channel.event.dispatcher_handler.do``). The product
    verifies the same HMAC itself in ``FeishuCaptureAdapter.accept``.

``WEBSOCKET``
    The SDK's long connection is authenticated once, with the app credentials,
    when the connection is established. Frames arrive over that socket and are
    handed to ``EventDispatcherHandler._do_without_validation(bytes)`` — there is
    **no HTTP signature and no verification token on the frame**. Reusing the
    webhook signature check here would be a fabricated proof.

So this module states the WebSocket proof explicitly and narrowly:

    the frame was produced by an SDK client this Host holds, for app ``X``,
    on a connection this Host opened at time ``T``.

It then requires the frame's own ``header.app_id`` / ``header.tenant_key`` to
match the binding (``map_feishu_event`` enforces this), so a frame for another
app or tenant is refused. Everything after that is shared with the webhook path:
the same ``FeishuCaptureAdapter``, the same M03 authority, the same coordinator,
the same L1 Raw.

No SDK import happens at module load: the main interpreter has no
``lark_channel`` and must still be able to import this module to report
``SDK_NOT_AVAILABLE``.
"""
from __future__ import annotations

from contextlib import nullcontext
import hashlib
import weakref
from dataclasses import dataclass, field
from typing import Callable, Optional

from xcsoa_runtime.auth import AccessDenied, FeishuCaptureBinding, Verdict, identifier
from xcsoa_runtime.channels.feishu.feishu_sandbox import SandboxRejected

def _observe_sdk_coroutines(client):
    """Keep the actual coroutines created by this SDK client on its own loop."""
    records = weakref.WeakKeyDictionary()
    client._studio_owned_coroutines = records

    def observe(name, original):
        def call(*args, **kwargs):
            coroutine = original(*args, **kwargs)
            connection = kwargs.get('conn', args[0] if args else None)
            records[coroutine] = (name, connection)
            return coroutine
        return call

    for name in ('_receive_message_loop', '_handle_message', '_handle_message_with_limit'):
        original = getattr(client, name, None)
        if original is not None:
            setattr(client, name, observe(name, original))


def _owns_sdk_task(client, task, names, *, connection=None):
    if task is None or task.get_loop() is not client._loop:
        return False
    record = getattr(client, '_studio_owned_coroutines', {}).get(task.get_coro())
    return record is not None and record[0] in names and (connection is None or record[1] is connection)


LIVE01_PROMPT = "你好，你现在可以帮我做什么？"

TRANSPORT_WEBSOCKET = "WEBSOCKET"
TRANSPORT_WEBHOOK = "WEBHOOK"

# The authenticated payload hash covers the event body bytes, which are the
# same bytes on both transports. Keeping one domain is deliberate: a replay of
# the same event over the other transport must resolve as DUPLICATE, not as an
# L1 AUTHENTICATED_DELIVERY_CONFLICT. Transport is a delivery fact recorded in
# the M4 ledger and the attestation, not a source-identity fact.
WS_BODY_HASH_DOMAIN = "PLATFORM_BODY_BYTES_SHA256"
WS_DISPATCHER_ENTRY = "_do_without_validation"
SDK_CLIENT_MODULE = "lark_channel.ws.client"

SITE_INSTALLED = "INSTALLED_SITE"
SITE_TEST_DOUBLE = "TEST_DOUBLE"

PROOF_LONG_CONNECTION = "WS_SDK_LONG_CONNECTION"
PROOF_TEST_DOUBLE = "WS_SDK_TEST_DOUBLE"

SDK_SITE_PINS = ("lark_channel/__init__.py", "lark_channel/ws/client.py",
                 "lark_channel/event/dispatcher_handler.py")

_MAX_FRAME_BYTES = 1048576
_DEFAULT_CONNECTION_AGE_MS = 86_400_000


class WebSocketProvenanceError(SandboxRejected):
    """Raised when a WS frame cannot be attributed to a live, held SDK client."""


@dataclass(frozen=True)
class SdkSiteFacts:
    """Digests of the SDK site that actually delivered the frames."""
    module: str
    init_sha256: str
    client_sha256: str
    source: str

    def __post_init__(self) -> None:
        for value in (self.init_sha256, self.client_sha256):
            if (type(value) is not str or len(value) != 64
                    or any(c not in "0123456789abcdef" for c in value)):
                raise WebSocketProvenanceError("SDK_SITE_DIGEST_INVALID")
        if self.source not in (SITE_INSTALLED, SITE_TEST_DOUBLE):
            raise WebSocketProvenanceError("SDK_SITE_SOURCE_INVALID")

    def to_dict(self) -> dict:
        return {"module": self.module, "init_sha256": self.init_sha256,
                "client_sha256": self.client_sha256, "source": self.source}


def read_sdk_site_facts() -> SdkSiteFacts:
    """Digest the installed SDK site. Raises when the SDK is absent."""
    import importlib
    import pathlib

    try:
        package = importlib.import_module("lark_channel")
        client = importlib.import_module(SDK_CLIENT_MODULE)
        init_path = pathlib.Path(package.__file__)
        client_path = pathlib.Path(client.__file__)
        return SdkSiteFacts(
            module="lark_channel",
            init_sha256=hashlib.sha256(init_path.read_bytes()).hexdigest(),
            client_sha256=hashlib.sha256(client_path.read_bytes()).hexdigest(),
            source=SITE_INSTALLED)
    except Exception as exc:
        raise WebSocketProvenanceError(
            f"SDK_SITE_UNAVAILABLE:{type(exc).__name__}") from None


def read_pinned_sdk_site_facts(site, *, interpreter, interpreter_sha256, sdk_sha256):
    """Read the Operator's exact on-disk site without importing the SDK.

    The SDK installs an event loop when imported. The transport owner must
    import it on its own thread, so a site qualification does not import it,
    activate a virtualenv or imply that a socket has opened.
    """
    import sys
    from pathlib import Path

    root = Path(site)
    if not root.is_absolute() or root.resolve() != root or not root.is_dir():
        raise WebSocketProvenanceError("PINNED_SDK_SITE_PATH_REQUIRED")
    if type(sdk_sha256) is not dict or set(sdk_sha256) != set(SDK_SITE_PINS):
        raise WebSocketProvenanceError("EXACT_SDK_SITE_PINS_REQUIRED")
    binary = Path(sys.executable).resolve()
    if Path(interpreter) != binary or hashlib.sha256(binary.read_bytes()).hexdigest() != interpreter_sha256:
        raise WebSocketProvenanceError("SDK_INTERPRETER_PIN_MISMATCH")
    for rel in SDK_SITE_PINS:
        path = root / rel
        if path.resolve() != path or not path.is_file():
            raise WebSocketProvenanceError("PINNED_SDK_SOURCE_FILE_REQUIRED:" + rel)
        if hashlib.sha256(path.read_bytes()).hexdigest() != sdk_sha256[rel]:
            raise WebSocketProvenanceError("SDK_SITE_PIN_MISMATCH:" + rel)
        module = rel.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
        imported = sys.modules.get(module)
        if imported is not None and getattr(imported, "__file__", None) != str(path):
            raise WebSocketProvenanceError("SDK_IMPORTED_SITE_MISMATCH:" + rel)
    return SdkSiteFacts("lark_channel", sdk_sha256[SDK_SITE_PINS[0]],
                        sdk_sha256[SDK_SITE_PINS[1]], SITE_INSTALLED)


@dataclass(frozen=True)
class WebSocketTransportAttestation:
    """Host-owned statement about the connection a frame arrived on.

    ``signature_verified`` is always ``False`` and is checked as such: a
    WebSocket frame carries no HTTP signature, and claiming one would be a lie
    the rest of the system would believe.
    """
    app_id: str
    connection_id: str
    established_at_ms: int
    sdk: SdkSiteFacts
    proof: str
    signature_verified: bool = False
    transport: str = TRANSPORT_WEBSOCKET
    dispatcher_entry: str = WS_DISPATCHER_ENTRY
    client_ref: object = field(default=None, repr=False, compare=False)
    frame_observed_at_ms: int | None = None

    def to_dict(self) -> dict:
        return {"transport": self.transport, "app_id": self.app_id,
                "connection_id": self.connection_id,
                "established_at_ms": self.established_at_ms,
                "sdk": self.sdk.to_dict(), "proof": self.proof,
                "signature_verified": self.signature_verified,
                "dispatcher_entry": self.dispatcher_entry,
                **({"frame_observed_at_ms": self.frame_observed_at_ms} if self.frame_observed_at_ms is not None else {})}


def issue_websocket_attestation(client, *, connection_id: str,
                                established_at_ms: int,
                                sdk_facts: Optional[SdkSiteFacts] = None,
                                require_installed_site: bool = True,
                                frame_socket=None,
                                clock: Callable[[], int] | None = None
                                ) -> WebSocketTransportAttestation:
    """Bind an attestation to one live SDK client object.

    The client must be the SDK's own ``Client`` (module + class), so a caller
    cannot mint a transport proof from a bare string or a look-alike object.
    """
    module = type(client).__module__
    if not module.startswith("lark_channel.ws.") or type(client).__name__ != "Client":
        raise WebSocketProvenanceError("SDK_WS_CLIENT_REQUIRED")
    handler = getattr(client, "_event_handler", None)
    if handler is None or not callable(getattr(handler, WS_DISPATCHER_ENTRY, None)):
        raise WebSocketProvenanceError("SDK_WS_DISPATCHER_ENTRY_MISSING")
    app_id = getattr(client, "_app_id", None)
    if not identifier(app_id):
        raise WebSocketProvenanceError("SDK_WS_APP_ID_UNREADABLE")
    if type(connection_id) is not str or not connection_id.strip():
        raise WebSocketProvenanceError("WS_CONNECTION_ID_REQUIRED")
    if type(established_at_ms) is not int or established_at_ms < 0:
        raise WebSocketProvenanceError("WS_CONNECTION_TIME_REQUIRED")

    facts = sdk_facts if sdk_facts is not None else read_sdk_site_facts()
    if type(facts) is not SdkSiteFacts:
        raise WebSocketProvenanceError("SDK_SITE_FACTS_REQUIRED")
    if require_installed_site and facts.source != SITE_INSTALLED:
        raise WebSocketProvenanceError("SDK_INSTALLED_SITE_REQUIRED")
    if clock is not None:
        now = clock()
        if established_at_ms > now:
            raise WebSocketProvenanceError("WS_CONNECTION_TIME_IN_FUTURE")

    observed = None
    if frame_socket is not None:
        if (clock is None or getattr(client, "_conn", None) is not frame_socket
                or getattr(client, "_conn_id", None) != connection_id):
            raise WebSocketProvenanceError("ACTIVE_FRAME_SOCKET_REQUIRED")
        observed = now

    return WebSocketTransportAttestation(
        frame_observed_at_ms=observed, app_id=app_id, connection_id=connection_id,
        established_at_ms=established_at_ms, sdk=facts,
        proof=(PROOF_LONG_CONNECTION if facts.source == SITE_INSTALLED
               else PROOF_TEST_DOUBLE),
        client_ref=weakref.ref(client))


def verify_websocket_attestation(attestation, *, binding: FeishuCaptureBinding,
                                 now_ms: int,
                                 max_connection_age_ms: int = _DEFAULT_CONNECTION_AGE_MS
                                 ) -> WebSocketTransportAttestation:
    """Fail closed unless this is a genuine WS attestation for this binding."""
    if type(binding) is not FeishuCaptureBinding:
        raise WebSocketProvenanceError("ORIGINAL_CAPTURE_BINDING_REQUIRED")
    return verify_websocket_app_attestation(attestation, app_id=binding.app_id, now_ms=now_ms,
                                             max_connection_age_ms=max_connection_age_ms)


def verify_websocket_app_attestation(attestation, *, app_id: str, now_ms: int,
                                     max_connection_age_ms: int = _DEFAULT_CONNECTION_AGE_MS
                                     ) -> WebSocketTransportAttestation:
    """Verify the held WebSocket independently of any content or chat admission."""
    if type(attestation) is not WebSocketTransportAttestation:
        raise WebSocketProvenanceError("WS_TRANSPORT_ATTESTATION_REQUIRED")
    if attestation.transport != TRANSPORT_WEBSOCKET:
        raise WebSocketProvenanceError("WS_TRANSPORT_MISMATCH")
    if attestation.dispatcher_entry != WS_DISPATCHER_ENTRY:
        raise WebSocketProvenanceError("WS_DISPATCHER_ENTRY_MISMATCH")
    if attestation.signature_verified is not False:
        # A WebSocket frame cannot carry an HTTP signature. Anyone claiming one
        # is either confused or forging transport provenance.
        raise WebSocketProvenanceError("WS_SIGNATURE_CLAIM_REJECTED")
    if attestation.app_id != app_id:
        raise WebSocketProvenanceError("WS_APP_MISMATCH")
    if type(now_ms) is not int or now_ms < 0:
        raise WebSocketProvenanceError("WS_CLOCK_REQUIRED")
    witnessed = attestation.frame_observed_at_ms
    if witnessed is not None and (type(witnessed) is not int or witnessed < attestation.established_at_ms):
        raise WebSocketProvenanceError("WS_FRAME_BEFORE_CONNECTION")
    age = now_ms - (attestation.established_at_ms if witnessed is None else witnessed)
    if age < 0:
        raise WebSocketProvenanceError("WS_CONNECTION_TIME_IN_FUTURE")
    if age > max_connection_age_ms:
        raise WebSocketProvenanceError("WS_CONNECTION_ATTESTATION_STALE")
    client = attestation.client_ref() if callable(attestation.client_ref) else None
    if client is None:
        raise WebSocketProvenanceError("WS_CLIENT_NO_LONGER_HELD")
    return attestation


@dataclass(frozen=True)
class TransportCapability:
    transport: str
    entry: str
    signature_verified: bool
    available: bool
    detail: str

    def to_dict(self) -> dict:
        return {"transport": self.transport, "entry": self.entry,
                "signature_verified": self.signature_verified,
                "available": self.available, "detail": self.detail}


def probe_transport_capabilities() -> dict:
    """Read-only report of the SDK transports this interpreter can actually use."""
    try:
        import importlib
        handler = importlib.import_module("lark_channel.event.dispatcher_handler")
        ws_client = importlib.import_module(SDK_CLIENT_MODULE)
    except Exception as exc:
        return {"status": "SDK_NOT_AVAILABLE",
                "error_class": type(exc).__name__,
                "transports": [
                    TransportCapability(TRANSPORT_WEBHOOK, "EventDispatcherHandler.do",
                                        True, False, "SDK absent").to_dict(),
                    TransportCapability(TRANSPORT_WEBSOCKET, WS_DISPATCHER_ENTRY,
                                        False, False, "SDK absent").to_dict()],
                "sdk_facts": None}

    dispatcher = getattr(handler, "EventDispatcherHandler", None)
    webhook_ok = dispatcher is not None and callable(getattr(dispatcher, "do", None))
    ws_ok = (dispatcher is not None
             and callable(getattr(dispatcher, WS_DISPATCHER_ENTRY, None))
             and getattr(ws_client, "Client", None) is not None)
    try:
        facts = read_sdk_site_facts().to_dict()
    except Exception as exc:
        facts = {"error_class": type(exc).__name__}
    return {"status": "SDK_PRESENT",
            "transports": [
                TransportCapability(TRANSPORT_WEBHOOK, "EventDispatcherHandler.do(RawRequest)",
                                    True, webhook_ok,
                                    "HTTP signature + verification token verified in do()").to_dict(),
                TransportCapability(TRANSPORT_WEBSOCKET, WS_DISPATCHER_ENTRY, False, ws_ok,
                                    "long connection authenticated once with app credentials; "
                                    "frames carry no signature").to_dict()],
            "sdk_facts": facts}


class FeishuWebSocketHost:
    """One bounded Host entry for the SDK long connection.

    The Host owns the SDK client, so it alone can mint the transport
    attestation. Every frame goes through the same coordinator the webhook Host
    uses; there is no second Controller, no second Raw writer and no model call
    here.
    """

    def __init__(self, *, coordinator, client, connection_id: str,
                 now_ms: Callable[[], int], sdk_facts: Optional[SdkSiteFacts] = None,
                 require_installed_site: bool = True, max_frames: int = 1_000_000,
                 allow_real_connect: bool = False, scope_ingress=None, offer_to_owner=None) -> None:
        if coordinator is None:
            raise WebSocketProvenanceError("ORIGINAL_COORDINATOR_REQUIRED")
        if type(max_frames) is not int or max_frames < 1:
            raise WebSocketProvenanceError("BOUNDED_FRAME_LIMIT_REQUIRED")
        if not callable(now_ms):
            raise WebSocketProvenanceError("CLOCK_REQUIRED")
        self.coordinator = coordinator
        self._offer_to_owner = offer_to_owner
        self._scope_ingress = scope_ingress if scope_ingress is not None else nullcontext
        self.client = client
        self.max_frames = max_frames
        self.frames = 0
        self.rejected = 0
        self.results: list = []
        self._now_ms = now_ms
        # The legacy argument keeps frame-only callers source-compatible.
        # Only the original Host's registered attempt can authorize connect.
        self._start_binding = None
        # The handler must exist before the attestation: the attestation cites
        # the dispatcher entry that will actually deliver the frames.
        if getattr(client, "_event_handler", None) is None:
            client._event_handler = self.event_handler()
        self.attestation = issue_websocket_attestation(
            client, connection_id=connection_id, established_at_ms=now_ms(),
            sdk_facts=sdk_facts, require_installed_site=require_installed_site,
            clock=now_ms)

    # -- SDK wiring ---------------------------------------------------
    def event_handler(self):
        """Object handed to ``lark_channel.ws.Client(event_handler=...)``.

        The SDK calls ``_do_without_validation(payload)`` for every long
        connection frame; we capture the exact bytes and stop there. No model
        prompt, no reply and no old-bot callback is reachable from here.
        """
        host = self

        class _Handler:
            def _do_without_validation(self, payload):
                host.accept_frame(payload)
                return None

            def do(self, request):  # webhook entry is deliberately unavailable here
                raise WebSocketProvenanceError("WS_HOST_REJECTS_HTTP_WEBHOOK_ENTRY")

            def do_without_validation(self, payload):
                host.accept_frame(payload)
                return None

        return _Handler()

    def connect(self) -> None:
        """Consume the original Host's current, one-use start attempt."""
        from xcsoa_runtime.workspace.live_pipeline_host import LivePipelineHost

        binding = self._start_binding
        if binding is None or type(binding[0]) is not LivePipelineHost:
            raise WebSocketProvenanceError("REAL_WS_CONNECT_REQUIRES_NAMED_GATE")
        host, scope = binding
        client = host._consume_websocket_start(scope, self)
        client.start()

    @classmethod
    def capture_first_live01(cls, run):
        """Lowest real socket entry for the registered Operator's single J01 run.

        No writes/model calls here. A local HTTP callback or a frame-only Host
        cannot produce this witness. The original Owner holds the SDK client and
        drains its dedicated loop before the authenticated bytes can enter M4.
        """
        from scripts.studio_service_control import _Live01Run
        if type(run) is not _Live01Run:
            raise WebSocketProvenanceError("REAL_WS_CONNECT_REQUIRES_NAMED_GATE")
        return cls._open_registered_socket(run)

    @classmethod
    def capture_registered_r3(cls, run):
        """Use the same installed SDK lifecycle for an exact inbound-only R3 GO."""
        from scripts.studio_r3_ingress import RegisteredR3Ingress
        if type(run) is not RegisteredR3Ingress:
            raise WebSocketProvenanceError("REAL_WS_CONNECT_REQUIRES_NAMED_GATE")
        return cls._open_registered_socket(run)

    @classmethod
    def _open_registered_socket(cls, run):
        import asyncio
        import importlib
        import math
        import sys

        from scripts.p6_live_read import close_owned_sdk_loop
        from scripts.studio_r3_ingress import RegisteredR3Ingress
        from scripts.studio_service_control import _Live01Run

        if type(run) not in (_Live01Run, RegisteredR3Ingress):
            raise WebSocketProvenanceError("REAL_WS_CONNECT_REQUIRES_NAMED_GATE")
        run.current(epoch=True)
        if run._socket_attempted:
            raise WebSocketProvenanceError("LIVE01_SOCKET_ALREADY_ATTEMPTED")
        loop = asyncio.new_event_loop()
        sdk = client = None
        prior_loop = None
        old_logger = None
        socket_seen = receiver = None
        task_failures = []
        def async_error(_loop, detail):
            # Keep typed evidence, never an SDK URL, exception message or frame.
            item = detail.get("task", detail.get("future"))
            coro = item.get_coro() if isinstance(item, asyncio.Task) else None
            cause = detail.get("exception")
            task_failures.append(dict(coroutine=getattr(coro, "__name__", None),
                                      error=type(cause).__name__ if cause is not None else None))

        loop.set_exception_handler(async_error)
        site = run.prepared.site["sdk_site"]
        old_path = list(sys.path)
        try:
            # Use the same SDK module as the original Operator, at the exact
            # vetted site. Its async methods use a module-global loop.
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                pass
            else:
                raise WebSocketProvenanceError("LIVE01_SDK_DEDICATED_LOOP_REQUIRED")
            sys.path.insert(0, site)
            asyncio.set_event_loop(loop)
            sdk = importlib.import_module(SDK_CLIENT_MODULE)
            prior_loop = sdk.loop
            if prior_loop is not loop and not prior_loop.is_closed() and (
                    prior_loop.is_running() or asyncio.all_tasks(prior_loop)):
                raise WebSocketProvenanceError("LIVE01_SDK_LOOP_IN_USE")
            sdk.loop = loop
            old_logger = (sdk.logger.disabled, sdk.logger.level)
            # SDK diagnostics may contain the authenticated WS URL. Keep the
            # Operator's typed errors, never unredacted upstream URL/frames.
            sdk.logger.disabled = True
            run.current(epoch=True)
            client = run.owners.client_factory(run.owner.binding, sdk)
            if (type(client) is not sdk.Client or client._loop is not loop
                    or client._conn is not None or client._event_handler is not None
                    or client._auto_reconnect is not False
                    or client._domain != "https://open.feishu.cn"
                    or client._proxy_url is not None or client._trust_env_proxy is not False
                    or not client._security.is_strict or client._security.allow_insecure_ws
                    or client._security.allow_local_insecure_ws
                    or type(client._handshake_timeout) not in (int, float)
                    or not math.isfinite(client._handshake_timeout)
                    or not 0 < client._handshake_timeout <= 8):
                raise WebSocketProvenanceError("LIVE01_EXACT_BOUNDED_INSTALLED_CLIENT_REQUIRED")
            _observe_sdk_coroutines(client)
            run._sdk_client = client  # keep the attestation's private weakref alive after shutdown
            facts = None
            active = True
            outcome = loop.create_future()

            class Handler:
                def _do_without_validation(self, payload):
                    if not active or outcome.done() or socket_seen is None or facts is None:
                        return None
                    if (client._conn is not socket_seen or client._event_handler is not self
                            or asyncio.get_running_loop() is not loop):
                        outcome.set_exception(WebSocketProvenanceError("LIVE01_SDK_CONNECTION_CHANGED"))
                        return None
                    if type(payload) is not bytes or not 1 <= len(payload) <= _MAX_FRAME_BYTES:
                        return None
                    try:
                        now = (run._transport_now_ms()
                               if type(run) is _Live01Run and run.prepared.private_trial
                               else run.owner._now())
                        proof = issue_websocket_attestation(
                            client, connection_id=client._conn_id, established_at_ms=now, sdk_facts=facts)
                        if type(run) is _Live01Run and run.prepared.feedback_window_ms is not None:
                            from sqlite3 import Error as SQLiteError
                            from lark_channel import EventDispatcherHandler
                            from lark_channel.event.callback.model.p2_card_action_trigger import P2CardActionTriggerResponse
                            from xcsoa_runtime.channels.feishu.feishu_sandbox import _json

                            data = _json(payload)
                            header = data.get("header") if type(data) is dict else None
                            if type(header) is dict and header.get("event_type") == "card.action.trigger":
                                def on_card(_typed_event):
                                    try:
                                        response = run.witness_card_callback(payload, proof)
                                    except (AccessDenied, SandboxRejected, WebSocketProvenanceError,
                                            OSError, ValueError, SQLiteError):
                                        toast = {"type": "error", "content": "当前无法确认此反馈"}
                                    else:
                                        content = "反馈已记录" if response["status"] == "RECORDED" else "反馈已记录，请勿重复"
                                        toast = {"type": "success", "content": content}
                                    return P2CardActionTriggerResponse({"toast": toast})

                                dispatcher = (EventDispatcherHandler.builder("", "")
                                              .register_p2_card_action_trigger(on_card).build())
                                return dispatcher._do_without_validation(payload)
                            if getattr(run, "_card_feedback_window", None) is not None:
                                return None
                        event = run.witness_event(payload, proof)
                    except (AccessDenied, SandboxRejected, WebSocketProvenanceError):
                        # Unrelated traffic is dropped without retaining bytes.
                        return None
                    except Exception as exc:
                        if type(run) is RegisteredR3Ingress:
                            run.life.state["handler_failure_class"] = type(exc).__name__
                            detail = str(exc)
                            if detail.isascii() and len(detail) <= 96 and detail.replace("_", "").replace(":", "").isalnum():
                                run.life.state["handler_failure_code"] = detail
                            run.life._write()
                        outcome.set_exception(exc)
                        return None
                    if event is not None:
                        outcome.set_result(event)
                    return None

            client._event_handler = Handler()

            async def listen():
                nonlocal facts, socket_seen, receiver
                # Re-check here, immediately at the actual SDK call, rather
                # than trusting a previously rendered approval or bool.
                facts = run.ready_to_connect(client)
                remaining = run.remaining()
                if remaining <= client._handshake_timeout:
                    raise WebSocketProvenanceError("LIVE01_INSUFFICIENT_CONNECT_WINDOW")
                # Observe this connection on the same task that opens it,
                # before the SDK's scheduled receive loop can run.
                async with asyncio.timeout(min(remaining, 16)):
                    await client._connect()
                socket_seen = client._conn
                if socket_seen is None:
                    raise WebSocketProvenanceError("LIVE01_SDK_CONNECT_NOT_ESTABLISHED")
                # The SDK starts the receiver with create_task and does not
                # retain it. Keep the one exact task alive even when its recv
                # awaits a future that has no other owner.
                readers = [task for task in asyncio.all_tasks(loop)
                    if _owns_sdk_task(client, task, ('_receive_message_loop',), connection=socket_seen)]
                if len(readers) != 1:
                    raise WebSocketProvenanceError("LIVE01_SINGLE_OWNED_SDK_RECEIVER_REQUIRED")
                receiver, = readers
                if type(run) is _Live01Run and run.prepared.private_trial:
                    run._active_socket = socket_seen
                    run._trial_ready.set()
                else:
                    if type(run) is RegisteredR3Ingress and run.topic_probe:
                        run.probe_listening_at = run.owner._now()
                    run.life.listening()
                    run.life.state["sdk_connected_observed"] = True
                    run.life.state["listening"] = True
                    run.life._write()
                loop.create_task(client._ping_loop())
                while not outcome.done():
                    run.current(epoch=True)
                    if receiver.done() or client._conn is not socket_seen:
                        raise WebSocketProvenanceError("LIVE01_SDK_CONNECTION_CHANGED")
                    await asyncio.wait((outcome,), timeout=min(0.20, max(0.001,run.remaining())))
                return outcome.result()

            try:
                return loop.run_until_complete(listen())
            finally:
                active = False
        finally:
            try:
                # Existing Operator helper checks disconnect completion and
                # drains all tasks; a cleared SDK _conn is not a stop proof.
                if sdk is not None and sdk.loop is loop and type(client) is sdk.Client:
                    unobserved_disconnect = socket_seen is not None and client._conn is not socket_seen
                    orderly = close_owned_sdk_loop(
                        loop, client, drain_owned_receiver=socket_seen is not None)
                    stopped = (orderly and not unobserved_disconnect and not task_failures
                               and (socket_seen is None or receiver is not None and receiver.cancelled()))
                    run._socket_stopped = stopped
                    run.life.state["sdk_shutdown"] = dict(
                        loop_drained=orderly, unobserved_disconnect=unobserved_disconnect,
                        task_failures=task_failures[:8])
                    if stopped:
                        client._event_handler = None
                    with run.life.lock:
                        run.life.state["listening"] = False
                        run.life._write()
                    if not stopped:
                        raise WebSocketProvenanceError("SDK_STOP_UNCONFIRMED_HOLD")
                elif not loop.is_closed():
                    loop.close()
            finally:
                if sdk is not None and sdk.loop is loop:
                    sdk.loop = prior_loop
                if old_logger is not None:
                    sdk.logger.disabled, level = old_logger
                    sdk.logger.setLevel(level)
                sys.path[:] = old_path
                asyncio.set_event_loop(None)


    # -- frame path ---------------------------------------------------
    def accept_frame(self, payload) -> dict:
        if self._offer_to_owner is not None:
            receipt = self._offer_to_owner(lambda: self._accept_frame(payload))
            if receipt is not None:
                return receipt.result()
        return self._accept_frame(payload)

    def _accept_frame(self, payload) -> dict:
        with self._scope_ingress():
            if type(payload) is not bytes:
                self.rejected += 1
                raise WebSocketProvenanceError("WS_FRAME_BYTES_REQUIRED")
            if not 1 <= len(payload) <= _MAX_FRAME_BYTES:
                self.rejected += 1
                raise WebSocketProvenanceError("WS_FRAME_SIZE_INVALID")
            if self.frames >= self.max_frames:
                self.rejected += 1
                raise WebSocketProvenanceError("WS_FRAME_LIMIT")
            try:
                result = self.coordinator.receive_transport(
                    payload, attestation=self.attestation)
            except Exception:
                self.rejected += 1
                raise
            self.frames += 1
            self.results.append(result)
            return result

    def diagnostics(self) -> dict:
        return {"frames": self.frames, "rejected": self.rejected,
                "attestation": self.attestation.to_dict(),
                "max_frames": self.max_frames}
