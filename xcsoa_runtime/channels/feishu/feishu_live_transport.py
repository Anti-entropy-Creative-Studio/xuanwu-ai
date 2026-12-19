"""W11: real Feishu SDK WebSocket lifecycle and a bounded connect probe.

Purpose
-------
W10 proved the *plumbing* with a synthetic client. W11 must show a real
handshake against the real tenant. This module therefore owns the three things
that only a live process can know:

    CONNECTING  -> endpoint obtained / socket being opened
    CONNECTED   -> socket open; server-assigned connection and service ids
    DISCONNECTED / FAILED

Design rules
------------
* Credentials are read from an approved source and never returned in a repr,
  log line, receipt or exception message. Only a fingerprint is exposed.
* A connect probe **retains no content**: the handler counts frames and byte
  lengths, nothing else. Real messages from real people must not fall into a
  Raw store that has no approved schema yet.
* The probe is bounded: connect, observe, disconnect. No daemon, no scheduler,
  no auto-reconnect loop of its own (the SDK's own reconnect is disabled for
  the probe).
* ``probe_endpoint`` alone already proves the credentials (it exchanges app
  credentials for a tenant token and asks for a socket URL) without opening a
  message stream.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

APP_ID_KEY = "LARK_APP_ID"
APP_SECRET_KEY = "LARK_APP_SECRET"

DISCONNECTED = "DISCONNECTED"
CONNECTING = "CONNECTING"
CONNECTED = "CONNECTED"
FAILED = "FAILED"

_CREDENTIAL_FILE_MAX_BYTES = 8192


class LiveTransportError(RuntimeError):
    pass


def fingerprint(value: str) -> str:
    """Short, non-reversible reference so receipts never carry the raw id."""
    if type(value) is not str or len(value) < 8:
        return "UNKNOWN"
    return f"{value[:6]}…{value[-4:]}"


@dataclass(frozen=True, slots=True)
class AppCredentials:
    """slots=True so the secret is not reachable through ``__dict__``."""
    app_id: str
    source: str
    _secret: str = field(repr=False, compare=False)

    @property
    def app_id_fingerprint(self) -> str:
        return fingerprint(self.app_id)

    def secret_for_sdk(self) -> str:
        """Explicit accessor so the value is never reachable by accident."""
        return self._secret


def load_credentials(env_path: Optional[str] = None,
                     environ: Optional[dict] = None) -> AppCredentials:
    """Read the approved credential source once. Raises without leaking values."""
    environ = environ if environ is not None else os.environ
    app_id = environ.get(APP_ID_KEY)
    secret = environ.get(APP_SECRET_KEY)
    source = "ENVIRONMENT"
    if not (app_id and secret):
        if env_path is None:
            raise LiveTransportError("CREDENTIAL_SOURCE_NOT_PROVIDED")
        path = os.path.abspath(env_path)
        if not os.path.isfile(path):
            raise LiveTransportError("CREDENTIAL_FILE_MISSING")
        if os.path.getsize(path) > _CREDENTIAL_FILE_MAX_BYTES:
            raise LiveTransportError("CREDENTIAL_FILE_TOO_LARGE")
        values = {}
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                values[key.strip()] = value.strip().strip('"').strip("'")
        app_id = values.get(APP_ID_KEY)
        secret = values.get(APP_SECRET_KEY)
        source = "APPROVED_ENV_FILE"
    if type(app_id) is not str or not app_id or type(secret) is not str or not secret:
        raise LiveTransportError("CREDENTIAL_INCOMPLETE")
    return AppCredentials(app_id=app_id, source=source, _secret=secret)


@dataclass
class Lifecycle:
    """Ordered state transitions with monotonic offsets."""
    states: list = field(default_factory=list)
    _started: float = field(default_factory=time.monotonic, repr=False)

    def record(self, state: str, detail: str = "") -> None:
        self.states.append({"state": state,
                            "at_ms": int((time.monotonic() - self._started) * 1000),
                            "detail": detail})

    @property
    def current(self) -> str:
        return self.states[-1]["state"] if self.states else "UNKNOWN"

    def observed(self, state: str) -> bool:
        return any(entry["state"] == state for entry in self.states)

    def to_list(self) -> list:
        return [dict(entry) for entry in self.states]


class CountingHandler:
    """SDK dispatcher stand-in: counts frames, keeps no content."""

    def __init__(self) -> None:
        self.frames = 0
        self.bytes = 0
        self.max_frame_bytes = 0
        self.errors = 0

    def _do_without_validation(self, payload) -> None:
        try:
            size = len(payload) if payload is not None else 0
        except Exception:
            self.errors += 1
            return None
        self.frames += 1
        self.bytes += size
        self.max_frame_bytes = max(self.max_frame_bytes, size)
        return None

    def do(self, request):  # pragma: no cover - never used on the socket path
        raise LiveTransportError("LIVE_PROBE_REJECTS_HTTP_ENTRY")

    def diagnostics(self) -> dict:
        return {"frames": self.frames, "bytes": self.bytes,
                "max_frame_bytes": self.max_frame_bytes, "errors": self.errors,
                "content_retained": False}


@dataclass(frozen=True)
class ConnectReceipt:
    outcome: str
    lifecycle: list
    app_id_fingerprint: str
    credential_source: str
    endpoint_ok: bool
    conn_id: Optional[str]
    service_id: Optional[str]
    reconnect_count: Optional[int]
    handler: dict
    error_class: Optional[str]
    error_detail: Optional[str]
    elapsed_ms: int

    def to_dict(self) -> dict:
        return {"outcome": self.outcome, "lifecycle": self.lifecycle,
                "app_id_fingerprint": self.app_id_fingerprint,
                "credential_source": self.credential_source,
                "endpoint_ok": self.endpoint_ok, "conn_id": self.conn_id,
                "service_id": self.service_id,
                "reconnect_count": self.reconnect_count, "handler": self.handler,
                "error_class": self.error_class, "error_detail": self.error_detail,
                "elapsed_ms": self.elapsed_ms}


def _sdk_client(credentials: AppCredentials, handler, *, auto_reconnect: bool,
                handshake_timeout: float):
    from lark_channel.ws.client import Client
    return Client(credentials.app_id, credentials.secret_for_sdk(),
                  event_handler=handler, auto_reconnect=auto_reconnect,
                  handshake_timeout=handshake_timeout)


def probe_connection(credentials: AppCredentials, *,
                     endpoint_timeout: float = 8.0,
                     connect_seconds: float = 4.0,
                     max_total_seconds: float = 25.0) -> ConnectReceipt:
    """Real credential check, real socket, bounded, content-free."""
    lifecycle = Lifecycle()
    handler = CountingHandler()
    started = time.monotonic()
    client = None
    error_class = error_detail = None
    endpoint_ok = False
    conn_id = service_id = None
    reconnect_count = None
    outcome = FAILED

    lifecycle.record(CONNECTING, "credentials_loaded")
    try:
        client = _sdk_client(credentials, handler, auto_reconnect=False,
                             handshake_timeout=endpoint_timeout)
        endpoint_ok = bool(client.probe_endpoint(timeout=endpoint_timeout))
        lifecycle.record(CONNECTING,
                         "endpoint_ok" if endpoint_ok else "endpoint_unreachable")
        if not endpoint_ok:
            raise LiveTransportError("WS_ENDPOINT_UNREACHABLE")

        thread_error: list = []

        def _run() -> None:
            try:
                client.start()
            except BaseException as exc:            # recorded, never swallowed
                thread_error.append(exc)

        worker = threading.Thread(target=_run, name="w11-ws-probe", daemon=True)
        worker.start()
        deadline = started + max_total_seconds
        connected_at = None
        while time.monotonic() < deadline:
            if getattr(client, "_conn", None) is not None:
                connected_at = time.monotonic()
                break
            if thread_error:
                break
            if not worker.is_alive():
                break
            time.sleep(0.05)

        if connected_at is not None:
            conn_id = getattr(client, "_conn_id", None)
            service_id = getattr(client, "_service_id", None)
            lifecycle.record(CONNECTED, "socket_open")
            reconnect_count = getattr(client, "_reconnect_count", None)
            while time.monotonic() - connected_at < connect_seconds:
                if thread_error:
                    break
                time.sleep(0.05)
            outcome = "CONNECTED"
        else:
            if thread_error:
                exc = thread_error[0]
                error_class = type(exc).__name__
                # SDK messages can embed the URL; keep only a bounded class note.
                error_detail = f"{error_class} during connect"
                lifecycle.record(FAILED, error_class)
            else:
                lifecycle.record(FAILED, "connect_timeout")
                error_detail = "connect_timeout"
            outcome = FAILED
    except LiveTransportError as exc:
        error_class, error_detail = type(exc).__name__, str(exc)
        lifecycle.record(FAILED, str(exc))
        outcome = FAILED
    except Exception as exc:                        # noqa: BLE001 - typed below
        error_class = type(exc).__name__
        error_detail = f"{error_class} before connect"
        lifecycle.record(FAILED, error_class)
        outcome = FAILED
    finally:
        if client is not None:
            try:
                import asyncio
                loop = getattr(client, "_loop", None)
                if loop is not None and not loop.is_closed():
                    # The SDK runs its loop in the worker thread; schedule the
                    # close there instead of running a second loop here.
                    future = asyncio.run_coroutine_threadsafe(
                        client._disconnect(), loop)
                    future.result(timeout=5.0)
                    lifecycle.record(DISCONNECTED, "socket_closed")
                else:
                    lifecycle.record(DISCONNECTED, "no_running_loop")
            except Exception as exc:                # noqa: BLE001
                lifecycle.record(DISCONNECTED, f"disconnect_error:{type(exc).__name__}")
        lifecycle.record(DISCONNECTED, "probe_finished")

    return ConnectReceipt(
        outcome=outcome, lifecycle=lifecycle.to_list(),
        app_id_fingerprint=credentials.app_id_fingerprint,
        credential_source=credentials.source, endpoint_ok=endpoint_ok,
        conn_id=conn_id, service_id=service_id, reconnect_count=reconnect_count,
        handler=handler.diagnostics(), error_class=error_class,
        error_detail=error_detail,
        elapsed_ms=int((time.monotonic() - started) * 1000))


def inspect_legacy_entry(root: str) -> dict:
    """Describe the old bot entry without touching it.

    Never kills a process, never edits launchd and never prints a credential.
    """
    import json
    import pathlib
    import subprocess

    base = pathlib.Path(root).expanduser()
    report = {"root": str(base), "lock": None, "bot_py": None,
              "launch_agents": [], "running_pids": [],
              "decision": "NO_ACTION", "notes": []}
    lock = base / ".bot.lock"
    if lock.is_file():
        try:
            pid = int(lock.read_text().strip())
        except Exception:
            pid = None
        alive = False
        if pid:
            try:
                out = subprocess.run(["ps", "-p", str(pid), "-o", "pid="],
                                     capture_output=True, text=True, timeout=5)
                alive = bool(out.stdout.strip())
            except Exception:
                alive = False
        report["lock"] = {"path": str(lock), "pid": pid, "alive": alive}
        if pid and not alive:
            report["notes"].append("STALE_LOCK — pid is not running")

    bot = base / "bot.py"
    if bot.is_file():
        report["bot_py"] = {"path": str(bot), "bytes": bot.stat().st_size,
                            "has_ask_local_ai": "def ask_local_ai" in
                                                bot.read_text(errors="ignore"),
                            "has_send_markdown": "def send_markdown" in
                                                 bot.read_text(errors="ignore")}

    agents = pathlib.Path.home() / "Library" / "LaunchAgents"
    if agents.is_dir():
        for plist in sorted(agents.glob("*.plist")):
            try:
                text = plist.read_text(errors="ignore")
            except Exception:
                continue
            if "feishu-local-ai" in text or "xuanwu" in plist.name.lower():
                report["launch_agents"].append(
                    {"plist": str(plist),
                     "references_bot_py": "bot.py" in text,
                     "references_legacy_root": "feishu-local-ai" in text})
    try:
        ps = subprocess.run(["ps", "-Ao", "pid=,command="], capture_output=True,
                            text=True, timeout=8)
        report["running_pids"] = [
            line.strip() for line in ps.stdout.splitlines()
            if ("feishu-local-ai/bot.py" in line or "studio_automatic_raw_host" in line)
            and "grep" not in line]
    except Exception:
        report["notes"].append("PS_UNAVAILABLE")

    if report["running_pids"]:
        report["decision"] = "SECOND_CONSUMER_PRESENT"
        report["notes"].append("stop the legacy consumer by name before starting the new Host")
    elif report["lock"] and not report["lock"]["alive"]:
        report["decision"] = "READY_TAKEOVER_STALE_LOCK"
    else:
        report["decision"] = "READY_NO_LEGACY_CONSUMER"
    return report


def main(argv: Optional[list] = None) -> int:
    """``python -m xcsoa_runtime.channels.feishu.feishu_live_transport --probe``."""
    import argparse
    import json

    parser = argparse.ArgumentParser(description="W11 Feishu live transport probe")
    parser.add_argument("--env-file", default=None,
                        help="approved env file holding the app credentials")
    parser.add_argument("--connect-seconds", type=float, default=4.0)
    parser.add_argument("--endpoint-timeout", type=float, default=8.0)
    parser.add_argument("--legacy-root", default=None,
                        help="inspect an old bot tree without touching it")
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args(argv)

    payload = {}
    if args.legacy_root:
        payload["legacy_entry"] = inspect_legacy_entry(args.legacy_root)
    receipt = None
    try:
        credentials = load_credentials(args.env_file)
    except LiveTransportError as exc:
        payload["connection"] = {"outcome": "CREDENTIAL_UNAVAILABLE",
                                 "error": str(exc)}
    else:
        receipt = probe_connection(credentials,
                                   endpoint_timeout=args.endpoint_timeout,
                                   connect_seconds=args.connect_seconds)
        payload["connection"] = receipt.to_dict()
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            handle.write(text)
    print(text)
    return 0 if (receipt is not None and receipt.outcome == CONNECTED) else 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
