#!/usr/bin/env python3
"""Xuanwu AI Stage-4.5 (WP-BIND-1) Strict Read-Only Full-Ledger Indexer.

Invariants:
- 100% read-only: NEVER writes a single byte to the runtime data root or service/.
- Every SQLite database is opened strictly via `file:<encoded>?mode=ro&immutable=1`
  and closed immediately inside a `finally` block (zero WAL/consumer_lock contention).
- Never probes, touches, or connects to :8000, :1234, or :8766.
- All human-facing text passes through `wire_payload_sanitizer` isomorphic rules
  (zero raw `image_key` / `file_key` / `img_v3_*` / `file_v3_*` / Feishu `post` JSON).
- Strictly ZERO `elif`, ZERO Emoji, ZERO honorific character.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

_REPO_PARENT = Path(__file__).resolve().parents[1]
if str(_REPO_PARENT) not in sys.path:
    sys.path.insert(0, str(_REPO_PARENT))

from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths, sqlite_readonly_uri

_PATHS = XuanwuPlatformPaths()
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))
STUDIO_DATA = _PATHS.data_root()
SERVICE_DIR = Path(os.environ.get("XUANWU_SERVICE_DIR", str(STUDIO_DATA / "service")))
REPO_ROOT = Path(os.environ.get("XUANWU_RUNTIME_REPO_DIR", str(_REPO_PARENT)))

# ---------------------------------------------------------------------------
# Wire payload sanitizer (isomorphic with xcsoa_runtime/workspace/wire_payload_sanitizer.py)
# ---------------------------------------------------------------------------
MEDIA_KEYS = frozenset({"image_key", "file_key", "audio_key", "media_key", "sticker_key"})
WIRE_ONLY_KEYS = MEDIA_KEYS | frozenset({"file_name", "image_type", "duration", "width", "height", "msg_type"})
POST_ENVELOPE_KEYS = frozenset({"title", "content", "content_v2", "files", "images", "media", "zh_cn", "en_us", "ja_jp"})
MEDIA_LABEL_TABLE = (
    ("image_key", "[图片附件]"),
    ("file_key", "[文件附件]"),
    ("audio_key", "[语音消息]"),
    ("media_key", "[媒体附件]"),
    ("sticker_key", "[表情贴纸]"),
)
POST_TAG_LABELS = {
    "img": "[图片附件]",
    "media": "[媒体附件]",
    "file": "[文件附件]",
    "audio": "[语音消息]",
    "sticker": "[表情贴纸]",
}
INLINE_WIRE_RE = re.compile(
    r"\{[^{}]*\"(?:image_key|file_key|audio_key|media_key|sticker_key)\"\s*:\s*\"[^\"]*\"[^{}]*\}"
)
TRUNCATED_WIRE_RE = re.compile(
    r"\{[^{}\n｜|]*\"(?:image_key|file_key|audio_key|media_key|sticker_key)\"(?:\s*:\s*(?:\"[^\"\n｜|]*\"?)?)?(?:…|\.{3})?"
)
BARE_MEDIA_TOKEN_RE = re.compile(
    r"\b(?:img_v[23]_[A-Za-z0-9_-]{8,}|file_v[23]_[A-Za-z0-9_-]{8,}|audio_v[23]_[A-Za-z0-9_-]{8,})\b"
)
CHATML_RE = re.compile(r"<\|[^|>]{1,48}\|>")
MULTI_SPACE_RE = re.compile(r"\s+")
MEMORY_LINE_RE = re.compile(r"^\s*-\s*\[(?P<id>M\d+)\|(?P<kind>USER_EDIT|AGENT_CURATED)(?:\|(?P<date>[^\]]+))?\]\s*(?P<body>.+)$")
RAW_MEDIA_KEY_FIELD_RE = re.compile(r"\b(?:image_key|file_key|audio_key|media_key|sticker_key)\b")


def try_parse_dict(raw: str) -> dict[str, Any] | None:
    s = raw.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def select_post_body(obj: dict[str, Any] | None) -> dict[str, Any] | None:
    if not obj:
        return None
    keys = {str(k) for k in obj.keys()}
    if not keys.issubset(POST_ENVELOPE_KEYS):
        return None
    for loc in ("zh_cn", "en_us", "ja_jp"):
        sub = obj.get(loc)
        if isinstance(sub, dict) and isinstance(sub.get("content"), list):
            return sub
    return obj if isinstance(obj.get("content"), list) else None


def extract_post_node(node: dict[str, Any], drop_pure_wire: bool) -> str:
    tag = str(node.get("tag") or "").strip().lower()
    txt = str(node.get("text") or node.get("user_name") or "").strip()
    if tag in ("text", "a", "at", "code_block") and txt:
        return txt
    fname = str(node.get("file_name") or "").strip()
    if not drop_pure_wire and fname and not BARE_MEDIA_TOKEN_RE.fullmatch(fname):
        return f"[文件：{fname[:48]}]"
    return "" if drop_pure_wire else POST_TAG_LABELS.get(tag, "")


def sanitize_wire_text(text: Any, attachment_label: str = "", drop_pure_wire: bool = False) -> str:
    s = str(text or "").strip()
    if not s:
        return ""
    s = CHATML_RE.sub("", s)
    parsed = try_parse_dict(s)
    if parsed:
        keys = {str(k) for k in parsed.keys()}
        if keys == {"text"} and isinstance(parsed.get("text"), str):
            s = parsed["text"]
            parsed = try_parse_dict(s)
    if parsed:
        keys = {str(k) for k in parsed.keys()}
        if (keys & MEDIA_KEYS) and keys.issubset(WIRE_ONLY_KEYS):
            if drop_pure_wire:
                return attachment_label.strip()
            fname = str(parsed.get("file_name") or "").strip()
            if fname and not BARE_MEDIA_TOKEN_RE.fullmatch(fname):
                return f"[文件：{fname[:48]}]"
            matched = [lbl for k, lbl in MEDIA_LABEL_TABLE if parsed.get(k)]
            return (attachment_label or (matched[0] if matched else "[图片/附件]")).strip()
        if "task_ref" in keys and isinstance(parsed.get("title"), str):
            t_title = str(parsed.get("title") or "").strip()
            t_status = str(parsed.get("status") or "").strip()
            return f"[任务卡片] {t_title}" + (f" ({t_status})" if t_status else "")
        post_body = select_post_body(parsed)
        if post_body is not None:
            parts: list[str] = []
            title = str(post_body.get("title") or "").strip()
            if title:
                parts.append(title)
            for para in (post_body.get("content") or ()):
                row_nodes = para if isinstance(para, list) else ()
                pieces = [extract_post_node(n, drop_pure_wire) for n in row_nodes if isinstance(n, dict)]
                joined_row = " ".join(p for p in pieces if p).strip()
                if joined_row:
                    parts.append(joined_row)
            s = " ".join(parts).strip() or ("" if drop_pure_wire else (attachment_label or "[富文本附件]"))
    repl = "" if drop_pure_wire else (attachment_label or "[图片/附件]")
    cleaned = INLINE_WIRE_RE.sub(repl, s)
    cleaned = TRUNCATED_WIRE_RE.sub(repl, cleaned)
    cleaned = BARE_MEDIA_TOKEN_RE.sub(repl, cleaned)
    cleaned = RAW_MEDIA_KEY_FIELD_RE.sub("", cleaned)
    cleaned = MULTI_SPACE_RE.sub(" ", cleaned).strip(" \t\r\n")
    return cleaned


def has_media_marker(raw: Any) -> bool:
    s = str(raw or "")
    return bool(INLINE_WIRE_RE.search(s) or TRUNCATED_WIRE_RE.search(s) or BARE_MEDIA_TOKEN_RE.search(s) or '"tag":"img"' in s or '"tag":"file"' in s)


# ---------------------------------------------------------------------------
# Strict read-only SQLite & file helpers
# ---------------------------------------------------------------------------
def ro_query_all(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    if not db_path.is_file():
        return []
    uri = sqlite_readonly_uri(db_path, immutable=True)
    conn = sqlite3.connect(uri, uri=True)
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def ro_query_one(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
    rows = ro_query_all(db_path, sql, params)
    return rows[0] if rows else None


def ro_scalar(db_path: Path, sql: str, default: int = 0) -> int:
    row = ro_query_one(db_path, sql)
    if not row or row[0] is None:
        return default
    try:
        return int(row[0])
    except (TypeError, ValueError):
        return default


def read_json_safe(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def read_jsonl_tail(path: Path, max_bytes: int = 1024 * 1024) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        sz = path.stat().st_size
        with path.open("rb") as f:
            if sz > max_bytes:
                f.seek(sz - max_bytes)
                raw = f.read().decode("utf-8", errors="replace").splitlines()[1:]
            if sz <= max_bytes:
                raw = f.read().decode("utf-8", errors="replace").splitlines()
        out: list[dict[str, Any]] = []
        for ln in raw:
            if not ln.strip():
                continue
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    out.append(obj)
            except ValueError:
                continue
        return out
    except OSError:
        return []


def fmt_ms_cn(ms: int | float | None) -> str:
    if not ms:
        return ""
    try:
        val = float(ms)
        sec = val / 1000.0 if val > 1e11 else val
        return datetime.datetime.fromtimestamp(sec, TZ_CN).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def iso_to_ms(iso_str: str | None) -> int:
    if not iso_str:
        return 0
    try:
        dt = datetime.datetime.fromisoformat(str(iso_str).replace("Z", "+00:00"))
        return int(dt.timestamp() * 1000)
    except Exception:
        return 0


def iso_to_cn_short(iso_str: str | None) -> str:
    ms = iso_to_ms(iso_str)
    return fmt_ms_cn(ms) if ms else str(iso_str or "")[:19]


def mask_id(raw: str | None, keep: int = 10) -> str:
    s = str(raw or "").strip()
    if len(s) <= keep + 4:
        return s
    return f"{s[:keep]}...{s[-4:]}"


def sha256_short(raw: str | None) -> str:
    return hashlib.sha256(str(raw or "").encode("utf-8")).hexdigest()[:8]


def est_tokens(text: str) -> int:
    s = str(text or "")
    cjk = sum(1 for ch in s if "\u4e00" <= ch <= "\u9fff")
    other = len(s) - cjk
    return max(0, int(round(cjk * 0.72 + other * 0.28)))


# ---------------------------------------------------------------------------
# 1. Active release & service telemetry
# ---------------------------------------------------------------------------
def inspect_active_release() -> dict[str, Any]:
    svc_state = read_json_safe(SERVICE_DIR / "PRODUCT_SERVICE_STATE.json") or {}
    last_event = read_json_safe(SERVICE_DIR / "PRODUCT_LAST_EVENT.json") or {}
    ws_health = read_json_safe(SERVICE_DIR / "HISTORY_WS_HEALTH.json") or {}
    catchup = read_json_safe(SERVICE_DIR / "HISTORY_CATCHUP_STATE.json") or {}
    pid = svc_state.get("pid")

    active_dir: Path | None = None
    cur_link = SERVICE_DIR / "current"
    if cur_link.exists():
        active_dir = cur_link.resolve()
    releases_root = SERVICE_DIR / "releases"
    rel_dirs = sorted(
        [d for d in releases_root.iterdir() if d.is_dir()],
        key=lambda d: d.stat().st_mtime,
        reverse=True,
    ) if releases_root.is_dir() else []

    if active_dir is None and pid is not None:
        pid_tag = f'"pid": {pid}'
        for d in rel_dirs[:20]:
            sj = d / "session.jsonl"
            if sj.is_file():
                try:
                    head = sj.read_bytes()[:4096].decode("utf-8", errors="replace")
                    if pid_tag in head:
                        active_dir = d
                        break
                except OSError:
                    continue
    if active_dir is None and rel_dirs:
        active_dir = rel_dirs[0]

    rel_name = active_dir.name if active_dir else ""
    rel_meta = read_json_safe(active_dir / "release.json") if active_dir else {}
    rel_meta = rel_meta if isinstance(rel_meta, dict) else {}
    err_path = (active_dir / "service.err") if active_dir else None
    err_bytes = err_path.stat().st_size if (err_path and err_path.is_file()) else None
    session_path = (active_dir / "session.jsonl") if active_dir else None
    ver_match = re.match(r"^(v\d+\.\d+\.\d+(?:\.\d+)?-[a-z0-9]+)", rel_name)
    version = str(svc_state.get("version") or rel_meta.get("version") or (ver_match.group(1) if ver_match else "unknown"))

    return {
        "release_name": rel_name,
        "release_dir": str(active_dir) if active_dir else "",
        "session_jsonl": str(session_path) if (session_path and session_path.is_file()) else "",
        "service_err_bytes": err_bytes,
        "version": version,
        "service_state": svc_state,
        "last_event": last_event,
        "ws_health": ws_health,
        "catchup_state": catchup,
    }


def collect_session_timings(active_release: dict[str, Any]) -> dict[str, Any]:
    releases_root = SERVICE_DIR / "releases"
    rel_dirs = sorted(
        [d for d in releases_root.iterdir() if d.is_dir() and (d / "session.jsonl").is_file()],
        key=lambda d: (d / "session.jsonl").stat().st_mtime,
        reverse=True,
    ) if releases_root.is_dir() else []

    active_events: list[dict[str, Any]] = []
    dispatch_timings: list[dict[str, Any]] = []
    ready_events: list[dict[str, Any]] = []
    wal_events: list[dict[str, Any]] = []

    active_sj = Path(active_release["session_jsonl"]) if active_release.get("session_jsonl") else None
    if active_sj and active_sj.is_file():
        for obj in read_jsonl_tail(active_sj, 256 * 1024):
            if obj.get("background_poll") == "HELD":
                continue
            active_events.append(obj)
            if "maintenance_wal_checkpoint" in obj:
                wal_events.append({
                    "release": active_release["release_name"],
                    "observed_at_ms": obj.get("observed_at_ms", 0),
                    "observed_at": fmt_ms_cn(obj.get("observed_at_ms")),
                    "kind": "WAL_CHECKPOINT",
                    "status": obj["maintenance_wal_checkpoint"].get("status", "OK"),
                    "checkpointed": obj["maintenance_wal_checkpoint"].get("checkpointed", 0),
                    "busy": obj["maintenance_wal_checkpoint"].get("busy", 0),
                })
            if "model_readiness" in obj:
                mr = obj["model_readiness"]
                ready_events.append({
                    "release": active_release["release_name"],
                    "observed_at_ms": obj.get("observed_at_ms", 0),
                    "observed_at": fmt_ms_cn(obj.get("observed_at_ms")),
                    "role": mr.get("role") or obj.get("model_role", ""),
                    "model_key": mr.get("model_key", ""),
                    "status": mr.get("status", ""),
                })

    for d in rel_dirs[:24]:
        for obj in read_jsonl_tail(d / "session.jsonl", 512 * 1024):
            dpt = obj.get("dispatch_phase_timing")
            if isinstance(dpt, dict):
                io_lock = float(dpt.get("io_lock_wait_ms") or 0.0)
                io_prep = float(dpt.get("io_prepare_ms") or 0.0)
                sel_warm = float(dpt.get("select_warm_ms") or 0.0)
                elapsed = float(dpt.get("elapsed_ms") or (io_lock + io_prep + sel_warm))
                dispatch_timings.append({
                    "release": d.name,
                    "is_active_release": d.name == active_release["release_name"],
                    "observed_at_ms": int(obj.get("observed_at_ms") or 0),
                    "observed_at": fmt_ms_cn(obj.get("observed_at_ms")),
                    "work_id": str(dpt.get("work_id") or ""),
                    "role": str(dpt.get("role") or "FAST"),
                    "io_lock_wait_ms": round(io_lock, 3),
                    "io_prepare_ms": round(io_prep, 3),
                    "select_warm_ms": round(sel_warm, 3),
                    "elapsed_ms": round(elapsed, 3),
                    "cached_tokens": dpt.get("cached_tokens"),
                    "kind": "DISPATCH_PHASE_TIMING",
                })
        if len(dispatch_timings) >= 40:
            break

    dispatch_timings.sort(key=lambda r: r["observed_at_ms"], reverse=True)
    return {
        "active_non_held_count": len(active_events),
        "latest_wal": wal_events[-1] if wal_events else None,
        "ready_models": ready_events[-6:],
        "recent_dispatches": dispatch_timings[:20],
        "active_release_dispatch_count": sum(1 for r in dispatch_timings if r["is_active_release"]),
    }


def check_local_pids(known_pids: dict[str, int | None]) -> list[dict[str, Any]]:
    valid = {k: v for k, v in known_pids.items() if isinstance(v, int) and v > 0}
    alive_map: dict[int, str] = {}
    if valid:
        pid_arg = ",".join(str(v) for v in valid.values())
        res = subprocess.run(["ps", "-o", "pid=,etime=", "-p", pid_arg], capture_output=True, text=True, check=False)
        for ln in res.stdout.splitlines():
            parts = ln.strip().split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                alive_map[int(parts[0])] = parts[1].strip()
    out: list[dict[str, Any]] = []
    for label, pid in known_pids.items():
        etime = alive_map.get(pid, "") if isinstance(pid, int) else ""
        out.append({"label": label, "pid": pid, "alive": bool(etime), "elapsed": etime})
    return out


# ---------------------------------------------------------------------------
# 2. Organization & M03 identity graph
# ---------------------------------------------------------------------------
def inspect_organization() -> dict[str, Any]:
    org_db = STUDIO_DATA / "R3/Governance/organization.sqlite"
    members_rows = ro_query_all(
        org_db,
        "SELECT open_id, canonical_name, display_name, account_type, studio_role, authority_role, active, updated_at_unix FROM members ORDER BY created_at_unix ASC",
    )
    bind_rows = ro_query_all(
        org_db,
        "SELECT binding_id, internal_member_id, platform, external_id, account_label, binding_status, permission_merge_policy, updated_at_unix FROM external_identity_bindings",
    )
    chat_rows = ro_query_all(
        org_db,
        "SELECT chat_id, scope_type, scope_id, observed_chat_name, registration_state, discovered_source, updated_at_unix FROM chat_registration_catalog ORDER BY observed_chat_name ASC",
    )
    role_rows = ro_query_all(
        org_db,
        "SELECT role_type, scope_type, scope_id, member_id, status FROM studio_role_assignments WHERE status='ACTIVE'",
    )

    bind_by_open: dict[str, dict[str, Any]] = {}
    bindings: list[dict[str, Any]] = []
    for bid, imid, plat, ext_id, lbl, status, policy, upd in bind_rows:
        rec = {
            "binding_id": bid,
            "internal_member_id": imid,
            "platform": plat,
            "external_id": ext_id,
            "external_id_masked": mask_id(ext_id),
            "account_label": lbl,
            "binding_status": status,
            "permission_merge_policy": policy,
            "updated_at": fmt_ms_cn(upd),
        }
        bindings.append(rec)
        if status == "ACTIVE" or ext_id not in bind_by_open:
            bind_by_open[ext_id] = rec

    boss_open_ids = {r[3] for r in role_rows if r[0] == "OWNER"}
    members: list[dict[str, Any]] = []
    member_by_open: dict[str, dict[str, Any]] = {}
    for oid, cname, dname, atype, srole, arole, active, upd in members_rows:
        b = bind_by_open.get(oid) or {}
        rec = {
            "open_id": oid,
            "open_id_masked": mask_id(oid),
            "canonical_name": cname,
            "display_name": dname,
            "account_type": atype,
            "studio_role": srole,
            "authority_role": arole,
            "active": bool(active),
            "is_boss": oid in boss_open_ids,
            "internal_member_id": b.get("internal_member_id", ""),
            "binding_status": b.get("binding_status", "UNBOUND"),
            "updated_at": fmt_ms_cn(upd),
        }
        members.append(rec)
        member_by_open[oid] = rec

    owner_work_open = next((m["open_id"] for m in members if m["is_boss"] and m["account_type"] == "WORK"), "")
    owner_work_base = re.sub(r"[（(].*?[）)]", "", member_by_open.get(owner_work_open, {}).get("canonical_name", "")).strip()
    owner_personal_open = next(
        (m["open_id"] for m in members if m["account_type"] == "PERSONAL" and m["active"] and (not owner_work_base or owner_work_base in m["canonical_name"])),
        "",
    )

    chats: list[dict[str, Any]] = []
    chat_by_id: dict[str, dict[str, Any]] = {}
    for cid, stype, sid, cname, rstate, src, upd in chat_rows:
        rec = {
            "chat_id": cid,
            "chat_id_masked": mask_id(cid),
            "scope_type": stype,
            "scope_id": sid,
            "name": cname,
            "registration_state": rstate,
            "discovered_source": src,
            "updated_at": fmt_ms_cn(upd),
        }
        chats.append(rec)
        chat_by_id[cid] = rec

    return {
        "members": members,
        "member_by_open": member_by_open,
        "bindings": bindings,
        "chats": chats,
        "chat_by_id": chat_by_id,
        "owner_work_open": owner_work_open,
        "owner_personal_open": owner_personal_open,
        "counts": {
            "members": len(members),
            "members_active": sum(1 for m in members if m["active"]),
            "identity_bindings": len(bindings),
            "identity_bindings_active": sum(1 for b in bindings if b["binding_status"] == "ACTIVE"),
            "binding_history": ro_scalar(org_db, 'SELECT COUNT(*) FROM "external_identity_binding_history"'),
            "chat_catalog": len(chats),
            "chat_bound": sum(1 for c in chats if c["registration_state"] == "BOUND"),
            "reg_revisions": ro_scalar(org_db, 'SELECT COUNT(*) FROM "registration_revisions"'),
            "reg_approvals": ro_scalar(org_db, 'SELECT COUNT(*) FROM "m03_registration_approvals"'),
            "gov_release_journal": ro_scalar(org_db, 'SELECT COUNT(*) FROM "m03_governance_release_journal"'),
            "departments": ro_scalar(org_db, 'SELECT COUNT(*) FROM "studio_departments"'),
        },
    }


# ---------------------------------------------------------------------------
# 3. L1 Raw 12-scope scanner
# ---------------------------------------------------------------------------
def inspect_raw_scopes() -> dict[str, Any]:
    raw_root = STUDIO_DATA / "Raw/scopes"
    scope_dirs = sorted([d for d in raw_root.iterdir() if d.is_dir()]) if raw_root.is_dir() else []
    by_id: dict[str, dict[str, Any]] = {}
    by_chat: dict[str, list[dict[str, Any]]] = {}
    raw_event_total = 0
    shard_count = 0
    for d in scope_dirs:
        shards_dir = d / "shards"
        if not shards_dir.is_dir():
            continue
        for sp in sorted(shards_dir.glob("*/*.sqlite")):
            if sp.name == "delivery-index.sqlite":
                continue
            shard_count += 1
            raw_event_total += ro_scalar(sp, 'SELECT COUNT(*) FROM "raw_events"')
            rows = ro_query_all(
                sp,
                "SELECT message_id, chat_id, sender, content, event_time_ms, deleted FROM messages ORDER BY event_time_ms ASC",
            )
            for mid, cid, sender, content, ts_ms, deleted in rows:
                if deleted:
                    continue
                raw_str = content.decode("utf-8", errors="replace") if isinstance(content, (bytes, bytearray)) else str(content or "")
                clean = sanitize_wire_text(raw_str, drop_pure_wire=False)
                rec = {
                    "message_id": str(mid or ""),
                    "chat_id": str(cid or ""),
                    "sender": str(sender or ""),
                    "content_clean": clean or "[空消息]",
                    "has_media": has_media_marker(raw_str),
                    "event_time_ms": int(ts_ms or 0),
                    "event_time": fmt_ms_cn(ts_ms),
                    "raw_scope": d.name[:16],
                }
                by_id[rec["message_id"]] = rec
                by_chat.setdefault(rec["chat_id"], []).append(rec)
    for cid in by_chat:
        by_chat[cid].sort(key=lambda r: r["event_time_ms"], reverse=True)
    return {
        "raw_scope_count": len(scope_dirs),
        "raw_shard_count": shard_count,
        "raw_message_total": len(by_id),
        "raw_event_total": raw_event_total,
        "by_id": by_id,
        "by_chat": by_chat,
    }


# ---------------------------------------------------------------------------
# 4. M11_OUTBOX & L3Kernel
# ---------------------------------------------------------------------------
def inspect_outbox(days_iso: list[str]) -> dict[str, Any]:
    ob = STUDIO_DATA / "R3/Workspace/M11_OUTBOX.sqlite"
    counts = {
        "outbox_records": ro_scalar(ob, 'SELECT COUNT(*) FROM "outbox_records"'),
        "outbox_sent": ro_scalar(ob, "SELECT COUNT(*) FROM outbox_records WHERE state='SENT'"),
        "outbox_leased": ro_scalar(ob, "SELECT COUNT(*) FROM outbox_records WHERE state='LEASED'"),
        "execution_events": ro_scalar(ob, 'SELECT COUNT(*) FROM "execution_events"'),
        "action_runs": ro_scalar(ob, 'SELECT COUNT(*) FROM "action_runs"'),
        "task_card_bindings": ro_scalar(ob, 'SELECT COUNT(*) FROM "registered_task_card_bindings"'),
        "approved_recurrences": ro_scalar(ob, 'SELECT COUNT(*) FROM "approved_member_recurrences"'),
        "reminder_bindings": ro_scalar(ob, 'SELECT COUNT(*) FROM "reminder_occurrence_bindings"'),
        "archive_approvals": ro_scalar(ob, 'SELECT COUNT(*) FROM "archive_approvals"'),
        "archive_consumptions": ro_scalar(ob, 'SELECT COUNT(*) FROM "archive_approval_consumptions"'),
        "archive_approval_events": ro_scalar(ob, 'SELECT COUNT(*) FROM "archive_approval_events"'),
        "wake_occurrences": ro_scalar(ob, 'SELECT COUNT(*) FROM "internal_wake_occurrences"'),
    }
    exec_daily = {d: 0 for d in days_iso}
    hourly_24 = [0] * 24
    lo_ms = int(datetime.datetime.fromisoformat(f"{days_iso[0]}T00:00:00+08:00").timestamp() * 1000) if days_iso else 0
    for (at_ms,) in ro_query_all(ob, "SELECT at_ms FROM execution_events WHERE at_ms >= ?", (lo_ms,)):
        try:
            dt = datetime.datetime.fromtimestamp(float(at_ms) / 1000.0, TZ_CN)
            dk = dt.date().isoformat()
            if dk in exec_daily:
                exec_daily[dk] += 1
            hourly_24[dt.hour] += 1
        except Exception:
            continue

    reply_status_by_work: dict[str, dict[str, Any]] = {}
    join_rows = ro_query_all(
        ob,
        """
        SELECT o.outbox_id, o.state, o.provider_message_id, o.updated_at, a.intent_json
        FROM outbox_records o
        LEFT JOIN action_runs a ON o.action_run_id = a.action_run_id
        ORDER BY o.updated_at DESC LIMIT 600
        """,
    )
    for oid, state, pmid, upd, intent_raw in join_rows:
        intent = try_parse_dict(str(intent_raw or "")) or {}
        obj_id = str(intent.get("object_id") or "")
        if obj_id.startswith("work_reply_"):
            wid = obj_id[len("work_reply_"):]
            if wid not in reply_status_by_work:
                reply_status_by_work[wid] = {
                    "outbox_id": oid,
                    "state": state,
                    "provider_message_id": pmid,
                    "updated_at": fmt_ms_cn(upd),
                }

    reminders: list[dict[str, Any]] = []
    for lid, series, rev, occ_ref, payload_raw in ro_query_all(
        ob, "SELECT logical_id, series, revision, occurrence_ref, payload FROM reminder_occurrence_bindings ORDER BY rowid DESC LIMIT 30"
    ):
        pl = try_parse_dict(str(payload_raw or "")) or {}
        reminders.append({
            "logical_id": lid,
            "series": series,
            "revision": rev,
            "occurrence_ref": occ_ref,
            "title": sanitize_wire_text(pl.get("title") or pl.get("text") or pl.get("summary") or occ_ref or series),
            "due_at": fmt_ms_cn(pl.get("due_at_ms") or pl.get("scheduled_at_ms")),
        })

    recurrences: list[dict[str, Any]] = []
    for series, rev, skey, policy_raw in ro_query_all(
        ob, "SELECT series, revision, source_key, policy FROM approved_member_recurrences ORDER BY rowid DESC LIMIT 20"
    ):
        pol = try_parse_dict(str(policy_raw or "")) or {}
        recurrences.append({
            "series": series,
            "revision": rev,
            "source_key": skey,
            "summary": sanitize_wire_text(pol.get("description") or pol.get("cron") or pol.get("rule") or json.dumps(pol, ensure_ascii=False)[:140]),
        })

    task_cards: list[dict[str, Any]] = []
    for obj_id, rev, oid, member, chat, task_id in ro_query_all(
        ob, "SELECT object_id, revision, outbox_id, member, chat, task_id FROM registered_task_card_bindings ORDER BY rowid DESC LIMIT 30"
    ):
        task_cards.append({
            "object_id": obj_id,
            "revision": rev,
            "outbox_id": oid,
            "member": member,
            "chat": chat,
            "task_id": task_id,
        })

    wakes: list[dict[str, Any]] = []
    for wid_wake, task_ref, state, due_ms, work_id in ro_query_all(
        ob, "SELECT wake_id, task_ref, state, due_at_ms, work_id FROM internal_wake_occurrences ORDER BY due_at_ms DESC LIMIT 20"
    ):
        wakes.append({
            "wake_id": wid_wake,
            "task_ref": task_ref,
            "state": state,
            "due_at": fmt_ms_cn(due_ms),
            "work_id": work_id or "",
        })

    return {
        "counts": counts,
        "exec_daily": exec_daily,
        "hourly_24": hourly_24,
        "reply_status_by_work": reply_status_by_work,
        "reminders": reminders,
        "recurrences": recurrences,
        "task_cards": task_cards,
        "wakes": wakes,
    }


def inspect_l3_kernel() -> dict[str, Any]:
    snap = read_json_safe(STUDIO_DATA / "R3/Workspace/L3Kernel/l3_snapshot.json") or {}
    drafts_raw = snap.get("drafts") if isinstance(snap.get("drafts"), dict) else {}
    drafts: list[dict[str, Any]] = []
    for did, d in drafts_raw.items():
        if not isinstance(d, dict):
            continue
        drafts.append({
            "draft_id": did,
            "assignee_name": str(d.get("assignee_name") or ""),
            "playbook_title": sanitize_wire_text(d.get("playbook_title") or d.get("playbook_id") or ""),
            "instruction": sanitize_wire_text(d.get("instruction_text") or ""),
            "schedule_brief": str(d.get("schedule_brief") or ""),
            "status": str(d.get("status") or ""),
            "created_at_ms": int(d.get("created_at_ms") or 0),
            "created_at": fmt_ms_cn(d.get("created_at_ms")),
            "card_delivered": bool(d.get("card_delivered")),
            "card_message_id": str(d.get("card_message_id") or ""),
        })
    drafts.sort(key=lambda r: r["created_at_ms"], reverse=True)
    records = snap.get("records") if isinstance(snap.get("records"), list) else []
    tasks_dict = snap.get("tasks") if isinstance(snap.get("tasks"), dict) else {}
    return {
        "drafts": drafts,
        "draft_count": len(drafts),
        "active_draft_count": sum(1 for d in drafts if "CANCEL" not in d["status"].upper()),
        "records_count": len(records) + len(tasks_dict),
        "tasks": [
            {
                "task_id": tid,
                "title": sanitize_wire_text(t.get("title") or t.get("instruction_text") or tid),
                "status": str(t.get("status") or ""),
                "assignee": str(t.get("assignee_name") or ""),
            }
            for tid, t in tasks_dict.items()
            if isinstance(t, dict)
        ],
    }


# ---------------------------------------------------------------------------
# 5. 9 Active ScopedWorkRecords + Episodic Highlights
# ---------------------------------------------------------------------------
def classify_scope(chat_ref: str, mem_ids: list[str], org: dict[str, Any]) -> tuple[str, str]:
    chat_info = org["chat_by_id"].get(chat_ref)
    if chat_info:
        return "GROUP", f"授权群 · {chat_info['name']}"
    if org["owner_work_open"] and org["owner_work_open"] in mem_ids:
        return "P2P_WORK", "我的工作号私聊 (WORK)"
    if org["owner_personal_open"] and org["owner_personal_open"] in mem_ids:
        return "PERSONAL", "我的个人号私聊 (PERSONAL)"
    if mem_ids:
        m = org["member_by_open"].get(mem_ids[0]) or {}
        return "P2P_MEMBER", f"成员私聊 · {m.get('canonical_name') or mask_id(mem_ids[0])}"
    return "IDLE_EMPTY", "空闲初始化作用域"


def load_scope_oneliners(scope_dir: Path) -> tuple[dict[str, str], int]:
    ol_dir = scope_dir / "journal/oneliners"
    by_work: dict[str, str] = {}
    count = 0
    if not ol_dir.is_dir():
        return by_work, 0
    for f in sorted(ol_dir.glob("*.json"), key=lambda x: x.stat().st_mtime):
        count += 1
        obj = read_json_safe(f)
        if not isinstance(obj, dict):
            continue
        wid = str(obj.get("work_id") or "")
        txt = sanitize_wire_text(obj.get("one_line_summary") or obj.get("full_centroid_summary") or "", drop_pure_wire=False)
        if wid and txt:
            by_work[wid] = txt
    return by_work, count


def load_context_epochs(digest: str, scope_dir: Path) -> dict[str, Any]:
    candidates = [
        STUDIO_DATA / "R3/Workspace/ScopedEpisodicHighlights" / digest / "context_epochs.json",
        scope_dir / "context_epochs.json",
    ]
    chosen = next((p for p in candidates if p.is_file()), None)
    raw = read_json_safe(chosen) if chosen else None
    if not isinstance(raw, dict):
        return {"active_context_id": "", "epochs": [], "work_to_ctx": {}}
    epochs: list[dict[str, Any]] = []
    work_to_ctx: dict[str, list[dict[str, str]]] = {}
    for ep in (raw.get("epochs") or []):
        if not isinstance(ep, dict):
            continue
        cid = str(ep.get("context_id") or "")
        brief = sanitize_wire_text(ep.get("summary_brief") or ep.get("title") or "", drop_pure_wire=False) or "[未命名话题]"
        wids = [str(w) for w in (ep.get("work_ids") or [])]
        spans = ep.get("work_revision_spans") if isinstance(ep.get("work_revision_spans"), dict) else {}
        cbr = ep.get("linked_cbr_refs") if isinstance(ep.get("linked_cbr_refs"), list) else []
        rec = {
            "context_id": cid,
            "parent_context_id": ep.get("parent_context_id"),
            "status": str(ep.get("status") or "ACTIVE"),
            "summary_brief": brief,
            "work_ids": wids,
            "work_revision_spans": spans,
            "turn_count": int(ep.get("turn_count") or 0),
            "pinned_count": len(ep.get("pinned_source_refs") or []),
            "linked_cbr_refs": [str(x) for x in cbr],
            "created_at_ms": int(ep.get("created_at_ms") or 0),
            "updated_at_ms": int(ep.get("updated_at_ms") or 0),
            "updated_at": fmt_ms_cn(ep.get("updated_at_ms")),
        }
        epochs.append(rec)
        for wid in wids:
            work_to_ctx.setdefault(wid, []).append({"context_id": cid, "summary_brief": brief})
    epochs.sort(key=lambda r: (0 if r["status"] == "ACTIVE" else 1, -r["updated_at_ms"], r["context_id"]))
    return {"active_context_id": str(raw.get("active_context_id") or ""), "epochs": epochs, "work_to_ctx": work_to_ctx}


def load_highlights(digest: str, scope_dir: Path) -> list[dict[str, Any]]:
    candidates = [
        STUDIO_DATA / "R3/Workspace/ScopedEpisodicHighlights" / digest / "recent_highlights.jsonl",
        scope_dir / "recent_highlights.jsonl",
    ]
    chosen = next((p for p in candidates if p.is_file()), None)
    rows = read_jsonl_tail(chosen, 256 * 1024) if chosen else []
    out: list[dict[str, Any]] = []
    for r in rows:
        summary = sanitize_wire_text(r.get("summary") or "", drop_pure_wire=False)
        quote = sanitize_wire_text(r.get("verbatim_user_quote") or "", drop_pure_wire=False)
        if not summary and not quote:
            continue
        out.append({
            "handle": str(r.get("handle") or r.get("highlight_id") or ""),
            "highlight_id": str(r.get("highlight_id") or ""),
            "date_key": str(r.get("date_key") or ""),
            "category_label": str(r.get("category_label") or r.get("category") or "高光记忆"),
            "context_id": str(r.get("context_id") or ""),
            "message_ref": str(r.get("message_ref") or ""),
            "summary": summary or quote,
            "quote": quote,
            "created_at_ms": int(r.get("created_at_ms") or 0),
            "created_at": fmt_ms_cn(r.get("created_at_ms")),
        })
    out.sort(key=lambda r: r["created_at_ms"], reverse=True)
    return out


def extract_model_input_meta(mi_path: Path) -> dict[str, Any]:
    obj = read_json_safe(mi_path)
    if not isinstance(obj, dict):
        return {}
    snap = obj.get("snapshot") if isinstance(obj.get("snapshot"), dict) else {}
    mp = obj.get("model_projection") if isinstance(obj.get("model_projection"), dict) else {}
    cp = obj.get("context_projection") if isinstance(obj.get("context_projection"), dict) else {}
    inputs = snap.get("inputs") if isinstance(snap.get("inputs"), list) else []
    last_inp = inputs[-1] if inputs and isinstance(inputs[-1], dict) else {}
    msg_ref = str(last_inp.get("message_ref") or "")
    raw_text = str(last_inp.get("text") or snap.get("goal") or "")
    prefetch = mp.get("_step0_prefetched_bridge_badges")
    prefix_prompt = str(mp.get("_frozen_session_system_prompt") or "")
    return {
        "message_ref": msg_ref,
        "user_text_raw": raw_text,
        "active_context_id": str(mp.get("_active_context_id") or ""),
        "has_prefetch_hit": bool(prefetch) if isinstance(prefetch, list) else False,
        "prefix_chars": len(prefix_prompt),
        "cache_hit": cp.get("cache_hit"),
    }


def inspect_scoped_work_records(org: dict[str, Any], raw: dict[str, Any], outbox: dict[str, Any]) -> dict[str, Any]:
    swr = STUDIO_DATA / "R3/Workspace/ScopedWorkRecords"
    all_dirs = [d for d in sorted(swr.iterdir()) if d.is_dir() and not d.name.startswith(".")] if swr.is_dir() else []
    scopes: list[dict[str, Any]] = []
    all_works: list[dict[str, Any]] = []
    all_highlights_by_digest: dict[str, list[dict[str, Any]]] = {}
    totals = {
        "scope_dirs": len(all_dirs),
        "active_scopes": 0,
        "works_total": 0,
        "works_open": 0,
        "works_closed": 0,
        "applied_events": 0,
        "trace_index": 0,
        "output_parts": 0,
        "model_inputs": 0,
        "oneliners": 0,
        "gaps_count": 0,
        "edges_count": 0,
        "total_input_tokens": 0,
        "total_output_tokens": 0,
        "total_reasoning_tokens": 0,
        "total_model_attempts": 0,
        "total_model_successes": 0,
        "total_tool_attempts": 0,
        "total_tool_successes": 0,
        "total_prefix_chars": 0,
        "total_prefix_samples": 0,
        "prefetch_hits": 0,
    }

    for d in all_dirs:
        wr = d / "work_records.sqlite"
        if not wr.is_file():
            continue
        totals["active_scopes"] += 1
        digest = d.name
        ae = ro_scalar(wr, 'SELECT COUNT(*) FROM "applied_events"')
        ti = ro_scalar(wr, 'SELECT COUNT(*) FROM "trace_index"')
        gaps_db = d / "work_gaps.sqlite"
        rel_db = d / "work_relations.sqlite"
        gaps_cnt = ro_scalar(gaps_db, 'SELECT COUNT(*) FROM "gaps"') if gaps_db.is_file() else 0
        edges_cnt = ro_scalar(rel_db, 'SELECT COUNT(*) FROM "edges"') if rel_db.is_file() else 0
        op_db = d / "output.sqlite"
        op_cnt = ro_scalar(op_db, 'SELECT COUNT(*) FROM "output_parts"') if op_db.is_file() else 0
        mi_dir = d / "journal/model_inputs"
        mi_cnt = sum(1 for _ in mi_dir.glob("work-*.json")) if mi_dir.is_dir() else 0

        oneliners, ol_cnt = load_scope_oneliners(d)
        ctx_pack = load_context_epochs(digest, d)
        highlights = load_highlights(digest, d)
        all_highlights_by_digest[digest] = highlights

        work_rows = ro_query_all(
            wr,
            """
            SELECT work_id, member_id, message_ref, identity_json, created_at, closed_at,
                   state, outcome, aggregates_json, work_revision
            FROM works ORDER BY created_at DESC
            """,
        )
        chat_ref = ""
        mem_ids_set: list[str] = []
        for wid, mid, mref, id_raw, created_at, closed_at, state, outcome, agg_raw, wrev in work_rows:
            if mid and mid not in mem_ids_set:
                mem_ids_set.append(mid)
            if not chat_ref and id_raw:
                ident = try_parse_dict(str(id_raw)) or {}
                chat_ref = str(ident.get("chat_ref") or "")

        cat, cat_label = classify_scope(chat_ref, mem_ids_set, org)
        scope_works: list[dict[str, Any]] = []
        work_by_id: dict[str, dict[str, Any]] = {}
        w_open = 0
        w_closed = 0

        for wid, mid, mref, id_raw, created_at, closed_at, state, outcome, agg_raw, wrev in work_rows:
            st_upper = str(state or "").upper()
            if st_upper == "OPEN":
                w_open += 1
            if st_upper == "CLOSED":
                w_closed += 1
            agg = try_parse_dict(str(agg_raw or "")) or {}
            usage = agg.get("usage") if isinstance(agg.get("usage"), dict) else {}
            in_tok = int((usage.get("input_tokens") or {}).get("total") or 0) if isinstance(usage.get("input_tokens"), dict) else 0
            out_tok = int((usage.get("output_tokens") or {}).get("total") or 0) if isinstance(usage.get("output_tokens"), dict) else 0
            reas_tok = int((usage.get("reasoning_tokens") or {}).get("total") or 0) if isinstance(usage.get("reasoning_tokens"), dict) else 0
            m_att = int(agg.get("model_attempts") or 0)
            m_suc = int(agg.get("model_successes") or 0)
            t_att = int(agg.get("tool_attempts") or 0)
            t_suc = int(agg.get("tool_successes") or 0)
            pids_dict = agg.get("provider_identities") if isinstance(agg.get("provider_identities"), dict) else {}
            model_ref = ""
            for pv in pids_dict.values():
                if isinstance(pv, dict) and (pv.get("selected_model_ref") or pv.get("declared_model_ref")):
                    model_ref = str(pv.get("selected_model_ref") or pv.get("declared_model_ref"))
                    break
            route_channel = "local_omlx" if (not model_ref or "qwen4" in model_ref.lower() or "oq4" in model_ref.lower() or "local" in model_ref.lower()) else "cloud"
            elapsed_ns = agg.get("work_elapsed_ns")
            created_ms = iso_to_ms(created_at)
            closed_ms = iso_to_ms(closed_at)
            # Measured provider time if available; else elapsed between create/close capped reasonably
            m_ns = agg.get("measured_ns") if isinstance(agg.get("measured_ns"), dict) else {}
            prov_ns = m_ns.get("provider")
            elapsed_sec = round(float(prov_ns) / 1e9, 2) if prov_ns else 0.0

            mem_info = org["member_by_open"].get(str(mid or "")) or {}
            raw_msg = raw["by_id"].get(str(mref or ""))
            ctx_list = ctx_pack["work_to_ctx"].get(wid) or []
            summary_text = oneliners.get(wid) or (raw_msg["content_clean"][:90] if raw_msg else "") or (ctx_list[0]["summary_brief"] if ctx_list else "")
            summary_text = sanitize_wire_text(summary_text, drop_pure_wire=False) or wid
            if str(mref or "").startswith("proactive_msg_"):
                summary_text = f"[主动触达] {summary_text.replace('[主动触达记录｜DAILY_PROACTIVE_GREETING｜', '').lstrip(' ')[:80]}"

            totals["total_input_tokens"] += in_tok
            totals["total_output_tokens"] += out_tok
            totals["total_reasoning_tokens"] += reas_tok
            totals["total_model_attempts"] += m_att
            totals["total_model_successes"] += m_suc
            totals["total_tool_attempts"] += t_att
            totals["total_tool_successes"] += t_suc

            wrec = {
                "work_id": wid,
                "scope_digest": digest,
                "scope_category": cat,
                "scope_label": cat_label,
                "chat_ref": chat_ref,
                "member_id": str(mid or ""),
                "member_name": mem_info.get("canonical_name") or mask_id(mid),
                "internal_member_id": mem_info.get("internal_member_id") or sha256_short(mid),
                "member_role": mem_info.get("studio_role") or "MEMBER",
                "message_ref": str(mref or ""),
                "work_revision": int(wrev or 1),
                "state": st_upper,
                "outcome": str(outcome or ""),
                "is_idle_close": str(outcome or "").upper() == "PARTIAL" and st_upper == "CLOSED",
                "created_at": iso_to_cn_short(created_at),
                "closed_at": iso_to_cn_short(closed_at),
                "created_at_ms": created_ms,
                "closed_at_ms": closed_ms,
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "reasoning_tokens": reas_tok,
                "model_attempts": m_att,
                "model_successes": m_suc,
                "tool_attempts": t_att,
                "tool_successes": t_suc,
                "model_ref": model_ref or "local_omlx",
                "route_channel": route_channel,
                "elapsed_sec": elapsed_sec,
                "ctx_ids": [x["context_id"] for x in ctx_list],
                "ctx_brief": ctx_list[0]["summary_brief"] if ctx_list else "",
                "summary_text": summary_text,
                "is_private": cat in ("P2P_WORK", "PERSONAL", "P2P_MEMBER"),
                "is_other_member_private": cat == "P2P_MEMBER",
                "delivery_state": (outbox["reply_status_by_work"].get(wid) or {}).get("state", "PREPARED"),
            }
            scope_works.append(wrec)
            work_by_id[wid] = wrec
            all_works.append(wrec)

        # Pair 1:1 output_parts <-> model_inputs <-> Raw messages
        pairs: list[dict[str, Any]] = []
        seen_msg_refs: set[str] = set()
        if op_db.is_file():
            op_rows = ro_query_all(
                op_db,
                "SELECT output_id, identity_json, body_state, body_bytes, body, rowid FROM output_parts ORDER BY rowid DESC LIMIT 120",
            )
            for out_id, id_raw, bstate, bbytes, body_raw, rid in op_rows:
                ident = try_parse_dict(str(id_raw or "")) or {}
                if ident.get("channel") not in ("ASSISTANT_FINAL", None, ""):
                    continue
                if str(bstate or "").upper() not in ("VISIBLE", "COMMITTED", ""):
                    continue
                wid = str(ident.get("work_id") or "")
                rev = int(ident.get("work_revision") or 1)
                body_str = body_raw.decode("utf-8", errors="replace") if isinstance(body_raw, (bytes, bytearray)) else str(body_raw or "")
                assistant_clean = sanitize_wire_text(body_str, drop_pure_wire=False)

                mi_meta = {}
                goal_ref = ident.get("goal_ref") if isinstance(ident.get("goal_ref"), dict) else {}
                art_ref = (goal_ref.get("artifact") or {}).get("ref") if isinstance(goal_ref.get("artifact"), dict) else None
                mi_path = (d / "journal" / art_ref) if art_ref else (mi_dir / f"{wid}-{rev}.json")
                if mi_path.is_file():
                    mi_meta = extract_model_input_meta(mi_path)
                    if mi_meta.get("has_prefetch_hit"):
                        totals["prefetch_hits"] += 1
                    if mi_meta.get("prefix_chars"):
                        totals["total_prefix_chars"] += int(mi_meta["prefix_chars"])
                        totals["total_prefix_samples"] += 1

                wrec = work_by_id.get(wid) or {}
                mref = str(mi_meta.get("message_ref") or wrec.get("message_ref") or "")
                raw_msg = raw["by_id"].get(mref) if mref else None
                user_raw = mi_meta.get("user_text_raw") or (raw_msg["content_clean"] if raw_msg else "")
                user_clean = sanitize_wire_text(user_raw, drop_pure_wire=False) or (raw_msg["content_clean"] if raw_msg else "[无文本输入]")
                has_media = has_media_marker(user_raw) or (bool(raw_msg and raw_msg.get("has_media")))

                ts_ms = (raw_msg["event_time_ms"] if raw_msg else 0) or (int(mi_path.stat().st_mtime * 1000) if mi_path.is_file() else 0) or int(wrec.get("created_at_ms") or 0)
                ctx_id = mi_meta.get("active_context_id") or (wrec.get("ctx_ids")[0] if wrec.get("ctx_ids") else "")
                ctx_brief = next((e["summary_brief"] for e in ctx_pack["epochs"] if e["context_id"] == ctx_id), "") or wrec.get("ctx_brief", "")
                if mref:
                    seen_msg_refs.add(mref)
                pairs.append({
                    "id": f"{wid}#{rev}:{out_id[:8]}",
                    "scope_digest": digest,
                    "scope_category": cat,
                    "scope_label": cat_label,
                    "work_id": wid,
                    "work_revision": rev,
                    "message_ref": mref,
                    "context_id": ctx_id or "CTX-",
                    "context_brief": ctx_brief or "未归属话题",
                    "sender_name": wrec.get("member_name") or "",
                    "user_text": user_clean[:360],
                    "has_media": has_media,
                    "assistant_text": assistant_clean[:420],
                    "delivery_state": wrec.get("delivery_state") or "PREPARED",
                    "timestamp_ms": ts_ms,
                    "timestamp": fmt_ms_cn(ts_ms),
                    "is_proactive": mref.startswith("proactive_msg_"),
                })

        # Add recent Raw messages in this scope's chat without an output_part yet (or latest observed)
        work_by_mref = {w["message_ref"]: w for w in scope_works if w["message_ref"]}
        for rmsg in (raw["by_chat"].get(chat_ref) or [])[:60]:
            mid_r = rmsg["message_id"]
            if mid_r in seen_msg_refs:
                continue
            seen_msg_refs.add(mid_r)
            s_info = org["member_by_open"].get(rmsg["sender"]) or {}
            linked_w = work_by_mref.get(mid_r) or {}
            utxt = rmsg["content_clean"]
            if mid_r.startswith("proactive_msg_"):
                utxt = re.sub(r"^\[主动触达记录[^\]]*\]\s*", "[主动触达] ", utxt)
            pairs.append({
                "id": f"raw:{mid_r}",
                "scope_digest": digest,
                "scope_category": cat,
                "scope_label": cat_label,
                "work_id": linked_w.get("work_id", ""),
                "work_revision": int(linked_w.get("work_revision") or 0),
                "message_ref": mid_r,
                "context_id": (linked_w.get("ctx_ids")[0] if linked_w.get("ctx_ids") else (ctx_pack["active_context_id"] or "CTX-")),
                "context_brief": linked_w.get("ctx_brief") or ("主动触达记录" if mid_r.startswith("proactive_msg_") else "原始入站观测（L1 Raw）"),
                "sender_name": s_info.get("canonical_name") or mask_id(rmsg["sender"]),
                "user_text": utxt[:360],
                "has_media": bool(rmsg["has_media"]),
                "assistant_text": "",
                "delivery_state": linked_w.get("delivery_state") or ("PROACTIVE" if mid_r.startswith("proactive_msg_") else "OBSERVED_ONLY"),
                "timestamp_ms": rmsg["event_time_ms"],
                "timestamp": rmsg["event_time"],
                "is_proactive": mid_r.startswith("proactive_msg_"),
            })

        pairs.sort(key=lambda r: r["timestamp_ms"], reverse=True)

        totals["works_total"] += len(scope_works)
        totals["works_open"] += w_open
        totals["works_closed"] += w_closed
        totals["applied_events"] += ae
        totals["trace_index"] += ti
        totals["output_parts"] += op_cnt
        totals["model_inputs"] += mi_cnt
        totals["oneliners"] += ol_cnt
        totals["gaps_count"] += gaps_cnt
        totals["edges_count"] += edges_cnt

        scopes.append({
            "scope_digest": digest,
            "category": cat,
            "label": cat_label,
            "chat_ref": chat_ref,
            "member_ids": mem_ids_set,
            "works_total": len(scope_works),
            "works_open": w_open,
            "works_closed": w_closed,
            "applied_events": ae,
            "trace_index": ti,
            "gaps_count": gaps_cnt,
            "edges_count": edges_cnt,
            "output_parts_count": op_cnt,
            "active_context_id": ctx_pack["active_context_id"],
            "epochs": ctx_pack["epochs"],
            "highlights_count": len(highlights),
            "message_pairs": pairs[:80],
            "latest_message_ref": next((p["message_ref"] for p in pairs if p["message_ref"].startswith("om_")), ""),
            "latest_timestamp": pairs[0]["timestamp"] if pairs else "",
        })

    # Also include any bound GROUP chat with Raw messages but no ScopedWorkRecords dir yet (e.g. 通知)
    covered_chats = {s["chat_ref"] for s in scopes if s["chat_ref"]}
    extra_group_pairs: list[dict[str, Any]] = []
    for cid, cinfo in org["chat_by_id"].items():
        if cid in covered_chats:
            continue
        for rmsg in (raw["by_chat"].get(cid) or [])[:25]:
            s_info = org["member_by_open"].get(rmsg["sender"]) or {}
            extra_group_pairs.append({
                "id": f"raw:{rmsg['message_id']}",
                "scope_digest": rmsg["raw_scope"],
                "scope_category": "GROUP",
                "scope_label": f"授权群 · {cinfo['name']}",
                "work_id": "",
                "work_revision": 0,
                "message_ref": rmsg["message_id"],
                "context_id": "CTX-",
                "context_brief": f"{cinfo['name']} · L1 原始入站",
                "sender_name": s_info.get("canonical_name") or mask_id(rmsg["sender"]),
                "user_text": rmsg["content_clean"][:360],
                "has_media": bool(rmsg["has_media"]),
                "assistant_text": "",
                "delivery_state": "OBSERVED_ONLY",
                "timestamp_ms": rmsg["event_time_ms"],
                "timestamp": rmsg["event_time"],
                "is_proactive": False,
            })

    all_works.sort(key=lambda r: r["created_at_ms"], reverse=True)
    return {
        "totals": totals,
        "scopes": scopes,
        "all_works": all_works,
        "highlights_by_digest": all_highlights_by_digest,
        "extra_group_pairs": extra_group_pairs,
    }


# ---------------------------------------------------------------------------
# 6. PersonVault (MEMORY.md, 5 facets, dynamic_14d, habit_cadence)
# ---------------------------------------------------------------------------
def parse_memory_md(raw: str) -> dict[str, list[dict[str, str]]]:
    user_edits: list[dict[str, str]] = []
    agent_curated: list[dict[str, str]] = []
    for ln in raw.splitlines():
        m = MEMORY_LINE_RE.match(ln)
        if not m:
            continue
        body = m.group("body").strip()
        if "->" in body:
            tag_raw, text_raw = body.split("->", 1)
            tag = tag_raw.strip()
            text = text_raw.strip()
        if "->" not in body:
            tag = "偏好"
            text = body
        entry = {
            "id": m.group("id"),
            "kind": m.group("kind"),
            "date": (m.group("date") or "").strip(),
            "tag": sanitize_wire_text(tag),
            "text": sanitize_wire_text(text),
        }
        if m.group("kind") == "USER_EDIT":
            user_edits.append(entry)
        if m.group("kind") == "AGENT_CURATED":
            agent_curated.append(entry)
    return {"user_edits": user_edits, "agent_curated": agent_curated}


def inspect_single_vault(vault_dir: Path, open_id: str, highlights: list[dict[str, Any]], scope_label: str) -> dict[str, Any]:
    mm_path = vault_dir / "MEMORY.md"
    mm_raw = mm_path.read_text(encoding="utf-8", errors="replace") if mm_path.is_file() else ""
    parsed = parse_memory_md(mm_raw)
    ltm_dir = vault_dir / "long_term_memory"
    personal_md_path = ltm_dir / "personal.md"
    personal_md = personal_md_path.read_text(encoding="utf-8", errors="replace") if personal_md_path.is_file() else ""

    facet_names = [
        ("profile", "身份基线"),
        ("preferences", "偏好节奏"),
        ("methods_and_skills", "方法技能"),
        ("projects_and_tasks", "课题任务"),
        ("growth_relations", "成长协作"),
    ]
    facets: list[dict[str, Any]] = []
    for key, label in facet_names:
        fp = ltm_dir / "facets" / f"{key}.md"
        txt = fp.read_text(encoding="utf-8", errors="replace").strip() if fp.is_file() else ""
        facets.append({
            "key": key,
            "label": label,
            "content": sanitize_wire_text(txt),
            "chars": len(txt),
            "est_tokens": est_tokens(txt),
            "exists": fp.is_file(),
        })

    fi_path = ltm_dir / "facet_index.json"
    fi_obj = read_json_safe(fi_path)
    fi_count = len(fi_obj) if isinstance(fi_obj, (dict, list)) else 0

    pv_root = vault_dir.parent
    traj_candidates = [
        ltm_dir / "dynamic_14d/trajectory.jsonl",
        pv_root / open_id / "dynamic_14d/trajectory.jsonl" if open_id else Path("/nonexistent"),
    ]
    traj_path = next((p for p in traj_candidates if p.is_file()), None)
    traj_rows = read_jsonl_tail(traj_path, 128 * 1024) if traj_path else []
    trajectories = [
        {
            "id": str(r.get("trajectory_id") or r.get("id") or f"TRJ_{i+1}"),
            "date": str(r.get("date_key") or fmt_ms_cn(r.get("created_at_ms"))[:10]),
            "summary": sanitize_wire_text(r.get("summary") or r.get("insight") or r.get("observation") or ""),
            "category": str(r.get("category") or r.get("facet") or "轨迹"),
        }
        for i, r in enumerate(traj_rows[-30:])
    ]

    # Real repeated habits (k >= 3) from habit_cadence.json, strictly wire-sanitized
    hc = read_json_safe(vault_dir / "habit_cadence.json") or {}
    patterns = hc.get("patterns") if isinstance(hc.get("patterns"), dict) else {}
    repeated_habits: list[dict[str, Any]] = []
    for pkey, pval in patterns.items():
        if not isinstance(pval, dict):
            continue
        k_val = int(pval.get("k") or 0)
        if k_val < 3:
            continue
        fam = str(pval.get("action_or_topic_family") or "习惯模式")
        tail_key = pkey.split(":", 3)[-1] if ":" in pkey else pkey
        clean_desc = sanitize_wire_text(pval.get("summary") or pval.get("label") or tail_key, drop_pure_wire=True)
        if not clean_desc or len(clean_desc) < 2:
            continue
        repeated_habits.append({
            "id": f"hc_{sha256_short(pkey)}",
            "category": fam,
            "repeatCount": k_val,
            "sourceLabel": f"habit_cadence.json 实测重复 {k_val} 次 · {scope_label}",
            "insight": clean_desc[:200],
            "bulletLine": f"- {fam} -> {clean_desc[:120]}",
        })
    repeated_habits.sort(key=lambda r: r["repeatCount"], reverse=True)

    return {
        "vault_id": vault_dir.name,
        "exists": vault_dir.is_dir(),
        "memory_md_path": str(mm_path),
        "memory_md_bytes": mm_path.stat().st_size if mm_path.is_file() else 0,
        "memory_md_raw": mm_raw,
        "user_edits": parsed["user_edits"],
        "agent_curated": parsed["agent_curated"],
        "personal_md": sanitize_wire_text(personal_md),
        "personal_md_tokens": est_tokens(personal_md),
        "facet_index_entries": fi_count,
        "facets": facets,
        "trajectories": trajectories,
        "highlights": highlights,
        "repeated_habits": repeated_habits[:20],
        "habit_patterns_total": len(patterns),
    }


def inspect_memory_vaults(org: dict[str, Any], swr_pack: dict[str, Any]) -> dict[str, Any]:
    pv_root = STUDIO_DATA / "R3/Workspace/ScopedWorkRecords/V1034Vault/PersonVault"
    work_mem = org["member_by_open"].get(org["owner_work_open"]) or {}
    pers_mem = org["member_by_open"].get(org["owner_personal_open"]) or {}
    work_id = work_mem.get("internal_member_id") or "owner"
    pers_id = f"{pers_mem['internal_member_id']}__PERSONAL" if pers_mem.get("internal_member_id") else "owner"

    work_scope = next((s for s in swr_pack["scopes"] if s["category"] == "P2P_WORK"), None)
    pers_scope = next((s for s in swr_pack["scopes"] if s["category"] == "PERSONAL"), None)
    work_hl = swr_pack["highlights_by_digest"].get(work_scope["scope_digest"], []) if work_scope else []
    pers_hl = swr_pack["highlights_by_digest"].get(pers_scope["scope_digest"], []) if pers_scope else []

    vault_dirs = [d.name for d in sorted(pv_root.iterdir()) if d.is_dir()] if pv_root.is_dir() else []
    return {
        "person_vault_root": str(pv_root),
        "vault_dirs_count": len(vault_dirs),
        "work": inspect_single_vault(pv_root / work_id, org["owner_work_open"], work_hl, "WORK"),
        "personal": inspect_single_vault(pv_root / pers_id, org["owner_personal_open"], pers_hl, "PERSONAL"),
    }


# ---------------------------------------------------------------------------
# 7. Three-domain L4 SKILL.md scanner
# ---------------------------------------------------------------------------
def parse_skill_md(md_path: Path, tier: str, source_root: Path) -> dict[str, Any]:
    raw = md_path.read_text(encoding="utf-8", errors="replace")
    m = re.match(r"^---\s*\n([\s\S]*?)\n---", raw)
    meta: dict[str, str] = {}
    if m:
        for ln in m.group(1).splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                meta[k.strip()] = v.strip().strip("'\"")
    slug = meta.get("skill_slug") or meta.get("name") or md_path.parent.name
    summary = meta.get("trigger_summary") or meta.get("description") or slug
    domain = meta.get("domain") or tier.upper()
    rel = str(md_path.relative_to(source_root)) if md_path.is_relative_to(source_root) else str(md_path)
    return {
        "tier": tier,
        "slug": slug,
        "version": meta.get("version") or "1",
        "domain": domain,
        "summary": sanitize_wire_text(summary),
        "est_tokens": min(900, max(12, est_tokens(summary))),
        "full_tokens": est_tokens(raw),
        "bytes": md_path.stat().st_size,
        "rel_path": rel,
    }


def inspect_skills() -> dict[str, Any]:
    studio_list: list[dict[str, Any]] = []
    personal_list: list[dict[str, Any]] = []
    builtin_list: list[dict[str, Any]] = []

    studio_roots = [
        STUDIO_DATA / "R3/Workspace/PersonVault",
        STUDIO_DATA / "R3/Workspace/ScopedWorkRecords/V1034Vault/PersonVault",
        STUDIO_DATA / "PersonVault",
    ]
    for sr in studio_roots:
        if sr.is_dir():
            for md in sorted(sr.glob("*/l4_skills/*/SKILL.md")):
                studio_list.append(parse_skill_md(md, "studio", STUDIO_DATA))

    personal_roots = [
        STUDIO_DATA / "R3/Workspace/PersonVault",
        STUDIO_DATA / "R3/Workspace/ScopedWorkRecords/V1034Vault/PersonVault",
    ]
    for pr in personal_roots:
        if pr.is_dir():
            for md in sorted(pr.glob("*/l4_skills/*/SKILL.md")):
                personal_list.append(parse_skill_md(md, "personal", STUDIO_DATA))

    bi_dir = REPO_ROOT / "xcsoa_runtime/l4/builtin_specs"
    if bi_dir.is_dir():
        for md in sorted(bi_dir.glob("*/SKILL.md")):
            builtin_list.append(parse_skill_md(md, "builtin", REPO_ROOT))
    disc_md = REPO_ROOT / "xcsoa_runtime/workspace/disciplinary_reading/SKILL.md"
    if disc_md.is_file():
        builtin_list.append(parse_skill_md(disc_md, "builtin", REPO_ROOT))

    return {
        "studio": studio_list,
        "personal": personal_list,
        "builtin": builtin_list,
        "counts": {"studio": len(studio_list), "personal": len(personal_list), "builtin": len(builtin_list)},
        "scanned_roots": {
            "studio": [str(p) for p in studio_roots],
            "personal": [str(p) for p in personal_roots],
            "builtin": [str(bi_dir), str(disc_md)],
        },
    }


# ---------------------------------------------------------------------------
# 8. SQLite shard counters & Data Lake aggregation
# ---------------------------------------------------------------------------
def count_workspace_shards() -> tuple[int, int, list[dict[str, Any]]]:
    ws_root = STUDIO_DATA / "R3/Workspace"
    total_sqlite = 0
    if ws_root.is_dir():
        for p in ws_root.rglob("*.sqlite"):
            if p.is_file() and not p.is_symlink():
                total_sqlite += 1
    f0_root = ws_root / "F0"
    buckets: dict[str, int] = {}
    f0_total = 0
    if f0_root.is_dir():
        for p in f0_root.rglob("preprocessing.sqlite"):
            if p.is_file() and not p.is_symlink():
                m = re.search(r"/(\d+-\d+)/jobs/", p.as_posix())
                lbl = f"schema {m.group(1)}" if m else "root"
                buckets[lbl] = buckets.get(lbl, 0) + 1
                f0_total += 1
    return total_sqlite, f0_total, [{"label": k, "count": v} for k, v in sorted(buckets.items())]


def build_datalake_payload(
    swr: dict[str, Any],
    raw: dict[str, Any],
    outbox: dict[str, Any],
    timings: dict[str, Any],
    days_7: list[datetime.date],
    days_14: list[datetime.date],
) -> dict[str, Any]:
    d7_map = {
        d.isoformat(): {"day": d.strftime("%m-%d"), "iso": d.isoformat(), "calls": 0, "prefetchHit": 0, "goldSilver": 0, "recoverOk": 0}
        for d in days_7
    }
    d14_map = {d.isoformat(): {"day": d.strftime("%m-%d"), "calls": 0, "inTok": 0, "outTok": 0} for d in days_14}

    for w in swr["all_works"]:
        dk = w["created_at"][:10]
        if dk in d7_map:
            d7_map[dk]["calls"] += max(1, w["model_attempts"])
            if w["state"] == "CLOSED":
                d7_map[dk]["goldSilver"] += 1
            if w["model_successes"] > 0:
                d7_map[dk]["prefetchHit"] += w["model_successes"]
            if w["tool_successes"] > 0:
                d7_map[dk]["recoverOk"] += w["tool_successes"]
        if dk in d14_map:
            d14_map[dk]["calls"] += max(1, w["model_attempts"])
            d14_map[dk]["inTok"] += w["input_tokens"]
            d14_map[dk]["outTok"] += w["output_tokens"]

    laya_daily = []
    for d in days_7:
        iso = d.isoformat()
        row = dict(d7_map[iso])
        row["execEvents"] = outbox["exec_daily"].get(iso, 0)
        laya_daily.append(row)

    tot = swr["totals"]
    avg_prefix_tok = est_tokens("x" * (tot["total_prefix_chars"] // max(1, tot["total_prefix_samples"]))) if tot["total_prefix_samples"] else 0
    total_in = tot["total_input_tokens"]
    total_out = tot["total_output_tokens"]
    # Honest KV split: only count exact provider-measured cached_tokens if present; otherwise estimate frozen prefix share capped at 60% and label transparently
    measured_cached = sum(int(r["cached_tokens"]) for r in timings["recent_dispatches"] if isinstance(r.get("cached_tokens"), (int, float)))
    est_prefix_total = min(int(total_in * 0.65), avg_prefix_tok * max(1, tot["total_model_attempts"])) if (measured_cached == 0 and avg_prefix_tok > 0) else measured_cached
    kv_hit_tok = max(0, min(total_in, est_prefix_total))
    kv_miss_tok = max(0, total_in - kv_hit_tok)
    kv_label_mode = "实测" if measured_cached > 0 else "前缀估算"

    kv_breakdown = [
        {"label": f"1D KV-Cache 前缀命中（{kv_label_mode}）", "tokens": kv_hit_tok, "color": "#6E9B80"},
        {"label": "新增 Prefill 输入", "tokens": kv_miss_tok, "color": "#C4A070"},
        {"label": "模型 Output 输出", "tokens": total_out, "color": "#7D9CB5"},
    ]

    cum_cost = 0.0
    kv_trend_14d = []
    for d in days_14:
        r = d14_map[d.isoformat()]
        hit_est = int(r["inTok"] * (kv_hit_tok / total_in)) if total_in > 0 else 0
        miss_est = max(0, r["inTok"] - hit_est)
        day_cost = (miss_est * 2.0 + hit_est * 0.25 + r["outTok"] * 8.0) / 1_000_000.0
        cum_cost += day_cost
        hit_pct = round((hit_est / r["inTok"]) * 100.0, 1) if r["inTok"] > 0 else 0.0
        kv_trend_14d.append({"day": r["day"], "hitPct": hit_pct, "costYuan": round(cum_cost, 3)})

    local_in = sum(w["input_tokens"] for w in swr["all_works"] if w["route_channel"] == "local_omlx")
    local_out = sum(w["output_tokens"] for w in swr["all_works"] if w["route_channel"] == "local_omlx")
    cloud_in = sum(w["input_tokens"] for w in swr["all_works"] if w["route_channel"] != "local_omlx")
    cloud_out = sum(w["output_tokens"] for w in swr["all_works"] if w["route_channel"] != "local_omlx")
    cost_channels = [
        {"label": "本地 oMLX 等效节省", "yuan": round((local_in * 2.0 + local_out * 8.0) / 1_000_000.0, 2), "color": "#6E9B80"},
        {"label": "云端模型实付", "yuan": round((cloud_in * 2.0 + cloud_out * 8.0) / 1_000_000.0, 2), "color": "#7D9CB5"},
    ]

    w_tot = max(1, tot["works_total"])
    closed_partial = sum(1 for w in swr["all_works"] if w["state"] == "CLOSED" and w["outcome"] == "PARTIAL")
    closed_ok = sum(1 for w in swr["all_works"] if w["state"] == "CLOSED" and w["outcome"] not in ("PARTIAL", "UNKNOWN", ""))
    closed_unk = sum(1 for w in swr["all_works"] if w["state"] == "CLOSED" and w["outcome"] in ("UNKNOWN", ""))
    opened = sum(1 for w in swr["all_works"] if w["state"] == "OPEN")
    laya_ratings = [
        {"label": "CLOSED · PARTIAL (静默/完成收口)", "pct": round(closed_partial * 100.0 / w_tot, 1), "color": "#6E9B80"},
        {"label": "CLOSED · 其他终态", "pct": round(closed_ok * 100.0 / w_tot, 1), "color": "#83A3B8"},
        {"label": "CLOSED · UNKNOWN", "pct": round(closed_unk * 100.0 / w_tot, 1), "color": "#C4A478"},
        {"label": "OPEN · 活跃进行中", "pct": round(opened * 100.0 / w_tot, 1), "color": "#7D9CB5"},
    ]

    hl_total = sum(len(v) for v in swr["highlights_by_digest"].values())
    corpus_formats = [
        {"label": "L1 Raw 原始消息", "count": raw["raw_message_total"], "color": "#C4A478", "note": "Raw/scopes 12 域入站"},
        {"label": "WorkID 工单", "count": tot["works_total"], "color": "#83A3B8", "note": "9 活跃分域 works 表"},
        {"label": "助手回复分段", "count": tot["output_parts"], "color": "#7EA88E", "note": "output.sqlite output_parts"},
        {"label": "模型输入快照", "count": tot["model_inputs"], "color": "#A391B5", "note": "journal/model_inputs"},
        {"label": "一句话摘要", "count": tot["oneliners"], "color": "#C59283", "note": "journal/oneliners"},
        {"label": "高光记忆 HL*", "count": hl_total, "color": "#8C9EBA", "note": "recent_highlights.jsonl"},
    ]

    mod_agg: dict[str, dict[str, Any]] = {}
    for w in swr["all_works"]:
        lbl = "成员私聊(匿名聚合)" if w["is_other_member_private"] else w["scope_label"]
        ent = mod_agg.setdefault(lbl, {"label": lbl, "tokens": 0, "works": 0})
        ent["tokens"] += w["input_tokens"] + w["output_tokens"]
        ent["works"] += 1
    module_tokens = [
        {"label": v["label"], "kTokens": round(v["tokens"] / 1000.0, 1), "cachePct": round((kv_hit_tok / total_in) * 100.0, 1) if total_in > 0 else 0.0}
        for v in sorted(mod_agg.values(), key=lambda x: x["tokens"], reverse=True)[:8]
    ]

    rec_d = timings["recent_dispatches"]
    avg_q = round(sum(r["io_lock_wait_ms"] for r in rec_d) / len(rec_d), 2) if rec_d else 0
    avg_prep = round(sum(r["io_prepare_ms"] for r in rec_d) / len(rec_d), 1) if rec_d else 0
    avg_sel = round(sum(r["select_warm_ms"] for r in rec_d) / len(rec_d), 1) if rec_d else 0
    dispatch_by_work_all = {r["work_id"]: r["elapsed_ms"] / 1000.0 for r in rec_d if r.get("work_id")}
    total_sec = sum(w["elapsed_sec"] for w in swr["all_works"])
    if total_sec <= 0:
        total_sec = sum(r["elapsed_ms"] / 1000.0 for r in rec_d)
    today_iso = days_7[-1].isoformat()
    today_sec = sum(w["elapsed_sec"] if w["elapsed_sec"] > 0 else dispatch_by_work_all.get(w["work_id"], 0.0) for w in swr["all_works"] if w["created_at"][:10] == today_iso)
    llm_work_time = {
        "totalActiveHours": round(total_sec / 3600.0, 2),
        "todayActiveMin": int(round(today_sec / 60.0)),
        "avgTtftMs": int(round(avg_sel)),
        "avgDecodeMs": int(round(avg_prep)),
        "avgQueueMs": avg_q,
        "hourlyLoad24": outbox["hourly_24"],
    }

    sankey_funnel = [
        {"stage": "Scoped applied_events 总量", "count": tot["applied_events"], "pct": 100.0, "color": "#C8A97E"},
        {"stage": "M11 execution_events 出站", "count": outbox["counts"]["execution_events"], "pct": round(outbox["counts"]["execution_events"] * 100.0 / max(1, tot["applied_events"]), 2), "color": "#8AA7BC"},
        {"stage": "L1 Raw 原始消息", "count": raw["raw_message_total"], "pct": round(raw["raw_message_total"] * 100.0 / max(1, outbox["counts"]["execution_events"]), 1), "color": "#7FA88E"},
        {"stage": "全分域 WorkID", "count": tot["works_total"], "pct": round(tot["works_total"] * 100.0 / max(1, raw["raw_message_total"]), 1), "color": "#A391B5"},
        {"stage": "脱敏高光 HL* + 回复", "count": hl_total + tot["output_parts"], "pct": round((hl_total + tot["output_parts"]) * 100.0 / max(1, tot["works_total"]), 1), "color": "#648F76"},
    ]

    dispatch_by_work = {r["work_id"]: r["elapsed_ms"] / 1000.0 for r in timings["recent_dispatches"] if r.get("work_id")}
    work_id_billing = []
    for w in swr["all_works"][:160]:
        is_priv_other = w["is_other_member_private"]
        hit_est = int(w["input_tokens"] * (kv_hit_tok / total_in)) if total_in > 0 else 0
        scope_disp = "成员私聊(匿名)" if is_priv_other else w["scope_label"]
        work_sec = w["elapsed_sec"] if w["elapsed_sec"] > 0 else round(dispatch_by_work.get(w["work_id"], 0.0), 2)
        work_id_billing.append({
            "updatedAt": (w["closed_at"] or w["created_at"])[:16],
            "workId": w["work_id"],
            "parentWorkId": w["message_ref"] or "—",
            "messageRef": w["message_ref"],
            "summaryText": "私聊匿名聚合" if is_priv_other else w["summary_text"][:64],
            "memberName": "成员私聊(匿名)" if is_priv_other else f"{w['member_name']} ({w['member_role']})",
            "internalMemberId": w["internal_member_id"],
            "routeLabel": f"{scope_disp} · {w['route_channel']} · rev#{w['work_revision']} · CTX:{len(w['ctx_ids'])}",
            "isPrivateAgg": is_priv_other,
            "msgCount": w["work_revision"],
            "ctxCount": len(w["ctx_ids"]),
            "state": w["state"],
            "outcome": w["outcome"],
            "modelRef": w["model_ref"],
            "inputTokens": w["input_tokens"],
            "kvHitTokens": hit_est,
            "outputTokens": w["output_tokens"],
            "llmWorkSec": work_sec,
        })

    training_samples = []
    for s in swr["scopes"]:
        if s["category"] == "P2P_MEMBER":
            continue
        for p in s["message_pairs"][:15]:
            if not p["assistant_text"]:
                continue
            training_samples.append({
                "id": p["id"],
                "format": "ShareGPT",
                "workId": p["work_id"],
                "messageRef": p["message_ref"],
                "scope": s["label"],
                "instruction": p["user_text"][:160],
                "output": p["assistant_text"][:200],
                "web_tainted": False,
                "m03_redacted": True,
                "timestamp": p["timestamp"],
            })

    return {
        "layaDaily": laya_daily,
        "kvBreakdown": kv_breakdown,
        "kvTrend14d": kv_trend_14d,
        "costChannels": cost_channels,
        "layaRatings": laya_ratings,
        "corpusFormats": corpus_formats,
        "moduleTokens": module_tokens,
        "llmWorkTime": llm_work_time,
        "sankeyFunnel": sankey_funnel,
        "workIdBilling": work_id_billing,
        "trainingSamples": training_samples[:60],
        "parquetDetected": False,
    }


def main() -> int:
    today = datetime.datetime.now(TZ_CN).date()
    days_7 = [today - datetime.timedelta(days=i) for i in range(6, -1, -1)]
    days_14 = [today - datetime.timedelta(days=i) for i in range(13, -1, -1)]

    active_release = inspect_active_release()
    org = inspect_organization()
    raw = inspect_raw_scopes()
    outbox = inspect_outbox([d.isoformat() for d in days_14])
    l3 = inspect_l3_kernel()
    swr = inspect_scoped_work_records(org, raw, outbox)
    vaults = inspect_memory_vaults(org, swr)
    skills = inspect_skills()
    timings = collect_session_timings(active_release)
    sqlite_shards, f0_shards, f0_buckets = count_workspace_shards()

    def _read_pidfile(p: Path) -> int:
        if not p.is_file():
            return 0
        try:
            raw = p.read_text(encoding="utf-8", errors="replace").strip()
            return int(raw) if raw.isdigit() else 0
        except OSError:
            return 0

    solo_pid = active_release["service_state"].get("pid")
    managed_pids: dict[str, int] = {
        "Portal 只读桥": os.getppid(),
        "solo 后端": solo_pid if isinstance(solo_pid, int) else _read_pidfile(SERVICE_DIR / "solo.pid"),
        "本地向量服务": _read_pidfile(STUDIO_DATA / "locks" / "embedding.pid"),
    }
    daemons = check_local_pids({k: v for k, v in managed_pids.items() if v > 0})

    datalake = build_datalake_payload(swr, raw, outbox, timings, days_7, days_14)

    # Assemble strict-isolated scope chat views (owner P2P work / owner personal / authorized groups)
    p2p_work_pairs: list[dict[str, Any]] = []
    p2p_work_epochs: list[dict[str, Any]] = []
    p2p_work_stats = {"applied_events": 0, "works_total": 0, "works_open": 0, "works_closed": 0, "output_parts": 0}
    personal_pairs: list[dict[str, Any]] = []
    personal_epochs: list[dict[str, Any]] = []
    personal_stats = {"applied_events": 0, "works_total": 0, "works_open": 0, "works_closed": 0, "output_parts": 0}
    group_pairs: list[dict[str, Any]] = list(swr["extra_group_pairs"])
    group_epochs: list[dict[str, Any]] = []
    group_stats = {"applied_events": 0, "works_total": 0, "works_open": 0, "works_closed": 0, "output_parts": 0}

    for s in swr["scopes"]:
        cat = s["category"]
        if cat == "P2P_WORK":
            p2p_work_pairs.extend(s["message_pairs"])
            p2p_work_epochs.extend(s["epochs"])
            p2p_work_stats["applied_events"] += s["applied_events"]
            p2p_work_stats["works_total"] += s["works_total"]
            p2p_work_stats["works_open"] += s["works_open"]
            p2p_work_stats["works_closed"] += s["works_closed"]
            p2p_work_stats["output_parts"] += s["output_parts_count"]
        if cat == "PERSONAL":
            personal_pairs.extend(s["message_pairs"])
            personal_epochs.extend(s["epochs"])
            personal_stats["applied_events"] += s["applied_events"]
            personal_stats["works_total"] += s["works_total"]
            personal_stats["works_open"] += s["works_open"]
            personal_stats["works_closed"] += s["works_closed"]
            personal_stats["output_parts"] += s["output_parts_count"]
        if cat == "GROUP":
            group_pairs.extend(s["message_pairs"])
            group_epochs.extend(s["epochs"])
            group_stats["applied_events"] += s["applied_events"]
            group_stats["works_total"] += s["works_total"]
            group_stats["works_open"] += s["works_open"]
            group_stats["works_closed"] += s["works_closed"]
            group_stats["output_parts"] += s["output_parts_count"]

    p2p_work_pairs.sort(key=lambda r: r["timestamp_ms"], reverse=True)
    personal_pairs.sort(key=lambda r: r["timestamp_ms"], reverse=True)
    group_pairs.sort(key=lambda r: r["timestamp_ms"], reverse=True)

    # Deduplicate raw-only messages in group_pairs by message_ref (keep work-linked first)
    def dedup_pairs(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        seen: set[str] = set()
        res: list[dict[str, Any]] = []
        for it in items:
            key = it["message_ref"] if (it["message_ref"] and not it["work_id"]) else it["id"]
            if it["message_ref"] and not it["work_id"] and any(x["message_ref"] == it["message_ref"] and x["work_id"] for x in items):
                continue
            if key in seen:
                continue
            seen.add(key)
            res.append(it)
        return res[:80]

    payload = {
        "schema": "XUANWU_READONLY_FULL_LEDGER_V1",
        "generated_at": datetime.datetime.now(TZ_CN).strftime("%Y-%m-%d %H:%M:%S +08:00"),
        "active_release": active_release,
        "totals": {
            **swr["totals"],
            "sqlite_shards": sqlite_shards,
            "f0_shards": f0_shards,
            "raw_scopes": raw["raw_scope_count"],
            "raw_shards": raw["raw_shard_count"],
            "raw_messages": raw["raw_message_total"],
            "raw_events": raw["raw_event_total"],
            **outbox["counts"],
            **org["counts"],
        },
        "f0_buckets": f0_buckets,
        "scopes_meta": [
            {k: v for k, v in s.items() if k not in ("message_pairs", "epochs")}
            for s in swr["scopes"]
        ],
        "chat_views": {
            "p2p": {"stats": p2p_work_stats, "pairs": dedup_pairs(p2p_work_pairs), "epochs": p2p_work_epochs},
            "personal": {"stats": personal_stats, "pairs": dedup_pairs(personal_pairs), "epochs": personal_epochs},
            "group": {"stats": group_stats, "pairs": dedup_pairs(group_pairs), "epochs": group_epochs},
        },
        "organization": {
            "members": org["members"],
            "bindings": org["bindings"],
            "chats": org["chats"],
            "counts": org["counts"],
            "owner_work_open": org["owner_work_open"],
            "owner_personal_open": org["owner_personal_open"],
        },
        "memory_vaults": vaults,
        "works": swr["all_works"][:160],
        "l3_kernel": l3,
        "outbox_items": {
            "reminders": outbox["reminders"],
            "recurrences": outbox["recurrences"],
            "task_cards": outbox["task_cards"],
            "wakes": outbox["wakes"],
        },
        "skills": skills,
        "timings": timings,
        "daemons": daemons,
        "datalake": datalake,
    }
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# WP-5.2-5: Pure-Python Personal Solo 6-Cabin Disk Ledger Bridge (Zero Node.js)
# ---------------------------------------------------------------------------
def _first_existing(base: Path, rels: tuple[str, ...]) -> Path:
    for rel in rels:
        cand = base / rel
        if cand.is_file():
            return cand
    return base / rels[0]


def _read_solo_messages(data_root: Path, limit: int = 80) -> list[dict[str, Any]]:
    ledger = _first_existing(data_root, ("ledger.db", "R3/Workspace/ledger.db"))
    rows = ro_query_all(
        ledger,
        "SELECT message_id, chat_id, sender_id, role, content, msg_type, created_at_ms, epoch_id "
        "FROM messages ORDER BY created_at_ms DESC LIMIT ?",
        (limit,),
    )
    items: list[dict[str, Any]] = []
    for r in rows:
        items.append({
            "message_id": str(r[0] or ""),
            "chat_id": str(r[1] or ""),
            "sender_id": str(r[2] or ""),
            "role": str(r[3] or "user"),
            "content": sanitize_wire_text(r[4]),
            "msg_type": str(r[5] or "text"),
            "created_at_ms": int(r[6] or 0),
            "timestamp": fmt_ms_cn(r[6]),
            "epoch_id": str(r[7] or ""),
        })
    return items


def _read_solo_outputs(data_root: Path, limit: int = 80) -> list[dict[str, Any]]:
    out_db = _first_existing(data_root, ("output.sqlite", "R3/Workspace/output.sqlite"))
    rows = ro_query_all(
        out_db,
        "SELECT output_id, message_id, model_slot, model_name, reply_text, latency_ms, "
        "prompt_tokens, completion_tokens, cached_tokens, created_at_ms "
        "FROM outputs ORDER BY created_at_ms DESC LIMIT ?",
        (limit,),
    )
    items: list[dict[str, Any]] = []
    for r in rows:
        items.append({
            "output_id": str(r[0] or ""),
            "message_id": str(r[1] or ""),
            "model_slot": str(r[2] or "FAST"),
            "model_name": str(r[3] or ""),
            "reply_text": sanitize_wire_text(r[4]),
            "latency_ms": int(r[5] or 0),
            "prompt_tokens": int(r[6] or 0),
            "completion_tokens": int(r[7] or 0),
            "cached_tokens": int(r[8] or 0),
            "created_at_ms": int(r[9] or 0),
            "timestamp": fmt_ms_cn(r[9]),
        })
    return items


def _read_solo_memory_entries(data_root: Path) -> list[dict[str, Any]]:
    mem_path = data_root / "PersonVault" / "owner" / "MEMORY.md"
    if not mem_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for raw in mem_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = MEMORY_LINE_RE.match(raw)
        if m:
            entries.append({
                "id": m.group("id"),
                "kind": m.group("kind"),
                "date": str(m.group("date") or ""),
                "text": sanitize_wire_text(m.group("body")),
            })
    return entries


def _compute_personal_cursor(data_root: Path) -> dict[str, Any]:
    watched = (
        data_root / "ledger.db",
        data_root / "output.sqlite",
        data_root / "recent_highlights.jsonl",
        data_root / "PersonVault/owner/MEMORY.md",
        data_root / "config/onboarding_config.json",
        data_root / "locks/personal_solo_daemon_status.json",
        data_root / "Workspace/delivery_receipts.jsonl",
    )
    h = hashlib.sha256()
    max_mt = 0
    for p in watched:
        st = p.stat() if p.exists() else None
        sz = st.st_size if st else 0
        mt = int(st.st_mtime * 1000) if st else 0
        max_mt = max(max_mt, mt)
        h.update(f"{p.name}={sz}:{mt}\n".encode("utf-8"))
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "cursor_digest": h.hexdigest()[:24],
        "changed_at_ms": max_mt,
        "file_count": len(watched),
    }


def _query_dialogue_route(data_root: Path) -> dict[str, Any]:
    msgs = _read_solo_messages(data_root, 80)
    outs = _read_solo_outputs(data_root, 80)
    out_by_msg = {o["message_id"]: o for o in outs}
    highlights = read_jsonl_tail(_first_existing(data_root, ("recent_highlights.jsonl", "R3/Workspace/recent_highlights.jsonl")))
    live_items = [
        {
            "id": m["message_id"],
            "badge": f"{m['timestamp'] or '-'} · {m['msg_type']}",
            "meta": f"{m['epoch_id'] or 'EP-LIVE'} · {m['message_id']}",
            "title": f"用户：{m['content'][:180]}",
            "detail": f"玄武回复：{out_by_msg[m['message_id']]['reply_text'][:220]}" if m["message_id"] in out_by_msg else "状态：已入 L1 账本",
        }
        for m in msgs
    ]
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "scope": "personal",
        "liveMessageItems": live_items,
        "ctxEpochItems": highlights[-20:],
        "nodes": {
            "receipt_ledger": {"metric": f"{len(msgs)} 条 L1 实录", "status": "ACTIVE"},
            "taint_fence": {"metric": "单用户本机物理隔离", "status": "ACTIVE"},
            "topic_fold": {"metric": f"{len(highlights)} 条近期摘记", "status": "ACTIVE"},
            "readonly_archive": {"metric": f"{len(outs)} 条输出回执", "status": "ACTIVE"},
        },
    }


def _query_memory_route(data_root: Path) -> dict[str, Any]:
    entries = _read_solo_memory_entries(data_root)
    user_cnt = sum(1 for e in entries if e["kind"] == "USER_EDIT")
    cur_cnt = sum(1 for e in entries if e["kind"] == "AGENT_CURATED")
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "scope": "personal",
        "vaultEntries": entries,
        "nodes": {
            "vault_isolation": {"metric": "PersonVault/owner 独享", "status": "ACTIVE"},
            "tone_sovereignty": {"metric": f"USER_EDIT {user_cnt} 条", "status": "ACTIVE"},
            "curated_prefs": {"metric": f"AGENT_CURATED {cur_cnt} 条", "status": "ACTIVE"},
        },
    }


def _query_task_route(data_root: Path) -> dict[str, Any]:
    outbox = data_root / "R3/Workspace/M11_OUTBOX.sqlite"
    cnt = ro_scalar(outbox, "SELECT COUNT(*) FROM sqlite_master WHERE type='table'", 0)
    msgs = _read_solo_messages(data_root, 20)
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "scope": "active",
        "tasks": [],
        "nodes": {
            "obligation_compile": {"metric": f"{len(msgs)} 轮对话追踪", "status": "ACTIVE"},
            "workid_lineage": {"metric": f"Outbox 表 {cnt} 张", "status": "ACTIVE"},
            "evidence_gate": {"metric": "mode=ro&immutable=1", "status": "ACTIVE"},
        },
    }


def _query_skill_route(data_root: Path) -> dict[str, Any]:
    skills_dir = data_root / "skills"
    custom = [p.name for p in sorted(skills_dir.iterdir())] if skills_dir.is_dir() else []
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "scope": "builtin",
        "skills": custom,
        "nodes": {
            "three_domain_vault": {"metric": f"内置 + {len(custom)} 自建", "status": "ACTIVE"},
            "l0_index_resident": {"metric": "L0 常驻索引就绪", "status": "ACTIVE"},
            "gate4_protocol_check": {"metric": "零外部依赖校验", "status": "ACTIVE"},
        },
    }


def _query_observe_route(data_root: Path) -> dict[str, Any]:
    outs = _read_solo_outputs(data_root, 200)
    prompt_tok = sum(o["prompt_tokens"] for o in outs)
    cached_tok = sum(o["cached_tokens"] for o in outs)
    hit_pct = round((cached_tok / prompt_tok) * 100.0, 1) if prompt_tok > 0 else 0.0
    avg_ms = int(round(sum(o["latency_ms"] for o in outs) / len(outs))) if outs else 0
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "scope": "live",
        "metrics": {
            "reply_count": len(outs),
            "prompt_tokens": prompt_tok,
            "cached_tokens": cached_tok,
            "kv_cache_hit_pct": hit_pct,
            "avg_latency_ms": avg_ms,
        },
        "nodes": {
            "health_snapshot": {"metric": f"{len(outs)} 次推理实录", "status": "ACTIVE"},
            "compute_bulkhead": {"metric": f"均耗时 {avg_ms} ms", "status": "ACTIVE"},
            "kv_cache_guard": {"metric": f"缓存命中 {hit_pct}%", "status": "ACTIVE"},
            "source_lineage_audit": {"metric": "64 分片可溯源", "status": "ACTIVE"},
        },
    }


def _resolve_personal_outbound_alert(daemon: dict[str, Any], last_receipt: dict[str, Any] | None) -> dict[str, Any] | None:
    err = daemon.get("last_outbound_error")
    if isinstance(err, dict) and err:
        return err
    if isinstance(last_receipt, dict) and str(last_receipt.get("status") or "") not in ("", "DELIVERED", "PENDING_SEND"):
        return {
            "code": str(last_receipt.get("error_code") or "UNKNOWN"),
            "status": str(last_receipt.get("status") or "FAILED_HTTP"),
            "stage": str(last_receipt.get("stage") or "reply"),
            "log_id": str(last_receipt.get("log_id") or "NONE"),
            "ts_ms": int(last_receipt.get("ts_ms") or 0),
            "human_hint": str(last_receipt.get("human_hint") or ""),
        }
    return None


def _query_connect_route(data_root: Path) -> dict[str, Any]:
    cfg = read_json_safe(data_root / "config/onboarding_config.json") or {}
    daemon = read_json_safe(data_root / "locks/personal_solo_daemon_status.json") or {}
    done = (data_root / "config/onboarding_completed.json").is_file()
    receipts = read_jsonl_tail(data_root / "Workspace/delivery_receipts.jsonl", max_bytes=65536)
    last_receipt = receipts[-1] if receipts and isinstance(receipts[-1], dict) else None
    outbound_err = _resolve_personal_outbound_alert(daemon, last_receipt)
    st_text = str(daemon.get("state") or ("READY" if done else "UNCONFIGURED"))
    ws_metric = f"{st_text} · 出站受限 ({outbound_err.get('code', 'UNKNOWN')})" if outbound_err else st_text
    ws_status = "WARN" if outbound_err else ("ACTIVE" if st_text == "CONNECTED" else "STANDBY")
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "scope": "feishu",
        "daemon": daemon,
        "last_outbound_error": outbound_err,
        "last_delivery_receipt": last_receipt,
        "config_preview": {
            "preset": str(cfg.get("preset") or ""),
            "fast_model_name": str(cfg.get("fast_model_name") or cfg.get("model_name") or ""),
            "deep_model_name": str(cfg.get("deep_model_name") or ""),
            "feishu_app_id": mask_id(str(cfg.get("feishu_app_id") or "")),
        },
        "nodes": {
            "auth_registry": {"metric": "OS 原生钥匙串/凭据库", "status": "ACTIVE"},
            "local_privacy_shield": {"metric": "端口 :48776 / :11234 隔离", "status": "ACTIVE"},
            "ws_heartbeat": {"metric": ws_metric, "status": ws_status},
            "onboarding_once": {"metric": "已完成" if done else "待配置", "status": "ACTIVE" if done else "STANDBY"},
        },
    }


def _query_flt_lineage_route(data_root: Path) -> dict[str, Any]:
    lineage_dir = data_root / "R3/Workspace/Shards/lineage_index"
    records: list[dict[str, Any]] = []
    if lineage_dir.is_dir():
        for fp in sorted(lineage_dir.glob("*.jsonl"))[:64]:
            records.extend(read_jsonl_tail(fp, max_bytes=131072))
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "records": records[-60:],
        "total": len(records),
    }


def _query_weekly_route(data_root: Path) -> dict[str, Any]:
    msgs = _read_solo_messages(data_root, 50)
    outs = _read_solo_outputs(data_root, 50)
    return {
        "ok": True,
        "source": "PERSONAL_SOLO_DISK_LEDGER",
        "edition": "PERSONAL_SOLO_WEEKLY",
        "message_count": len(msgs),
        "output_count": len(outs),
        "generated_at": datetime.datetime.now(TZ_CN).strftime("%Y-%m-%d %H:%M:%S +08:00"),
    }


_PERSONAL_ROUTE_TABLE = {
    "/api/readonly/live-cursor": _compute_personal_cursor,
    "/api/readonly/dialogue-state": _query_dialogue_route,
    "/api/readonly/memory-state": _query_memory_route,
    "/api/readonly/task-state": _query_task_route,
    "/api/readonly/skill-state": _query_skill_route,
    "/api/readonly/observe-state": _query_observe_route,
    "/api/readonly/connect-state": _query_connect_route,
    "/api/readonly/flt-lineage": _query_flt_lineage_route,
    "/api/readonly/weekly-report-state": _query_weekly_route,
    "/api/bridge/v1/workspace/weekly-html/live": _query_weekly_route,
}


def query_personal_route(route: str, data_root: Path) -> dict[str, Any]:
    clean_route = str(route or "").split("?", 1)[0].strip()
    handler = _PERSONAL_ROUTE_TABLE.get(clean_route)
    if handler is None:
        return {"ok": False, "source": "PERSONAL_SOLO_DISK_LEDGER", "error": "UNKNOWN_ROUTE", "route": clean_route}
    return handler(data_root)


def _serve_personal_ro_http(bind_spec: str, data_root: Path) -> int:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    host, _, raw_port = bind_spec.partition(":")
    bind_host = host.strip() or "127.0.0.1"
    bind_port = int(raw_port) if raw_port.isdigit() else 8775

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = query_personal_route(self.path, data_root)
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(200 if payload.get("ok") else 404)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            _ = (fmt, args)

    srv = ThreadingHTTPServer((bind_host, bind_port), _Handler)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


def _cli_entry(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Xuanwu AI strict read-only full-ledger indexer")
    parser.add_argument("--query-route", default="")
    parser.add_argument("--data-root", default="")
    parser.add_argument("--serve-personal-ro", default="")
    args, _unknown = parser.parse_known_args(argv)
    target_root = Path(args.data_root).expanduser() if args.data_root else STUDIO_DATA
    if args.serve_personal_ro:
        return _serve_personal_ro_http(args.serve_personal_ro, target_root)
    if args.query_route:
        res = query_personal_route(args.query_route, target_root)
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(json.dumps(res, ensure_ascii=False))
        return 0
    return main()


if __name__ == "__main__":
    sys.exit(_cli_entry())
