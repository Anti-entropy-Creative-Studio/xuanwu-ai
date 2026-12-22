"""WP-44.0-3: Pre-kill `FaultReceiptV1`, innermost token accounting, and O(1) 64-shard lineage recall.

Adheres strictly to UM02 (single logical spine), zero SQL DDL, and zero destructive delete calls
(no `unlink`, `rmtree`, `remove`, or `truncate`; 2 MB shard rotation uses `os.replace` onto a
fixed `.prev.jsonl` double-buffer slot).
"""
from __future__ import annotations

class _CleanroomNullObject:

    def __call__(self, *args, **kwargs):
        return None

    def __getattr__(self, _name):
        return self

    def __bool__(self):
        return False
_CLEANROOM_NULL_STUB = _CleanroomNullObject()
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import threading
import time
from typing import Any, Iterator, Mapping
import uuid
FAULT_RECEIPT_SCHEMA = 'XUANWU_FAULT_RECEIPT_V1'
TOKEN_BILL_SCHEMA = 'XUANWU_STEP_TOKEN_BILL_V1'
LINEAGE_INDEX_DIRNAME = 'lineage_index'
FAULT_RECEIPTS_DIRNAME = 'fault_receipts'
TOKEN_BILLS_DIRNAME = 'token_bills'
LINEAGE_SHARD_COUNT = 64
LINEAGE_SHARD_MAX_BYTES = 2 * 1024 * 1024
LINEAGE_RECORD_MAX_BYTES = 384
STDERR_TAIL_MAX_BYTES = 2048
FAULT_REPAIR_CONTRACT_TABLE: Mapping[str, tuple[str, str]] = {'BULKHEAD_CONNECT_TIMEOUT': ('WP-44.0-1 connect_timeout_ms (<= 3000 ms)', '在 3 秒内完成进程启动并响应首个 stdio JSON-RPC 帧；避免在模块 import 阶段执行阻塞网络或重初始化。'), 'BULKHEAD_IDLE_HEARTBEAT_TIMEOUT': ('WP-44.0-1 idle_heartbeat_ms (<= 8000 ms)', '在 8 秒空闲窗口内持续输出进度或尽快返回最终响应，避免长时间无输出挂起。'), 'BULKHEAD_WALL_TIMEOUT': ('WP-44.0-1 hard_wall_timeout_ms (<= 20000 ms)', '将单次调用耗时收敛在 20 秒硬上限内；排查死循环、未设超时的远端请求或遗留孙进程。'), 'BULKHEAD_OUTPUT_OVER_256KB': ('WP-44.0-1 max_stdout_bytes (<= 262144 B)', '单次 stdout 原始返回不得超过 256 KB；请对结果做分页、过滤或精简字段。'), 'BULKHEAD_CIRCUIT_OPEN': ('WP-44.0-1 PluginCircuitBreaker (3 failures / 60s OPEN)', '该插件连续失败 3 次已触发 60 秒熔断隔离；修复根因后等待冷却窗结束触发 HALF_OPEN 探针恢复。'), 'BULKHEAD_CANCELLED': ('WP-44.0-1 stop_event cancellation', '调用已被宿主取消信号中断，请确认插件未残留后台子进程或未关闭句柄。'), 'MCP_TESSERA_CHUNK_BUDGET_EXCEEDED': ('WP-44.0-4 Tessera inline budget (<= 6144 B / 1500 tokens)', '单次内联文本上限 6144 字节；请通过 xuanwu_mcp_sdk.py 返回结构化数据交由宿主自动切片为 C1..CK。'), 'MCP_SCHEMA_CONFORMANCE_REJECTED': ('WP-44.0-4 L1..L5 x Workspace x Tessera conformance', '检查 xuanwu_mcp.json 的 memory_plane_access、effect_kind、L0/L1 token 预算与 egress_domains 后重跑 xuanwu_mcp_doctor.py。'), 'MCP_TAINT_FENCE_BLOCKED': ('WP-44.0-4 EXTERNAL_MCP taint & exfil diode', '外部 MCP 载荷处于污点隔离态，禁止与私域读取串联外带，禁止调用 skill.create、沙箱执行或未经确认的记忆写入。'), 'SUBPROCESS_NONZERO_EXIT': ('WP-44.0-1 subprocess exit contract', '查看 stderr_tail_utf8 中的异常栈并修复崩溃；确认 stdout 仅输出合法 JSON-RPC 2.0 帧。')}
_STDERR_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = ((re.compile('\\bou_[0-9A-Za-z_-]{6,}\\b'), '[MEMBER_REDACTED]'), (re.compile('\\boc_[0-9A-Za-z_-]{6,}\\b'), '[CHAT_REDACTED]'), (re.compile('\\bcli_[0-9A-Za-z_-]{6,}\\b'), '[APP_REDACTED]'), (re.compile('(?:Bearer\\s+)[A-Za-z0-9._~+/=-]{8,}', re.IGNORECASE), 'Bearer [TOKEN_REDACTED]'), (re.compile('\\b(?:gh' + 'p_|github_' + 'pat_)[A-Za-z0-9_]{8,}\\b'), '[PAT_REDACTED]'), (re.compile('(?:app_secret|_seal_key|hmac_secret|api_key)\\s*[:=]\\s*\\S+', re.IGNORECASE), '[SECRET_REDACTED]'), (re.compile('/Users/[^\\s\\"\'`,;)]+'), '[HOME_PATH_REDACTED]'), (re.compile('C:\\\\Users\\\\[^\\s\\"\'`,;)]+', re.IGNORECASE), '[HOME_PATH_REDACTED]'), (re.compile('PersonVault[^\\s\\"\'`,;)]*|MEMORY\\.md|STYLE\\.md', re.IGNORECASE), '[VAULT_REDACTED]'))
_ACTIVE_TOKEN_CTX: ContextVar[dict[str, Any] | None] = ContextVar('xuanwu_active_token_ctx', default=None)
_REGISTRY_LOCK = threading.Lock()
_ACTIVE_LINEAGE_ROOTS: list[Path] = []
_SEQ_LOCK = threading.Lock()

@dataclass(frozen=True)
class StepTokenBill:
    """Single innermost model-call token accounting record."""
    model_call_id: str
    step_seq: int
    model_role: str
    prompt_tokens: int
    completion_tokens: int
    reasoning_tokens: int
    cached_prompt_tokens: int
    cache_hit_ratio: float
    prefix_collapse_detected: bool
    latency_ms: float
    message_id: str = ''
    work_id: str = ''
    work_revision: int = 1
    recorded_at_ms: int = 0
    schema: str = TOKEN_BILL_SCHEMA

@dataclass(frozen=True)
class FaultReceiptV1:
    """Immutable pre-kill / finalized diagnostic receipt bound to a short `FLT*` handle."""
    schema: str
    receipt_id: str
    message_id: str
    work_id: str
    work_revision: int
    step_seq: int
    tool_call_id: str
    plugin_id: str
    tool_name: str
    fault_code: str
    turn_tokens_so_far: dict[str, int]
    step_wall_ms: float
    stdout_bytes_captured: int
    stderr_tail_utf8: str
    vibe_coding_repair_prompt: str
    tool_args_summary: str
    status: str
    exit_code: int | None
    reap_latency_ms: float | None
    created_at_ms: int
    finalized_at_ms: int | None
    artifact_ref: str

def resolve_scope_lineage_root(journal_root: str | Path) -> Path:
    """Resolve per-scope sidecar directory strictly outside CAS-locked `journal.root` and `scope_dir`."""
    jr = Path(journal_root).expanduser().resolve()
    is_journal = jr.name == 'journal' or (jr / 'events.jsonl').is_file() or (jr / 'writer.lock').is_file()
    if not is_journal:
        return jr
    scope_dir = jr.parent
    if scope_dir.parent.name == 'ScopedWorkRecords':
        return scope_dir.parent.parent / 'ScopedFaultLineage' / scope_dir.name
    return scope_dir.parent / f'.fault_lineage_{scope_dir.name}'

def register_active_lineage_root(journal_root: str | Path | None) -> None:
    if journal_root is None:
        return
    resolved = resolve_scope_lineage_root(journal_root)
    with _REGISTRY_LOCK:
        if resolved not in _ACTIVE_LINEAGE_ROOTS:
            _ACTIVE_LINEAGE_ROOTS.append(resolved)

def list_active_lineage_roots() -> tuple[Path, ...]:
    with _REGISTRY_LOCK:
        return tuple(_ACTIVE_LINEAGE_ROOTS)

def get_active_token_accounting_context() -> dict[str, Any] | None:
    return _ACTIVE_TOKEN_CTX.get()

@contextmanager
def bind_token_accounting_context(context: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    payload = dict(context)
    token = _ACTIVE_TOKEN_CTX.set(payload)
    try:
        yield payload
    finally:
        _ACTIVE_TOKEN_CTX.reset(token)

def sanitize_stderr_tail_m03(raw_stderr: bytes | str, *, max_bytes: int=STDERR_TAIL_MAX_BYTES) -> str:
    """Keep the trailing `max_bytes` of stderr and scrub private/secret clues."""
    cap = max(128, int(max_bytes))
    raw = raw_stderr.encode('utf-8', errors='replace') if isinstance(raw_stderr, str) else bytes(raw_stderr or b'')
    text = raw[-cap:].decode('utf-8', errors='replace')
    for pattern, repl in _STDERR_REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text.strip()

def build_vibe_coding_repair_prompt(fields: Mapping[str, Any]) -> str:
    """Generate a compact copy-paste Markdown diagnosis block for Cursor / Claude Code / Codex."""
    fcode = str(fields.get('fault_code') or 'SUBPROCESS_NONZERO_EXIT')
    clause, hint = FAULT_REPAIR_CONTRACT_TABLE.get(fcode, ('WP-44.0-1/4 Xuanwu bulkhead contract', '对照 stderr 摘要与玄武 MCP 协议规范修复后重跑体检。'))
    plugin_id = str(fields.get('plugin_id') or 'external')
    tool_name = str(fields.get('tool_name') or 'unknown')
    rid = str(fields.get('receipt_id') or 'FLT1')
    stderr_tail = str(fields.get('stderr_tail_utf8') or '(empty)')[:900]
    return '\n'.join([f'### Xuanwu Plugin Repair Prompt ({rid})', f'- Plugin: `{plugin_id}` | Tool: `{tool_name}`', f'- Fault Code: `{fcode}`', f'- Violated Contract: {clause}', f'- Required Fix: {hint}', f'- Stderr Tail:\n```\n{stderr_tail}\n```'])

def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f'.{path.name}.{uuid.uuid4().hex[:10]}.tmp')
    raw = (json.dumps(dict(payload), ensure_ascii=False, sort_keys=True) + '\n').encode('utf-8')
    with tmp.open('wb') as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)

def _append_atomic_jsonl_line(path: Path, line_bytes: bytes, *, max_bytes: int | None=None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if max_bytes is not None and path.is_file() and (path.stat().st_size >= max_bytes):
        prev_path = path.with_name(path.name.replace('.jsonl', '.prev.jsonl'))
        os.replace(path, prev_path)
    fd = os.open(str(path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 384)
    try:
        os.write(fd, line_bytes)
    finally:
        os.close(fd)

def shard_bucket_for_key(key: str) -> int:
    """Map any lookup key to `0..63` (`shard_00.jsonl .. shard_3f.jsonl`) via `sha256(key)[:2]`."""
    head = hashlib.sha256(str(key).encode('utf-8')).hexdigest()[:2]
    return int(head, 16) % LINEAGE_SHARD_COUNT

def shard_path_for_key(journal_root: str | Path, key: str) -> Path:
    bucket = shard_bucket_for_key(key)
    return resolve_scope_lineage_root(journal_root) / LINEAGE_INDEX_DIRNAME / f'shard_{bucket:02x}.jsonl'

def _encode_bounded_pointer_line(record: Mapping[str, Any]) -> bytes:
    encoded = (json.dumps(dict(record), ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
    if len(encoded) <= LINEAGE_RECORD_MAX_BYTES:
        return encoded
    slim = {k: str(record.get(k) or '')[:48] for k in ('k', 't', 'r', 'w', 'm', 'v', 'c')}
    return (json.dumps(slim, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')[:LINEAGE_RECORD_MAX_BYTES - 1] + b'\n'

def _append_lineage_pointer(journal_root: str | Path, key: str, pointer: Mapping[str, Any]) -> None:
    clean_key = str(key or '').strip()
    if not clean_key:
        return
    rec = {'k': clean_key, **dict(pointer)}
    path = shard_path_for_key(journal_root, clean_key)
    encoded = _encode_bounded_pointer_line(rec)
    _append_atomic_jsonl_line(path, encoded, max_bytes=LINEAGE_SHARD_MAX_BYTES)
    _append_lineage_idx_entry(path, encoded)

def _index_lineage_keys(journal_root: str | Path, keys: tuple[str, ...], pointer: Mapping[str, Any]) -> None:
    seen: set[str] = set()
    for raw_key in keys:
        k = str(raw_key or '').strip()
        if k and k not in seen:
            seen.add(k)
            _append_lineage_pointer(journal_root, k, pointer)

def _empty_token_totals() -> dict[str, int]:
    return {'prompt_tokens': 0, 'completion_tokens': 0, 'reasoning_tokens': 0, 'cached_prompt_tokens': 0, 'model_calls_count': 0}
_FALLBACK_IDX_STRUCT = struct.Struct('<QQI')

def _fallback_frame_hash64(payload: bytes) -> int:
    return int.from_bytes(hashlib.blake2b(payload, digest_size=8).digest(), 'little')

def _fallback_parse_opt_int(value: Any) -> int | None:
    valid = isinstance(value, int) and (not isinstance(value, bool)) and (value >= 0)
    return value if valid else None

def _fallback_build_token_telemetry(prompt_raw: Any, completion_raw: Any, estimated: bool=False) -> Any:
    p_tok = _fallback_parse_opt_int(prompt_raw)
    c_tok = _fallback_parse_opt_int(completion_raw)
    present = p_tok is not None and c_tok is not None
    state = {(True, False): 'REPORTED', (True, True): 'ESTIMATED', (False, False): 'UNKNOWN_MISSING', (False, True): 'UNKNOWN_MISSING'}[present, estimated]
    return type('_Tel', (), {'prompt_tokens': p_tok if present else None, 'completion_tokens': c_tok if present else None, 'usage_state': state})()

def _load_sharded_index_primitives() -> tuple[Any, int, Any, Any]:
    try:
        from xcsoa_runtime.execution.sharded_lineage_index import IDX_ENTRY_BYTES, IDX_STRUCT, build_token_telemetry, frame_hash64
        return (IDX_STRUCT, IDX_ENTRY_BYTES, frame_hash64, build_token_telemetry)
    except ImportError:
        return (_FALLBACK_IDX_STRUCT, _FALLBACK_IDX_STRUCT.size, _fallback_frame_hash64, _fallback_build_token_telemetry)

def _coerce_aux_token_count(raw_val: Any, known: bool) -> int | None:
    if not known:
        return None
    valid = isinstance(raw_val, int) and (not isinstance(raw_val, bool)) and (raw_val >= 0)
    return raw_val if valid else 0

def _normalize_token_totals_tristate(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    _, _, _, build_tel = _load_sharded_index_primitives()
    src = raw if isinstance(raw, Mapping) else {}
    tel = build_tel(src.get('prompt_tokens'), src.get('completion_tokens'), estimated=bool(src.get('estimated')))
    known = tel.usage_state != 'UNKNOWN_MISSING'
    return {'prompt_tokens': tel.prompt_tokens, 'completion_tokens': tel.completion_tokens, 'reasoning_tokens': _coerce_aux_token_count(src.get('reasoning_tokens'), known), 'cached_prompt_tokens': _coerce_aux_token_count(src.get('cached_prompt_tokens'), known), 'model_calls_count': max(0, int(src.get('model_calls_count') or 0)), 'usage_state': tel.usage_state}

def _normalize_token_totals(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    return _normalize_token_totals_tristate(raw)

def _safe_emit_overwatch_token_tap(bill: Mapping[str, Any]) -> None:
    try:
        emit_overwatch_tap = _CLEANROOM_NULL_STUB
        emit_overwatch_tap(tap_id=10, layer_enum=2, origin_db_family='OMLX_DUAL_TRACK_RECEIPT', origin_db_relpath='workspace/token_bills', origin_table_or_stream='step_token_bills', origin_primary_key=str(bill.get('model_call_id') or ''), origin_revision_or_gen=int(bill.get('step_seq') or 0), primary_keys={'work_id': str(bill.get('work_id') or ''), 'message_id': str(bill.get('message_id') or ''), 'model_call_id': str(bill.get('model_call_id') or '')}, numeric_telemetry={'prompt_tokens': int(bill.get('prompt_tokens') or 0), 'completion_tokens': int(bill.get('completion_tokens') or 0), 'cached_prompt_tokens': int(bill.get('cached_prompt_tokens') or 0)}, payload={'prefix_collapse_detected': bool(bill.get('prefix_collapse_detected'))}, fact_plane_bitmap=32)
    except Exception:
        pass

def _safe_emit_overwatch_fault_tap(receipt: Mapping[str, Any]) -> None:
    try:
        emit_overwatch_tap = _CLEANROOM_NULL_STUB
        emit_overwatch_tap(tap_id=11, layer_enum=2, origin_db_family='WORKSPACE_JOURNAL_JSONL', origin_db_relpath=str(receipt.get('artifact_ref') or ''), origin_table_or_stream='fault_receipts', origin_primary_key=str(receipt.get('receipt_id') or ''), origin_revision_or_gen=int(receipt.get('step_seq') or 0), primary_keys={'receipt_id': str(receipt.get('receipt_id') or ''), 'work_id': str(receipt.get('work_id') or ''), 'message_id': str(receipt.get('message_id') or '')}, numeric_telemetry={'stdout_bytes_captured': int(receipt.get('stdout_bytes_captured') or 0)}, payload={'fault_code': str(receipt.get('fault_code') or ''), 'status': str(receipt.get('status') or '')}, fact_plane_bitmap=8)
    except Exception:
        pass

def _get_or_init_ledger(live_work: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(live_work, dict):
        return {'totals': _empty_token_totals(), 'steps': [], 'seen_call_ids': []}
    ledger = live_work.get('_turn_token_ledger')
    if not isinstance(ledger, dict):
        ledger = {'totals': _empty_token_totals(), 'steps': [], 'seen_call_ids': []}
        live_work['_turn_token_ledger'] = ledger
    return ledger

def _detect_prefix_collapse(steps: list[dict[str, Any]], prompt: int, cached: int) -> bool:
    if not steps:
        return False
    prev = steps[-1]
    prev_cached = int(prev.get('cached_prompt_tokens') or 0)
    prev_prompt = int(prev.get('prompt_tokens') or 0)
    return bool(prev_cached >= 512 and prompt >= prev_prompt and (cached < prev_cached * 0.5))

def _persist_token_ledger_snapshot(journal_root: str | Path, *, work_id: str, work_revision: int, message_id: str, ledger: Mapping[str, Any]) -> str:
    safe_wid = re.sub('[^A-Za-z0-9._-]', '_', str(work_id or 'work'))[:80]
    rel = f'{TOKEN_BILLS_DIRNAME}/{safe_wid}_r{int(work_revision)}.json'
    doc = {'schema': TOKEN_BILL_SCHEMA, 'work_id': str(work_id or ''), 'work_revision': int(work_revision), 'message_id': str(message_id or ''), 'totals': _normalize_token_totals(ledger.get('totals')), 'steps': list(ledger.get('steps') or ())}
    root = resolve_scope_lineage_root(journal_root)
    _atomic_write_json(root / rel, doc)
    pointer = {'t': 'tok', 'r': rel, 'w': str(work_id or ''), 'm': str(message_id or ''), 'v': int(work_revision)}
    _index_lineage_keys(root, (message_id, work_id), pointer)
    return f'artifact:{rel}'

def record_model_step_token_bill(live_work: dict[str, Any] | None, *, model_call_id: str, step_seq: int, model_role: str='FAST', prompt_tokens: int=0, completion_tokens: int=0, reasoning_tokens: int=0, cached_prompt_tokens: int=0, latency_ms: float=0.0, message_id: str='', work_id: str='', work_revision: int=1, journal_root: str | Path | None=None) -> dict[str, Any]:
    """Immediately book one model call's exact token counts (deduplicated by `model_call_id`)."""
    ledger = _get_or_init_ledger(live_work)
    cid = str(model_call_id or f'call_{uuid.uuid4().hex[:12]}')
    seen: list[str] = ledger.setdefault('seen_call_ids', [])
    if cid in seen:
        existing = next((s for s in ledger.get('steps') or () if s.get('model_call_id') == cid), None)
        return dict(existing) if isinstance(existing, dict) else {'model_call_id': cid, 'duplicate': True}
    prompt = max(0, int(prompt_tokens or 0))
    completion = max(0, int(completion_tokens or 0))
    reasoning = max(0, int(reasoning_tokens or 0))
    cached = max(0, int(cached_prompt_tokens or 0))
    ratio = round(cached / prompt, 4) if prompt > 0 else 0.0
    steps: list[dict[str, Any]] = ledger.setdefault('steps', [])
    collapse = _detect_prefix_collapse(steps, prompt, cached)
    bill = asdict(StepTokenBill(model_call_id=cid, step_seq=int(step_seq), model_role=str(model_role or 'FAST'), prompt_tokens=prompt, completion_tokens=completion, reasoning_tokens=reasoning, cached_prompt_tokens=cached, cache_hit_ratio=ratio, prefix_collapse_detected=collapse, latency_ms=round(float(latency_ms or 0.0), 3), message_id=str(message_id or ''), work_id=str(work_id or ''), work_revision=int(work_revision or 1), recorded_at_ms=int(time.time() * 1000)))
    seen.append(cid)
    steps.append(bill)
    totals = _normalize_token_totals(ledger.get('totals'))
    totals['prompt_tokens'] += prompt
    totals['completion_tokens'] += completion
    totals['reasoning_tokens'] += reasoning
    totals['cached_prompt_tokens'] += cached
    totals['model_calls_count'] += 1
    ledger['totals'] = totals
    if journal_root is not None:
        _persist_token_ledger_snapshot(journal_root, work_id=work_id, work_revision=work_revision, message_id=message_id, ledger=ledger)
    _safe_emit_overwatch_token_tap(bill)
    return bill

def get_turn_tokens_so_far(live_work: Mapping[str, Any] | None) -> dict[str, int]:
    ledger = live_work.get('_turn_token_ledger') if isinstance(live_work, Mapping) else None
    return _normalize_token_totals(ledger.get('totals') if isinstance(ledger, Mapping) else None)

def record_omlx_usage_immediate(stats: Mapping[str, Any] | None, cache_obs: Mapping[str, Any] | None, *, model_instance_id: str='', response_id: str='', latency_ms: float=0.0) -> dict[str, Any] | None:
    """Hook invoked inside `omlx.read_chat` the moment usage is parsed."""
    ctx = _ACTIVE_TOKEN_CTX.get()
    if ctx is None or not isinstance(stats, Mapping):
        return None
    obs = cache_obs if isinstance(cache_obs, Mapping) else {}
    return record_model_step_token_bill(ctx.get('live_work'), model_call_id=str(response_id or ctx.get('model_call_id') or ''), step_seq=int(ctx.get('step_seq') or 1), model_role=str(ctx.get('model_role') or model_instance_id or 'FAST'), prompt_tokens=int(stats.get('prompt_tokens') or 0), completion_tokens=int(stats.get('completion_tokens') or 0), reasoning_tokens=int(stats.get('reasoning_tokens') or 0), cached_prompt_tokens=int(obs.get('cached_tokens') or 0), latency_ms=latency_ms, message_id=str(ctx.get('message_id') or ''), work_id=str(ctx.get('work_id') or ''), work_revision=int(ctx.get('work_revision') or 1), journal_root=ctx.get('journal_root'))

def _extract_latest_message_id(live_work: Any, proj: Mapping[str, Any]) -> str:
    direct = str(proj.get('message_id') or proj.get('source_message_id') or '').strip()
    if direct:
        return direct
    inputs = (live_work.get('inputs') if isinstance(live_work, dict) else None) or ()
    last = next((i for i in reversed(inputs) if isinstance(i, dict) and i.get('message_ref')), None)
    return str((last or {}).get('message_ref') or '').strip()

def sync_dual_track_step_token_bill(provider: Any, parser: Any, active: Any, live_work: Any, wid: str, wrev: int, step_seq: int, proj: Mapping[str, Any]) -> dict[str, Any] | None:
    """Sync parsed `parser.stats` into `live_work` token ledger when not already booked inline."""
    stats = getattr(parser, 'stats', None)
    if not isinstance(stats, Mapping) or live_work is None:
        return None
    obs = getattr(parser, 'cache_observation', None) or {}
    cfg = getattr(provider, 'config', None) or getattr(parser, 'config', None)
    role = str(getattr(cfg, 'role', None) or 'FAST')
    jroot = getattr(getattr(active[0].workspace, 'journal', None), 'root', None) if active is not None else None
    call_id = str(getattr(parser, 'response_id', None) or f'{wid}:r{wrev}:s{step_seq}')
    return record_model_step_token_bill(live_work, model_call_id=call_id, step_seq=step_seq, model_role=role, prompt_tokens=int(stats.get('prompt_tokens') or 0), completion_tokens=int(stats.get('completion_tokens') or 0), reasoning_tokens=int(stats.get('reasoning_tokens') or 0), cached_prompt_tokens=int(obs.get('cached_tokens') or 0), message_id=_extract_latest_message_id(live_work, proj), work_id=wid, work_revision=wrev, journal_root=jroot)

def _next_fault_receipt_id(journal_root: str | Path, *, unique_id: str, host_handle_registry: Any, meta: Mapping[str, Any]) -> str:
    if host_handle_registry is not None and hasattr(host_handle_registry, 'register_fault_receipt'):
        return str(host_handle_registry.register_fault_receipt(unique_id, fault_code=str(meta.get('fault_code') or ''), plugin_id=str(meta.get('plugin_id') or ''), tool_name=str(meta.get('tool_name') or ''), message_id=str(meta.get('message_id') or '')))
    seq_path = Path(journal_root) / FAULT_RECEIPTS_DIRNAME / '.seq'
    with _SEQ_LOCK:
        cur = int(seq_path.read_text(encoding='utf-8').strip() or '0') if seq_path.is_file() else 0
        nxt = cur + 1
        seq_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = seq_path.with_name(f'.seq.{uuid.uuid4().hex[:8]}.tmp')
        tmp.write_text(f'{nxt}\n', encoding='utf-8')
        os.replace(tmp, seq_path)
    return f'FLT{nxt}'

def seal_pre_kill_fault_receipt(journal_root: str | Path, *, message_id: str='', work_id: str='', work_revision: int=1, step_seq: int=0, tool_call_id: str='', plugin_id: str='external', tool_name: str='', fault_code: str='SUBPROCESS_NONZERO_EXIT', turn_tokens_so_far: Mapping[str, Any] | None=None, step_wall_ms: float=0.0, stdout_bytes_captured: int=0, raw_stderr: bytes | str=b'', tool_args_summary: str='', receipt_id: str='', host_handle_registry: Any=None) -> dict[str, Any]:
    """Persist `FaultReceiptV1` to `fault_receipts/<id>.json` strictly BEFORE `SIGKILL`."""
    root = resolve_scope_lineage_root(journal_root)
    register_active_lineage_root(root)
    unique_id = str(tool_call_id or f'{work_id}:{step_seq}:{plugin_id}:{uuid.uuid4().hex[:8]}')
    rid = str(receipt_id or '').strip() or _next_fault_receipt_id(root, unique_id=unique_id, host_handle_registry=host_handle_registry, meta={'fault_code': fault_code, 'plugin_id': plugin_id, 'tool_name': tool_name, 'message_id': message_id})
    rel = f'{FAULT_RECEIPTS_DIRNAME}/{rid}.json'
    stderr_clean = sanitize_stderr_tail_m03(raw_stderr)
    base_fields = {'receipt_id': rid, 'plugin_id': str(plugin_id or 'external'), 'tool_name': str(tool_name or ''), 'fault_code': str(fault_code or 'SUBPROCESS_NONZERO_EXIT'), 'stderr_tail_utf8': stderr_clean}
    receipt = asdict(FaultReceiptV1(schema=FAULT_RECEIPT_SCHEMA, receipt_id=rid, message_id=str(message_id or ''), work_id=str(work_id or ''), work_revision=int(work_revision or 1), step_seq=int(step_seq or 0), tool_call_id=str(tool_call_id or ''), plugin_id=str(plugin_id or 'external'), tool_name=str(tool_name or ''), fault_code=str(fault_code or 'SUBPROCESS_NONZERO_EXIT'), turn_tokens_so_far=_normalize_token_totals(turn_tokens_so_far), step_wall_ms=round(float(step_wall_ms or 0.0), 3), stdout_bytes_captured=max(0, int(stdout_bytes_captured or 0)), stderr_tail_utf8=stderr_clean, vibe_coding_repair_prompt=build_vibe_coding_repair_prompt(base_fields), tool_args_summary=str(tool_args_summary or '')[:300], status='PRE_KILL_SEALED', exit_code=None, reap_latency_ms=None, created_at_ms=int(time.time() * 1000), finalized_at_ms=None, artifact_ref=f'artifact:{rel}'))
    _atomic_write_json(root / rel, receipt)
    event_line = (json.dumps({'event': 'FAULT_RECEIPT_SEALED', 'receipt_id': rid, 'fault_code': fault_code, 'work_id': work_id, 'message_id': message_id, 'ts_ms': receipt['created_at_ms']}, ensure_ascii=False) + '\n').encode('utf-8')
    _append_atomic_jsonl_line(root / FAULT_RECEIPTS_DIRNAME / 'events.jsonl', event_line)
    pointer = {'t': 'flt', 'r': rel, 'w': str(work_id or ''), 'm': str(message_id or ''), 'v': int(work_revision or 1), 'c': str(tool_call_id or '')}
    _index_lineage_keys(root, (rid, message_id, work_id, tool_call_id), pointer)
    _safe_emit_overwatch_fault_tap(receipt)
    return receipt

def finalize_fault_receipt(journal_root: str | Path, receipt_id: str, *, exit_code: int | None, reap_latency_ms: float) -> dict[str, Any]:
    """Patch `exit_code` and `reap_latency_ms` atomically after process-tree reap."""
    root = resolve_scope_lineage_root(journal_root)
    rel = f'{FAULT_RECEIPTS_DIRNAME}/{receipt_id}.json'
    path = root / rel
    doc = json.loads(path.read_text(encoding='utf-8')) if path.is_file() else {'receipt_id': receipt_id}
    doc['status'] = 'FINALIZED'
    doc['exit_code'] = exit_code
    doc['reap_latency_ms'] = round(float(reap_latency_ms or 0.0), 3)
    doc['finalized_at_ms'] = int(time.time() * 1000)
    _atomic_write_json(path, doc)
    _safe_emit_overwatch_fault_tap(doc)
    return doc

def _append_lineage_idx_entry(jsonl_path: Path, payload: bytes) -> None:
    idx_struct, _, hash64, _ = _load_sharded_index_primitives()
    idx_path = jsonl_path.with_suffix('.idx')
    size_after = jsonl_path.stat().st_size if jsonl_path.is_file() else 0
    offset = max(0, size_after - len(payload))
    entry = idx_struct.pack(offset, hash64(payload), len(payload))
    fd = os.open(idx_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 420)
    try:
        os.write(fd, entry)
    finally:
        os.close(fd)

def _decode_matching_shard_record(raw_bytes: bytes, query_key: str) -> dict[str, Any] | None:
    text = raw_bytes.decode('utf-8', errors='replace')
    if query_key not in text:
        return None
    try:
        row = json.loads(text)
    except ValueError:
        return None
    return row if isinstance(row, dict) and row.get('k') == query_key else None

def _read_matching_shard_rows(path: Path, query_key: str) -> list[dict[str, Any]]:
    _, entry_bytes, _, _ = _load_sharded_index_primitives()
    if not path.is_file():
        return []
    idx_path = path.with_suffix('.idx')
    if idx_path.is_file() and idx_path.stat().st_size > 0 and (idx_path.stat().st_size % entry_bytes == 0):
        return _read_matching_shard_rows_via_pread(path, idx_path, query_key)
    matches: list[dict[str, Any]] = []
    with path.open('rb') as fh:
        for raw_line in fh:
            row = _decode_matching_shard_record(raw_line, query_key)
            if row is not None:
                matches.append(row)
    return matches

def _read_matching_shard_rows_via_pread(path: Path, idx_path: Path, query_key: str) -> list[dict[str, Any]]:
    idx_struct, _, _, _ = _load_sharded_index_primitives()
    matches: list[dict[str, Any]] = []
    raw_idx = idx_path.read_bytes()
    dfd = os.open(path, os.O_RDONLY)
    try:
        for byte_off, _, byte_len in idx_struct.iter_unpack(raw_idx):
            row = _decode_matching_shard_record(os.pread(dfd, byte_len, byte_off), query_key)
            if row is not None:
                matches.append(row)
    finally:
        os.close(dfd)
    return matches

def load_lineage_page_o1(journal_root: str | Path, routing_key: str, *, cursor: int=0, limit: int=50) -> Any:
    """Delegate O(1) 64-shard `.idx` + `os.pread` pagination to `ShardedLineageIndex`."""
    from xcsoa_runtime.execution.sharded_lineage_index import ShardedLineageIndex
    idx = ShardedLineageIndex(resolve_scope_lineage_root(journal_root) / LINEAGE_INDEX_DIRNAME)
    return idx.load_lineage_page(shard_bucket_for_key(routing_key), cursor=cursor, limit=limit)

def _lookup_shard_pointers(root: Path, query_key: str, *, include_prev: bool) -> list[dict[str, Any]]:
    primary = shard_path_for_key(root, query_key)
    rows: list[dict[str, Any]] = []
    if include_prev:
        prev = primary.with_name(primary.name.replace('.jsonl', '.prev.jsonl'))
        rows.extend(_read_matching_shard_rows(prev, query_key))
    rows.extend(_read_matching_shard_rows(primary, query_key))
    return rows

def _read_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding='utf-8'))
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None

def _collect_related_pointers(root: Path, query_key: str, *, include_prev: bool) -> list[dict[str, Any]]:
    initial = _lookup_shard_pointers(root, query_key, include_prev=include_prev)
    if not initial:
        return []
    extra_keys = {str(r.get('w') or '') for r in initial if r.get('w')} | {str(r.get('m') or '') for r in initial if r.get('m')}
    extra_keys.discard(query_key)
    merged = list(initial)
    for ek in sorted(extra_keys):
        merged.extend(_lookup_shard_pointers(root, ek, include_prev=include_prev))
    return merged

def _merge_token_docs(tok_docs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    steps_by_id: dict[str, dict[str, Any]] = {}
    for doc in tok_docs:
        for st in doc.get('steps') or ():
            if isinstance(st, dict) and st.get('model_call_id'):
                steps_by_id[str(st['model_call_id'])] = st
    steps = sorted(steps_by_id.values(), key=lambda s: (int(s.get('step_seq') or 0), int(s.get('recorded_at_ms') or 0)))
    totals = _empty_token_totals()
    for st in steps:
        totals['prompt_tokens'] += int(st.get('prompt_tokens') or 0)
        totals['completion_tokens'] += int(st.get('completion_tokens') or 0)
        totals['reasoning_tokens'] += int(st.get('reasoning_tokens') or 0)
        totals['cached_prompt_tokens'] += int(st.get('cached_prompt_tokens') or 0)
        totals['model_calls_count'] += 1
    return (steps, totals)

def _materialize_pointer_docs(root: Path, pointers: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    seen_rel: set[str] = set()
    faults: list[dict[str, Any]] = []
    toks: list[dict[str, Any]] = []
    for ptr in pointers:
        rel = str(ptr.get('r') or '').strip()
        if not rel or rel in seen_rel:
            continue
        seen_rel.add(rel)
        doc = _read_json_if_exists(root / rel)
        if doc is None:
            continue
        target = faults if ptr.get('t') == 'flt' else toks
        target.append(doc)
    return (faults, toks)

def _extract_tool_calls_from_faults(faults: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{'tool_call_id': str(f.get('tool_call_id') or ''), 'plugin_id': str(f.get('plugin_id') or ''), 'tool_name': str(f.get('tool_name') or ''), 'step_seq': int(f.get('step_seq') or 0), 'tool_args_summary': str(f.get('tool_args_summary') or ''), 'receipt_id': str(f.get('receipt_id') or ''), 'fault_code': str(f.get('fault_code') or ''), 'status': str(f.get('status') or '')} for f in faults]

def _resolve_lineage_roots(journal_root: str | Path | None) -> tuple[Path, ...]:
    return (resolve_scope_lineage_root(journal_root),) if journal_root is not None else list_active_lineage_roots()

def _pick_lead_lineage_record(faults: list[dict[str, Any]], toks: list[dict[str, Any]], pointers: list[dict[str, Any]]) -> dict[str, Any]:
    if faults:
        return faults[0]
    if toks:
        return toks[0]
    return pointers[0]

def recall_message_or_fault_lineage(query_key: str, *, journal_root: str | Path | None=None, include_prev: bool=True) -> dict[str, Any]:
    """O(1) single-shard recall returning `Message <-> Work <-> Step[] <-> ToolCall[] <-> TokenBill <-> FaultReceipt[]`."""
    t0 = time.perf_counter()
    clean = str(query_key or '').strip()
    roots = _resolve_lineage_roots(journal_root)
    if not clean or not roots:
        return {'found': False, 'query_key': clean, 'elapsed_ms': round((time.perf_counter() - t0) * 1000.0, 3)}
    for root in roots:
        pointers = _collect_related_pointers(root, clean, include_prev=include_prev)
        if not pointers:
            continue
        faults, toks = _materialize_pointer_docs(root, pointers)
        steps, totals = _merge_token_docs(toks)
        lead = _pick_lead_lineage_record(faults, toks, pointers)
        return {'found': True, 'query_key': clean, 'journal_root': str(root), 'message_id': str(lead.get('message_id') or lead.get('m') or ''), 'work_id': str(lead.get('work_id') or lead.get('w') or ''), 'work_revision': int(lead.get('work_revision') or lead.get('v') or 1), 'steps': steps, 'tool_calls': _extract_tool_calls_from_faults(faults), 'token_bill': totals, 'fault_receipts': faults, 'elapsed_ms': round((time.perf_counter() - t0) * 1000.0, 3)}
    return {'found': False, 'query_key': clean, 'elapsed_ms': round((time.perf_counter() - t0) * 1000.0, 3)}
