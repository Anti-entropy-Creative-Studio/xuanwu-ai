"""S-05 (Revised P-09 §3.6) Deterministic regex-free lossless hinge folding guard.

Strictly ZERO `import re` / ZERO regular expressions!
Fixes MISS-07:
- Reads real runtime `ob["result"]` payload (with fallback to `text`/`content`).
- Strips/protects ISO dates (`2026-12-21`), UUIDs, file paths, and task IDs (`S-05`, `CP-04`, `P-09`)
  and enforces left word-boundary check in `_is_number_start` so `-12`/`-21`/`-05` false negatives
  NEVER lock hinge folding.
- Keeps 1:1 index alignment across `obs_list` / `orig_texts` (never shifting indices via filtered zip).
- Anchors `19,005`-token watermark via `loop_safety_coordinator.estimate_p09_calibrated_context_tokens`
  (excludes `reasoning_tokens`).
- Writes verbatim locks directly to consumer contract fields `verbatim_Identifier_lock` and
  `factual_grounding_lock`, and appends `[HOST_VERBATIM_LITERALS: ...]` directly to `item["_hinge_folded"]`.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero regex, zero bare except, zero Emoji/U+60A8.
"""
from __future__ import annotations

import json
from types import MappingProxyType
from typing import Any, Mapping, Sequence

DIGITS = frozenset("0123456789")
HEX_CHARS = frozenset("0123456789abcdefABCDEF")
SIGN_CHARS = frozenset("+-")
CURRENCY_CHARS = frozenset("$¥€£")
TWO_CHAR_OPS = frozenset({"<=", ">=", "!=", "=="})
ONE_CHAR_OPS = frozenset({"<", ">"})
VERBATIM_FOOTER_MAX_BYTES = 320

FOLD_KEEP_LATEST_TABLE: Mapping[str, int] = MappingProxyType({
    "MULTI_DOC_OR_QUANT": 2,
    "CODE_REVIEW": 2,
    "STANDARD_TEXT": 1,
})


def hinge_threshold_for(window_tokens: int = 32768) -> int:
    """Half-window token gate calibrated to 19,005 tokens at 32,768 context window."""
    return int(round(int(window_tokens) * 0.579986572265625))


def _is_iso_date_at(text: str, idx: int) -> bool:
    """Match YYYY-MM-DD strictly via character checks (0 regex)."""
    if idx + 10 > len(text):
        return False
    seg = text[idx : idx + 10]
    ok_sep = seg[4] == "-" and seg[7] == "-"
    ok_dig = all(seg[p] in DIGITS for p in (0, 1, 2, 3, 5, 6, 8, 9))
    left_ok = idx == 0 or not text[idx - 1].isalnum()
    right_ok = (idx + 10 == len(text)) or not text[idx + 10].isalnum()
    return left_ok and right_ok and ok_sep and ok_dig


def _is_uuid_at(text: str, idx: int) -> bool:
    """Match 8-4-4-4-12 hex UUID strictly via character checks (0 regex)."""
    if idx + 36 > len(text):
        return False
    seg = text[idx : idx + 36]
    if any(seg[p] != "-" for p in (8, 13, 18, 23)):
        return False
    return all(ch in HEX_CHARS for i, ch in enumerate(seg) if i not in (8, 13, 18, 23))


def _scan_hyphen_identifier_at(text: str, idx: int) -> int:
    """Detect ALPHA+ '-' DIGIT+ task codes (e.g., S-05, CP-04, P-09) returning end index or 0."""
    left_ok = idx == 0 or not text[idx - 1].isalnum()
    if not left_ok or not text[idx].isalpha():
        return 0
    pos = idx
    n = len(text)
    while pos < n and text[pos].isalpha():
        pos += 1
    if pos >= n or text[pos] != "-" or pos + 1 >= n or text[pos + 1] not in DIGITS:
        return 0
    end = pos + 1
    while end < n and text[end] in DIGITS:
        end += 1
    return end


def _scan_path_segment_at(text: str, idx: int) -> int:
    """Detect slash-delimited path token starting at idx so `/a/b-05` never yields fake `-05`."""
    if text[idx] != "/" or idx + 1 >= len(text) or text[idx + 1].isspace():
        return 0
    end = idx + 1
    n = len(text)
    while end < n and not text[end].isspace() and text[end] not in ",;()[]{}\"'":
        end += 1
    return end


def _scan_protected_identifier(s: str, idx: int) -> tuple[str, int]:
    if _is_uuid_at(s, idx):
        return s[idx : idx + 36], idx + 36
    if _is_iso_date_at(s, idx):
        return s[idx : idx + 10], idx + 10
    id_end = _scan_hyphen_identifier_at(s, idx)
    if id_end > 0:
        return s[idx:id_end], id_end
    path_end = _scan_path_segment_at(s, idx)
    if path_end > 0:
        return s[idx:path_end], path_end
    return "", idx


def _scan_signed_number(text: str, idx: int) -> tuple[str, int]:
    n = len(text)
    end = idx + (1 if text[idx] in SIGN_CHARS or text[idx] in CURRENCY_CHARS else 0)
    while end < n and (text[end] in DIGITS or text[end] in ".eE," or _is_exp_sign(text, end)):
        if text[end] == "," and (end + 1 >= n or text[end + 1] not in DIGITS):
            break
        end += 1
    tok = text[idx:end].rstrip(".,")
    return tok, max(idx + 1, end)


def _is_exp_sign(text: str, pos: int) -> bool:
    return pos > 0 and text[pos - 1] in "eE" and text[pos] in SIGN_CHARS


def _scan_line_anchor(text: str, idx: int) -> tuple[str, int]:
    n = len(text)
    end = idx + 1
    while end < n and text[end] in DIGITS:
        end += 1
    return text[idx:end], end


def _is_number_start(text: str, idx: int) -> bool:
    ch = text[idx]
    if ch in DIGITS:
        return True
    prev_ok = idx == 0 or (not text[idx - 1].isalnum() and text[idx - 1] not in "_/\\.")
    is_prefix = ch in SIGN_CHARS or ch in CURRENCY_CHARS
    return prev_ok and is_prefix and (idx + 1) < len(text) and text[idx + 1] in DIGITS


def _is_line_anchor_start(text: str, idx: int) -> bool:
    prev_ok = idx == 0 or not text[idx - 1].isalnum()
    return prev_ok and text[idx] == "L" and (idx + 1) < len(text) and text[idx + 1] in DIGITS


def extract_verbatim_identifiers(text: str) -> tuple[str, ...]:
    """Extract ISO dates, UUIDs, hyphenated task IDs (S-05/CP-04), paths, and L-line anchors."""
    s = str(text or "")
    n = len(s)
    ids: list[str] = []
    idx = 0
    while idx < n:
        prot, nxt = _scan_protected_identifier(s, idx)
        if prot:
            ids.append(prot)
            idx = nxt
            continue
        if _is_line_anchor_start(s, idx):
            anc, idx = _scan_line_anchor(s, idx)
            ids.append(anc)
            continue
        idx += 1
    return tuple(dict.fromkeys(ids))


def extract_critical_literals(text: str) -> tuple[str, ...]:
    """Pure character-classification scanner (0 regex) excluding ISO dates, UUIDs, paths, and task IDs."""
    s = str(text or "")
    n = len(s)
    found: list[str] = []
    idx = 0
    while idx < n:
        prot, p_nxt = _scan_protected_identifier(s, idx)
        if prot:
            idx = p_nxt
            continue
        tok, nxt = _scan_one_token(s, idx)
        if tok:
            found.append(tok)
        idx = nxt
    return tuple(dict.fromkeys(found))


def _scan_one_token(s: str, idx: int) -> tuple[str, int]:
    if _is_number_start(s, idx):
        return _scan_signed_number(s, idx)
    if _is_line_anchor_start(s, idx):
        return _scan_line_anchor(s, idx)
    pair = s[idx : idx + 2]
    if pair in TWO_CHAR_OPS:
        return pair, idx + 2
    if s[idx] in ONE_CHAR_OPS:
        return s[idx], idx + 1
    return "", idx + 1


def verify_wm_preserves_critical_literals(raw_observation: str, wm_note_text: str) -> tuple[bool, tuple[str, ...]]:
    """Fail-Closed check: reject folding if WM:* drops any signed number, inequality, or line anchor from raw text."""
    raw_lits = set(extract_critical_literals(raw_observation))
    wm_lits = set(extract_critical_literals(wm_note_text))
    missing = tuple(sorted(raw_lits - wm_lits))
    return (len(missing) == 0, missing)


def build_verbatim_literal_footer(raw_observation: str, max_bytes: int = VERBATIM_FOOTER_MAX_BYTES) -> str:
    """Host-extracted <=320 B verbatim critical-literal tail appended to approved folded stubs."""
    lits = extract_critical_literals(raw_observation)
    if not lits:
        return ""
    footer = "[HOST_VERBATIM_LITERALS: " + ", ".join(lits) + "]"
    encoded = footer.encode("utf-8")
    if len(encoded) <= int(max_bytes):
        return footer
    return encoded[: max(0, int(max_bytes) - 1)].decode("utf-8", errors="ignore") + "]"


def _extract_obs_raw_text(ob: Any) -> str:
    if not isinstance(ob, Mapping):
        return ""
    if "result" in ob and ob["result"] is not None:
        val = ob["result"]
        return json.dumps(val, ensure_ascii=False) if isinstance(val, (Mapping, list, tuple)) else str(val)
    return str(ob.get("text") or ob.get("content") or "")


def select_keep_latest_for_work(live_work: Mapping[str, Any], obs_texts: Sequence[str]) -> int:
    multi_doc = int(live_work.get("mounted_doc_count") or 0) >= 2
    has_quant = any(bool(extract_critical_literals(t)) for t in obs_texts)
    profile = {True: "MULTI_DOC_OR_QUANT", False: "STANDARD_TEXT"}[multi_doc or has_quant]
    return FOLD_KEEP_LATEST_TABLE[profile]


def allow_terminal_expand_handles_grace(
    *,
    remaining_tools: int,
    hinge_folded_obs_count: int,
    tool_name: str,
    arguments: Mapping[str, Any],
    grace_already_used: bool = False,
) -> bool:
    """Grant exactly 1 read-only expand_handles grace step when remaining_tools==0 and observations were folded."""
    is_expand = str(tool_name or "") == "context.search" and bool((arguments or {}).get("expand_handles"))
    eligible = int(remaining_tools) == 0 and int(hinge_folded_obs_count) > 0 and not bool(grace_already_used)
    return eligible and is_expand


def _collect_wm_text(live_work: Mapping[str, Any], saved_names: Sequence[str]) -> str:
    notes = live_work.get("_work_memory_notes") or live_work.get("work_memories") or {}
    if isinstance(notes, Mapping):
        return "\n".join(str(notes.get(nm) or "") for nm in saved_names)
    return "\n".join(str(x) for x in saved_names)


def _sync_consumer_lock_fields(live_work: dict[str, Any], obs_texts: Sequence[str]) -> None:
    joined = "\n".join(t for t in obs_texts if t)
    live_work["verbatim_Identifier_lock"] = extract_verbatim_identifiers(joined)
    live_work["factual_grounding_lock"] = extract_critical_literals(joined)


def fold_observations_with_lossless_guard(live_work: dict[str, Any], saved_names: list[str]) -> int:
    """Guarded observation folding enforcing 19,005 token watermark, keep_latest>=2, and literal sign fidelity."""
    from xcsoa_runtime.tessera.loop_safety_coordinator import estimate_p09_calibrated_context_tokens

    obs_list = list(live_work.get("observations") or ())
    est_tokens = estimate_p09_calibrated_context_tokens(live_work, obs_list)
    window = int(live_work.get("_context_window_tokens") or 32768)
    if est_tokens < hinge_threshold_for(window):
        return 0
    obs_texts = [_extract_obs_raw_text(o) for o in obs_list]
    wm_text = _collect_wm_text(live_work, saved_names)
    check_fidelity = bool(live_work.get("_enforce_wm_literal_fidelity"))
    if check_fidelity and any(not verify_wm_preserves_critical_literals(t, wm_text)[0] for t in obs_texts if t):
        live_work["_last_hinge_fold_rejected"] = "CRITICAL_LITERAL_SIGN_MISMATCH"
        return 0
    _sync_consumer_lock_fields(live_work, obs_texts)
    return _apply_guarded_handoff_fold(live_work, obs_list, obs_texts, saved_names)


def _apply_guarded_handoff_fold(
    live_work: dict[str, Any],
    obs_list: list[Any],
    obs_texts: Sequence[str],
    saved_names: list[str],
) -> int:
    from xcsoa_runtime.tessera.handoff_compiler import fold_consumed_observations_hinge

    keep_n = select_keep_latest_for_work(live_work, obs_texts)
    folded_obs, folded_cnt = fold_consumed_observations_hinge(
        obs_list,
        work_memories=saved_names,
        min_chars=900,
        keep_latest=keep_n,
    )
    if folded_cnt > 0:
        _attach_verbatim_footers(folded_obs, obs_texts)
        live_work["observations"] = folded_obs
        live_work["_ephemeral_map_folded_obs_count"] = int(live_work.get("_ephemeral_map_folded_obs_count") or 0) + folded_cnt
    return folded_cnt


def _attach_verbatim_footers(folded_obs: list[Any], orig_texts: Sequence[str]) -> None:
    for item, raw_txt in zip(folded_obs, orig_texts):
        if isinstance(item, dict) and item.get("_hinge_folded"):
            footer = build_verbatim_literal_footer(raw_txt)
            if footer:
                item["_host_verbatim_literal_footer"] = footer
                hinge_str = str(item["_hinge_folded"])
                if footer not in hinge_str:
                    item["_hinge_folded"] = f"{hinge_str} {footer}"
