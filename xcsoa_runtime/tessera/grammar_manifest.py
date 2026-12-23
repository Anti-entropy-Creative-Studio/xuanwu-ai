"""Content-neutral loader & regex compiler for declarative linguistic, calendar & security boundary grammars."""
from __future__ import annotations

import json
import pathlib
import re
from typing import Any

import os

_GRAMMAR_CACHE: tuple[tuple[str, int, int], dict[str, Any], dict[str, re.Pattern[str]]] | None = None


def _default_manifest_path() -> pathlib.Path:
    override = str(os.environ.get("XUANWU_GRAMMAR_OVERRIDE_JSON") or "").strip()
    over_path = pathlib.Path(override).expanduser() if override else None
    if over_path is not None and over_path.is_file():
        return over_path
    return pathlib.Path(__file__).resolve().parents[1] / "prompts" / "linguistic_and_time_grammars_v2.json"


def load_grammar_manifest(path: pathlib.Path | None = None) -> tuple[dict[str, Any], dict[str, re.Pattern[str]]]:
    """Load declarative UTF-8 JSON grammar tables and compile named regexes with (path, mtime_ns, size) hot-reload."""
    global _GRAMMAR_CACHE
    target = path or _default_manifest_path()
    st = target.stat()
    sig = (str(target), int(st.st_mtime_ns), int(st.st_size))
    if path is None and _GRAMMAR_CACHE is not None and _GRAMMAR_CACHE[0] == sig:
        return _GRAMMAR_CACHE[1], _GRAMMAR_CACHE[2]

    raw = json.loads(target.read_text(encoding="utf-8"))
    compiled: dict[str, re.Pattern[str]] = {}
    for section_name, section in raw.items():
        if not isinstance(section, dict):
            continue
        for key, val in section.items():
            if key.endswith("_regex") and isinstance(val, str):
                compiled[f"{section_name}.{key}"] = re.compile(val, re.IGNORECASE)
    if path is None:
        _GRAMMAR_CACHE = (sig, raw, compiled)
    return raw, compiled


def get_grammar_section(section_name: str) -> dict[str, Any]:
    raw, _ = load_grammar_manifest()
    sec = raw.get(section_name)
    return sec if isinstance(sec, dict) else {}


def get_compiled_pattern(section_name: str, key: str) -> re.Pattern[str]:
    _, compiled = load_grammar_manifest()
    return compiled[f"{section_name}.{key}"]


def is_cancel_schedule_action(action: Any) -> bool:
    """Return True when a task/card action represents cancelling or clearing existing schedules/obligations."""
    norm = str(action or "").strip().upper()
    if not norm:
        return False
    allowed = frozenset(get_grammar_section("schedule_cancel_clear_grammar").get("cancel_actions") or ())
    return norm in allowed


def is_schedule_cancel_clear_intent(text: Any) -> bool:
    return has_current_turn_cancel_anchor(text)


def _clear_match(key: str, text: Any) -> bool:
    pattern = get_compiled_pattern("schedule_cancel_clear_grammar", key)
    return bool(pattern.search(str(text or "").strip()))


def is_past_closed_status_report(text: Any) -> bool:
    return not _reported_or_queried(text) and _clear_match("past_closed_status_report_regex", text)


def _reported_or_queried(text: Any) -> bool:
    return _clear_match("information_request_regex", text) or _clear_match("indirect_report_regex", text)


def _matches_frame(key, text):
    checks = {
        "reported": lambda: _reported_or_queried(text) or _clear_match("reported_regex", text),
        "fallback": lambda: True,
        "explicit_batch_regex": lambda: _clear_match(key, text) and _clear_match("batch_object_regex", text),
    }
    return checks.get(key, lambda: _clear_match(key, text))()


def _quoted_span(match):
    content = match.group()[1:-1]
    return " " if _clear_match("quoted_command_regex", content) else match.group()


def _clause_frame(clauses, index, table):
    clause = clauses[index]
    before = clauses[index-1] if index else ""
    after = clauses[index+1] if index+1 < len(clauses) else ""
    if _clear_match("report_lead_regex", before) or _clear_match("disagreement_regex", after):
        return "AFFECTIVE_CHITCHAT", clause
    if _clear_match("polite_question_regex", clause):
        clause = get_compiled_pattern("schedule_cancel_clear_grammar", "question_tail_regex").sub("", clause)
    return next(label for label, key in table if _matches_frame(key, clause)), clause


def cancel_frames(text):
    section = "schedule_cancel_clear_grammar"
    table = get_grammar_section(section)["CANCEL_FRAME_PRECEDENCE_TABLE"]
    cleaned = get_compiled_pattern(section, "quote_regex").sub(_quoted_span, str(text or ""))
    clauses = [s.strip() for s in get_compiled_pattern(section, "split_frame_regex").split(cleaned) if s.strip()]
    return tuple(_clause_frame(clauses, i, table) for i in range(len(clauses)))


def cancel_frame(text):
    frames = cancel_frames(text)
    return next((pair for pair in frames if pair[0] in {"SCOPED_TARGET_CANCEL", "BATCH_CLEAR_ANCHOR"}),
                next(iter(frames), ("AFFECTIVE_CHITCHAT", "")))


def has_current_turn_cancel_anchor(text: Any) -> bool:
    return cancel_frame(text)[0] in {"BATCH_CLEAR_ANCHOR", "SCOPED_TARGET_CANCEL"}


def is_cancel_template(text: Any) -> bool:
    return _clear_match("cancel_template_regex", text)


def get_l3_meta_scope_stopwords() -> tuple[str, ...]:
    """Return declarative L3 meta-scope stopwords from linguistic_and_time_grammars_v2.json."""
    raw = get_grammar_section("calendar_time_grammar").get("l3_meta_scope_stopwords") or ()
    return tuple(str(x).strip() for x in raw if str(x).strip())


def is_l3_schedule_query_intent(text: Any) -> bool:
    """Return True when utterance asks about past or active schedules/reminders via declarative cues."""
    clean = str(text or "").strip().casefold()
    if not clean:
        return False
    cues = get_grammar_section("calendar_time_grammar").get("l3_schedule_query_cues") or ()
    return any(str(cue).strip().casefold() in clean for cue in cues if str(cue).strip())


def has_explicit_history_or_global_cue(text: Any) -> bool:
    """Return True when utterance carries explicit declarative history/schedule/global-summary cues."""
    clean = str(text or "").strip().casefold()
    if not clean:
        return False
    cues = get_grammar_section("calendar_time_grammar").get("explicit_history_or_global_cues") or ()
    return any(str(c).strip().casefold() in clean for c in cues if str(c).strip())

def has_hot_intel_query_cue(text: Any) -> bool:
    """Check declarative `steward_and_intel_grammar.hot_intel_query_cues` without hardcoded CJK."""
    clean = str(text or "").strip()
    if not clean:
        return False
    cues = get_grammar_section("steward_and_intel_grammar").get("hot_intel_query_cues") or ()
    return any(tok in clean for tok in cues)


def has_meal_habit_query_cue(text: Any) -> bool:
    """Check declarative `steward_and_intel_grammar.meal_habit_query_cues` without hardcoded CJK."""
    clean = str(text or "").strip()
    if not clean:
        return False
    cues = get_grammar_section("steward_and_intel_grammar").get("meal_habit_query_cues") or ()
    return any(tok in clean for tok in cues)


_TOPIC_PURPOSE_GRAMMAR_KEYS: tuple[tuple[str, str], ...] = (
    ("topic_purpose_intel_cues", "ENTERPRISE_INTEL_TOPIC"),
    ("topic_purpose_diet_cues", "ENTERPRISE_DIET_TOPIC"),
)


def get_whole_group_cross_topic_pattern() -> re.Pattern[str]:
    """Return compiled declarative regex for explicit whole-group cross-topic summary requests."""
    return get_compiled_pattern("l1_shard_grammar", "whole_group_cross_topic_cues_regex")


def resolve_topic_purpose_from_grammar(text: Any) -> str:
    """Resolve topic group purpose via declarative cue table without hardcoded CJK branches."""
    clean = str(text or "").strip()
    sec = get_grammar_section("steward_and_intel_grammar")
    for cue_key, purpose in _TOPIC_PURPOSE_GRAMMAR_KEYS:
        if any(str(tok) in clean for tok in (sec.get(cue_key) or ())):
            return purpose
    return "ENTERPRISE_PROJECT_TOPIC"


def match_steward_grammar_cues(cue_key: str, text: Any) -> bool:
    """Declarative cue lookup in `steward_and_intel_grammar` without hardcoded CJK in Python."""
    clean = str(text or "").strip().casefold()
    if not clean:
        return False
    cues = get_grammar_section("steward_and_intel_grammar").get(cue_key) or ()
    return any(str(tok).strip().casefold() in clean for tok in cues if str(tok).strip())


def get_file_finder_noise_pattern() -> re.Pattern[str]:
    """Return compiled declarative regex stripping conversational noise from historical file queries."""
    return get_compiled_pattern("l1_shard_grammar", "file_finder_noise_cues_regex")


def has_recipe_or_menu_query_cue(text: Any) -> bool:
    """Declarative cue check for dynamic meal, dish recipe, and 3-day menu queries."""
    return match_steward_grammar_cues("recipe_and_menu_query_cues", text)


def has_topic_resume_query_cue(text: Any) -> bool:
    """Declarative cue check for natural-language previous Work/Epoch resumption requests."""
    return match_steward_grammar_cues("topic_resume_query_cues", text)


def has_self_cancel_scope_cue(text: Any) -> bool:
    """Return True when utterance explicitly scopes schedule/reminder cancellation to speaker self."""
    return _clear_match("self_scope_regex", text)


_AIHOT_DIGEST_PUSH_ACTIONS: frozenset[str] = frozenset({
    "PUSH_AIHOT_DIGEST", "AIHOT_DIGEST", "FETCH_AIHOT_HOTSPOTS", "PUSH_HOTSPOT_CARD",
})


def is_aihot_digest_push_action(action: Any) -> bool:
    """Return True when `action` requests immediate `:18790` AIHOT Schema 2.0 hotspot card dispatch."""
    return str(action or "").strip().upper() in _AIHOT_DIGEST_PUSH_ACTIONS


def has_action_card_affordance_cue(text: Any) -> bool:
    """Return True when utterance mentions any side-effecting card action so `08_action_cards` facet is guaranteed."""
    return match_steward_grammar_cues("card_action_affordance_cues", text)


def has_explicit_user_card_command(text: Any) -> bool:
    """Return True when authenticated user's own utterance asks for a confirmation-gated card action."""
    return has_current_turn_cancel_anchor(text) or has_action_card_affordance_cue(text)


def extract_leading_greeting_ack(text: Any) -> str:
    """Extract normalized polite greeting prefix from compound command utterances via declarative table."""
    clean = str(text or "").strip()
    pairs = get_grammar_section("steward_and_intel_grammar").get("polite_leading_greetings_pairs") or ()
    low = clean.casefold()
    for raw_cue, normalized_ack in pairs:
        cue_str = str(raw_cue).strip()
        if cue_str and low.startswith(cue_str.casefold()):
            return str(normalized_ack).strip()
    return ""
