"""Deterministic offline wire-contract customs gate for Feishu Interactive Card Schema 2.0."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import re
from typing import Any

DEFAULT_MAX_SCHEMA2_CARD_BYTES = 28672
_ACCENT_BUTTON_TYPES: frozenset[str] = frozenset({"primary", "primary_filled", "danger", "danger_filled"})
_FORBIDDEN_NON_FORM_BTN_KEYS: tuple[str, ...] = ("name", "form_action_type")
_RAW_INTERNAL_TOKEN_RE = re.compile(
    r"(?:\btodo_\d{10,}_\d+\b|\bsteward_trigger=|\bAUTO_FAST_DEFAULT\b|\bou_[0-9a-f]{16,}\b|\boc_[0-9a-f]{16,}\b)"
)


def _check_button_node(node: Mapping[str, Any], *, in_form: bool) -> list[str]:
    errs: list[str] = []
    if not in_form:
        errs.extend(f"SCHEMA2_NON_FORM_BUTTON_KEY_FORBIDDEN:{k}" for k in _FORBIDDEN_NON_FORM_BTN_KEYS if k in node)
    if in_form and not str(node.get("name") or "").strip():
        errs.append("SCHEMA2_FORM_BUTTON_NAME_REQUIRED")
    return errs


def _check_visible_text_hygiene(node: Mapping[str, Any]) -> list[str]:
    tag = str(node.get("tag") or "")
    content = str(node.get("content") or "") if tag in ("markdown", "plain_text") else ""
    if content and _RAW_INTERNAL_TOKEN_RE.search(content):
        return ["SCHEMA2_RAW_INTERNAL_IDENTIFIER_EXPOSED"]
    return []


def _walk_elements_contract(elements: Sequence[Any], *, in_form: bool) -> list[str]:
    errs: list[str] = []
    accent_count = 0
    for item in elements:
        if not isinstance(item, Mapping):
            continue
        errs.extend(_inspect_single_element(item, in_form=in_form))
        is_accent = item.get("tag") == "button" and str(item.get("type") or "") in _ACCENT_BUTTON_TYPES
        accent_count += 1 if is_accent else 0
    if accent_count > 1:
        errs.append(f"SCHEMA2_ACCENT_BUTTON_OVERFLOW:{accent_count}")
    return errs


def _inspect_single_element(item: Mapping[str, Any], *, in_form: bool) -> list[str]:
    tag = str(item.get("tag") or "")
    errs = _check_visible_text_hygiene(item)
    if tag == "button":
        errs.extend(_check_button_node(item, in_form=in_form))
    nested = item.get("elements")
    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes)):
        errs.extend(_walk_elements_contract(nested, in_form=(in_form or tag == "form")))
    cols = item.get("columns")
    if isinstance(cols, Sequence) and not isinstance(cols, (str, bytes)):
        errs.extend(_walk_elements_contract(cols, in_form=in_form))
    return errs


def _extract_card_body_elements(card: Mapping[str, Any]) -> Sequence[Any]:
    body = card.get("body")
    elems = body.get("elements") if isinstance(body, Mapping) else ()
    return elems if (isinstance(elems, Sequence) and not isinstance(elems, (str, bytes))) else ()


def validate_feishu_schema2_wire_contract(
    card: Mapping[str, Any],
    *,
    max_bytes: int = DEFAULT_MAX_SCHEMA2_CARD_BYTES,
) -> tuple[str, ...]:
    """Validate Feishu Card Schema 2.0 payload offline before wire serialization."""
    if not isinstance(card, Mapping) or card.get("schema") != "2.0":
        return ("SCHEMA2_VERSION_REQUIRED",)
    errs: list[str] = []
    cfg = card.get("config")
    if isinstance(cfg, Mapping) and cfg.get("update_multi") is False:
        errs.append("SCHEMA2_UPDATE_MULTI_FALSE_FORBIDDEN")
    errs.extend(_walk_elements_contract(_extract_card_body_elements(card), in_form=False))
    if len(json.dumps(card, ensure_ascii=False).encode("utf-8")) > int(max_bytes):
        errs.append("SCHEMA2_CARD_BYTES_EXCEEDED")
    return tuple(dict.fromkeys(errs))


def assert_feishu_schema2_wire_contract(
    card: Mapping[str, Any],
    *,
    max_bytes: int = DEFAULT_MAX_SCHEMA2_CARD_BYTES,
) -> None:
    """Raise ValueError immediately if an outbound Schema 2.0 card violates Feishu wire rules."""
    violations = validate_feishu_schema2_wire_contract(card, max_bytes=max_bytes)
    if violations:
        raise ValueError("FEISHU_SCHEMA2_WIRE_CONTRACT_VIOLATION:" + ",".join(violations))
