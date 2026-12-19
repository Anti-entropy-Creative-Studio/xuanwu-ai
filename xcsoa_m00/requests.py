"""Pure RequestContract parsing only; never constructs a Store or Task.

This validates the reviewed RequestContract keyword subset, not all JSON Schema.
Unsupported validation keywords fail closed. No plugin or remote resolver exists.
"""
import copy
import json
import re
from decimal import Decimal
from .contracts import ContractError, _unique_pairs


_ANNOTATIONS = {"$schema", "$id", "title", "description", "x-owner", "x-delta",
                "x-status", "x-contract-revision"}
_RULES = {"type", "properties", "required", "additionalProperties", "items",
          "minItems", "maxItems", "minLength", "maxLength", "pattern", "enum",
          "minimum", "maximum"}



def parse_request_json(raw):
    """Request wire decoder: preserve decimal/exponent tokens exactly.

    ContractCatalog continues using its existing contract-document decoder.
    Do not send predecoded binary floats here or to parse_request: their source
    precision cannot be recovered. Decode the original JSON bytes/text instead.
    """
    def reject_constant(_):
        raise ContractError("NON_FINITE_JSON")
    try:
        return json.loads(raw, parse_int=int, parse_float=Decimal,
                          object_pairs_hook=_unique_pairs,
                          parse_constant=reject_constant)
    except (ValueError, UnicodeError) as error:
        if isinstance(error, ContractError):
            raise
        raise ContractError("INVALID_JSON") from None


def _exact_integer(value):
    """Convert only AFTER an exact finite/integral proof; never truncate.

    Decimal construction from the token and to_integral_value comparison do
    not round its stored coefficient to the arithmetic context precision.
    All subsequent unit arithmetic uses Python int, not Decimal multiplication.
    """
    if type(value) is int:
        return value
    if (type(value) is Decimal and value.is_finite()
            and value == value.to_integral_value()):
        return int(value)
    raise ContractError("REQUEST_TYPE_INVALID")


def _validate(value, schema):
    if set(schema) - _ANNOTATIONS - _RULES:
        raise ContractError("UNSUPPORTED_REQUEST_SCHEMA_KEYWORD")
    kind = schema.get("type")
    good = {"object": type(value) is dict, "array": type(value) is list,
            "string": type(value) is str, "integer": type(value) is int}
    if kind not in good or not good[kind]:
        raise ContractError("REQUEST_TYPE_INVALID")
    if "enum" in schema and value not in schema["enum"]:
        raise ContractError("REQUEST_ENUM_INVALID")
    if kind == "object":
        if any(type(k) is not str for k in value):
            raise ContractError("REQUEST_KEY_INVALID")
        props = schema.get("properties", {})
        if set(schema.get("required", ())) - value.keys():
            raise ContractError("REQUEST_REQUIRED_FIELD_MISSING")
        if schema.get("additionalProperties") is False and value.keys() - props.keys():
            raise ContractError("REQUEST_UNKNOWN_FIELD")
        for key in value.keys() & props.keys():
            _validate(value[key], props[key])
    elif kind in ("array", "string"):
        suffix = "Items" if kind == "array" else "Length"
        if len(value) < schema.get("min" + suffix, 0) or len(value) > schema.get("max" + suffix, float("inf")):
            raise ContractError("REQUEST_SIZE_INVALID")
        if kind == "array":
            for item in value:
                _validate(item, schema["items"])
        elif "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise ContractError("REQUEST_PATTERN_INVALID")
    elif kind == "integer":
        if (("minimum" in schema and value < schema["minimum"])
                or ("maximum" in schema and value > schema["maximum"])):
            raise ContractError("REQUEST_RANGE_INVALID")


def parse_request(payload, catalog):
    """Canonical writer input. A legacy field is never accepted implicitly."""
    schema = catalog.select("RequestContract").schema
    result = copy.deepcopy(payload)
    if type(result) is dict:
        # Only the current Request's declared top-level integer fields.
        for name, definition in schema["properties"].items():
            if definition.get("type") == "integer" and name in result:
                result[name] = _exact_integer(result[name])
    _validate(result, schema)
    return result


def normalize_legacy_request(payload, catalog, *, legacy_version, deadline_unit):
    """CV3 Request alias only. Full-v1 actor/routing conversion is not implemented.

    Unit is mandatory, never inferred from epoch magnitude. Only the old field
    is converted. A supplied canonical field is ALWAYS UTC epoch milliseconds.
    Caller objects (including Task/Schedule data) are never modified.
    """
    if legacy_version != "CV-3-FINAL_REVIEW":
        raise ContractError("UNSUPPORTED_LEGACY_REQUEST_VERSION")
    if deadline_unit not in {"epoch_milliseconds", "epoch_seconds"}:
        raise ContractError("EXPLICIT_LEGACY_UNIT_REQUIRED")
    if type(payload) is not dict:
        raise ContractError("REQUEST_TYPE_INVALID")
    result = copy.deepcopy(payload)
    if "deadline_at" in result:
        try:
            old = _exact_integer(result.pop("deadline_at"))
        except ContractError:
            raise ContractError("LEGACY_DEADLINE_INVALID") from None
        if old < 0:
            raise ContractError("LEGACY_DEADLINE_INVALID")
        normalized = old * (1000 if deadline_unit == "epoch_seconds" else 1)
        if "request_deadline_at" in result:
            new = _exact_integer(result["request_deadline_at"])
            if new != normalized:
                raise ContractError("CONFLICTING_REQUEST_DEADLINES")
        result["request_deadline_at"] = normalized
    return parse_request(result, catalog)


def request_budget_status(request, catalog, *, now_epoch_ms):
    """Pure boundary check; it neither cancels providers nor edits business DDL."""
    valid = parse_request(request, catalog)
    if type(now_epoch_ms) is not int or now_epoch_ms < 0:
        raise ContractError("INVALID_CLOCK_VALUE")
    return ("REQUEST_DEADLINE_EXCEEDED" if now_epoch_ms >= valid["request_deadline_at"]
            else "WITHIN_REQUEST_BUDGET")
