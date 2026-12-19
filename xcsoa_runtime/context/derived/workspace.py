"""Workspace/Tessera-facing minimal context and explicit Raw expansion ports."""
from dataclasses import dataclass
import json

from xcsoa_runtime.context.derived.cache import CacheDenied


@dataclass(frozen=True)
class ContextBudget:
    max_chars: int = 4000
    max_estimated_tokens: int = 1200

    def __post_init__(self):
        if type(self.max_chars) is not int or self.max_chars < 1:
            raise ValueError("CONTEXT_CHAR_BUDGET_INVALID")
        if type(self.max_estimated_tokens) is not int or self.max_estimated_tokens < 1:
            raise ValueError("CONTEXT_TOKEN_BUDGET_INVALID")


@dataclass(frozen=True)
class RawExpansionRequest:
    scope_ref: str
    bundle_id: str
    message_refs: tuple
    resource_keys: tuple
    source_anchors: tuple
    reason: str
    requires_m03_l1: bool = True


@dataclass(frozen=True)
class WorkspaceContext:
    status: str
    reason: str
    projection_context: dict | None
    coverage: dict
    estimated_tokens: int
    token_estimator: str
    raw_expansion_request: RawExpansionRequest | None


@dataclass(frozen=True)
class RawExpansionResult:
    status: str
    exact_messages: tuple
    resource_refs: tuple
    qualification: str


def estimated_tokens(value):
    """Deterministic planning estimate, not a model tokenizer measurement."""
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    units = sum(1 if ord(char) < 128 else 2 for char in text)
    return (units + 2) // 3


class WorkspaceProjector:
    def project(self, projection, *, query, budget=ContextBudget(),
                required_message_refs=(), required_resource_keys=()):
        context = projection.model_context(query, max_chars=budget.max_chars)
        selected_refs = {row["message_ref"] for row in context["selected_items"]}
        selected_resources = {resource["resource_key"]
            for row in context["selected_items"] for resource in row["resources"]}
        missing_refs = tuple(sorted(set(required_message_refs) - selected_refs))
        missing_resources = tuple(sorted(set(required_resource_keys) - selected_resources))
        estimate = estimated_tokens(context)
        coverage = dict(selected_message_refs=sorted(selected_refs),
            omitted_message_refs=list(context["omitted_message_refs"]),
            missing_required_message_refs=list(missing_refs),
            missing_required_resources=list(missing_resources),
            source_count=len(projection.bundle.source_refs),
            authorized_scope=projection.bundle.scope_ref)
        request = None
        if missing_refs or missing_resources or not selected_refs:
            request = self._expansion_request(projection, query,
                required_message_refs, required_resource_keys,
                "REQUIRED_SOURCE_NOT_IN_MINIMAL_PROJECTION")
            return WorkspaceContext("HOLD", "SUMMARY_OR_REQUIRED_SOURCE_INSUFFICIENT",
                None, coverage, estimate, "UTF8_WEIGHTED_ESTIMATE_NOT_MODEL_TOKENIZER", request)
        if context["budget_exceeded"] or estimate > budget.max_estimated_tokens:
            return WorkspaceContext("HOLD", "CONTEXT_BUDGET_EXCEEDED",
                None, coverage, estimate, "UTF8_WEIGHTED_ESTIMATE_NOT_MODEL_TOKENIZER", None)
        context.update(token_budget_status="ESTIMATED_WITHIN_BUDGET",
            summary_projection="DERIVED_SUMMARY_PLUS_SELECTED_EXACT_SPANS_NOT_FULL_RAW")
        return WorkspaceContext("PASS_SYNTHETIC", "MINIMAL_CONTEXT_READY",
            context, coverage, estimate, "UTF8_WEIGHTED_ESTIMATE_NOT_MODEL_TOKENIZER", None)

    @staticmethod
    def _expansion_request(projection, query, required_refs, required_resources, reason):
        bundle = projection.bundle
        terms = [term.casefold() for term in query.split() if term]
        refs = set(required_refs)
        resources = set(required_resources)
        for item in bundle.items:
            if any(term in item.text.casefold() for term in terms):
                refs.add(item.message_ref)
            if any(resource.resource_key in required_resources for resource in item.resources):
                refs.add(item.message_ref)
                resources.update(resource.resource_key for resource in item.resources)
        anchors = tuple(dict(item.anchor()) for item in bundle.items
                        if item.message_ref in refs)
        return RawExpansionRequest(bundle.scope_ref, bundle.bundle_id,
            tuple(sorted(refs)), tuple(sorted(resources)), anchors, reason)


class SyntheticRawExpander:
    """L1-shaped fixture: authorize each requested source before exact expansion."""

    synthetic_only = True

    def __init__(self, threads, authorization):
        self.threads = {key: tuple(value) for key, value in threads.items()}
        self.authorization = authorization
        self.calls = 0

    def expand(self, request, *, subject):
        if not isinstance(request, RawExpansionRequest) or not request.requires_m03_l1:
            raise CacheDenied("TRUSTED_RAW_EXPANSION_REQUEST_REQUIRED")
        self.calls += 1
        messages = self.threads.get((request.scope_ref, request.bundle_id))
        if messages is None:
            for (scope, _thread), rows in self.threads.items():
                if scope == request.scope_ref:
                    messages = tuple(row for row in rows if row.message_ref in request.message_refs)
                    if messages:
                        break
        if messages is None:
            raise CacheDenied("RAW_SOURCE_UNAVAILABLE")
        by_ref = {anchor["message_ref"]: anchor for anchor in request.source_anchors}
        expanded = []
        resources = []
        for msg in messages:
            if msg.message_ref not in request.message_refs:
                continue
            anchor = by_ref.get(msg.message_ref)
            if anchor is None:
                raise CacheDenied("RAW_SOURCE_ANCHOR_REQUIRED")
            allowed = self.authorization.authorize_sources(subject, request.scope_ref,
                (msg.message_ref,), anchors=(anchor,))
            if allowed is not True:
                raise CacheDenied("RAW_SOURCE_ACCESS_DENIED")
            expanded.append(msg)
            resources.extend(msg.resource_refs)
        if len(expanded) != len(request.message_refs):
            raise CacheDenied("RAW_SOURCE_COVERAGE_INCOMPLETE")
        return RawExpansionResult("PASS_SYNTHETIC", tuple(expanded), tuple(resources),
            "SYNTHETIC_L1_EXPANSION_NOT_NATIVE_TESSERA")


class SyntheticTesseraConsumer:
    """Two-turn consumer fixture; makes no FAST/DEEP or tokenizer claims."""

    synthetic_only = True
    qualification = "SYNTHETIC_CONSUMER_NOT_NATIVE_TESSERA"

    def __init__(self, projector, expander):
        self.projector = projector
        self.expander = expander
        self.prepare_calls = 0
        self.expansion_calls = 0

    def prepare(self, projection, **kwargs):
        self.prepare_calls += 1
        return self.projector.project(projection, **kwargs)

    def expand_raw(self, context, *, subject):
        if context.raw_expansion_request is None:
            raise CacheDenied("RAW_EXPANSION_NOT_REQUIRED_OR_NOT_PERMITTED")
        self.expansion_calls += 1
        return self.expander.expand(context.raw_expansion_request, subject=subject)
