"""Deterministic summary adapter and Markdown renderer.

The generated narrative is always DERIVED. Exact evidence is rendered in a
separate section from the same EvidenceItem records; a generated sentence is
never represented as an exact source span. The optional model adapter is a
structural seam only: this round uses a synthetic stub, never a real model.
"""
from dataclasses import dataclass
from typing import Protocol

from xcsoa_runtime.context.derived.bundle import EvidenceBundle
from xcsoa_runtime.context.derived.util import digest_value
from xcsoa_runtime.context.derived.util import identifier
from xcsoa_runtime.context.derived.identity_observation import identity_metadata

MARKER = "DERIVED SUMMARY — NOT SOURCE OF TRUTH"
DRAFT_STATUS = "DERIVED_NOT_WORLD_FACT"


class SummaryRejected(ValueError):
    pass


@dataclass(frozen=True)
class Citation:
    claim_id: str
    message_ref: str
    quote_start: int
    quote_end: int
    quote_sha256: str

    def __post_init__(self):
        if not identifier(self.claim_id) and not (type(self.claim_id) is str
                and len(self.claim_id) == 64 and all(c in "0123456789abcdef" for c in self.claim_id)):
            raise ValueError("CITATION_CLAIM_ID_INVALID")
        if not identifier(self.message_ref):
            raise ValueError("CITATION_MESSAGE_REF_INVALID")
        if (type(self.quote_start) is not int or type(self.quote_end) is not int
                or self.quote_start < 0 or self.quote_end < self.quote_start):
            raise ValueError("CITATION_SPAN_INVALID")
        if type(self.quote_sha256) is not str or len(self.quote_sha256) != 64:
            raise ValueError("CITATION_SHA256_INVALID")


@dataclass(frozen=True)
class SummaryDraft:
    summary_text: str
    citations: tuple = ()
    model_role: str = "DETERMINISTIC_TEMPLATE"
    model_version: str = "F0_DETERMINISTIC_V1"
    prompt_version: str = "F0_MD_TEMPLATE_V1"
    status: str = DRAFT_STATUS
    confidence: str = "DETERMINISTIC_NOT_MEASURED"

    def __post_init__(self):
        if (type(self.summary_text) is not str or not self.summary_text.strip()
                or len(self.summary_text) > 65536):
            raise ValueError("SUMMARY_TEXT_INVALID")
        if type(self.citations) is not tuple or any(type(x) is not Citation for x in self.citations):
            raise ValueError("SUMMARY_CITATIONS_INVALID")
        if self.status != DRAFT_STATUS:
            raise ValueError("SUMMARY_MUST_BE_DERIVED")
        for value in (self.model_role, self.model_version, self.prompt_version, self.confidence):
            if not identifier(value):
                raise ValueError("SUMMARY_PROVENANCE_LABEL_INVALID")


class SummarizerAdapter(Protocol):
    model_role: str
    model_version: str
    prompt_version: str

    def summarize(self, bundle: EvidenceBundle) -> SummaryDraft:
        ...


def validate_bundle_input(bundle):
    if type(bundle) is not EvidenceBundle:
        raise SummaryRejected("EVIDENCE_BUNDLE_REQUIRED")
    return True


def validate_draft(bundle, draft):
    if type(bundle) is not EvidenceBundle or type(draft) is not SummaryDraft:
        raise SummaryRejected("BUNDLE_AND_DRAFT_REQUIRED")
    by_claim = {claim["claim_id"]: claim for claim in bundle.claims}
    by_message = {item.message_ref: item for item in bundle.items}
    if not draft.citations:
        raise SummaryRejected("DERIVED_SUMMARY_REQUIRES_CITATIONS")
    seen = set()
    for citation in draft.citations:
        claim = by_claim.get(citation.claim_id)
        item = by_message.get(citation.message_ref)
        if claim is None or item is None or claim["message_ref"] != citation.message_ref:
            raise SummaryRejected("CITATION_UNKNOWN_CLAIM")
        if (citation.quote_start != item.quote_start or citation.quote_end != item.quote_end
                or citation.quote_sha256 != item.quote_sha256):
            raise SummaryRejected("CITATION_SPAN_MISMATCH")
        seen.add(citation.claim_id)
    return True


def _extract_structured_topic_header(bundle: EvidenceBundle) -> str:
    """Deterministically distill a high-density topic anchor headline (<2ms, zero model call)."""
    lead = ""
    att_names: list[str] = []
    for item in bundle.items:
        txt = (item.quote_text or "").replace("\n", " ").strip()
        if txt and not lead:
            lead = txt[:64] + ("…" if len(txt) > 64 else "")
        for ref in item.resources or ():
            rname = str(getattr(ref, "resource_name", "") or "").strip()
            if rname and rname not in att_names:
                att_names.append(rname)
    att_tag = f"｜附件：{'、'.join(att_names[:3])}" if att_names else ""
    conflict_tag = "｜含未决主张冲突" if bundle.conflicts else ""
    return f"话题锚点：{lead or bundle.thread_id}｜参与：{len(bundle.participants)}人{att_tag}{conflict_tag}（派生摘要，须结合原引用核验）"


def _maybe_run_idle_summary_enhancer(bundle: EvidenceBundle, idle_enhancer, *, min_idle_s: float = 15.0) -> str:
    if not callable(idle_enhancer):
        return ""
    try:
        from xcsoa_runtime.workspace.foreground_slot_scheduler import get_foreground_slot_scheduler
        sched = get_foreground_slot_scheduler()
        if sched.idle_seconds() < min_idle_s:
            return ""
        enhanced = str(idle_enhancer(bundle) or "").strip()
        return enhanced[:1200] if enhanced else ""
    except Exception:
        return ""


class DeterministicSummarizer:
    """High-density structured anchor summarizer with exact verified citations (<2ms foreground-safe)."""

    model_role = "DETERMINISTIC_TEMPLATE"
    model_version = "F0_DETERMINISTIC_V1"
    prompt_version = "F0_MD_TEMPLATE_V1"

    def __init__(self, *, idle_enhancer=None):
        self._idle_enhancer = idle_enhancer

    def summarize(self, bundle):
        validate_bundle_input(bundle)
        lines = [_extract_structured_topic_header(bundle)]
        enhanced = _maybe_run_idle_summary_enhancer(bundle, self._idle_enhancer)
        if enhanced:
            lines.append(enhanced)
        citations = []
        for index, item in enumerate(bundle.items, 1):
            excerpt = item.quote_text.replace("\n", " ").strip()
            if len(excerpt) > 160:
                excerpt = excerpt[:160] + "…"
            if item.claim_status == "OBSERVED_EVENT":
                shown = excerpt or "(无可见文本，仅资源引用)"
                lines.append(f"- [{index}] {item.author_id} 提供了资源事件 `{item.message_ref}`：{shown}")
            else:
                lines.append(f"- [{index}] {item.author_id} 在 `{item.message_ref}` 中提出：{excerpt}")
            citations.append(Citation(item.claim_id, item.message_ref,
                item.quote_start, item.quote_end, item.quote_sha256))
        for _conflict in bundle.conflicts:
            lines.append("- 存在未解决的发言者主张冲突；本摘要不将其合并为一致结论。")
        return SummaryDraft("\n".join(lines), tuple(citations), self.model_role,
                            self.model_version, self.prompt_version)


class SyntheticStubSummarizer:
    """Structural FAST stand-in. Never a real model; calls are observable."""

    model_role = "SYNTHETIC_STUB_FAST"
    model_version = "F0_STUB_FAST_0_1"
    prompt_version = "F0_STUB_PROMPT_V1"

    def __init__(self, prefix="SYNTHETIC_STUB_SUMMARY"):
        if not identifier(prefix):
            raise ValueError("STUB_PREFIX_INVALID")
        self.prefix = prefix
        self.calls = 0
        self.last_bundle_id = None

    def summarize(self, bundle):
        validate_bundle_input(bundle)
        self.calls += 1
        self.last_bundle_id = bundle.bundle_id
        citations = tuple(Citation(item.claim_id, item.message_ref,
            item.quote_start, item.quote_end, item.quote_sha256) for item in bundle.items)
        text = (f"{self.prefix}: {len(bundle.items)} 条消息、{len(bundle.participants)} 位作者；"
                "输出仅为派生候选，必须结合精确引用核验。")
        return SummaryDraft(text, citations, self.model_role, self.model_version,
                            self.prompt_version, confidence="STUB_NOT_MEASURED")


def _quote_block(text):
    return "\n".join("> " + line if line else ">" for line in text.splitlines())


def render_markdown(bundle, draft, *, built_at_ms, valid_until_ms,
                    extractor_version="F0_MD_RENDERER_V1", policy_epoch, fast_assessment=None):
    """Render real UTF-8 Markdown with derived and exact sections separated."""
    validate_draft(bundle, draft)
    if (type(built_at_ms) is not int or type(valid_until_ms) is not int
            or valid_until_ms <= built_at_ms):
        raise ValueError("MARKDOWN_TIME_INVALID")
    if not identifier(extractor_version):
        raise ValueError("EXTRACTOR_VERSION_INVALID")
    if type(policy_epoch) is not int:
        raise ValueError("POLICY_EPOCH_INVALID")
    selected_refs = None
    if fast_assessment is not None:
        from xcsoa_runtime.context.derived.fast_binding import require_assessment_binding, selected_message_refs
        require_assessment_binding(fast_assessment, bundle)
        selected_refs = set(selected_message_refs(fast_assessment))
        if any(c.message_ref not in selected_refs for c in draft.citations):
            raise SummaryRejected('ASSESSED_CITATION_NOT_SELECTED')
    lines = [
        "# Topic Segment Summary — DERIVED SUMMARY — NOT SOURCE OF TRUTH",
        "",
        f"- Bundle ID: `{bundle.bundle_id}`",
        f"- Segment ID: `{bundle.segment_id}`",
        f"- Scope Ref: `{bundle.scope_ref}`",
        f"- Thread ID: `{bundle.thread_id}`",
        f"- Root Message Ref: `{bundle.root_message_ref or 'UNKNOWN'}`",
        f"- Source Fingerprint: `{bundle.source_fingerprint}`",
        f"- Policy Epoch at Build: `{policy_epoch}`",
        f"- Derived at (unix ms): `{built_at_ms}`",
        f"- Valid Until (unix ms): `{valid_until_ms}`",
        f"- Coverage: observed `{bundle.coverage.observed_messages}` messages / "
        f"`{bundle.coverage.observed_authors}` authors; root `{bundle.coverage.root_state}`; "
        f"pending attachments `{bundle.coverage.pending_attachments}`",
        f"- Extractor Version: `{extractor_version}`",
        f"- Model Role / Version: `{draft.model_role}` / `{draft.model_version}`",
        f"- Prompt Version: `{draft.prompt_version}`",
        f"- Epistemic Status: `{draft.status}`",
        "",
        "## Bounded Derived Summary (claim; must cite sources)",
        "",
        draft.summary_text,
        "",
        "### Citations",
    ]
    for index, citation in enumerate(draft.citations, 1):
        lines.append(f"- [C{index}] message `{citation.message_ref}` claim `{citation.claim_id}` "
                     f"span `{citation.quote_start}:{citation.quote_end}` sha256 `{citation.quote_sha256}`")
    lines += ["", "## Evidence Items (exact origin and attribution)", ""]
    for index, item in enumerate(bundle.items, 1):
        lines += [
            f"### {index}. `{item.message_ref}`",
            f"- actual_message_ref: `{item.message_ref}`",
            f"- author_id: `{item.author_id}`",
            f"- source_ref: `{item.source_ref}`; source_version: `{item.source_version}`; revision: `{item.revision}`",
            f"- created_at_ms: `{item.created_at_ms}`; thread_id: `{item.thread_id}`; root_id: `{item.root_id}`; parent_id: `{item.parent_id}`",
            f"- exact_quote_span: `{item.quote_start}:{item.quote_end}` (unicode codepoint)",
            f"- quote_sha256: `{item.quote_sha256}`; content_sha256: `{item.content_sha256}`",
            f"- epistemic_status: `{item.claim_status}`",
        ]
        if item.identity_observation_json is not None:
            metadata = identity_metadata(item)
            lines += ["- identity_semantics: `HISTORICAL_SOURCE_OBSERVATION_NOT_CURRENT_AUTHORIZATION`",
                "- identity_observation_sha256: `"+metadata['identity_observation_sha256']+"`",
                "- identity_observation_json: " + item.identity_observation_json]
        if item.resources:
            lines.append("- resource_refs (actual carrier, key, type, ordinal, state):")
            for ref in item.resources:
                lines.append(f"  - (`{ref.carrier_message_ref}`, `{ref.resource_key}`, "
                             f"`{ref.resource_type}`, `{ref.ordinal}`, `{ref.download_state}`, "
                             f"name `{ref.resource_name}`, source_version `{item.source_version}`)")
        else:
            lines.append("- resource_refs: `[]`")
        if selected_refs is not None and item.message_ref not in selected_refs:
            lines += ["- exact_quote: (omitted by FAST selection; dependency retained)", ""]
        elif item.quote_text:
            lines += ["- exact_quote:", _quote_block(item.quote_text), ""]
        else:
            lines += ["- exact_quote: (none; resource-only message)", ""]
    lines += ["## Contradictions / Uncertain / Missing", ""]
    if bundle.conflicts:
        for conflict in bundle.conflicts:
            lines.append(f"- CONFLICT `{conflict['conflict_id']}` status `{conflict['status']}` "
                         f"claims `{conflict['claim_ids']}` values `{conflict['values'] if selected_refs is None else 'WITHHELD_SOURCE_TEXT'}` resolution `NOT_MERGED`")
    else:
        lines.append("- No declared speaker conflict in this bundle.")
    lines += [
        f"- missing_parent_refs: `{list(bundle.coverage.missing_parent_refs)}`",
        f"- out_of_scope_refs: `{list(bundle.coverage.out_of_scope_refs)}`",
        f"- pending_attachments: `{bundle.coverage.pending_attachments}`",
        f"- coverage_notes: `{list(bundle.coverage.notes)}`",
        "", "## Related Candidate Links (NOT MERGED)", "",
    ]
    if bundle.related_candidates:
        for candidate in bundle.related_candidates:
            lines.append(f"- `{candidate.target_bundle_ref}` reason `{candidate.reason}` status `{candidate.status}`")
    else:
        lines.append("- None.")
    lines += [
        "", "## Generation Provenance", "",
        f"- schema: `{bundle.schema}`",
        f"- derived_marker: `{MARKER}`",
        f"- source_fingerprint: `{bundle.source_fingerprint}`",
        f"- source_refs: `{len(bundle.source_refs)}` exact anchors",
        f"- formal_state: `NOT_APPLIED`; permission_effect: `NONE`",
        "", f"**{MARKER}**", ""
    ]
    return "\n".join(lines)


def markdown_sha256(text):
    if type(text) is not str:
        raise ValueError("MARKDOWN_TEXT_REQUIRED")
    return digest_value(text)
