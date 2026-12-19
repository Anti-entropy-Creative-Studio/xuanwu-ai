"""Assessment-aware deterministic summary adapter over exact F0 evidence.

This module is an isolated M5-C component, not a source of truth, ACL, cache
writer, EvidenceBundle builder or model. The caller (original F0) must have
already committed and re-verified the PreScore proof and the original Source
fences; the structural checks here bind the supplied assessment, bundle and
committed proof together, but they are not DB durability or permission proof.

Only FAST decisions marked SELECTED may contribute narrative content and exact
citations. EXCLUDED and UNKNOWN sources contribute bounded metadata only (their
message refs, decision and reason codes) and never body text, assertions or
citations. The adapter never mutates the bundle, assessment or commit, never
builds another bundle and never falls back to the legacy template from the
assessed method: an empty SELECTED set raises AssessedSummaryUnavailable.

The legacy summarize() method delegates the original DeterministicSummarizer
for explicit legacy callers only. Model role/version/prompt labels are fixed at
DETERMINISTIC_ASSESSED_TEMPLATE / F0_DETERMINISTIC_ASSESSED_V1 /
F0_ASSESSED_TEMPLATE_V1; nothing here is FAST, Native, semantic-quality or
M5-C completion qualification.
"""
from xcsoa_runtime.context.derived.bundle import EvidenceBundle
from xcsoa_runtime.context.derived.cache import PreScoreCommit
from xcsoa_runtime.context.derived.cache import PublicationToken
from xcsoa_runtime.context.derived.fast_evidence_port import FastEvidenceAssessment
from xcsoa_runtime.context.derived.summary import Citation
from xcsoa_runtime.context.derived.summary import DeterministicSummarizer
from xcsoa_runtime.context.derived.summary import SummaryDraft
from xcsoa_runtime.context.derived.summary import SummaryRejected
from xcsoa_runtime.context.derived.summary import validate_bundle_input
from xcsoa_runtime.context.derived.summary import validate_draft
from xcsoa_runtime.context.derived.util import digest_bytes
from xcsoa_runtime.context.derived.util import identifier

MODEL_ROLE = "DETERMINISTIC_ASSESSED_TEMPLATE"
MODEL_VERSION = "F0_DETERMINISTIC_ASSESSED_V1"
PROMPT_VERSION = "F0_ASSESSED_TEMPLATE_V1"
QUALIFICATION = "DETERMINISTIC_ASSESSED_TEMPLATE_STRUCTURAL_ONLY"
AUTHORITY = "DERIVED_CANDIDATE_NOT_SOURCE_OF_TRUTH"
EPISTEMIC_STATUS = "SPEAKER_CLAIM_NOT_WORLD_FACT"
EMPTY_SELECTION = "ASSESSED_SUMMARY_NO_SELECTED_EVIDENCE"
MAX_EXCERPT_CHARS = 160
MAX_CAVEAT_REFS = 8


class AssessedSummaryUnavailable(RuntimeError):
    """No assessed narrative can be produced; never an evidence-absence claim."""

    def __init__(self, status, detail=None):
        if not identifier(status):
            raise ValueError("ASSESSED_SUMMARY_STATUS_INVALID")
        self.status = status
        self.detail = status if detail is None else str(detail)
        super().__init__(status)


def _hex64(value, code):
    if (type(value) is not str or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise SummaryRejected(code)
    return value


def _excerpt(text):
    cleaned = " ".join(text.split())
    if not cleaned:
        return "(无可见文本，仅资源引用)"
    if len(cleaned) > MAX_EXCERPT_CHARS:
        return cleaned[:MAX_EXCERPT_CHARS] + "…"
    return cleaned


def _decision_rows(decisions):
    parts = []
    for decision in decisions:
        reasons = "/".join(decision.reasons) if decision.reasons else "UNKNOWN"
        parts.append("{} {}（原因 {}）".format(
            decision.message_ref, decision.decision, reasons))
    if len(parts) > MAX_CAVEAT_REFS:
        parts = parts[:MAX_CAVEAT_REFS] + ["…"]
    return "；".join(parts)


def _count_by(rows, key):
    counts = {}
    for row in rows:
        value = row[key]
        counts[value] = counts.get(value, 0) + 1
    return counts


def _count_text(counts):
    return "、".join("{} {}".format(key, counts[key]) for key in sorted(counts))


def _require_binding(bundle, assessment, prescore_commit):
    """Return the bundle item map and the SELECTED decisions, or raise.

    Structural correlation only: original F0 owns the committed proof and the
    live Source/permission fences.
    """
    validate_bundle_input(bundle)
    if type(assessment) is not FastEvidenceAssessment:
        raise SummaryRejected("FAST_EVIDENCE_ASSESSMENT_REQUIRED")
    if type(prescore_commit) is not PreScoreCommit:
        raise SummaryRejected("PRESCORE_COMMIT_REQUIRED")
    publication = prescore_commit.publication
    if (type(publication) is not PublicationToken
            or publication.bundle_id != bundle.bundle_id
            or publication.scope_ref != bundle.scope_ref
            or publication.source_fingerprint != bundle.source_fingerprint
            or publication.policy_epoch != bundle.policy_epoch_at_build):
        raise SummaryRejected("PRESCORE_PUBLICATION_BINDING_MISMATCH")
    _hex64(prescore_commit.prescore_id, "PRESCORE_ID_INVALID")
    if (type(prescore_commit.committed_at_ms) is not int
            or prescore_commit.committed_at_ms < 0):
        raise SummaryRejected("PRESCORE_COMMIT_TIME_INVALID")
    if assessment.scope_ref != bundle.scope_ref:
        raise SummaryRejected("ASSESSMENT_SCOPE_MISMATCH")
    items = {item.message_ref: item for item in bundle.items}
    for decision in assessment.decisions:
        item = items.get(decision.message_ref)
        if item is None:
            raise SummaryRejected("ASSESSMENT_DECISION_OUTSIDE_BUNDLE")
        if (decision.source_ref != item.source_ref
                or decision.source_version != item.source_version
                or decision.message_revision != item.revision
                or decision.content_sha256 != item.content_sha256
                or decision.author_id != item.author_id):
            raise SummaryRejected("ASSESSMENT_ANCHOR_MISMATCH")
        if not (item.quote_start <= decision.quote_start <= decision.quote_end
                <= item.quote_end):
            raise SummaryRejected("ASSESSMENT_SPAN_OUTSIDE_BUNDLE")
        if decision.quote_sha256 != digest_bytes(
                item.text[decision.quote_start:decision.quote_end].encode("utf-8")):
            raise SummaryRejected("ASSESSMENT_QUOTE_HASH_MISMATCH")
    selected = tuple(decision for decision in assessment.decisions
                     if decision.decision == "SELECTED")
    return items, selected


class AssessedDeterministicSummarizer:
    """Deterministic narrative restricted to SELECTED assessed evidence."""

    model_role = MODEL_ROLE
    model_version = MODEL_VERSION
    prompt_version = PROMPT_VERSION
    qualification = QUALIFICATION
    authority = AUTHORITY

    def summarize(self, bundle):
        """Explicit legacy delegation to the original deterministic template."""
        return DeterministicSummarizer().summarize(bundle)

    def summarize_assessed(self, bundle, *, assessment, prescore_commit):
        items, selected = _require_binding(bundle, assessment, prescore_commit)
        if not selected:
            raise AssessedSummaryUnavailable(EMPTY_SELECTION)
        selected_refs = {decision.message_ref for decision in selected}
        ordered = [item for item in bundle.items if item.message_ref in selected_refs]
        lines = ["本段为确定性评估模板生成的派生摘要；仅复述评估标记为 SELECTED 的原始"
                 "发言者主张（SPEAKER_CLAIM_NOT_WORLD_FACT），未经世界事实验证；"
                 "派生正文不是原文。"]
        selected_spans = {decision.message_ref: decision for decision in selected}
        for index, item in enumerate(ordered, 1):
            span = selected_spans[item.message_ref]
            lines.append("- [{}] {} 在消息 {}（revision {}）中提出：{}".format(
                index, item.author_id, item.message_ref, item.revision,
                _excerpt(item.text[span.quote_start:span.quote_end])))
        excluded = tuple(decision for decision in assessment.decisions
                         if decision.decision == "EXCLUDED")
        unknown = tuple(decision for decision in assessment.decisions
                        if decision.decision == "UNKNOWN")
        lines.append("- 选择覆盖：SELECTED {} / EXCLUDED {} / UNKNOWN {}；"
                     "bundle 共 {} 条消息、{} 位作者。".format(
                         len(selected), len(excluded), len(unknown),
                         len(bundle.items), len(bundle.participants)))
        if excluded:
            lines.append("- 未选证据（仅元数据；正文未用于本摘要或引用）："
                         + _decision_rows(excluded))
        if unknown:
            lines.append("- 评估未决证据（仅元数据；正文未用于本摘要或引用）："
                         + _decision_rows(unknown))
        if assessment.conflicts or bundle.conflicts:
            lines.append("- 冲突元数据：评估记录 {} 条、bundle 声明 {} 条未解决发言者"
                         "冲突；均保持 NOT_MERGED，不合并为一致结论。".format(
                             len(assessment.conflicts), len(bundle.conflicts)))
        if assessment.missing:
            details = []
            for row in assessment.missing[:MAX_CAVEAT_REFS]:
                if row["kind"] == "PARENT_NOT_SUPPLIED":
                    details.append("{}:{}->{}".format(
                        row["kind"], row["message_ref"], row["parent_ref"]))
                elif row["kind"] == "RELATION_EVIDENCE_NOT_SUPPLIED":
                    details.append("{}:{}".format(row["kind"], row["evidence_ref"]))
                else:
                    details.append("{}:{}".format(row["kind"], row["message_ref"]))
            lines.append("- 缺失元数据：{}；明细 {}（仅引用与原因，不补造正文）。".format(
                _count_text(_count_by(assessment.missing, "kind")),
                "、".join(details)))
        if assessment.unread:
            states = _count_by(assessment.unread, "download_state")
            carriers = []
            for row in assessment.unread[:MAX_CAVEAT_REFS]:
                carriers.append("{} {}".format(
                    row["carrier_message_ref"], row["download_state"]))
            lines.append("- 未读资源状态：{}；载体 {}（未读取资源正文，不声称 body read）。".format(
                _count_text(states), "、".join(carriers)))
        lines.append("- 来源依赖：bundle 的 {} 条来源锚点仍由原 F0 Evidence Items / "
                     "Markdown / cache 依赖完整承载；本摘要只选择叙事子集，"
                     "未丢弃或改写任何来源依赖。".format(len(bundle.source_refs)))
        citations = tuple(Citation(item.claim_id, item.message_ref,
                                   item.quote_start, item.quote_end,
                                   item.quote_sha256) for item in ordered)
        draft = SummaryDraft("\n".join(lines), citations, self.model_role,
                             self.model_version, self.prompt_version)
        validate_draft(bundle, draft)
        return draft
