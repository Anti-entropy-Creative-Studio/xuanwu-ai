"""C10/Tessera-facing candidate projection over a verified cache hit.

Derived Markdown and exact source messages are separate fields. Exact spans are
generated only from original message text with an offset/hash. The derived body
is never placed in the exact-span list. Current tessera_source.prepare has no
branch for this output type, so that integration is explicitly pending.
"""
import json
from dataclasses import dataclass

from xcsoa_runtime.context.derived.bundle import EvidenceBundle
from xcsoa_runtime.context.derived.cache import CacheResult
from xcsoa_runtime.context.derived.cache import PreScoreCommit, PublicationToken
from xcsoa_runtime.context.derived.util import digest_bytes
from xcsoa_runtime.context.derived.util import digest_value
from xcsoa_runtime.context.derived.util import identifier
from xcsoa_runtime.context.derived.identity_observation import identity_metadata


class ProjectionRejected(ValueError):
    pass


@dataclass(frozen=True)
class BundleSelection:
    status: str
    bundle_id: str
    selected_items: tuple
    omitted_message_refs: tuple
    participants: tuple
    conflicts: tuple
    coverage: dict
    exact_spans: tuple
    budget_chars: int
    selected_chars: int
    budget_exceeded: bool


class AuthorizedBundleProjection:
    def __init__(self, bundle, cache_result, *, model_version="UNKNOWN",
                 extractor_version="F0_MD_RENDERER_V1", prescore_commit=None):
        if type(bundle) is not EvidenceBundle or type(cache_result) is not CacheResult:
            raise ProjectionRejected("BUNDLE_AND_CACHE_RESULT_REQUIRED")
        if cache_result.status != "HIT" or type(cache_result.body) is not str:
            raise ProjectionRejected("CACHE_HIT_REQUIRED")
        if not identifier(model_version) or not identifier(extractor_version):
            raise ProjectionRejected("PROJECTION_VERSION_REQUIRED")
        if prescore_commit is not None:
            if (type(prescore_commit) is not PreScoreCommit
                    or type(prescore_commit.publication) is not PublicationToken
                    or prescore_commit.publication.bundle_id != bundle.bundle_id
                    or prescore_commit.publication.scope_ref != bundle.scope_ref
                    or prescore_commit.publication.source_fingerprint != bundle.source_fingerprint
                    or type(prescore_commit.prescore_id) is not str
                    or len(prescore_commit.prescore_id) != 64
                    or any(c not in '0123456789abcdef' for c in prescore_commit.prescore_id)):
                raise ProjectionRejected("PRESCORE_REFERENCE_BINDING_INVALID")
        self.bundle = bundle
        self.cache_result = cache_result
        self.model_version = model_version
        self.extractor_version = extractor_version
        self._prescore_commit = prescore_commit
        self._fast_assessment = None
        if prescore_commit is not None and prescore_commit.fast_assessment_json is not None:
            from xcsoa_runtime.context.derived.fast_binding import assessment_from_json, require_assessment_binding
            self._fast_assessment = require_assessment_binding(
                assessment_from_json(prescore_commit.fast_assessment_json), bundle)
        self.validate()

    def _visible_items(self):
        if self._fast_assessment is None:
            return self.bundle.items
        refs = {d.message_ref for d in self._fast_assessment.decisions if d.decision == 'SELECTED'}
        return tuple(item for item in self.bundle.items if item.message_ref in refs)

    def _projection_conflicts(self):
        if self._fast_assessment is None:
            return self.bundle.conflicts
        return tuple({k:v for k,v in row.items() if k != 'values'} for row in self.bundle.conflicts)

    def prescore_reference(self):
        """Join metadata from the service-qualified proof, never an ACL grant.

        Legacy raw DTO callers have no proof and expose no manufactured ref.
        The service remains responsible for current source/proof qualification.
        """
        if self._prescore_commit is None:
            return None
        generation = self.retrieval_generations()
        embedding = generation["embedding_status"]
        if embedding == "PENDING" and not generation["embedding_profile_id"]:
            embedding = "NOT_CONFIGURED"
        evidence = json.loads(self._prescore_commit.retrieval_evidence_json or '{}')
        return dict(schema="F0_PRESCORE_JOIN_REF_V1",
            prescore_id=self._prescore_commit.prescore_id,
            bundle_id=self.bundle.bundle_id, md_sha256=self.cache_result.md_sha256,
            source_fingerprint=self.bundle.source_fingerprint,
            authority="DERIVED_CANDIDATE_NOT_SOURCE_OF_TRUTH",
            assessments=dict(fast=(self._fast_assessment.qualification
                if self._fast_assessment is not None else evidence.get("fast_status", "NOT_RUN")),
                embedding=embedding,
                quality="NOT_RUN", postscore="NOT_RUN"))

    def retrieval_generations(self):
        """The exact F0 generation facts the committed PreScore was built on.

        This is a read-only join over the durable PreScore evidence, never a
        new generation, index or model qualification. A projection without a
        committed PreScore reports NOT_RUN instead of inventing identifiers.
        """
        if self._prescore_commit is None or self._prescore_commit.retrieval_evidence_json is None:
            return dict(chunk_generation_id=None, vector_generation_id=None,
                        embedding_status="NOT_RUN", embedding_profile_id=None)
        evidence = json.loads(self._prescore_commit.retrieval_evidence_json)
        index = evidence.get("index") or {}
        return dict(chunk_generation_id=index.get("chunk_generation_id"),
                    vector_generation_id=index.get("vector_generation_id"),
                    embedding_status=index.get("embedding_status", "NOT_RUN"),
                    embedding_profile_id=index.get("embedding_profile_id"))

    def exact_messages(self):
        return tuple(dict(
            source_ref=item.source_ref, message_ref=item.message_ref,
            source_version=item.source_version, message_revision=item.revision,
            content=item.text, content_sha256=item.content_sha256,
            author_id=item.author_id, thread_id=item.thread_id,
            root_id=item.root_id, parent_id=item.parent_id,
            quote_start=item.quote_start, quote_end=item.quote_end,
            occurred_at_ms=item.created_at_ms, **identity_metadata(item)) for item in self._visible_items())

    def derived(self):
        return dict(bundle_id=self.bundle.bundle_id,
            markdown_body=self.cache_result.body,
            md_sha256=self.cache_result.md_sha256,
            derivation="DERIVED_SUMMARY_NOT_SOURCE_OF_TRUTH",
            model_version=self.model_version,
            extractor_version=self.extractor_version,
            source_fingerprint=self.bundle.source_fingerprint,
            source_refs=[dict(item.anchor()) for item in self.bundle.items],
            citations=[dict(claim_id=claim["claim_id"],
                message_ref=claim["message_ref"], quote_start=claim["quote_start"],
                quote_end=claim["quote_end"], quote_sha256=claim["quote_sha256"],
                source_version=claim["source_version"], message_revision=claim["revision"],
                content_sha256=claim["content_sha256"])
                for claim in self.bundle.claims if claim["message_ref"] in {i.message_ref for i in self._visible_items()}],
            **({"prescore_ref": self.prescore_reference()} if self._prescore_commit is not None else {}))

    def evidence_metadata(self):
        return dict(participants=[dict(x) for x in self.bundle.participants],
            claims=[dict(x) for x in self.bundle.claims if x["message_ref"] in {i.message_ref for i in self._visible_items()}],
            conflicts=[dict(x) for x in self._projection_conflicts()],
            coverage=self.bundle.coverage.to_dict(),
            resource_refs=[dict(x) for x in self.bundle.resource_refs if x["carrier_message_ref"] in {i.message_ref for i in self._visible_items()}],
            related_candidates=[dict(target_bundle_ref=x.target_bundle_ref,
                reason=x.reason, source_refs=list(x.source_refs), status=x.status)
                for x in self.bundle.related_candidates])

    def tool_result(self):
        return dict(status="FOUND", schema="F0_DERIVED_EVIDENCE_BUNDLE_V1",
            output_type="F0DerivedEvidenceBundleProjection",
            messages=list(self.exact_messages()), derived=self.derived(),
            evidence=self.evidence_metadata(),
            _dependencies=[dict(item.anchor()) for item in self.bundle.items],
            permission_effect="NONE", formal_state="NOT_APPLIED",
            cache_status="HIT", cache_source="MD_SQLITE_DERIVED_L2")

    def exact_spans(self, observation_index=0, result=None):
        result = result or self.tool_result()
        original_sha = digest_value(result)
        spans = []
        for index, item in enumerate(self._visible_items()):
            if not item.quote_text:
                continue  # Resource-only evidence has no text span to certify.
            spans.append(dict(
                path=f"/observations/{observation_index}/result/messages/{index}/content",
                text=item.quote_text, text_sha256=item.quote_sha256,
                coordinate_unit="unicode_codepoint",
                source_bindings=[dict(item.anchor())],
                source_path=f"/messages/{index}/content",
                source_start=item.quote_start, source_end=item.quote_end,
                derivation="EXACT_SOURCE_MESSAGE",
                original_result_sha256=original_sha))
        return tuple(spans)

    def _validate_derived_source_binding(self):
        """Bind the stored Markdown to this exact bundle/source revision set.

        The cache already checks the Markdown hash and live source proof. This
        check is a second, read-side negative control: a syntactically valid
        artifact from another bundle/revision can never be projected as this
        bundle's summary merely because it was stored under the same row.
        """
        body = self.cache_result.body
        if f"- Bundle ID: `{self.bundle.bundle_id}`" not in body:
            raise ProjectionRejected("DERIVED_BUNDLE_BINDING_MISSING")
        if f"- Source Fingerprint: `{self.bundle.source_fingerprint}`" not in body:
            raise ProjectionRejected("DERIVED_SOURCE_FINGERPRINT_MISSING")
        for item in self.bundle.items:
            version_binding = (f"- source_ref: `{item.source_ref}`; "
                f"source_version: `{item.source_version}`; revision: `{item.revision}`")
            hash_binding = (f"- quote_sha256: `{item.quote_sha256}`; "
                f"content_sha256: `{item.content_sha256}`")
            if version_binding not in body or hash_binding not in body:
                raise ProjectionRejected("DERIVED_SOURCE_REVISION_OR_HASH_MISSING")

    def validate(self):
        self._validate_derived_source_binding()
        result = self.tool_result()
        messages = result["messages"]
        if len(messages) != len(self._visible_items()):
            raise ProjectionRejected("EXACT_MESSAGE_COUNT_MISMATCH")
        for message, item in zip(messages, self._visible_items()):
            if (message["content"] != item.text
                    or message["content_sha256"] != digest_bytes(item.text.encode("utf-8"))
                    or message["content"][item.quote_start:item.quote_end] != item.quote_text
                    or digest_bytes(item.quote_text.encode("utf-8")) != item.quote_sha256):
                raise ProjectionRejected("EXACT_MESSAGE_HASH_OR_SPAN_MISMATCH")
        derived = result["derived"]
        if derived["derivation"] != "DERIVED_SUMMARY_NOT_SOURCE_OF_TRUTH":
            raise ProjectionRejected("DERIVED_LABEL_MISSING")
        if digest_bytes(derived["markdown_body"].encode("utf-8")) != derived["md_sha256"]:
            raise ProjectionRejected("DERIVED_MD_HASH_MISMATCH")
        for item in self.bundle.items:
            if derived["markdown_body"] == item.text:
                raise ProjectionRejected("DERIVED_BODY_EQUALS_EXACT_SOURCE")
        spans = self.exact_spans(result=result)
        if any("derived" in span["path"] for span in spans):
            raise ProjectionRejected("DERIVED_TEXT_IN_EXACT_SPANS")
        return True

    def summary_brief(self):
        """Return only the derived summary section, never exact evidence rows."""
        start = "## Bounded Derived Summary (claim; must cite sources)\n\n"
        end = "\n\n### Citations"
        body = self.cache_result.body
        if start not in body or end not in body:
            raise ProjectionRejected("DERIVED_SUMMARY_SECTION_MISSING")
        brief = body.split(start, 1)[1].split(end, 1)[0]
        if "exact_quote" in brief or "## Evidence Items" in brief:
            raise ProjectionRejected("EXACT_SOURCE_IN_SUMMARY_BRIEF")
        return brief

    def model_context(self, query="", *, max_chars=4000):
        """Summary-first, bounded projection without the full exact-message list."""
        selection = self.select(query, max_chars=max_chars)
        selected_refs = {item["message_ref"] for item in selection.selected_items}
        return dict(schema="F0_MINIMAL_MODEL_CONTEXT_V1",
            derivation="DERIVED_SUMMARY_PLUS_SELECTED_EXACT_SPANS",
            bundle_id=self.bundle.bundle_id,
            source_fingerprint=self.bundle.source_fingerprint,
            md_sha256=self.cache_result.md_sha256,
            evidence_manifest=[dict(item.anchor()) for item in self.bundle.items
                               if item.message_ref in selected_refs],
            summary_markdown=self.summary_brief(),
            selected_items=selection.selected_items,
            omitted_message_refs=selection.omitted_message_refs,
            participants=selection.participants, conflicts=selection.conflicts,
            coverage=selection.coverage, exact_spans=selection.exact_spans,
            budget_chars=selection.budget_chars,
            selected_chars=selection.selected_chars,
            budget_exceeded=selection.budget_exceeded,
            **({"prescore_ref": self.prescore_reference()} if self._prescore_commit is not None else {}))

    def select(self, query="", *, max_chars=4000):
        if type(max_chars) is not int or max_chars < 1:
            raise ValueError("SELECTION_BUDGET_INVALID")
        terms = [term.casefold() for term in (query or "").split() if term]
        scores = {}
        for item in self._visible_items():
            score = sum(1 for term in terms if term in item.text.casefold())
            scores[item.message_ref] = score
        conflict_refs = {claim_id for conflict in self.bundle.conflicts
                         for claim_id in conflict["claim_ids"]}
        conflict_messages = {claim["message_ref"] for claim in self.bundle.claims
                             if claim["claim_id"] in conflict_refs}
        ordered = sorted(self._visible_items(), key=lambda item: (
            -scores[item.message_ref], 0 if item.message_ref in conflict_messages else 1,
            item.created_at_ms, item.message_ref))
        selected = []
        chars = 0
        visible_refs = {item.message_ref for item in self._visible_items()}
        omitted = [item for item in self.bundle.items if item.message_ref not in visible_refs]
        for item in ordered:
            mandatory = item.message_ref in conflict_messages
            if chars + len(item.text) <= max_chars or mandatory:
                selected.append(item)
                chars += len(item.text)
            else:
                omitted.append(item)
        selected_refs = {item.message_ref for item in selected}
        authors = {item.author_id for item in selected}
        for participant in self.bundle.participants:
            if participant["author_id"] not in authors:
                candidate = next((item for item in ordered
                    if item.author_id == participant["author_id"]), None)
                if candidate is not None and candidate.message_ref not in selected_refs:
                    selected.append(candidate)
                    selected_refs.add(candidate.message_ref)
                    chars += len(candidate.text)
                    omitted = [item for item in omitted if item.message_ref != candidate.message_ref]
        selected.sort(key=lambda item: (item.created_at_ms, item.message_ref))
        spans = tuple(span for span in self.exact_spans() if any(
            span["source_bindings"][0]["message_ref"] == item.message_ref
            for item in selected))
        return BundleSelection(
            status="BOUNDED" if not omitted else "BOUNDED_WITH_OMISSIONS",
            bundle_id=self.bundle.bundle_id,
            selected_items=tuple(dict(message_ref=item.message_ref,
                source_ref=item.source_ref, source_version=item.source_version,
                message_revision=item.revision, content_sha256=item.content_sha256,
                author_id=item.author_id, thread_id=item.thread_id,
                occurred_at_ms=item.created_at_ms,
                quote_text=item.quote_text,
                quote_start=item.quote_start, quote_end=item.quote_end,
                quote_sha256=item.quote_sha256,
                resources=[dict(r.to_dict(), source_version=item.source_version)
                           for r in item.resources], **identity_metadata(item,compact=True))
                for item in selected),
            omitted_message_refs=tuple(item.message_ref for item in omitted),
            participants=self.bundle.participants, conflicts=self._projection_conflicts(),
            coverage=self.bundle.coverage.to_dict(), exact_spans=spans,
            budget_chars=max_chars, selected_chars=chars,
            budget_exceeded=chars > max_chars)


def tessera_integration_gap():
    return dict(
        status="PENDING_INTERFACE_REVIEW",
        current_prepare_output_types=["StudioSemanticSources", "ContextRetrieval",
            "StudioSemanticCandidate", "StudioArchivePlan", "ClockSnapshot"],
        candidate_output_type="F0DerivedEvidenceBundleProjection",
        needed_minimal_branch="tessera_source.prepare must add exact message spans "
            "from /messages/* and keep /derived/* out of the exact-span list.",
        formal_file_changed=False,
        note="This candidate does not modify tessera_source or Tessera provenance guard.")
