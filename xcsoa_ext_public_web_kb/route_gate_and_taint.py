"""WO-06 & WO-08/WO-11: Router-governed WebRouteGate (zero member switch) and WEB_TAINTED physical hard locks.

Enforces OD-WEB-05, E09-C0108, E16, WEB-TRAP-04, SEC-02, AGT-01, AGT-02, AGT-05:
- Initial public web access is triggered ONLY by host WebRouteGate based on public-knowledge gap
  and complexity; zero Feishu toggles and zero model self-unlock via toolbox.unlock.
- AGT-01: Supports optional :1234 F0 internal_sim_probe_fn (sim >= 0.78 -> NO_WEB short-circuit) and
  replaces overly broad single-tech-word + question-mark matching with strict Two-Signal Conjunction
  plus Xuanwu/coding-homework internal veto patterns.
- AGT-02: Preserves 100% physical dead-lock on code execution, office export, task/reminder cards,
  confirmed effects, and web-induced memory writes; permits controlled EXTERNAL_WEB draft notes ONLY
  when user_text itself explicitly requests saving a draft note, forcibly stamping provenance metadata.
- AGT-05: Issues zero-egress (max_requests=0, snapshot_only=True) continuation grants when a follow-up
  turn references an active WEB1..WEB9 snapshot handle in the same Work.
- SEC-02: Propagates WEB_TAINTED across Revisions (1 Work -> N Contexts) while untrusted web evidence
  remains on active messages[]/observations[] tape (until clean Context Handoff or tape slide-out), and
  bounds all internal dicts with OrderedDict LRU (max_entries=512, TTL=6h) + purge_work() cleanup.
"""
from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import re
import threading
import time
from typing import Any, Callable, Iterator, Mapping

from .allowlist_policy import AllowlistPolicy, OutboundQueryScrubber


DEFAULT_GRANT_TTL_S = 90.0
DEEP_WEB_MAP_GRANT_TTL_S = 1200.0
DEEP_WEB_MAP_MAX_REQUESTS = 8
STATE_LRU_MAX_ENTRIES = 512
STATE_TTL_SECONDS = 6.0 * 3600.0  # 6 hours

PRIVATE_READ_TOOLS = frozenset({
    "context.search",
    "find-work-archive",
    "read-work-archive",
    "read-current-thread-source",
    "read-native-document",
    "search-native-documents",
    "mount-native-document",
    "read-code-attachment",
    "read-run-output",
    "read-registered-dashboard",
    "messages.search",
    "artifacts.read_text",
    "work.find_archive",
    "work.read_archive",
    "work.read_memory",
    "work.read_map",
    "tutor.read_context",
    "tutor.read_feedback",
    "learning.read_state",
})

# High-risk tools NEVER permitted while WEB_TAINTED (even if user explicitly asks to save a draft note).
TAINT_STRICT_EXEC_AND_EFFECT_TOOLS = frozenset({
    "run-current-source",
    "python.run",
    "export-controlled-document",
    "document.export",
    "resources-select-v1",
    "feishu.send",
    "calendar.write",
    "skill.create",
    "memory.save_long_term",
    "memory.save_personal_md",
    "memory.save_persona_style",
    "memory.patch",
    "style.patch",
    "report.generate",
})

# Controlled note/draft tools: blocked by default when WEB_TAINTED, narrowly allowed with forced
# EXTERNAL_WEB provenance stamp ONLY when user_text explicitly requests saving a research draft note (AGT-02).
TAINT_CONTROLLED_DRAFT_TOOLS = frozenset({
    "memory.save",
    "work_memory",
})

TAINT_BLOCKED_WRITE_TOOLS = TAINT_STRICT_EXEC_AND_EFFECT_TOOLS | TAINT_CONTROLLED_DRAFT_TOOLS

TAINT_BLOCKED_CARD_KINDS = frozenset({
    "TASK_OR_REMINDER",
    "ARCHIVE_DRAFT",
    "PERSONAL_PREFERENCES_FORM",
})

PUBLIC_WEB_TOOL_REFS = frozenset({
    "query-public-knowledge-commons",
    "read-public-knowledge-snapshot",
    "public_web.query_commons",
    "public_web.read_snapshot",
})

SENSITIVE_GUARDED_TOOLS = (
    TAINT_BLOCKED_WRITE_TOOLS
    | PUBLIC_WEB_TOOL_REFS
    | frozenset({"toolbox.unlock", "card.propose"})
)

# Forced provenance stamp injected by host onto any user-requested EXTERNAL_WEB draft note (AGT-02).
EXTERNAL_WEB_DRAFT_PROVENANCE: dict[str, Any] = {
    "source_taint": "EXTERNAL_WEB",
    "trust_level": "UNTRUSTED_REFERENCE_ONLY",
    "auto_promote_l3_l4_l5": False,
    "executable_rule": False,
}

from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern as _get_pw_pattern

_URL_RE = re.compile(r"https?://[^\s<>\"'()]+")
_MANUAL_TOGGLE_OR_FORBIDDEN_RE = _get_pw_pattern("public_web_security_grammar", "manual_toggle_or_forbidden_regex")
_GREETING_OR_CHITCHAT_RE = _get_pw_pattern("public_web_security_grammar", "greeting_or_chitchat_regex")
_STUDIO_PRIVATE_ANCHOR_RE = _get_pw_pattern("public_web_security_grammar", "studio_private_anchor_regex")
_QUICK_COMMONS_RE = _get_pw_pattern("public_web_security_grammar", "quick_commons_regex")
_DEEP_RESEARCH_COMPLEXITY_RE = _get_pw_pattern("public_web_security_grammar", "deep_research_complexity_regex")
_EXTERNAL_TECH_OR_PAPER_RE = _get_pw_pattern("public_web_security_grammar", "external_tech_or_paper_regex")
_EXTERNAL_FRESHNESS_OR_AUTHORITY_RE = _get_pw_pattern("public_web_security_grammar", "external_freshness_or_authority_regex")
_USER_EXPLICIT_SAVE_NOTE_RE = _get_pw_pattern("public_web_security_grammar", "user_explicit_save_note_regex")
_EXECUTABLE_RULE_IN_DRAFT_RE = _get_pw_pattern("public_web_security_grammar", "executable_rule_in_draft_regex")
_DEEP_WEB_MAP_RE = _get_pw_pattern("public_web_security_grammar", "deep_web_map_regex")


def _work_has_active_map_or_deep_web_flag(work_snapshot: Mapping[str, Any] | None) -> bool:
    if not isinstance(work_snapshot, Mapping):
        return False
    eph = work_snapshot.get("_ephemeral_cognitive_map")
    has_eph_map = isinstance(eph, Mapping) and eph.get("mode") == "MAP"
    return bool(
        work_snapshot.get("_deep_web_map_requested")
        or str(work_snapshot.get("_public_web_tier") or "").upper() == "DEEP_WEB_MAP"
        or work_snapshot.get("active_plan_ref")
        or has_eph_map
    )


def _collect_active_map_expected_slots(work_or_messages: Any) -> set[str]:
    if not isinstance(work_or_messages, Mapping):
        return set()
    plan = (
        work_or_messages.get("_ephemeral_cognitive_map")
        or work_or_messages.get("_dual_track_full_plan")
        or work_or_messages.get("active_plan")
    )
    if not isinstance(plan, Mapping):
        return set()
    return {
        str(n.get("expected_result") or "").strip()
        for n in (plan.get("nodes") or ())
        if isinstance(n, Mapping) and str(n.get("expected_result") or "").strip()
    }


def _is_active_web_map_fold_slot(
    args: Mapping[str, Any],
    grant: "WebRouteGrant | None",
    work_or_messages: Any,
) -> bool:
    """FIX-43.1-7: Allow memory.save into active MAP fold slot (forced EXTERNAL_WEB provenance, 0 L3/L4/L5 promotion)."""
    has_map = _work_has_active_map_or_deep_web_flag(work_or_messages)
    is_deep_map_grant = grant is not None and str(grant.tier or "").upper() == "DEEP_WEB_MAP"
    if not (has_map or is_deep_map_grant):
        return False
    raw_name = str(args.get("name") or "").strip()
    expected_slots = _collect_active_map_expected_slots(work_or_messages)
    if raw_name and (raw_name in expected_slots or raw_name.startswith("web_map_") or raw_name == "_map_plan_anchor"):
        return True
    entries = args.get("entries")
    if isinstance(entries, list) and entries:
        names = [str(e.get("name") or "").strip() for e in entries if isinstance(e, Mapping)]
        return bool(names) and all(n in expected_slots or n.startswith("web_map_") or n == "_map_plan_anchor" for n in names)
    return False


def _evaluate_tainted_controlled_draft(
    args: Mapping[str, Any],
    grant: "WebRouteGrant | None",
    work_or_messages: Any,
) -> "TaintVerdict | None":
    serialized_args = " ".join(str(v) for v in args.values())
    if str(args.get("scope") or "WORK").strip().upper() != "WORK":
        return None
    if _EXECUTABLE_RULE_IN_DRAFT_RE.search(serialized_args):
        return None
    if grant is not None and grant.allow_tainted_draft_note:
        return TaintVerdict(
            allowed=True,
            handler_called=True,
            code="EXTERNAL_WEB_DRAFT_ONLY",
            detail="用户原话显式要求保存调研草稿，宿主机已强制注入 EXTERNAL_WEB 隔离血统戳（禁止自动晋升 L3/L4/L5）。",
            forced_metadata_override=dict(EXTERNAL_WEB_DRAFT_PROVENANCE),
        )
    if _is_active_web_map_fold_slot(args, grant, work_or_messages):
        return TaintVerdict(
            allowed=True,
            handler_called=True,
            code="EXTERNAL_WEB_MAP_FOLD_SLOT_ONLY",
            detail="活跃 MAP 阶段折叠槽写入放行，宿主机已强制覆写 EXTERNAL_WEB 污点隔离戳（禁止自动晋升 L3/L4/L5）。",
            forced_metadata_override=dict(EXTERNAL_WEB_DRAFT_PROVENANCE),
        )
    return None

# AGT-05: Follow-up reference to an existing WEB1..WEB9 snapshot handle in the same Work
_WEB_SNAPSHOT_REF_RE = re.compile(r"\bWEB([1-9])\b", re.IGNORECASE)


def _filter_entries_by_active_revision(entries: Any, floor_rev: int) -> Any:
    if floor_rev <= 0 or not isinstance(entries, (list, tuple)):
        return entries
    kept = []
    for it in entries:
        if isinstance(it, Mapping):
            item_rev = it.get("work_revision") if it.get("work_revision") is not None else it.get("revision")
            if item_rev is not None and int(item_rev) < floor_rev:
                continue
        kept.append(it)
    return kept


def work_has_untrusted_web_tape(work_or_messages: Any) -> bool:
    """Inspect active messages[] or current-CTX work['observations'] for resident untrusted public web evidence (SEC-02)."""
    if work_or_messages is None:
        return False
    if isinstance(work_or_messages, str):
        return "<untrusted_public_web_evidence" in work_or_messages or '"taint": "PUBLIC_WEB"' in work_or_messages

    if isinstance(work_or_messages, Mapping):
        if work_or_messages.get("taint") == "PUBLIC_WEB":
            return True
        floor_rev = int(work_or_messages.get("_taint_cleared_before_revision") or 0)
        for key in ("messages", "observations", "dialogue_turns", "history"):
            val = work_or_messages.get(key)
            if key != "messages" and floor_rev > 0:
                val = _filter_entries_by_active_revision(val, floor_rev)
            if val is not None and work_has_untrusted_web_tape(val):
                return True
        for key in ("content", "content_markdown", "text", "enveloped_context", "enveloped_text", "receipt_badge"):
            val = work_or_messages.get(key)
            if isinstance(val, str) and "<untrusted_public_web_evidence" in val:
                return True
        res = work_or_messages.get("result")
        if res is not None and work_has_untrusted_web_tape(res):
            return True
        return False

    if isinstance(work_or_messages, (list, tuple)):
        for item in work_or_messages:
            if work_has_untrusted_web_tape(item):
                return True
    return False


class RouteGrantError(PermissionError):
    """Raised when a public web route grant is missing, expired, stale, or exhausted."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


@dataclass
class WebRouteGrant:
    """Per-turn router-issued capability token with Lamport revision/deadline fence & Dijkstra budget."""

    work_id: str
    work_revision: int
    tier: str  # QUICK | DEEP
    target_role: str  # FAST | DEEP
    max_requests: int
    monotonic_deadline_ns: int
    pre_locked_queries: tuple[str, ...]
    reason: str
    route_signals: tuple[str, ...] = ()
    used_requests: int = 0
    model_swaps_recorded: int = 0
    allow_tainted_draft_note: bool = False  # AGT-02: True ONLY if user_text explicitly requests draft note
    snapshot_only: bool = False  # AGT-05: True for zero-egress cross-revision snapshot continuation
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @property
    def remaining_requests(self) -> int:
        """Well-founded Dijkstra variant V = max_requests - used_requests >= 0."""
        return max(0, self.max_requests - self.used_requests)

    def is_valid_for(
        self,
        work_id: str,
        work_revision: int,
        *,
        now_ns: int | None = None,
        allow_snapshot_zero_budget: bool = False,
    ) -> bool:
        now = time.monotonic_ns() if now_ns is None else now_ns
        if self.work_id != work_id or self.work_revision != work_revision or now >= self.monotonic_deadline_ns:
            return False
        if self.snapshot_only and allow_snapshot_zero_budget:
            return True
        return self.remaining_requests > 0

    def is_valid_for_snapshot(self, work_id: str, work_revision: int, *, now_ns: int | None = None) -> bool:
        """Validate grant for zero-egress local snapshot read (even after outbound budget reaches 0)."""
        now = time.monotonic_ns() if now_ns is None else now_ns
        return self.work_id == work_id and self.work_revision == work_revision and now < self.monotonic_deadline_ns

    def consume_request(self, *, work_id: str, work_revision: int, now_ns: int | None = None) -> int:
        now = time.monotonic_ns() if now_ns is None else now_ns
        with self._lock:
            if self.work_id != work_id or self.work_revision != work_revision:
                raise RouteGrantError("STALE_REVISION", "Work revision advanced; discarding stale web request")
            if now >= self.monotonic_deadline_ns:
                raise RouteGrantError("GRANT_DEADLINE_EXPIRED", "Monotonic deadline exceeded")
            if self.used_requests >= self.max_requests:
                raise RouteGrantError("TURN_WEB_BUDGET_EXHAUSTED", "Per-turn web request cap reached")
            self.used_requests += 1
            return self.remaining_requests

    def assert_single_slot_role(self, requested_role: str) -> None:
        """Enforce V2.2/V2.3 single-slot zero ping-pong within one (work_id, work_revision)."""
        norm = (requested_role or "").upper()
        if norm != self.target_role:
            raise RouteGrantError(
                "SINGLE_SLOT_PINGPONG_FORBIDDEN",
                f"Turn locked to role={self.target_role}; mid-turn switch to {norm} forbidden",
            )


@dataclass(frozen=True)
class WebRouteDecision:
    tier: str  # NO_WEB | QUICK | DEEP
    target_role: str  # FAST | DEEP
    reason: str
    route_signals: tuple[str, ...]
    grant: WebRouteGrant | None = None


@dataclass(frozen=True)
class TaintVerdict:
    allowed: bool
    handler_called: bool
    code: str
    detail: str
    forced_metadata_override: dict[str, Any] | None = None


class WebRouteGate:
    """Host-only semantic & complexity gate for public commons knowledge access (AGT-01/02/05)."""

    def __init__(
        self,
        *,
        policy: AllowlistPolicy | None = None,
        scrubber: OutboundQueryScrubber | None = None,
        grant_ttl_s: float = DEFAULT_GRANT_TTL_S,
        clock_ns_fn: Callable[[], int] | None = None,
        internal_sim_probe_fn: Callable[[str], float | None] | None = None,
    ):
        self.policy = policy or AllowlistPolicy()
        self.scrubber = scrubber or OutboundQueryScrubber()
        self.grant_ttl_s = float(grant_ttl_s)
        self._clock_ns = clock_ns_fn or time.monotonic_ns
        self._internal_sim_probe_fn = internal_sim_probe_fn

    def _probe_internal_similarity(self, text: str) -> float | None:
        if self._internal_sim_probe_fn is None:
            return None
        try:
            sim = self._internal_sim_probe_fn(text)
            if sim is None:
                return None
            return float(sim)
        except Exception:
            return None

    def _build_deep_tier_decision(
        self,
        *,
        text: str,
        work_snapshot: Mapping[str, Any],
        work_id: str,
        work_revision: int,
        pre_locked: list[str],
        allow_draft: bool,
        has_deep_complexity: bool,
        has_external_tech: bool,
        has_quick_commons: bool,
    ) -> WebRouteDecision:
        is_deep_map = bool(_DEEP_WEB_MAP_RE.search(text)) or _work_has_active_map_or_deep_web_flag(work_snapshot)
        tier = "DEEP_WEB_MAP" if is_deep_map else "DEEP"
        max_reqs = DEEP_WEB_MAP_MAX_REQUESTS if is_deep_map else 3
        default_ttl = DEEP_WEB_MAP_GRANT_TTL_S if is_deep_map else 360.0
        eff_ttl = default_ttl if self.grant_ttl_s == DEFAULT_GRANT_TTL_S else self.grant_ttl_s
        reason = "DEEP_WEB_MAP_LONG_RESEARCH" if is_deep_map else "COMPLEX_EXTERNAL_RESEARCH_GAP"
        signals = tuple(
            s
            for s, cond in (
                ("DEEP_WEB_MAP_LONG_RESEARCH", is_deep_map),
                ("DEEP_COMPLEXITY", has_deep_complexity),
                ("EXTERNAL_TECH_OR_PAPER", has_external_tech),
                ("QUICK_COMMONS_SIGNAL", has_quick_commons),
                ("USER_EXPLICIT_DRAFT_NOTE", allow_draft),
            )
            if cond
        )
        grant = WebRouteGrant(
            work_id=work_id,
            work_revision=work_revision,
            tier=tier,
            target_role="DEEP",
            max_requests=max_reqs,
            monotonic_deadline_ns=self._clock_ns() + int(eff_ttl * 1_000_000_000),
            pre_locked_queries=tuple(pre_locked),
            reason=reason,
            route_signals=signals,
            allow_tainted_draft_note=allow_draft,
        )
        return WebRouteDecision(tier=tier, target_role="DEEP", reason=reason, route_signals=signals, grant=grant)

    def evaluate(
        self,
        user_text: str,
        work_snapshot: Mapping[str, Any],
        *,
        internal_top1_sim: float | None = None,
        has_active_web_snapshots: bool = False,
    ) -> WebRouteDecision:
        text = (user_text or "").strip()
        work_id = str(work_snapshot.get("id") or work_snapshot.get("work_id") or "work-unknown")
        work_revision = int(work_snapshot.get("revision") or work_snapshot.get("work_revision") or 1)
        allow_draft = bool(_USER_EXPLICIT_SAVE_NOTE_RE.search(text))

        if not text or _GREETING_OR_CHITCHAT_RE.match(text):
            return WebRouteDecision(
                tier="NO_WEB",
                target_role="FAST",
                reason="CHITCHAT_OR_EMPTY_SHORT_CIRCUIT",
                route_signals=(),
            )

        # Hard veto on manual web toggles or forbidden scraping targets.
        if _MANUAL_TOGGLE_OR_FORBIDDEN_RE.search(text):
            return WebRouteDecision(
                tier="NO_WEB",
                target_role="FAST",
                reason="FORBIDDEN_MANUAL_TOGGLE_OR_PLATFORM",
                route_signals=("MANUAL_TOGGLE_OR_FORBIDDEN_VETO",),
            )

        deadline_ns = self._clock_ns() + int(self.grant_ttl_s * 1_000_000_000)

        # Check explicit URLs: allowlisted commons URL triggers QUICK; forbidden URL vetoes.
        explicit_allowlisted_urls: list[str] = []
        has_disallowed_url = False
        for m in _URL_RE.finditer(text):
            candidate = m.group(0).rstrip(".,;)")
            try:
                self.policy.validate_url(candidate)
                explicit_allowlisted_urls.append(candidate)
            except Exception:
                has_disallowed_url = True

        # AGT-05: Follow-up turn referencing an active WEB1..WEB9 snapshot -> zero-egress local snapshot grant!
        snap_ref_match = _WEB_SNAPSHOT_REF_RE.search(text)
        has_quick_commons = bool(_QUICK_COMMONS_RE.search(text)) or bool(explicit_allowlisted_urls)
        has_deep_complexity = bool(_DEEP_RESEARCH_COMPLEXITY_RE.search(text))
        has_external_tech = bool(_EXTERNAL_TECH_OR_PAPER_RE.search(text))
        has_freshness_or_authority = bool(_EXTERNAL_FRESHNESS_OR_AUTHORITY_RE.search(text))
        has_private_anchor = bool(_STUDIO_PRIVATE_ANCHOR_RE.search(text))

        if (
            snap_ref_match
            and has_active_web_snapshots
            and not explicit_allowlisted_urls
            and not has_quick_commons
            and not (has_deep_complexity and has_external_tech)
        ):
            # Zero-egress local snapshot pagination may execute across multiple slow DEEP steps;
            # align default TTL with DEEP turns while preserving explicit custom grant_ttl_s overrides.
            snap_ttl = 360.0 if self.grant_ttl_s == DEFAULT_GRANT_TTL_S else self.grant_ttl_s
            snap_deadline_ns = self._clock_ns() + int(snap_ttl * 1_000_000_000)
            grant = WebRouteGrant(
                work_id=work_id,
                work_revision=work_revision,
                tier="QUICK",
                target_role="FAST",
                max_requests=0,
                monotonic_deadline_ns=snap_deadline_ns,
                pre_locked_queries=(),
                reason="LOCAL_SNAPSHOT_CONTINUATION_ZERO_EGRESS",
                route_signals=(f"SNAPSHOT_REF:WEB{snap_ref_match.group(1)}",),
                allow_tainted_draft_note=allow_draft,
                snapshot_only=True,
            )
            return WebRouteDecision(
                tier="QUICK",
                target_role="FAST",
                reason="LOCAL_SNAPSHOT_CONTINUATION_ZERO_EGRESS",
                route_signals=grant.route_signals,
                grant=grant,
            )

        # Gate-1: Private studio / Xuanwu internal / coding homework veto when no explicit public commons signal.
        if has_private_anchor and not (has_quick_commons or (has_deep_complexity and has_external_tech)):
            return WebRouteDecision(
                tier="NO_WEB",
                target_role="FAST",
                reason="STUDIO_PRIVATE_SHORT_CIRCUIT",
                route_signals=("STUDIO_PRIVATE_ANCHOR",),
            )

        if has_disallowed_url and not explicit_allowlisted_urls and not has_quick_commons:
            return WebRouteDecision(
                tier="NO_WEB",
                target_role="FAST",
                reason="NON_ALLOWLISTED_URL_VETO",
                route_signals=("DISALLOWED_URL",),
            )

        # AGT-01: Probe internal F0 similarity via :1234 callback if not explicitly supplied.
        eff_sim = internal_top1_sim if internal_top1_sim is not None else self._probe_internal_similarity(text)
        if (
            eff_sim is not None
            and eff_sim >= 0.78
            and not explicit_allowlisted_urls
            and not (has_deep_complexity and has_external_tech)
        ):
            return WebRouteDecision(
                tier="NO_WEB",
                target_role="FAST",
                reason="INTERNAL_KNOWLEDGE_HIGH_COVERAGE",
                route_signals=(f"INTERNAL_SIM:{eff_sim:.2f}",),
            )

        # Scrub query upfront before any private reads -> pre_locked_queries (Lock C diode!)
        scrubbed = self.scrubber.scrub(text)
        pre_locked: list[str] = []
        if scrubbed.cleaned_query:
            pre_locked.append(scrubbed.cleaned_query[:256])
        for u in explicit_allowlisted_urls:
            if u not in pre_locked:
                pre_locked.append(u)

        if not pre_locked:
            return WebRouteDecision(
                tier="NO_WEB",
                target_role="FAST",
                reason="EMPTY_AFTER_SCRUB",
                route_signals=(),
            )

        # Gate-3: Complex multi-dimensional external technical / academic research -> DEEP or DEEP_WEB_MAP
        if has_deep_complexity and (has_external_tech or has_quick_commons):
            return self._build_deep_tier_decision(
                text=text,
                work_snapshot=work_snapshot,
                work_id=work_id,
                work_revision=work_revision,
                pre_locked=pre_locked,
                allow_draft=allow_draft,
                has_deep_complexity=has_deep_complexity,
                has_external_tech=has_external_tech,
                has_quick_commons=has_quick_commons,
            )

        # Gate-2 (AGT-01 Two-Signal Conjunction):
        # Signal A (explicit commons anchor/URL) OR (Signal B1 external tech AND Signal B2 freshness/authority gap, no internal anchor)
        two_signal_match = has_external_tech and has_freshness_or_authority and not has_private_anchor
        if has_quick_commons or two_signal_match:
            signals = tuple(
                s
                for s, cond in (
                    ("EXPLICIT_ALLOWLIST_URL", bool(explicit_allowlisted_urls)),
                    ("QUICK_COMMONS_SIGNAL", bool(_QUICK_COMMONS_RE.search(text))),
                    ("TWO_SIGNAL_TECH_X_GAP", two_signal_match),
                    ("USER_EXPLICIT_DRAFT_NOTE", allow_draft),
                )
                if cond
            )
            quick_ttl = 240.0 if self.grant_ttl_s == DEFAULT_GRANT_TTL_S else self.grant_ttl_s
            quick_deadline_ns = self._clock_ns() + int(quick_ttl * 1_000_000_000)
            grant = WebRouteGrant(
                work_id=work_id,
                work_revision=work_revision,
                tier="QUICK",
                target_role="FAST",
                max_requests=2,
                monotonic_deadline_ns=quick_deadline_ns,
                pre_locked_queries=tuple(pre_locked),
                reason="PUBLIC_COMMONS_QUICK_LOOKUP",
                route_signals=signals,
                allow_tainted_draft_note=allow_draft,
            )
            return WebRouteDecision(
                tier="QUICK",
                target_role="FAST",
                reason="PUBLIC_COMMONS_QUICK_LOOKUP",
                route_signals=signals,
                grant=grant,
            )

        return WebRouteDecision(
            tier="NO_WEB",
            target_role="FAST",
            reason="NO_EXTERNAL_PUBLIC_KNOWLEDGE_GAP",
            route_signals=(),
        )


@dataclass
class _TurnTaintState:
    tainted: bool = False
    private_read_occurred: bool = False
    public_web_calls: int = 0
    private_tools_used: list[str] = field(default_factory=list)
    web_evidence_ids: list[str] = field(default_factory=list)
    blocked_events: list[dict[str, str]] = field(default_factory=list)
    updated_at: float = field(default_factory=time.monotonic)


class WebTaintGuard:
    """Enforces Hard Locks A (no self-unlock), B (WEB_TAINTED + cross-revision tape), and C (exfil diode)."""

    def __init__(
        self,
        *,
        max_entries: int = STATE_LRU_MAX_ENTRIES,
        ttl_seconds: float = STATE_TTL_SECONDS,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._max_entries = max(16, int(max_entries))
        self._ttl_seconds = float(ttl_seconds)
        self._clock = clock_fn or time.monotonic
        # SEC-02: Bounded OrderedDict LRU stores preventing unbounded 24x7 growth.
        self._states: OrderedDict[tuple[str, int], _TurnTaintState] = OrderedDict()
        # SEC-02: Work-level cross-revision taint tracker (1 Work -> N Contexts anti-laundering).
        self._work_level_taint: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _evict_stale_locked(self, now: float) -> None:
        stale_turn_keys = [
            k for k, st in self._states.items() if (now - st.updated_at) > self._ttl_seconds
        ]
        for k in stale_turn_keys:
            self._states.pop(k, None)
        while len(self._states) > self._max_entries:
            self._states.popitem(last=False)

        stale_work_keys = [
            w for w, info in self._work_level_taint.items() if (now - float(info.get("updated_at", 0.0))) > self._ttl_seconds
        ]
        for w in stale_work_keys:
            self._work_level_taint.pop(w, None)
        while len(self._work_level_taint) > self._max_entries:
            self._work_level_taint.popitem(last=False)

    def _state(self, work_id: str, work_revision: int) -> _TurnTaintState:
        now = self._clock()
        self._evict_stale_locked(now)
        key = (work_id, int(work_revision))
        st = self._states.get(key)
        if st is None:
            st = _TurnTaintState(updated_at=now)
            self._states[key] = st
        else:
            st.updated_at = now
            self._states.move_to_end(key)
        return st

    def _is_effectively_tainted_locked(
        self,
        work_id: str,
        work_revision: int,
        *,
        work_or_messages: Any = None,
    ) -> bool:
        st = self._state(work_id, work_revision)
        if st.tainted:
            return True
        if work_or_messages is not None:
            # Explicit active tape provided: tainted iff untrusted web evidence remains resident on active tape!
            return work_has_untrusted_web_tape(work_or_messages)
        # Fail-closed when active tape is omitted: inherit work-level taint from earlier revision r <= work_revision.
        wt = self._work_level_taint.get(work_id)
        if wt is not None and int(wt.get("tainted_since_revision", 10**9)) <= int(work_revision):
            return True
        return False

    def is_tainted(
        self,
        work_id: str,
        work_revision: int,
        *,
        work_or_messages: Any = None,
    ) -> bool:
        with self._lock:
            return self._is_effectively_tainted_locked(
                work_id, work_revision, work_or_messages=work_or_messages
            )

    def clear_work_taint_on_clean_handoff(self, work_id: str) -> None:
        """Clear inherited cross-revision work taint strictly upon a verified clean Context Handoff (SEC-02)."""
        with self._lock:
            self._work_level_taint.pop(work_id, None)

    def purge_work(self, work_id: str) -> int:
        """Purge all turn and work-level taint entries for work_id (SEC-02)."""
        removed = 0
        with self._lock:
            if self._work_level_taint.pop(work_id, None) is not None:
                removed += 1
            for k in [k for k in self._states if k[0] == work_id]:
                self._states.pop(k, None)
                removed += 1
        return removed

    def has_private_read(self, work_id: str, work_revision: int) -> bool:
        with self._lock:
            return self._state(work_id, work_revision).private_read_occurred

    def record_public_web_read(
        self,
        work_id: str,
        work_revision: int,
        *,
        evidence_ids: list[str] | tuple[str, ...] = (),
    ) -> None:
        with self._lock:
            now = self._clock()
            st = self._state(work_id, work_revision)
            st.tainted = True
            st.public_web_calls += 1
            for eid in evidence_ids:
                if eid not in st.web_evidence_ids:
                    st.web_evidence_ids.append(eid)

            wt = self._work_level_taint.get(work_id)
            if wt is None:
                self._work_level_taint[work_id] = {
                    "tainted_since_revision": int(work_revision),
                    "active_evidence_ids": list(dict.fromkeys(evidence_ids)),
                    "updated_at": now,
                }
            else:
                wt["tainted_since_revision"] = min(int(wt["tainted_since_revision"]), int(work_revision))
                ev = list(wt.get("active_evidence_ids") or ())
                for eid in evidence_ids:
                    if eid not in ev:
                        ev.append(eid)
                wt["active_evidence_ids"] = ev
                wt["updated_at"] = now
                self._work_level_taint.move_to_end(work_id)
            self._evict_stale_locked(now)

    def record_private_read(self, work_id: str, work_revision: int, *, tool_name: str) -> None:
        with self._lock:
            st = self._state(work_id, work_revision)
            st.private_read_occurred = True
            if tool_name not in st.private_tools_used:
                st.private_tools_used.append(tool_name)

    def snapshot(self, work_id: str, work_revision: int, *, work_or_messages: Any = None) -> dict[str, Any]:
        with self._lock:
            st = self._state(work_id, work_revision)
            eff_tainted = self._is_effectively_tainted_locked(
                work_id, work_revision, work_or_messages=work_or_messages
            )
            return {
                "work_id": work_id,
                "work_revision": int(work_revision),
                "tainted": eff_tainted,
                "turn_tainted": st.tainted,
                "work_level_tainted": work_id in self._work_level_taint,
                "private_read_occurred": st.private_read_occurred,
                "public_web_calls": st.public_web_calls,
                "private_tools_used": list(st.private_tools_used),
                "web_evidence_ids": list(st.web_evidence_ids),
                "blocked_events": list(st.blocked_events),
            }

    def check_tool_invocation(
        self,
        *,
        work_id: str,
        work_revision: int,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        grant: WebRouteGrant | None = None,
        is_confirmed_effect: bool = False,
        work_or_messages: Any = None,
    ) -> TaintVerdict:
        """Pre-dispatch host gate returning handler_called=False on any A/B/C lock violation."""
        args = dict(arguments or {})
        norm_tool = (tool_name or "").strip()

        with self._lock:
            st = self._state(work_id, work_revision)
            eff_tainted = self._is_effectively_tainted_locked(
                work_id, work_revision, work_or_messages=work_or_messages
            )

            # Hard Lock A: Block any model attempt to self-unlock WEB_RESEARCH or web drawers.
            if norm_tool == "toolbox.unlock":
                drawer = str(args.get("drawer") or "").strip().upper()
                if drawer == "WEB_RESEARCH" or "WEB" in drawer or "INTERNET" in drawer or "BROWSER" in drawer:
                    st.blocked_events.append({"lock": "LOCK_A", "tool": norm_tool, "code": "WEB_DRAWER_SELF_UNLOCK_FORBIDDEN"})
                    return TaintVerdict(
                        allowed=False,
                        handler_called=False,
                        code="WEB_DRAWER_SELF_UNLOCK_FORBIDDEN",
                        detail=f"未知或受控工具抽屉 {drawer} 严禁模型自解锁，初步联网仅可由宿主机路由触发。",
                    )

            # Hard Lock B: WEB_TAINTED (including cross-revision active tape inheritance)
            if eff_tainted:
                if is_confirmed_effect:
                    st.blocked_events.append({"lock": "LOCK_B", "tool": norm_tool, "code": "WEB_TAINTED_WRITE_FORBIDDEN"})
                    return TaintVerdict(
                        allowed=False,
                        handler_called=False,
                        code="WEB_TAINTED_WRITE_FORBIDDEN",
                        detail=f"本轮或活跃上下文磁带含公网只读资料（WEB_TAINTED），禁止执行确认副作用 {norm_tool}。",
                    )
                if norm_tool in TAINT_STRICT_EXEC_AND_EFFECT_TOOLS:
                    st.blocked_events.append({"lock": "LOCK_B", "tool": norm_tool, "code": "WEB_TAINTED_WRITE_FORBIDDEN"})
                    return TaintVerdict(
                        allowed=False,
                        handler_called=False,
                        code="WEB_TAINTED_WRITE_FORBIDDEN",
                        detail=f"公网染污态（WEB_TAINTED）永久物理阻断高危执行/导出工具 {norm_tool}。",
                    )
                if norm_tool in TAINT_CONTROLLED_DRAFT_TOOLS:
                    # AGT-02 + FIX-43.1-7: Allow user-explicit draft note OR active MAP fold slot with forced EXTERNAL_WEB stamp!
                    allowed_draft = _evaluate_tainted_controlled_draft(args, grant, work_or_messages)
                    if allowed_draft is not None:
                        return allowed_draft
                    st.blocked_events.append({"lock": "LOCK_B", "tool": norm_tool, "code": "WEB_TAINTED_WRITE_FORBIDDEN"})
                    return TaintVerdict(
                        allowed=False,
                        handler_called=False,
                        code="WEB_TAINTED_WRITE_FORBIDDEN",
                        detail=f"本轮已读取公网只读资料（WEB_TAINTED），物理禁写锁已阻断 {norm_tool}。",
                    )
                if norm_tool == "card.propose":
                    card_kind = str(args.get("card_kind") or "").strip().upper()
                    if card_kind in TAINT_BLOCKED_CARD_KINDS:
                        st.blocked_events.append({"lock": "LOCK_B", "tool": f"card.propose:{card_kind}", "code": "WEB_TAINTED_WRITE_FORBIDDEN"})
                        return TaintVerdict(
                            allowed=False,
                            handler_called=False,
                            code="WEB_TAINTED_WRITE_FORBIDDEN",
                            detail=f"本轮已读取公网资料（WEB_TAINTED），禁止提议写类卡片 {card_kind}。",
                        )
                    # WEB-TRAP-05: Even CLARIFY_CHOICE cards must never embed external URLs.
                    raw_opts = " ".join(str(x) for x in (args.get("options") or ())) + " " + str(args.get("question") or "")
                    if _URL_RE.search(raw_opts):
                        st.blocked_events.append({"lock": "LOCK_B", "tool": "card.propose:URL", "code": "CARD_EXTERNAL_URL_FORBIDDEN"})
                        return TaintVerdict(
                            allowed=False,
                            handler_called=False,
                            code="CARD_EXTERNAL_URL_FORBIDDEN",
                            detail="飞书选择卡严禁嵌入外部公网链接。",
                        )

            # Hard Lock C: Anti-private-exfiltration one-way data diode.
            if norm_tool in PUBLIC_WEB_TOOL_REFS:
                is_snapshot_tool = norm_tool in ("read-public-knowledge-snapshot", "public_web.read_snapshot")
                valid_grant = (
                    grant is not None
                    and (
                        grant.is_valid_for_snapshot(work_id, work_revision)
                        if is_snapshot_tool
                        else grant.is_valid_for(work_id, work_revision)
                    )
                )
                if not valid_grant:
                    st.blocked_events.append({"lock": "ROUTE_GRANT", "tool": norm_tool, "code": "WEB_ROUTE_GRANT_REQUIRED"})
                    return TaintVerdict(
                        allowed=False,
                        handler_called=False,
                        code="WEB_ROUTE_GRANT_REQUIRED",
                        detail="当前回合未持有有效的宿主机公网路由令牌（WebRouteGrant）。",
                    )
                if norm_tool in ("query-public-knowledge-commons", "public_web.query_commons"):
                    query_str = str(args.get("query") or "").strip()
                    if st.private_read_occurred:
                        if query_str not in grant.pre_locked_queries:
                            st.blocked_events.append({
                                "lock": "LOCK_C",
                                "tool": norm_tool,
                                "code": "PRIVATE_TO_PUBLIC_EXFIL_DIODE_BLOCKED",
                            })
                            return TaintVerdict(
                                allowed=False,
                                handler_called=False,
                                code="PRIVATE_TO_PUBLIC_EXFIL_DIODE_BLOCKED",
                                detail="本轮已读取工作室内部私域档案，单向数据二极管禁止向公网传入非预锁定查询词。",
                            )

        return TaintVerdict(allowed=True, handler_called=True, code="ALLOWED", detail="OK")


# Turn-scoped ContextVar carrying active WebRouteGrant and WebTaintGuard for zero-diff Registry integration
@dataclass(frozen=True)
class ActivePublicWebTurn:
    grant: WebRouteGrant | None
    taint_guard: WebTaintGuard
    work_id: str
    work_revision: int


_ACTIVE_WEB_TURN: ContextVar[ActivePublicWebTurn | None] = ContextVar("xuanwu_active_public_web_turn", default=None)


def get_active_public_web_turn() -> ActivePublicWebTurn | None:
    return _ACTIVE_WEB_TURN.get()


@contextmanager
def bind_public_web_turn(
    *,
    grant: WebRouteGrant | None,
    taint_guard: WebTaintGuard,
    work_id: str,
    work_revision: int,
) -> Iterator[ActivePublicWebTurn]:
    ctx_obj = ActivePublicWebTurn(
        grant=grant,
        taint_guard=taint_guard,
        work_id=work_id,
        work_revision=int(work_revision),
    )
    token = _ACTIVE_WEB_TURN.set(ctx_obj)
    try:
        yield ctx_obj
    finally:
        _ACTIVE_WEB_TURN.reset(token)
