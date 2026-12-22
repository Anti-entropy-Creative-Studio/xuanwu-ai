"""Declarative table-driven Work lifecycle FSM, priority negation-mask intent classifier,
and exact-signature WorkspacePluginRuntime host binder.

Fixes CRIT-01, MISS-01, MISS-02 (eliminates boolean tautology `A and not (H and not A)`
and substring false-positives on negated/completed phrases), and TRAP-01.

Zero elif, every function AST <= 4, zero SQL DDL, zero bare except, zero Emoji/U+60A8.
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
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Mapping, Sequence
WorkPhase = Literal['IDLE', 'ACTIVE', 'PAUSED', 'CLOSE_PENDING', 'STOPPED', 'DONE', 'CLOSED', 'ARCHIVED']
IntentKind = Literal['EXPLICIT_STOP', 'IMPERATIVE_CANCEL', 'HOLD_OR_AMBIGUOUS', 'HISTORICAL_REPORT', 'NORMAL_TURN']
TERMINAL_WORK_PHASES: frozenset[str] = frozenset({'STOPPED', 'DONE', 'CLOSED', 'ARCHIVED', 'CANCELLED', 'CANCELED', '已关闭', '已取消', '已停止', '已完成', '已归档'})
_PHASE_ALIAS_TABLE: Mapping[str, WorkPhase] = MappingProxyType({'IDLE': 'IDLE', 'ACTIVE': 'ACTIVE', 'RUNNING': 'ACTIVE', 'PAUSED': 'PAUSED', 'HOLD': 'PAUSED', 'CLOSE_PENDING': 'CLOSE_PENDING', 'STOPPED': 'STOPPED', '已停止': 'STOPPED', 'DONE': 'DONE', '已完成': 'DONE', 'CLOSED': 'CLOSED', '已关闭': 'CLOSED', '已取消': 'CLOSED', 'CANCELLED': 'CLOSED', 'CANCELED': 'CLOSED', 'ARCHIVED': 'ARCHIVED', '已归档': 'ARCHIVED'})
NEGATION_OR_HOLD_MASKS: tuple[str, ...] = ('千万不要取消', '千万别取消', '暂时不要取消', '先不要取消', '先别取消', '暂不取消', '不要取消', '别取消', '不取消', '不用取消', '无需取消', '千万不要删除', '千万别删除', '不要删除', '别删除', '不删除', '不用删除', '无需删除', '千万不要关闭', '千万别关闭', '不要关闭', '别关闭', '不关闭', '千万不要清空', '千万别清空', '不要清空', '别清空', '不清空', '不要停止', '别停止', '不要停', '别停', '别暂停', '不要暂停', '先暂停', '暂缓取消', '暂缓删除', '再等等', "don't cancel", 'do not cancel', "don't delete", 'do not delete', "don't stop", 'do not stop')
COMPLETED_OR_HISTORICAL_MASKS: tuple[str, ...] = ('已经关闭', '已关闭', '已经取消', '已取消', '已经删除', '已删除', '已经清空', '已清空', '已经撤销', '已撤销', '已经作废', '已作废', '已经做完', '已完成', '昨天交了', '刚才发过了', '汇报一下', '累死了', '上次取消', '上次删', '刚才取消', '之前取消')
IMPERATIVE_CANCEL_ANCHORS: tuple[str, ...] = ('取消日程', '取消提醒', '取消该事项', '撤销草稿', '别发提醒了', '不要再提醒', '不再提醒', '停止提醒', '删除这个提醒', '取消全部', '清空日程', '清空', '清除掉', '清除', '清掉', '全部删除', '取消掉', '取消', '撤销', '作废', '删除', '删掉', '关闭', '关掉', '停掉', 'cancel schedule', 'cancel reminder')
EXPLICIT_STOP_EXACT: frozenset[str] = frozenset({'/stop', 'stop', '停止', '停下', '先停一下', '先到这里', '今天先到这里'})
EXPLICIT_STOP_PREFIXES: tuple[str, ...] = ('/stop ', 'stop ', 'stop,', '停止，', '停止,', '停止：', '停止:', '停止 ')
EXPLICIT_STOP_SUBSTRINGS: tuple[str, ...] = ('停止当前', '停止后续', '暂停后续', '取消后续', '不要继续', '别继续了', '停止执行', '中止任务')

@dataclass(frozen=True, slots=True)
class TransitionSpec:
    next_phase: WorkPhase
    allow_cancel_mutation: bool
    allow_stop_mutation: bool
    requires_confirm_card: bool
    reason_code: str

@dataclass(frozen=True, slots=True)
class TurnIntentClassification:
    intent: IntentKind
    masked_text: str
    cancel_authorized: bool
    stop_authorized: bool
    reason_code: str

def _build_transition_table() -> Mapping[tuple[WorkPhase, IntentKind], TransitionSpec]:
    rows: dict[tuple[WorkPhase, IntentKind], TransitionSpec] = {}
    all_phases: tuple[WorkPhase, ...] = ('IDLE', 'ACTIVE', 'PAUSED', 'CLOSE_PENDING', 'STOPPED', 'DONE', 'CLOSED', 'ARCHIVED')
    for ph in all_phases:
        terminal = ph in ('STOPPED', 'DONE', 'CLOSED', 'ARCHIVED')
        rows[ph, 'HOLD_OR_AMBIGUOUS'] = TransitionSpec('PAUSED' if not terminal else ph, False, False, False, 'NEGATION_OR_HOLD_BLOCKED')
        rows[ph, 'HISTORICAL_REPORT'] = TransitionSpec(ph, False, False, False, 'HISTORICAL_REPORT_NO_MUTATION')
        rows[ph, 'NORMAL_TURN'] = TransitionSpec('ACTIVE' if ph in ('IDLE', 'CLOSE_PENDING') else ph, False, False, False, 'NORMAL_CONTINUE')
        rows[ph, 'EXPLICIT_STOP'] = TransitionSpec('STOPPED', False, not terminal, False, 'CANONICAL_STOP' if not terminal else 'ALREADY_TERMINAL')
        rows[ph, 'IMPERATIVE_CANCEL'] = TransitionSpec(ph, not terminal, False, not terminal, 'CANCEL_CONFIRM_REQUIRED' if not terminal else 'ALREADY_TERMINAL')
    return MappingProxyType(rows)
WORK_PHASE_TRANSITION_TABLE: Mapping[tuple[WorkPhase, IntentKind], TransitionSpec] = _build_transition_table()

def normalize_work_phase(raw_phase: Any) -> WorkPhase:
    key = str(raw_phase or 'ACTIVE').strip()
    return _PHASE_ALIAS_TABLE.get(key) or _PHASE_ALIAS_TABLE.get(key.upper(), 'ACTIVE')

def is_terminal_phase(raw_phase: Any) -> bool:
    key = str(raw_phase or '').strip()
    return key in TERMINAL_WORK_PHASES or key.upper() in TERMINAL_WORK_PHASES

def _mask_tokens(norm: str, tokens: Sequence[str]) -> tuple[str, bool]:
    masked = norm
    matched = False
    for tok in tokens:
        if tok in masked:
            masked = masked.replace(tok, ' ')
            matched = True
    return (masked, matched)

def _matches_stop_directive(norm: str) -> bool:
    if norm in EXPLICIT_STOP_EXACT:
        return True
    if any((norm.startswith(pref) for pref in EXPLICIT_STOP_PREFIXES)):
        return True
    return any((sub in norm for sub in EXPLICIT_STOP_SUBSTRINGS))

def classify_turn_intent(user_text: Any, *, has_explicit_cancel_card_action: bool=False, imperative_anchors: Sequence[str]=IMPERATIVE_CANCEL_ANCHORS, historical_markers: Sequence[str]=COMPLETED_OR_HISTORICAL_MASKS) -> TurnIntentClassification:
    """Classify turn intent with priority negation masking (zero tautology, zero substring false positive)."""
    if has_explicit_cancel_card_action:
        return TurnIntentClassification('IMPERATIVE_CANCEL', '', True, False, 'EXPLICIT_CARD_ACTION')
    norm = str(user_text or '').strip().lower()
    if not norm:
        return TurnIntentClassification('NORMAL_TURN', '', False, False, 'EMPTY_INPUT')
    return _classify_normalized_text(norm, imperative_anchors, historical_markers)

def _classify_normalized_text(norm: str, imperative_anchors: Sequence[str], historical_markers: Sequence[str]) -> TurnIntentClassification:
    neg_masked, hit_neg = _mask_tokens(norm, NEGATION_OR_HOLD_MASKS)
    if hit_neg:
        return TurnIntentClassification('HOLD_OR_AMBIGUOUS', neg_masked, False, False, 'PRIORITY_NEGATION_OR_HOLD_MASK')
    if _matches_stop_directive(norm):
        return TurnIntentClassification('EXPLICIT_STOP', norm, False, True, 'EXPLICIT_STOP_DIRECTIVE')
    return _classify_non_negated(neg_masked, imperative_anchors, historical_markers)

def _classify_non_negated(neg_masked: str, imperative_anchors: Sequence[str], historical_markers: Sequence[str]) -> TurnIntentClassification:
    hist_masked, hit_hist = _mask_tokens(neg_masked, historical_markers)
    if any((tok in hist_masked for tok in imperative_anchors)):
        return TurnIntentClassification('IMPERATIVE_CANCEL', hist_masked, True, False, 'UNNEGATED_IMPERATIVE_CANCEL')
    intent: IntentKind = 'HISTORICAL_REPORT' if hit_hist else 'NORMAL_TURN'
    return TurnIntentClassification(intent, hist_masked, False, False, 'HISTORICAL_ONLY' if hit_hist else 'NORMAL_TURN')

def is_explicit_stop_intent(text: Any) -> bool:
    if not isinstance(text, str) or not text.strip():
        return False
    return classify_turn_intent(text).stop_authorized

def should_trigger_canonical_stop(runtime: Any, text: Any) -> bool:
    return bool(getattr(runtime, '_unified_1work_ncontexts', False)) and is_explicit_stop_intent(text)

def evaluate_work_transition(raw_phase: Any, user_text: Any, *, has_explicit_cancel_card_action: bool=False) -> TransitionSpec:
    phase = normalize_work_phase(raw_phase)
    classified = classify_turn_intent(user_text, has_explicit_cancel_card_action=has_explicit_cancel_card_action)
    return WORK_PHASE_TRANSITION_TABLE[phase, classified.intent]

def authorize_and_match_cancel_turn(user_text: str, *, actor_id: str='', record: Mapping[str, object] | None=None, global_leader_ids: frozenset[str]=frozenset(), has_explicit_cancel_card_action: bool=False, imperative_anchors: Sequence[str]=IMPERATIVE_CANCEL_ANCHORS, historical_markers: Sequence[str]=COMPLETED_OR_HISTORICAL_MASKS) -> bool:
    """Authorize cancel intent with negation/historical safety and optional operator record check."""
    classified = classify_turn_intent(user_text, has_explicit_cancel_card_action=has_explicit_cancel_card_action, imperative_anchors=imperative_anchors, historical_markers=historical_markers)
    if not classified.cancel_authorized:
        return False
    if record is None:
        return True
    from xcsoa_runtime.l3.cancel_guard_predicates import can_operator_cancel_record
    return can_operator_cancel_record(actor_id, record, global_leader_ids)

def _read_plugin_manifest_json(path: Path) -> Any:
    import json
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None

def _collect_config_plugin_manifests(root: Path) -> list[dict[str, Any]]:
    cfg_path = root / 'config' / 'plugins_manifest.json'
    if not cfg_path.is_file():
        return []
    doc = _read_plugin_manifest_json(cfg_path)
    raw = doc.get('plugins') if isinstance(doc, Mapping) else doc
    if not isinstance(raw, list):
        return []
    return [dict(item) for item in raw if isinstance(item, Mapping) and item.get('enabled', True)]

def _load_single_dir_plugin_manifest(sub: Path) -> dict[str, Any] | None:
    if not sub.is_dir():
        return None
    m1 = sub / 'manifest.json'
    mf_path = {True: m1, False: sub / 'plugin.json'}[m1.is_file()]
    doc = _read_plugin_manifest_json(mf_path) if mf_path.is_file() else {}
    if not isinstance(doc, Mapping) or not doc.get('enabled', True):
        return None
    entry = dict(doc)
    entry.setdefault('name', sub.name)
    entry.setdefault('plugin_dir', str(sub))
    return entry

def _collect_dir_plugin_manifests(root: Path) -> list[dict[str, Any]]:
    plugins_dir = root / 'plugins'
    if not plugins_dir.is_dir():
        return []
    found: list[dict[str, Any]] = []
    for sub in sorted(plugins_dir.iterdir()):
        entry = _load_single_dir_plugin_manifest(sub)
        if entry is not None:
            found.append(entry)
    return found

def _discover_workspace_manifests(workspace_root: str | Path | None) -> tuple[dict[str, Any], ...]:
    if workspace_root is None or not str(workspace_root).strip():
        return ()
    root = Path(str(workspace_root)).expanduser()
    if not root.exists():
        return ()
    return tuple([*_collect_config_plugin_manifests(root), *_collect_dir_plugin_manifests(root)])

class WorkspacePluginRuntime:
    """Declarative manifest-driven host plugin binder using exact upstream port signatures."""

    def __init__(self, manifests: Sequence[Mapping[str, Any]]=()) -> None:
        self.manifests: tuple[Mapping[str, Any], ...] = tuple((MappingProxyType(dict(m)) for m in manifests if isinstance(m, Mapping)))
        self.installed_ports: dict[str, Any] = {}

    @classmethod
    def discover_from_workspace(cls, workspace_root: str | Path | None) -> 'WorkspacePluginRuntime':
        """Auto-discover enabled plugin manifests from workspace `config/plugins_manifest.json` and `plugins/`."""
        return cls(manifests=_discover_workspace_manifests(workspace_root))

    def plugin_dirs(self) -> tuple[Path, ...]:
        return tuple((Path(str(m['plugin_dir'])) for m in self.manifests if m.get('enabled', True) and m.get('plugin_dir')))

    def install_into_host(self, bound_sources: Any, registry: Any, *, journal: Any, workspace_root: str | Path, lake_root: str | Path | None=None, taint_guard: Any=None) -> dict[str, Any]:
        from xcsoa_runtime.mcp.mcp_host_port import install_external_mcp_port
        dirs = self.plugin_dirs()
        mcp_port = install_external_mcp_port(bound_sources, registry, journal, work_root=workspace_root, plugin_dirs=dirs, taint_guard=taint_guard)
        self.installed_ports['external_mcp'] = mcp_port
        self._install_optional_extensions(bound_sources, registry, journal, workspace_root, lake_root)
        return dict(self.installed_ports)

    def _install_optional_extensions(self, bound_sources: Any, registry: Any, journal: Any, workspace_root: str | Path, lake_root: str | Path | None) -> None:
        enabled_names = {str(m.get('name') or '') for m in self.manifests if m.get('enabled', True)}
        if 'public_web_kb' in enabled_names:
            from xcsoa_ext_public_web_kb.host_bridge import install_public_web_kb_port
            self.installed_ports['public_web_kb'] = install_public_web_kb_port(bound_sources, registry, journal, work_root=workspace_root)
        if 'overwatch' in enabled_names:
            install_overwatch_data_port = _CLEANROOM_NULL_STUB
            self.installed_ports['overwatch'] = install_overwatch_data_port(bound_sources, registry, journal, lake_root=lake_root or workspace_root)
