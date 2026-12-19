"""Read-only Studio reports over original L1/State/provider receipt seams.

No DB, sender, runtime registration, task mutation, or scoring authority. The
caller supplies exact authorized locators; omitted data never becomes a zero.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import json
import math
import weakref

from xcsoa_runtime.auth import AuthContext, identifier
from xcsoa_runtime.workspace.adaptive_metrics import observed_usage
from xcsoa_runtime.business.coordination.p6_coordination import CoordinationReadPorts
from xcsoa_runtime.business.coordination.p6_coordination import SourceLocator
from xcsoa_runtime.business.coordination.p6_coordination import _scope
from xcsoa_runtime.workspace.storage import Journal
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest

KINDS = frozenset(('task_snapshot', 'project_snapshot', 'provider_usage_receipt',
    'learning_observation', 'active_work_interval', 'coordination_event', 'report_inventory'))
TAX_KINDS = ('repeated_explanation', 'reminder', 'file_search', 'review_iteration',
             'independent_completion')


def instant(text):
    if type(text) is not str:
        raise ValueError('OFFSET_TIMESTAMP_REQUIRED')
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError('OFFSET_TIMESTAMP_REQUIRED')
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class ReportPeriod:
    start: str
    end: str
    cadence: str = 'weekly'

    def __post_init__(self):
        if self.cadence not in ('daily', 'weekly', 'monthly', 'custom'):
            raise ValueError('REPORT_CADENCE_REQUIRED')
        if instant(self.end) <= instant(self.start):
            raise ValueError('REPORT_PERIOD_ORDER')

    @property
    def bounds(self):
        return instant(self.start), instant(self.end)

    def contains(self, value):
        start, end = self.bounds
        return start <= instant(value) < end

    def as_dict(self):
        return dict(start=self.start, end=self.end, cadence=self.cadence,
                    boundary='START_INCLUSIVE_END_EXCLUSIVE')


def _number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _count(value):
    return type(value) is int and value >= 0


def _unique(rows, field):
    seen = set()
    for row in rows:
        key = row.get(field)
        if type(key) is not str or not key or key in seen:
            raise ValueError('UNIQUE_RECORD_ID_REQUIRED:' + field)
        seen.add(key)
    return seen


def provider_usage_document(receipt, *, request_id, member_id, audience_ref,
                            purpose, observed_at):
    """Metadata allowlist for P14 NativeProvider.last_evidence, never prompt text.

    Attribution and timestamp are supplied by the original request owner. This
    adapter neither attests provider authenticity nor reads stored request logs.
    The resulting document must enter the original L1 owner before reporting.
    """
    usage = receipt.get('usage', {})
    return dict(kind='provider_usage_receipt', request_id=request_id,
        member_id=member_id, audience_ref=audience_ref, purpose=purpose,
        observed_at=observed_at, receipt={
            'model': receipt.get('model'), 'provider': receipt.get('provider'),
            'status': receipt.get('status'),
            'backend_completed': receipt.get('backend_completed'),
            'usage_validation': receipt.get('profile_receipt', {}).get('usage_validation'),
            'usage': {k: usage.get(k) for k in
                ('prompt_tokens', 'completion_tokens', 'reasoning_tokens')},
            'cost': receipt.get('cost'), 'cost_currency': receipt.get('cost_currency'),
            'cost_basis': receipt.get('cost_basis')})


def _usage(rows, inventory_complete):
    _unique(rows, 'request_id')
    samples = []; valid_rows = []; metrics = {}
    for row in rows:
        r = row['receipt']; u = r.get('usage', {})
        if (_count(u.get('reasoning_tokens')) and _count(u.get('completion_tokens'))
                and u['reasoning_tokens'] > u['completion_tokens']):
            raise ValueError('REASONING_EXCEEDS_COMPLETION')
        eligible = (r.get('status') == 'SUCCESS' and r.get('backend_completed') is True
                    and r.get('usage_validation') == 'ORIGINAL_SUCCESS')
        valid_rows.append((r, u, eligible))
        samples.append(dict(basis='BACKEND_OBSERVED' if eligible else 'UNKNOWN',
            input_tokens=u.get('prompt_tokens'), output_tokens=u.get('completion_tokens')))
    original = observed_usage(samples if inventory_complete else ())
    for key, alias in (('prompt_tokens', 'input_tokens'), ('completion_tokens', 'output_tokens'),
                       ('reasoning_tokens', None)):
        values = [u.get(key) for r, u, ok in valid_rows if ok and _count(u.get(key))]
        complete = bool(rows) and inventory_complete and len(values) == len(rows)
        value = original[alias] if alias else sum(values) if complete else None
        # A complete explicit empty request inventory establishes actual zero.
        if inventory_complete and not rows:
            value = 0; complete = True
        metrics[key] = dict(total=value, status='OBSERVED' if complete else 'UNKNOWN',
            observed_subtotal=sum(values) if values else (0 if complete else None),
            observed_requests=len(values), unknown_requests=len(rows)-len(values))
    costs = defaultdict(list); unknown_cost = 0
    for r, u, ok in valid_rows:
        try:
            cost = Decimal(str(r.get('cost')))
        except (InvalidOperation, ValueError):
            cost = None
        currency = r.get('cost_currency')
        if (not ok or cost is None or not cost.is_finite() or cost < 0
                or type(currency) is not str or not currency
                or r.get('cost_basis') != 'PROVIDER_OBSERVED'):
            unknown_cost += 1
        else:
            costs[currency].append(cost)
    cost_complete = inventory_complete and unknown_cost == 0
    groups = Counter((r.get('provider') or 'UNKNOWN', r.get('model') or 'UNKNOWN')
                     for r, u, ok in valid_rows)
    return dict(selected_receipt_count=len(rows), total_request_count=len(rows) if inventory_complete else None,
        request_inventory_complete=inventory_complete,
        completed_requests=sum(r.get('status') == 'SUCCESS' and
            r.get('backend_completed') is True for r, u, ok in valid_rows),
        incomplete_requests=sum(r.get('backend_completed') is not True for r, u, ok in valid_rows),
        unknown_usage_requests=sum(not ok or not all(_count(u.get(k)) for k in
            ('prompt_tokens', 'completion_tokens')) for r, u, ok in valid_rows),
        tokens=metrics, reasoning_semantics='SUBSET_OF_COMPLETION_NEVER_ADD_TO_TOTAL',
        total_tokens=(metrics['prompt_tokens']['total'] + metrics['completion_tokens']['total']
            if all(metrics[k]['total'] is not None for k in ('prompt_tokens', 'completion_tokens')) else None),
        cost=dict(status='OBSERVED' if cost_complete else 'UNKNOWN',
            total_by_currency={k: str(sum(v)) for k, v in sorted(costs.items())} if cost_complete else None,
            observed_subtotal_by_currency={k: str(sum(v)) for k, v in sorted(costs.items())},
            unknown_requests=unknown_cost, estimated_cost='NOT_COMPUTED'),
        attribution=[dict(provider=p, model=m, requests=n) for (p, m), n in sorted(groups.items())])


def _hours(rows, period, complete):
    _unique(rows, 'interval_id')
    spans = []; start, end = period.bounds
    for row in rows:
        if row.get('basis') != 'OBSERVED_ACTIVE_INTERVAL':
            raise ValueError('ACTIVE_INTERVAL_OBSERVATION_REQUIRED')
        a, b = instant(row['start']), instant(row['end'])
        if b <= a:
            raise ValueError('ACTIVE_INTERVAL_ORDER')
        a, b = max(start, a), min(end, b)
        if a < b:
            spans.append((a, b))
    merged = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    observed = sum((b-a).total_seconds() for a, b in merged)/3600
    return dict(observed_active_hours=observed if rows or complete else None,
        actual_active_hours=observed if complete else None,
        actual_active_hours_status='OBSERVED' if complete else 'UNKNOWN',
        coverage='COMPLETE' if complete else 'SELECTED_OBSERVATIONS_ONLY',
        method='UNION_OF_CLIPPED_OBSERVED_INTERVALS',
        controller_active_seconds='AGENT_EXECUTION_NOT_MEMBER_WORK')


def _task(row, anchor, periods):
    _unique([row], 'task_ref')
    def hours(a, b):
        if row.get(a) is None or row.get(b) is None:
            return None
        value = (instant(row[b])-instant(row[a])).total_seconds()/3600
        if value < 0:
            raise ValueError('TASK_TIME_ORDER')
        return value
    cycle = hours('started_at', 'completed_at')
    delta = None
    if row.get('completed_at') and row.get('due_at'):
        delta = (instant(row['completed_at'])-instant(row['due_at'])).total_seconds()/3600
    return dict(task_ref=row['task_ref'], project_ref=row.get('project_ref'),
        status=row.get('status', 'UNKNOWN'), observed_at=row['observed_at'],
        due_at=row.get('due_at'), planned_hours=row.get('planned_hours') if _number(row.get('planned_hours')) else None,
        reported_actual_hours=row.get('actual_hours') if _number(row.get('actual_hours')) else None,
        reported_actual_hours_basis=row.get('actual_hours_basis', 'UNKNOWN'),
        cycle_time_hours=cycle, cycle_time_status='OBSERVED_WALL_CLOCK' if cycle is not None else 'UNKNOWN',
        cycle_time_scope='WHOLE_TASK_LIFETIME_NOT_PERIOD_WORK', deadline_delta_hours=delta,
        rework_count=row.get('rework_count') if _count(row.get('rework_count')) else None,
        blockers=row.get('blockers'), review_result=row.get('review_result', 'UNKNOWN'),
        artifact_refs=row.get('artifact_refs'), source_bindings=[anchor],
        active_work=_hours([r for r in periods[0] if r.get('task_ref') == row['task_ref']], periods[1], False))


class StudioReportProjection:
    """No authority of its own: original read policy and L1 fences are mandatory."""
    def __init__(self, ports, *, evidence_class):
        if evidence_class not in ('SYNTHETIC_ISOLATED', 'HOST_BOUND_SOURCE_DATA'):
            raise ValueError('EXPLICIT_EVIDENCE_CLASS_REQUIRED')
        self.evidence_class = evidence_class
        if type(ports) is not CoordinationReadPorts:
            raise ValueError('ORIGINAL_COORDINATION_READ_PORTS_REQUIRED')
        self.ports = ports

    def build_member_export(self, request_ctx, period, records, *,
                            subject_member_id, export_grant, source_owner):
        """One explicit-subject export; the member's own build is untouched."""
        return _build_member_export(self, request_ctx, period, records,
                                    subject_member_id=subject_member_id,
                                    export_grant=export_grant,
                                    source_owner=source_owner)

    def build_studio_report(self, request_ctx, period, exports, *, report_policy):
        """Pure aggregation over exports this module already issued."""
        return _build_studio_report(self, request_ctx, period, exports,
                                    report_policy=report_policy)

    def build(self, ctx, period, records, *, lesson_ref=None):
        self.ports.require(ctx)
        if type(period) is not ReportPeriod or type(records) is not tuple:
            raise ValueError('EXPLICIT_REPORT_INPUTS_REQUIRED')
        grouped = defaultdict(list); anchors = []; omitted = 0; seen = set()
        repeated_locators = 0; duplicate_counts = {}
        for kind, locator in records:
            if kind not in KINDS or type(locator) is not SourceLocator:
                raise ValueError('REPORT_SOURCE_KIND_REQUIRED')
            if locator in seen:
                repeated_locators += 1
                continue
            seen.add(locator)
            body, anchor = self.ports.document(ctx, locator, kind)
            member = body.get('assignee_id') if kind == 'task_snapshot' else body.get('member_id')
            if (member != ctx.member_id or body.get('audience_ref') != ctx.audience_ref
                    or body.get('purpose') != ctx.purpose):
                raise PermissionError('EXACT_REPORT_SCOPE_REQUIRED')
            anchors.append(anchor)
            if not period.contains(body['observed_at']):
                omitted += 1; continue
            grouped[kind].append((body, anchor))
        # Stable request/interval IDs dedupe exact replays across source messages.
        # Conflicting observations are never resolved by guessing the newest.
        for kind, key in (('provider_usage_receipt', 'request_id'), ('active_work_interval', 'interval_id')):
            unique = {}; kept = []; duplicates = 0
            for body, anchor in grouped[kind]:
                identity = body.get(key)
                if type(identity) is not str or not identity:
                    raise ValueError('UNIQUE_RECORD_ID_REQUIRED:' + key)
                if identity in unique:
                    if canonical(body) != canonical(unique[identity]):
                        raise ValueError('CONFLICTING_REPORT_RECORD:' + key)
                    duplicates += 1
                else:
                    unique[identity] = body; kept.append((body, anchor))
            grouped[kind] = kept; duplicate_counts[kind] = duplicates
        inventories = grouped['report_inventory']
        if len(inventories) > 1:
            raise ValueError('SINGLE_REPORT_INVENTORY_REQUIRED')
        inv = inventories[0][0] if inventories else {}
        inventory_window = (inv.get('period_start') == period.start and inv.get('period_end') == period.end)
        coverage_gaps = {}
        def complete(domain, kind, key):
            ids = _unique([r for r, _ in grouped[kind]], key)
            listed = inv.get(domain + '_ids')
            declared = (inventory_window and inv.get('coverage', {}).get(domain) == 'COMPLETE')
            if declared and (type(listed) is not list or any(type(x) is not str for x in listed)
                             or len(listed) != len(set(listed))):
                raise ValueError('INVALID_DECLARED_INVENTORY:' + domain)
            coverage_gaps[domain] = dict(missing_ids=sorted(set(listed)-ids),
                unlisted_ids=sorted(ids-set(listed))) if declared else None
            return declared and set(listed) == ids
        usage_complete = complete('usage', 'provider_usage_receipt', 'request_id')
        activity_complete = complete('activity', 'active_work_interval', 'interval_id')
        tax_complete = complete('coordination', 'coordination_event', 'event_id')
        active = [r for r, _ in grouped['active_work_interval']]
        tasks = [_task(r, a, (active, period)) for r, a in grouped['task_snapshot']]
        _unique(tasks, 'task_ref')
        projects = []
        for row, anchor in grouped['project_snapshot']:
            projects.append({k: row.get(k) for k in ('project_ref', 'status', 'phase', 'blockers', 'observed_at')})
            projects[-1]['source_bindings'] = [anchor]
        _unique(projects, 'project_ref')
        learning = []
        for row, anchor in grouped['learning_observation']:
            if (row.get('correctness') not in ('CORRECT', 'INCORRECT', 'UNDETERMINED')
                    or row.get('independence') not in ('INDEPENDENT', 'ASSISTED', 'UNKNOWN')
                    or row.get('assessment_type') not in ('GUIDED', 'RETRIEVAL', 'TRANSFER')):
                raise ValueError('EXPLICIT_LEARNING_OBSERVATION_REQUIRED')
            learning.append({k: row.get(k) for k in ('observation_id', 'assessment_ref', 'observed_at',
                'correctness', 'independence', 'assessment_type')})
            learning[-1]['source_bindings'] = [anchor]
        _unique(learning, 'observation_id')
        counts = Counter()
        for row, anchor in grouped['coordination_event']:
            if row.get('event_type') not in TAX_KINDS:
                raise ValueError('COORDINATION_EVENT_TYPE_REQUIRED')
            counts[row['event_type']] += 1
        state = (self.ports.member_state(ctx, lesson_ref) if lesson_ref is not None
                 else dict(status='UNKNOWN', reason='STATE_READ_NOT_REQUESTED'))
        if state.get('status') == 'FOUND' and state['updated_at_unix'] >= period.bounds[1].timestamp():
            state = dict(status='UNKNOWN', reason='CURRENT_L3_NEWER_THAN_REPORT_PERIOD')
        report = dict(schema='STUDIO_LOCAL_REPORT_V1', evidence_class=self.evidence_class,
            scope=list(_scope(ctx)), member_id=ctx.member_id, period=period.as_dict(),
            coverage='EXPLICIT_SELECTED_SOURCES_ONLY', omitted_outside_period=omitted,
            inventory_basis='SOURCE_DECLARED_COVERAGE_NOT_INDEPENDENT_AUDIT',
            coverage_gaps=coverage_gaps, deduplication=dict(repeated_locators=repeated_locators,
                exact_request_replays=duplicate_counts['provider_usage_receipt'],
                exact_interval_replays=duplicate_counts['active_work_interval']),
            usage=dict(_usage([r for r, _ in grouped['provider_usage_receipt']], usage_complete),
                requests=[dict(request_id=r['request_id'], observed_at=r['observed_at'],
                    receipt=dict({k: r['receipt'].get(k) for k in ('provider','model','status',
                        'backend_completed','usage_validation','cost','cost_currency','cost_basis')},
                        usage={k: r['receipt'].get('usage',{}).get(k) for k in
                            ('prompt_tokens','completion_tokens','reasoning_tokens')}),
                    source_bindings=[a]) for r, a in grouped['provider_usage_receipt']]),
            work_time=dict(_hours(active, period, activity_complete), intervals=[dict(
                {k:r.get(k) for k in ('interval_id','task_ref','start','end','basis')},
                source_bindings=[a]) for r,a in grouped['active_work_interval']]),
            learning=dict(observations=learning, current_l3_snapshot=state,
                correctness_counts=dict(Counter(r['correctness'] for r in learning)),
                assessed_attempts=sum(r['correctness'] != 'UNDETERMINED' for r in learning),
                incorrect_rate=(sum(r['correctness']=='INCORRECT' for r in learning) /
                    sum(r['correctness']!='UNDETERMINED' for r in learning)
                    if any(r['correctness']!='UNDETERMINED' for r in learning) else None),
                rate_scope='SELECTED_ASSESSMENT_OBSERVATIONS_NOT_RETENTION_OR_TRANSFER_GAIN',
                progress='UNKNOWN_WITHOUT_COMPARABLE_BASELINE',
                effectiveness='NOT_EVALUATED', independence_trend='NOT_EVALUATED',
                policy='USAGE_AND_TASK_COMPLETION_ARE_NOT_LEARNING_EVIDENCE'),
            dashboard=dict(projects=projects, tasks=tasks,
                task_status_counts=dict(Counter(r['status'] for r in tasks)),
                member_activity=dict(observed_learning_events=len(learning), observed_task_snapshots=len(tasks)),
                efficiency_score=None, efficiency_score_status='NOT_COMPUTED'),
            coordination_tax=dict(coverage='COMPLETE' if tax_complete else 'SELECTED_OBSERVATIONS_ONLY',
                observed_counts={k: counts[k] for k in TAX_KINDS},
                totals={k: counts[k] for k in TAX_KINDS} if tax_complete else None,
                reduction_claim='NOT_ESTABLISHED'),
            source_bindings=anchors, delivery=dict(external_send='NOT_ASSEMBLED',
                upload='NOT_ASSEMBLED', review='LOCAL_REVIEW_REQUIRED', artifact_class='EPHEMERAL_EXPORT'))
        if anchors:
            self.ports.validate(ctx, anchors)
        else:
            self.ports.require(ctx)
        # Re-read L3 using the same authorization and source-validation owner.
        if lesson_ref is not None:
            fresh = self.ports.member_state(ctx, lesson_ref)
            if state.get('status') == 'FOUND' and fresh != state:
                raise ValueError('L3_CHANGED_DURING_REPORT')
        report['report_sha256'] = digest(report)
        return report

    def export_local(self, ctx, period, records, journal, *, lesson_ref=None):
        if type(journal) is not Journal:
            raise ValueError('ORIGINAL_LOCAL_JOURNAL_REQUIRED')
        report = self.build(ctx, period, records, lesson_ref=lesson_ref)
        if report['source_bindings']:
            self.ports.validate(ctx, report['source_bindings'])
        else:
            self.ports.require(ctx)
        json_ref = journal.artifact('studio-report.json', report)
        text_ref = journal.artifact('studio-report.md', render_markdown(report).encode())
        return dict(status='LOCAL_FILES_CREATED', report=report, files=[json_ref, text_ref],
                    external_send='NOT_ASSEMBLED', upload='NOT_ASSEMBLED')


def compare_coordination(previous, current):
    """Observed count deltas only; neither causality nor efficiency scoring."""
    a, b = previous['period'], current['period']
    pa = ReportPeriod(a['start'], a['end']); pb = ReportPeriod(b['start'], b['end'])
    if (previous['member_id'] != current['member_id']
            or previous['scope'][:13] != current['scope'][:13]
            or pa.bounds[1] != pb.bounds[0]
            or pa.bounds[1]-pa.bounds[0] != pb.bounds[1]-pb.bounds[0]
            or previous['coordination_tax']['totals'] is None
            or current['coordination_tax']['totals'] is None):
        return dict(status='UNKNOWN', reason='COMPARABLE_COMPLETE_PERIODS_REQUIRED', reduction_claim='NOT_ESTABLISHED')
    return dict(status='OBSERVED_COUNTS_ONLY', delta={k:
        current['coordination_tax']['totals'][k]-previous['coordination_tax']['totals'][k]
        for k in TAX_KINDS}, reduction_claim='NOT_ESTABLISHED',
        interpretation='COUNT_CHANGE_NOT_CAUSAL_BENEFIT_OR_LEARNING_PROOF')


def render_markdown(report):
    def show(v):
        if v is None:
            return 'UNKNOWN'
        return str(v).replace('|', r'\|').replace('\n', ' ')
    def table(headers, rows):
        return ['| ' + ' | '.join(headers) + ' |',
                '| ' + ' | '.join('---' for _ in headers) + ' |',
                *['| ' + ' | '.join(show(v) for v in row) + ' |' for row in rows], '']
    lines = ['# Local Studio report', '', 'Member: ' + show(report['member_id']),
        'Evidence: ' + report['evidence_class'],
        'Period: ' + report['period']['start'] + ' → ' + report['period']['end'],
        'Coverage: ' + report['coverage'], '', '## Usage', '']
    lines += table(['Metric', 'Total', 'Observed subtotal', 'Unknown requests'],
        [[k, m['total'], m['observed_subtotal'], m['unknown_requests']]
            for k, m in report['usage']['tokens'].items()])
    lines += ['Cost status: ' + report['usage']['cost']['status'],
        'Observed cost by currency: ' + canonical(report['usage']['cost']['observed_subtotal_by_currency']),
        'Reasoning tokens are a subset of completion tokens.', '', '## Work time', '',
        '- Observed active hours: ' + show(report['work_time']['observed_active_hours']),
        '- Total actual active hours: ' + show(report['work_time']['actual_active_hours']),
        '- Cycle time is the whole task wall-clock span, separate from active work.',
        '', '## Learning evidence', '',
        'Effectiveness: NOT_EVALUATED. Progress: UNKNOWN without comparable baseline.',
        'L3 snapshot: ' + canonical(report['learning']['current_l3_snapshot']), '']
    lines += table(['Observation', 'Assessment', 'Correctness', 'Independence', 'Time'],
        [[r['observation_id'], r['assessment_type'], r['correctness'], r['independence'], r['observed_at']]
            for r in report['learning']['observations']])
    lines += ['## Studio snapshot', '', 'Task, Review and Artifact fields are source-supplied snapshots.', '']
    for task in report['dashboard']['tasks']:
        lines += ['### ' + show(task['task_ref']), '']
        lines += table(['Field', 'Source-supplied value'], [[k, task[k]] for k in
            ('status','due_at','planned_hours','reported_actual_hours','reported_actual_hours_basis',
             'cycle_time_hours','deadline_delta_hours','rework_count','review_result','artifact_refs','blockers')])
        lines += ['Observed active hours: ' + show(task['active_work']['observed_active_hours']), '']
    lines += table(['Project', 'Status', 'Phase', 'Blockers'],
        [[r['project_ref'], r['status'], r['phase'], r['blockers']] for r in report['dashboard']['projects']])
    lines += ['## Coordination tax', '', 'Coverage: ' + report['coordination_tax']['coverage'],
        'Count changes alone do not establish reduced coordination cost or learning benefit.', '']
    lines += table(['Event', 'Observed count', 'Total'], [[k, count,
        report['coordination_tax']['totals'][k] if report['coordination_tax']['totals'] is not None else None]
        for k, count in report['coordination_tax']['observed_counts'].items()])
    lines += ['## Source bindings', '']
    lines += table(['Source', 'Message', 'Source version', 'Message revision', 'Content SHA-256'],
        [[a[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')]
            for a in report['source_bindings']])
    lines += ['Delivery: local ephemeral exports; external send and upload NOT_ASSEMBLED.', '']
    return '\n'.join(lines)


# Optional C12 format composition: dependencies are loaded only when requested.
def _cell(value):
    if value is None:
        return 'UNKNOWN'
    if type(value) is str:
        try:
            instant(value)
        except ValueError:
            pass
        else:
            return 'ISO ' + value  # retain original offset, no Excel date coercion
    if isinstance(value, (dict, list)):
        return canonical(value)
    return value


def _cost(receipt, eligible):
    try:
        amount=Decimal(str(receipt['cost']))
        if (eligible and receipt['cost_basis']=='PROVIDER_OBSERVED' and
                amount.is_finite() and amount>=0 and receipt['cost_currency']):
            return float(amount)
    except (InvalidOperation, ValueError):
        pass
    return 'UNKNOWN'


def report_document(report, *, version):
    """A typed snapshot, not an editable calculation/ledger or permission grant."""
    from xcsoa_runtime.artifacts.document_artifacts import DocumentInput
    from xcsoa_runtime.artifacts.document_artifacts import DocumentSheet
    from xcsoa_runtime.artifacts.document_artifacts import DocumentSource
    unsigned = dict(report); claimed = unsigned.pop('report_sha256')
    if digest(unsigned) != claimed:
        raise ValueError('REPORT_HASH_CHANGED')
    gaps=report['coverage_gaps']['usage']
    missing=len(gaps['missing_ids']) if gaps is not None else None
    summary = [('Metric', 'Total', 'Observed', 'Unit', 'Scope')]
    for key, m in report['usage']['tokens'].items():
        summary.append((key, _cell(m['total']), _cell(m['observed_subtotal']), 'tokens',
                        'Unknown selected: ' + str(m['unknown_requests']) + '; missing: ' + str(missing if missing is not None else 'UNKNOWN')))
    summary += [('Missing request receipts', _cell(missing), _cell(missing), 'requests', 'Listed but absent from selected inputs'),
        ('Actual active work', _cell(report['work_time']['actual_active_hours']),
        _cell(report['work_time']['observed_active_hours']), 'hours', report['work_time']['coverage']),
        ('Learning effectiveness', 'NOT_EVALUATED', 'NOT_EVALUATED', 'assessment', 'No benefit experiment'),
        ('Period start', _cell(report['period']['start']), report['member_id'], 'offset timestamp', report['evidence_class']),
        ('Period end (exclusive)', _cell(report['period']['end']), report['period']['cadence'], 'offset timestamp', 'Selected source inputs')]
    for currency, amount in report['usage']['cost']['observed_subtotal_by_currency'].items():
        total = report['usage']['cost']['total_by_currency']
        summary.append(('Cost', float(Decimal(total[currency])) if total else 'UNKNOWN',
            float(Decimal(amount)), currency, 'Provider observed; no FX conversion'))
    if not report['usage']['cost']['observed_subtotal_by_currency']:
        summary.append(('Cost', 'UNKNOWN', 'UNKNOWN', 'UNKNOWN', 'No observed cost receipts'))
    for kind, count in report['coordination_tax']['observed_counts'].items():
        totals = report['coordination_tax']['totals']
        summary.append((kind, totals[kind] if totals is not None else 'UNKNOWN',count,'events','No causal reduction claim'))
    usage = [('Request', 'Metric', 'Observed value', 'Unit or currency', 'Validation')]
    for row in report['usage']['requests']:
        r = row['receipt']; eligible = r['status']=='SUCCESS' and r['backend_completed'] is True and r['usage_validation']=='ORIGINAL_SUCCESS'
        for key in ('prompt_tokens','completion_tokens','reasoning_tokens'):
            value = r['usage'][key]
            valid = eligible and type(value) is int and value >= 0
            usage.append((row['request_id'],key,value if valid else 'UNKNOWN','tokens',r['usage_validation'] or 'UNKNOWN'))
        usage.append((row['request_id'],'cost',_cost(r,eligible),r['cost_currency'] or 'UNKNOWN',
            r['cost_basis'] or 'UNKNOWN'))
        usage.append((row['request_id'],'provider / model',
            str(r['provider'] or 'UNKNOWN')+' / '+str(r['model'] or 'UNKNOWN'),'attribution',r['status'] or 'UNKNOWN'))
    work = [('Task', 'Measure', 'Value', 'Basis')]
    for task in report['dashboard']['tasks']:
        for key in ('status','due_at','planned_hours','reported_actual_hours','cycle_time_hours',
                    'deadline_delta_hours','rework_count','review_result','blockers','artifact_refs'):
            basis = (task['reported_actual_hours_basis'] if key=='reported_actual_hours'
                else 'Whole task wall cycle' if key=='cycle_time_hours'
                else 'Source supplied')
            work.append((task['task_ref'],key,_cell(task[key]),basis))
        work.append((task['task_ref'],'observed_active_hours',
            _cell(task['active_work']['observed_active_hours']),'Clipped interval union'))
    activity = [('Interval', 'Task', 'Start (offset)', 'End (offset)', 'Basis')]
    activity += [(r['interval_id'],r['task_ref'] or 'UNKNOWN',_cell(r['start']),_cell(r['end']),r['basis'])
                 for r in report['work_time']['intervals']]
    learning = [('Observation', 'Assessment', 'Type', 'Correctness', 'Independence')]
    learning += [(r['observation_id'],r['assessment_ref'] or 'UNKNOWN',r['assessment_type'],
        r['correctness'],r['independence']) for r in report['learning']['observations']]
    sources = tuple(DocumentSource.from_dict(a) for a in report['source_bindings'])
    return DocumentInput('Studio weekly report',
        (render_markdown(report), 'Report SHA256: ' + claimed), sources, version,
        tuple(DocumentSheet(name,tuple(rows)) for name, rows in
            [('Weekly',summary),('Usage',usage),('Task facts',work),('Active intervals',activity),('Learning',learning)]))


class StudioReportArtifactExport:
    def __init__(self, projection, adapter):
        from xcsoa_runtime.artifacts.document_artifacts import DocumentArtifactAdapter
        if (type(projection) is not StudioReportProjection or type(adapter) is not DocumentArtifactAdapter
                or adapter.sources is not projection.ports.sources):
            raise ValueError('SAME_ORIGINAL_REPORT_AND_ARTIFACT_SOURCE_REQUIRED')
        self.projection=projection;self.adapter=adapter

    def export(self, ctx, period, records, *, journal, version=1, lesson_ref=None):
        from xcsoa_runtime.artifacts.document_artifacts import DocumentArtifactAdapter
        if type(journal) is not Journal:
            raise ValueError('ORIGINAL_LOCAL_JOURNAL_REQUIRED')
        report=self.projection.build(ctx,period,records,lesson_ref=lesson_ref)
        document=report_document(report,version=version)
        captured={}
        def render(value):
            if value != document or self.adapter.xlsx_renderer is None:
                raise ValueError('ORIGINAL_C12_XLSX_RENDERER_REQUIRED')
            raw, previews=self.adapter.xlsx_renderer(value)
            if not previews or any(type(p) is not bytes or not p.startswith(b'\x89PNG\r\n\x1a\n') for p in previews):
                raise ValueError('ACTUAL_XLSX_PREVIEWS_REQUIRED')
            captured.update(sha256=digest(raw),previews=previews)
            return raw,previews
        original=DocumentArtifactAdapter(self.adapter.sources,
            authorize_artifact=self.adapter.authorize_artifact,xlsx_renderer=render)
        artifact=original.generate(ctx,document,'xlsx')
        if digest(artifact.raw) != captured['sha256']:
            raise ValueError('PREVIEW_BYTES_NOT_SAME_RENDITION')
        fresh=self.projection.build(ctx,period,records,lesson_ref=lesson_ref)
        if fresh != report:
            raise ValueError('REPORT_CHANGED_DURING_RENDITION')
        exported=original.export_ephemeral(ctx,artifact,journal=journal)
        # Exclusive existing Journal writes: no second file/Artifact owner.
        report_ref=journal.artifact(f'reports/weekly-v{version}.json',report)
        readable_ref=journal.artifact(f'reports/weekly-v{version}.md',render_markdown(report).encode())
        previews=tuple(journal.artifact(f'previews/{artifact.artifact_id}-{n}.png',raw)
            for n,raw in enumerate(captured['previews'],1))
        physical=(journal.root/exported['file']['ref']).read_bytes()
        if digest(physical) != artifact.content_sha256:
            raise ValueError('EXPORTED_REPORT_BYTES_CHANGED')
        original.verify(ctx,artifact,'READ')
        receipt=dict(schema='C17_C12_LOCAL_WEEKLY_RENDITION_V1',
            file_validation='PASS_REAL_LOCAL_BYTES',authority_validation='PASS_OFFLINE_ONLY_SYNTHETIC',
            artifact=exported,report=report_ref,readable_summary=readable_ref,previews=list(previews),
            report_sha256=report['report_sha256'],document_sha256=digest(document.envelope()),
            sources=[asdict(a) for a in document.sources],deduplication=report['deduplication'],
            coverage_gaps=report['coverage_gaps'],external_send='NOT_ASSEMBLED',
            real_usage='NOT_RUN',learning_benefit='NOT_EVALUATED',coordination_tax_reduction='NOT_ESTABLISHED')
        return dict(receipt=receipt,artifact=artifact,document=document,report=report)


# ---------------------------------------------------------------------------
# W19-REPORT-02: one authorized member export, then a pure Studio aggregation
#
# What this adds and what it does not
# -----------------------------------
# The ordinary ``build`` is an exact *member scope* projection: the record's
# member, audience and purpose must equal the caller's context, so a Studio boss
# who runs ``build`` with their own context is refused (G19). Two ways out are
# forbidden and stay refused here: reading every member through the boss
# context, and relabelling a boss context with a member id. Both are identity
# substitution, and neither becomes a report.
#
# This section therefore adds the *explicit subject* path instead:
#
# * ``build_member_export`` never impersonates a member and never relaxes
#   ``build``. The subject is a separate field from the actor, the actor is the
#   real requester, and a self-export (actor == subject) is refused because that
#   is the ordinary member path, not an export.
# * authorization is not invented here. It is the original M03 owner's
#   ``ReportExportGrant`` (W19-REPORT-05), which is issuer-registered, actor and
#   subject separated, anchor pinned, period bounded, purpose and audience
#   fixed, and time fenced. A copied, re-keyed or caller-built object is not a
#   grant, and this module issues none of its own.
# * the read is the original L1 owner's own: the minimal projection
#   (``read_authorized_report_record``, W19-REPORT-06) proves the exact row, its
#   revision, its version and its digest are the ones the grant named, and the
#   document is read through the same unchanged ``read_message`` guard. The
#   document itself must still hash to the granted ``content_sha256``, so the
#   source owner cannot substitute a body after the Owner pinned it.
# * aggregation is pure. ``build_studio_report`` consumes exports this module
#   already issued, re-checks that every grant and every owner context is still
#   current, and only then merges. It opens no source, writes no task, no Skill,
#   no Outbox and no file, and it never overwrites an earlier revision.
#
# What is still missing (carried as HOLD, never as an accepted capability)
# -----------------------------------------------------------------------
# D11 is not accepted. The original Studio boss role policy, the production
# report-purpose policy, the production issuer and the approved weekly-report
# Task are absent from this source, so every export is ``SYNTHETIC_ISOLATED``
# and a production claim is refused rather than assumed. The business field
# vocabulary below is the *only* thing a member export can carry: it is closed,
# it contains no private body, prompt or reasoning name, and an unprojectable
# request is a HOLD instead of a silently missing fact.
# ---------------------------------------------------------------------------
EXPORT_SCHEMA = 'AUTHORIZED_MEMBER_REPORT_EXPORT_V1'
STUDIO_SCHEMA = 'AUTHORIZED_STUDIO_REPORT_V1'
MEMBER_REPORT_KIND = 'MEMBER_WEEKLY'
STUDIO_REPORT_KIND = 'STUDIO_WEEKLY'
INVENTORY_KIND = 'report_inventory'
#: The closed business sections one member export may carry. There is no
#: wildcard, no field path and no private payload name anywhere in this tuple.
SECTIONS = ('coordination', 'learning', 'projects', 'tasks', 'usage', 'work_time')
ANCHOR_FIELDS = ('source_ref', 'message_ref', 'source_version',
                 'message_revision', 'content_sha256')
#: Coarsest-wins ordering used when several members disagree about coverage.
COVERAGE_RANK = ('COMPLETE', 'INCOMPLETE', 'SELECTED_OBSERVATIONS_ONLY', 'UNKNOWN')

#: export -> the exact objects that produced it. A weak table, not a cache: the
#: export dies with its last reference and nothing here is a durable permission.
_EXPORTS = weakref.WeakKeyDictionary()


class ReportExportHold(PermissionError):
    """Original Owner evidence is missing, stale or changed. No export produced."""


class ReportExportRefused(PermissionError):
    """The exact request is not covered by the supplied grant. No export produced."""


def _report_contract():
    """Deferred import: runtime_context reaches back into ``xcsoa_runtime.auth``."""
    from m03_registration import runtime_context
    return runtime_context


def _export_now_ms(authority):
    """The original owner's own trusted clock, never a caller supplied "now"."""
    clock = getattr(authority, 'clock', None)
    reader = getattr(clock, 'now', None)
    if not callable(reader):
        raise ReportExportHold('EXPORT_TRUSTED_CLOCK_REQUIRED')
    seconds = reader()
    if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds < 0:
        raise ReportExportHold('EXPORT_TRUSTED_CLOCK_INVALID')
    return int(seconds * 1000)


def _export_authority(source_owner):
    """The original M03 authority the L1 owner was assembled with.

    The store is the only party that can answer this: it resolves the authority
    from its own prebound gate. A caller cannot hand in a second authority, and
    a duck-typed ``validate -> True`` port is never the issuer.
    """
    from xcsoa_runtime.auth import InboundAuthority
    gate = getattr(source_owner, 'authorize', None)
    authority = None
    for candidate in (getattr(source_owner, 'authority', None),
                      getattr(gate, '_inbound', None),
                      getattr(getattr(gate, '__self__', None), '_inbound', None),
                      getattr(gate, '__self__', None)):
        if type(candidate) is InboundAuthority:
            authority = candidate
            break
    if authority is None:
        raise ReportExportHold('EXPORT_ORIGINAL_M03_AUTHORITY_REQUIRED')
    for name in ('read_authorized_report_record', 'read_message'):
        if not callable(getattr(source_owner, name, None)):
            raise ReportExportHold('EXPORT_L1_OWNER_PORT_REQUIRED')
    return authority


def _sha256_text(text):
    import hashlib
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _anchor_dict(anchor):
    return {name: getattr(anchor, name) for name in ANCHOR_FIELDS}


def _document_member(kind, body):
    return body.get('assignee_id') if kind == 'task_snapshot' else body.get('member_id')


def _check_l1_projection(record, grant, anchor, subject_member_id):
    """The minimal projection must describe this actor, subject, grant and row."""
    fields = dict(getattr(record, 'fields', ()) or ())
    if getattr(record, 'actor_id', None) != grant.actor_id:
        raise ReportExportRefused('EXPORT_L1_ACTOR_MISMATCH')
    if getattr(record, 'subject_member_id', None) != subject_member_id:
        raise ReportExportRefused('EXPORT_L1_SUBJECT_MISMATCH')
    if getattr(record, 'grant_digest', None) != grant.digest():
        raise ReportExportHold('EXPORT_L1_GRANT_MISMATCH')
    for name, expected in (('member_id', subject_member_id),
                           ('content_sha256', anchor.content_sha256),
                           ('message_revision', anchor.message_revision),
                           ('source_version', anchor.source_version),
                           ('source_ref', anchor.source_ref),
                           ('message_ref', anchor.message_ref)):
        if name in fields and fields[name] != expected:
            raise ReportExportHold('EXPORT_L1_' + name.upper() + '_CHANGED')
    return fields


def _read_document(source_owner, request_ctx, locator, anchor):
    """Read the exact row through the unchanged L1 guard, then verify the pin."""
    row = source_owner.read_message(request_ctx, locator.source_ref,
                                   locator.message_ref)
    if type(row) is not dict or type(row.get('content')) is not str:
        raise ReportExportRefused('EXPORT_SOURCE_DOCUMENT_UNAVAILABLE')
    text = row['content']
    if _sha256_text(text) != anchor.content_sha256:
        raise ReportExportHold('EXPORT_SOURCE_CONTENT_CHANGED')
    try:
        body = json.loads(text)
    except ValueError:
        raise ReportExportHold('EXPORT_SOURCE_DOCUMENT_UNREADABLE') from None
    if type(body) is not dict:
        raise ReportExportHold('EXPORT_SOURCE_DOCUMENT_UNREADABLE')
    return body


def _inventory_of(bodies, period):
    """The one declared coverage document, or an explicit 'not declared'."""
    if len(bodies) > 1:
        raise ReportExportHold('EXPORT_SINGLE_INVENTORY_REQUIRED')
    inventory = bodies[0] if bodies else {}
    coverage = inventory.get('coverage')
    window = (inventory.get('period_start') == period.start
              and inventory.get('period_end') == period.end)
    return inventory, coverage if type(coverage) is dict else {}, window


def _domain_complete(period, inventory, declared, window, domain, kind, rows, key):
    ids = _unique(rows, key)
    listed = inventory.get(domain + '_ids')
    complete = bool(window) and declared.get(domain) == 'COMPLETE'
    if complete and (type(listed) is not list
                     or any(type(x) is not str for x in listed)
                     or len(listed) != len(set(listed))):
        raise ReportExportHold('EXPORT_INVALID_DECLARED_INVENTORY')
    return complete and set(listed) == ids, window


def _coverage_state(complete, window):
    if complete:
        return 'COMPLETE'
    return 'INCOMPLETE' if window else 'UNKNOWN'


def _member_sections(store, period, inventory, declared, window):
    """Project the six closed sections out of the member's own documents."""
    usage_rows = store['provider_usage_receipt']
    interval_rows = store['active_work_interval']
    event_rows = store['coordination_event']
    usage_complete, _ = _domain_complete(
        period, inventory, declared, window, 'usage',
        'provider_usage_receipt', [row for row, _a in usage_rows], 'request_id')
    activity_complete, _ = _domain_complete(
        period, inventory, declared, window, 'activity',
        'active_work_interval', [row for row, _a in interval_rows], 'interval_id')
    coordination_complete, _ = _domain_complete(
        period, inventory, declared, window, 'coordination',
        'coordination_event', [row for row, _a in event_rows], 'event_id')

    tasks = [_task(row, anchor, ([body for body, _a in interval_rows], period))
             for row, anchor in store['task_snapshot']]
    _unique(tasks, 'task_ref')
    projects = []
    for row, anchor in store['project_snapshot']:
        projects.append({k: row.get(k) for k in
                         ('project_ref', 'status', 'phase', 'blockers')})
        projects[-1]['source_bindings'] = [anchor]
    _unique(projects, 'project_ref')
    learning = []
    for row, anchor in store['learning_observation']:
        if (row.get('correctness') not in ('CORRECT', 'INCORRECT', 'UNDETERMINED')
                or row.get('independence') not in ('INDEPENDENT', 'ASSISTED', 'UNKNOWN')
                or row.get('assessment_type') not in ('GUIDED', 'RETRIEVAL', 'TRANSFER')):
            raise ReportExportHold('EXPORT_EXPLICIT_LEARNING_OBSERVATION_REQUIRED')
        learning.append({k: row.get(k) for k in
                         ('observation_id', 'correctness', 'independence',
                          'assessment_type')})
        learning[-1]['source_bindings'] = [anchor]
    _unique(learning, 'observation_id')
    counts = Counter()
    for row, _anchor in store['coordination_event']:
        if row.get('event_type') not in TAX_KINDS:
            raise ReportExportHold('EXPORT_COORDINATION_EVENT_TYPE_REQUIRED')
        counts[row['event_type']] += 1

    coverage = {
        'tasks': 'SELECTED_OBSERVATIONS_ONLY',
        'projects': 'SELECTED_OBSERVATIONS_ONLY',
        'learning': 'SELECTED_OBSERVATIONS_ONLY',
        'usage': _coverage_state(usage_complete, window),
        'work_time': _coverage_state(activity_complete, window),
        'coordination': _coverage_state(coordination_complete, window)}
    unknowns = []
    if not window:
        unknowns.append('MEMBER_REPORT_INVENTORY_UNKNOWN')
    if not usage_complete:
        unknowns.append('USAGE_TOTAL_UNKNOWN')
    if not activity_complete:
        unknowns.append('ACTIVE_HOURS_TOTAL_UNKNOWN')
    if not coordination_complete:
        unknowns.append('COORDINATION_TOTAL_UNKNOWN')
    sections = {
        'tasks': tuple(tasks),
        'projects': tuple(projects),
        'learning': tuple(learning),
        'coordination': dict(observed_counts={k: counts[k] for k in TAX_KINDS},
                             totals=({k: counts[k] for k in TAX_KINDS}
                                     if coordination_complete else None),
                             coverage=coverage['coordination']),
        'usage': dict(_usage([row for row, _a in usage_rows], usage_complete)),
        'work_time': dict(_hours([row for row, _a in interval_rows], period,
                                 activity_complete))}
    return sections, coverage, tuple(unknowns)


def _build_member_export(projection, request_ctx, period, records, *,
                         subject_member_id, export_grant, source_owner):
    """One explicit-subject export, or a uniform refusal. Never a body leak."""
    contract = _report_contract()
    if type(export_grant) is not contract.ReportExportGrant:
        raise ReportExportHold('EXPORT_GRANT_OBJECT_REQUIRED')
    if type(request_ctx) is not AuthContext:
        raise ReportExportHold('EXPORT_REQUEST_CONTEXT_REQUIRED')
    if type(period) is not ReportPeriod:
        raise ReportExportHold('EXPORT_PERIOD_REQUIRED')
    if type(records) is not tuple or not records:
        raise ReportExportHold('EXPORT_SELECTION_REQUIRED')
    if not identifier(subject_member_id) \
            or subject_member_id != export_grant.subject_member_id:
        raise ReportExportRefused('EXPORT_SUBJECT_MISMATCH')
    if (request_ctx.principal_id != export_grant.actor_id
            or request_ctx.member_id != export_grant.actor_id):
        raise ReportExportRefused('EXPORT_ACTOR_MISMATCH')
    if export_grant.actor_id == export_grant.subject_member_id:
        # A member reporting themselves is the ordinary ``build`` path; an
        # export exists precisely so an actor never borrows the subject.
        raise ReportExportRefused('EXPORT_SUBJECT_SUBSTITUTION')
    if (period.start, period.end) != (export_grant.period_start,
                                     export_grant.period_end):
        raise ReportExportRefused('EXPORT_PERIOD_NOT_GRANTED')
    authority = _export_authority(source_owner)
    now = _export_now_ms(authority)
    if not contract.report_export_grant_is_current(export_grant, now_ms=now):
        raise ReportExportHold('EXPORT_GRANT_NOT_CURRENT')
    if authority.context_origin(request_ctx) != 'OWNER_OPERATION':
        raise ReportExportRefused('EXPORT_CURRENT_OWNER_CONTEXT_REQUIRED')
    if not authority.validate_owner_operation_context(
            request_ctx, operation='READ', object_ref=request_ctx.conversation_ref):
        raise ReportExportHold('EXPORT_CURRENT_OWNER_CONTEXT_REQUIRED')
    if not request_ctx.authenticated_at <= now < request_ctx.expires_at:
        raise ReportExportHold('EXPORT_CONTEXT_EXPIRED')

    selected = []
    seen = set()
    for entry in records:
        if type(entry) not in (tuple, list) or len(entry) != 2:
            raise ReportExportHold('EXPORT_SELECTION_REQUIRED')
        kind, locator = entry
        if kind not in KINDS or type(locator) is not SourceLocator:
            raise ReportExportHold('EXPORT_SOURCE_KIND_REQUIRED')
        anchor = export_grant.covering_anchor(locator.source_ref,
                                              locator.message_ref)
        if anchor is None:
            raise ReportExportRefused('EXPORT_SOURCE_NOT_GRANTED')
        identity = (locator.source_ref, locator.message_ref)
        if identity in seen:
            raise ReportExportRefused('EXPORT_SOURCE_REPEATED')
        seen.add(identity)
        selected.append((kind, locator, anchor))
    granted = {(a.source_ref, a.message_ref)
               for a in export_grant.source_anchors}
    if granted != seen:
        # An export that quietly left a granted source out would publish a
        # partial week as if it were the granted one.
        raise ReportExportRefused('EXPORT_SOURCE_SELECTION_NOT_EXACT')

    grouped = defaultdict(list)
    bindings = []
    for kind, locator, anchor in selected:
        record = source_owner.read_authorized_report_record(
            request_ctx, locator.source_ref, locator.message_ref,
            expected_kind=MEMBER_REPORT_KIND, export_grant=export_grant,
            export_authority=authority)
        _check_l1_projection(record, export_grant, anchor, subject_member_id)
        body = _read_document(source_owner, request_ctx, locator, anchor)
        if body.get('kind') != kind:
            raise ReportExportRefused('EXPORT_SOURCE_KIND_MISMATCH')
        if _document_member(kind, body) != subject_member_id:
            raise ReportExportRefused('EXPORT_SOURCE_SUBJECT_MISMATCH')
        if not period.contains(body.get('observed_at')):
            raise ReportExportRefused('EXPORT_SOURCE_OUTSIDE_PERIOD')
        grouped[kind].append((body, _anchor_dict(anchor)))
        bindings.append(_anchor_dict(anchor))

    inventory, declared, window = _inventory_of(
        [body for body, _anchor in grouped[INVENTORY_KIND]], period)
    sections, coverage, unknowns = _member_sections(
        grouped, period, inventory, declared, window)
    payload = dict(schema=EXPORT_SCHEMA, report_kind=MEMBER_REPORT_KIND,
                   member_id=subject_member_id, period=period.as_dict(),
                   fields=sections, coverage=coverage, unknowns=list(unknowns),
                   source_bindings=[dict(a) for a in bindings],
                   policy_ref=export_grant.policy_ref,
                   policy_version=export_grant.policy_version,
                   grant_digest=export_grant.digest(),
                   qualification=export_grant.qualification)
    export = AuthorizedMemberReportExport(
        member_id=subject_member_id, period=period, fields=sections,
        coverage=coverage, unknowns=unknowns, source_bindings=tuple(bindings),
        policy_ref=export_grant.policy_ref,
        policy_version=export_grant.policy_version,
        grant_digest=export_grant.digest(),
        qualification=export_grant.qualification,
        export_sha256=digest(payload), checked_at_ms=now,
        expires_at_ms=export_grant.expires_at_ms, issuer=export_grant.issuer)
    _EXPORTS[export] = dict(grant=export_grant, ctx=request_ctx,
                            authority=authority, source_owner=source_owner)
    return export


def _sum_tokens(usages):
    tokens = {}
    for key in ('prompt_tokens', 'completion_tokens', 'reasoning_tokens'):
        totals = [u['tokens'][key]['total'] for u in usages]
        known = all(type(value) is int for value in totals)
        tokens[key] = dict(
            total=sum(totals) if known else None,
            status='OBSERVED' if known else 'UNKNOWN',
            observed_subtotal=sum((u['tokens'][key]['observed_subtotal'] or 0)
                                  for u in usages),
            observed_requests=sum(u['tokens'][key]['observed_requests']
                                  for u in usages),
            unknown_requests=sum(u['tokens'][key]['unknown_requests']
                                 for u in usages))
    total_tokens = (tokens['prompt_tokens']['total']
                    + tokens['completion_tokens']['total']
                    if all(tokens[key]['total'] is not None
                           for key in ('prompt_tokens', 'completion_tokens'))
                    else None)
    return tokens, total_tokens


def _sum_cost(usages):
    observed = defaultdict(Decimal)
    for usage in usages:
        for currency, amount in usage['cost']['observed_subtotal_by_currency'].items():
            observed[currency] += Decimal(str(amount))
    complete = all(usage['cost']['total_by_currency'] is not None
                   for usage in usages)
    totals = None
    if complete:
        merged = defaultdict(Decimal)
        for usage in usages:
            for currency, amount in usage['cost']['total_by_currency'].items():
                merged[currency] += Decimal(str(amount))
        totals = {currency: str(sum_value)
                  for currency, sum_value in sorted(merged.items())}
    return dict(status='OBSERVED' if complete else 'UNKNOWN',
                total_by_currency=totals,
                observed_subtotal_by_currency={c: str(v)
                                               for c, v in sorted(observed.items())},
                unknown_requests=sum(u['cost']['unknown_requests'] for u in usages),
                estimated_cost='NOT_COMPUTED')


def _sum_usage(exports):
    usages = [export.fields['usage'] for export in exports]
    tokens, total_tokens = _sum_tokens(usages)
    attribution = Counter()
    for usage in usages:
        for item in usage['attribution']:
            attribution[(item['provider'], item['model'])] += item['requests']
    return dict(selected_receipt_count=sum(u['selected_receipt_count'] for u in usages),
                total_request_count=(sum(u['total_request_count'] for u in usages)
                                     if all(u['total_request_count'] is not None
                                            for u in usages) else None),
                request_inventory_complete=all(u['request_inventory_complete']
                                               for u in usages),
                completed_requests=sum(u['completed_requests'] for u in usages),
                incomplete_requests=sum(u['incomplete_requests'] for u in usages),
                unknown_usage_requests=sum(u['unknown_usage_requests'] for u in usages),
                tokens=tokens, reasoning_semantics='SUBSET_OF_COMPLETION_NEVER_ADD_TO_TOTAL',
                total_tokens=total_tokens, cost=_sum_cost(usages),
                attribution=[dict(provider=provider, model=model, requests=count)
                             for (provider, model), count in sorted(attribution.items())])


def _sum_hours(exports):
    blocks = [export.fields['work_time'] for export in exports]
    observed = [block['observed_active_hours'] for block in blocks]
    totals = [block['actual_active_hours'] for block in blocks]
    observed_known = all(type(value) in (int, float) for value in observed)
    known = all(type(value) in (int, float) for value in totals)
    return dict(observed_active_hours=sum(observed) if observed_known else None,
                actual_active_hours=sum(totals) if known else None,
                actual_active_hours_status='OBSERVED' if known else 'UNKNOWN',
                coverage=('COMPLETE' if all(block['coverage'] == 'COMPLETE'
                                            for block in blocks)
                          else 'SELECTED_OBSERVATIONS_ONLY'),
                method='UNION_OF_CLIPPED_OBSERVED_INTERVALS',
                controller_active_seconds='AGENT_EXECUTION_NOT_MEMBER_WORK')


def _worst(states):
    return max(states, key=COVERAGE_RANK.index)


def _build_studio_report(projection, request_ctx, period, exports, *,
                         report_policy):
    """Pure aggregation over issued exports; no source, task, Skill or send."""
    contract = _report_contract()
    if type(report_policy) is not contract.ReportExportPolicy:
        raise ReportExportHold('STUDIO_POLICY_OBJECT_REQUIRED')
    if not report_policy.cross_member:
        raise ReportExportRefused('STUDIO_CROSS_MEMBER_POLICY_REQUIRED')
    if STUDIO_REPORT_KIND not in report_policy.allowed_kinds:
        raise ReportExportRefused('STUDIO_REPORT_KIND_REQUIRED')
    visible = report_policy.fields_for(STUDIO_REPORT_KIND)
    if not visible or not set(visible) <= set(SECTIONS):
        raise ReportExportHold('STUDIO_FIELD_NOT_PROJECTABLE')
    if type(request_ctx) is not AuthContext:
        raise ReportExportHold('STUDIO_REQUEST_CONTEXT_REQUIRED')
    if type(period) is not ReportPeriod:
        raise ReportExportHold('STUDIO_PERIOD_REQUIRED')
    if (period.start, period.end) != (report_policy.period_start,
                                     report_policy.period_end):
        raise ReportExportRefused('STUDIO_PERIOD_NOT_GRANTED')
    if type(exports) is not tuple or not exports:
        raise ReportExportHold('STUDIO_EXPORTS_REQUIRED')
    if request_ctx.principal_id != request_ctx.member_id:
        raise ReportExportRefused('STUDIO_REQUESTER_SUBSTITUTION')

    bound = []
    for export in exports:
        if type(export) is not AuthorizedMemberReportExport:
            raise ReportExportHold('STUDIO_EXPORT_OBJECT_REQUIRED')
        record = _EXPORTS.get(export)
        if record is None:
            raise ReportExportRefused('STUDIO_EXPORT_NOT_ISSUED_HERE')
        bound.append(record)
    authority = bound[0]['authority']
    now = _export_now_ms(authority)
    if authority.context_origin(request_ctx) != 'OWNER_OPERATION':
        raise ReportExportRefused('STUDIO_CURRENT_OWNER_CONTEXT_REQUIRED')
    if not authority.validate_owner_operation_context(
            request_ctx, operation='READ', object_ref=request_ctx.conversation_ref):
        raise ReportExportHold('STUDIO_CURRENT_OWNER_CONTEXT_REQUIRED')

    members = []
    for export, record in zip(exports, bound):
        grant = record['grant']
        if record['authority'] is not authority:
            raise ReportExportHold('STUDIO_ONE_OWNER_REQUIRED')
        if export.member_id in [m for m in members]:
            raise ReportExportRefused('STUDIO_DUPLICATE_MEMBER')
        # Every export is re-checked now: a revoked role, an expired grant or a
        # changed owner context is not "still good enough for aggregation".
        if not authority.validate_owner_operation_context(
                record['ctx'], operation='READ',
                object_ref=record['ctx'].conversation_ref):
            raise ReportExportHold('STUDIO_EXPORT_CONTEXT_NOT_CURRENT')
        if not contract.report_export_grant_is_current(grant, now_ms=now):
            raise ReportExportHold('STUDIO_GRANT_NOT_CURRENT')
        if now >= export.expires_at_ms:
            raise ReportExportHold('STUDIO_EXPORT_EXPIRED')
        if export.member_id != grant.subject_member_id:
            raise ReportExportRefused('STUDIO_EXPORT_SUBJECT_MISMATCH')
        if tuple(grant.source_namespace) != tuple(bound[0]['grant'].source_namespace):
            raise ReportExportRefused('STUDIO_SOURCE_NAMESPACE_MIXED')
        if grant.purpose != report_policy.purpose:
            raise ReportExportRefused('STUDIO_PURPOSE_MISMATCH')
        if export.qualification != exports[0].qualification:
            raise ReportExportRefused('STUDIO_QUALIFICATION_MIXED')
        if (export.period.start, export.period.end) != (period.start, period.end):
            raise ReportExportRefused('STUDIO_PERIOD_NOT_GRANTED')
        members.append(export.member_id)

    merged = {'tasks': {}, 'projects': {}, 'learning': {}}
    identities = {'tasks': 'task_ref', 'projects': 'project_ref',
                  'learning': 'observation_id'}
    for export in exports:
        for section, key in identities.items():
            for row in export.fields[section]:
                identity = row[key]
                candidate = dict(row, member_id=export.member_id)
                previous = merged[section].get(identity)
                if previous is not None and canonical(previous) != canonical(candidate):
                    raise ReportExportRefused(
                        'STUDIO_FACT_CONFLICT:' + key + ':' + str(identity))
                merged[section][identity] = candidate

    coordination_counts = Counter()
    coordination_totals = Counter()
    totals_known = True
    for export in exports:
        block = export.fields['coordination']
        coordination_counts.update(block['observed_counts'])
        if block['totals'] is None:
            totals_known = False
        else:
            coordination_totals.update(block['totals'])
    usage = _sum_usage(exports)
    hours = _sum_hours(exports)
    all_facts = {
        'tasks': tuple(merged['tasks'][identity] for identity in sorted(merged['tasks'])),
        'projects': tuple(merged['projects'][identity]
                          for identity in sorted(merged['projects'])),
        'learning': tuple(merged['learning'][identity]
                          for identity in sorted(merged['learning'])),
        'coordination': dict(
            observed_counts={k: coordination_counts[k] for k in TAX_KINDS},
            totals=({k: coordination_totals[k] for k in TAX_KINDS}
                    if totals_known else None),
            coverage=('COMPLETE' if totals_known else 'INCOMPLETE')),
        'usage': usage,
        'work_time': hours}
    # Only the sections this exact policy revision publishes. A section the
    # policy does not name is absent, not zero-filled.
    facts = {section: all_facts[section] for section in SECTIONS if section in visible}
    coverage = {
        section: _worst([export.coverage[section] for export in exports])
        for section in SECTIONS if section in visible}
    unknowns = []
    for export in exports:
        for reason in export.unknowns:
            if reason in unknowns:
                continue
            if reason == 'USAGE_TOTAL_UNKNOWN' and 'usage' not in facts:
                continue
            if reason == 'ACTIVE_HOURS_TOTAL_UNKNOWN' and 'work_time' not in facts:
                continue
            if reason == 'COORDINATION_TOTAL_UNKNOWN' and 'coordination' not in facts:
                continue
            unknowns.append(reason)
    if ('usage' in facts and usage['total_tokens'] is None
            and 'USAGE_TOTAL_UNKNOWN' not in unknowns):
        unknowns.append('USAGE_TOTAL_UNKNOWN')
    if ('work_time' in facts and hours['actual_active_hours'] is None
            and 'ACTIVE_HOURS_TOTAL_UNKNOWN' not in unknowns):
        unknowns.append('ACTIVE_HOURS_TOTAL_UNKNOWN')
    if ('coordination' in facts and not totals_known
            and 'COORDINATION_TOTAL_UNKNOWN' not in unknowns):
        unknowns.append('COORDINATION_TOTAL_UNKNOWN')

    bindings = []
    for export in exports:
        for anchor in export.source_bindings:
            entry = dict(anchor, member_id=export.member_id)
            if entry not in bindings:
                bindings.append(entry)
    document = dict(
        schema=STUDIO_SCHEMA, report_kind=STUDIO_REPORT_KIND,
        evidence_class=exports[0].qualification, period=period.as_dict(),
        revision=report_policy.version,
        revision_policy='NEW_DOCUMENT_NEVER_OVERWRITES',
        policy=dict(ref=report_policy.policy_ref, version=report_policy.version,
                    fingerprint=report_policy.fingerprint(),
                    approval_anchor=report_policy.approval_anchor),
        members=tuple(dict(member_id=export.member_id,
                           export_sha256=export.export_sha256,
                           grant_digest=export.grant_digest,
                           policy_ref=export.policy_ref,
                           source_refs=tuple(sorted({a['source_ref']
                                                     for a in export.source_bindings})))
                      for export in exports),
        facts=facts, coverage=coverage, unknowns=tuple(unknowns),
        separation=dict(facts='SOURCE_SUPPLIED_OBSERVATIONS',
                        inference='NOT_PRODUCED', recommendation='NOT_PRODUCED'),
        source_bindings=tuple(bindings),
        side_effects=dict(task_mutation='NONE', active_skill_mutation='NONE',
                          external_send='NOT_ASSEMBLED', upload='NOT_ASSEMBLED'))
    report = AuthorizedReportProjection(
        period=period, revision=report_policy.version,
        evidence_class=exports[0].qualification, members=document['members'],
        facts=facts, coverage=coverage, unknowns=tuple(unknowns),
        source_bindings=tuple(bindings),
        policy_ref=report_policy.policy_ref,
        policy_version=report_policy.version,
        policy_fingerprint=report_policy.fingerprint(),
        approval_anchor=report_policy.approval_anchor,
        report_sha256=digest(document))
    return report


@dataclass(frozen=True, eq=False)
class AuthorizedMemberReportExport:
    """One member's authorizeable report slice, held by the export issuer.

    ``member_id`` is the data subject, which is deliberately *not* the actor and
    never derived from the caller's context id. ``fields`` is a closed projection
    of the six business sections; ``unknown`` facts stay ``None``/UNKNOWN instead
    of becoming zero. The object is ``eq=False`` and registered in a weak table,
    so a copy or a re-built dataclass is not an export.
    """
    member_id: str
    period: ReportPeriod
    fields: dict
    coverage: dict
    unknowns: tuple
    source_bindings: tuple
    policy_ref: str
    policy_version: int
    grant_digest: str
    qualification: str
    export_sha256: str
    checked_at_ms: int
    expires_at_ms: int
    issuer: object = field(repr=False, compare=False, default=None)

    def as_facts(self):
        """JSON-safe projection; carries no private body, prompt or reasoning."""
        return dict(schema=EXPORT_SCHEMA, report_kind=MEMBER_REPORT_KIND,
                    member_id=self.member_id, period=self.period.as_dict(),
                    fields=self.fields, coverage=self.coverage,
                    unknowns=list(self.unknowns),
                    source_bindings=[dict(a) for a in self.source_bindings],
                    policy_ref=self.policy_ref,
                    policy_version=self.policy_version,
                    grant_digest=self.grant_digest,
                    qualification=self.qualification)


@dataclass(frozen=True, eq=False)
class AuthorizedReportProjection:
    """The Studio weekly projection: facts separated from inference/recommendation.

    It is a document, not a permission: it opens no source, sends nothing, and
    carries ``NOT_PRODUCED`` for inference and recommendation rather than mixing
    them into the observed facts.
    """
    period: ReportPeriod
    revision: int
    evidence_class: str
    members: tuple
    facts: dict
    coverage: dict
    unknowns: tuple
    source_bindings: tuple
    policy_ref: str
    policy_version: int
    policy_fingerprint: str
    approval_anchor: str
    report_sha256: str

    def as_dict(self):
        return dict(schema=STUDIO_SCHEMA, report_kind=STUDIO_REPORT_KIND,
                    evidence_class=self.evidence_class,
                    period=self.period.as_dict(), revision=self.revision,
                    revision_policy='NEW_DOCUMENT_NEVER_OVERWRITES',
                    policy=dict(ref=self.policy_ref, version=self.policy_version,
                                fingerprint=self.policy_fingerprint,
                                approval_anchor=self.approval_anchor),
                    members=[dict(m) for m in self.members], facts=self.facts,
                    coverage=self.coverage, unknowns=list(self.unknowns),
                    separation=dict(facts='SOURCE_SUPPLIED_OBSERVATIONS',
                                    inference='NOT_PRODUCED',
                                    recommendation='NOT_PRODUCED'),
                    source_bindings=[dict(a) for a in self.source_bindings],
                    side_effects=dict(task_mutation='NONE',
                                      active_skill_mutation='NONE',
                                      external_send='NOT_ASSEMBLED',
                                      upload='NOT_ASSEMBLED'),
                    report_sha256=self.report_sha256)
