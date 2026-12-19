"""Read-only member report inventory: real facts in, projection records out.

This module adds **no** source, ACL, database, scheduler or projection of its
own. The original StudioReportProjection/事实投影 Owner keeps every fact and
every disclosure decision; a caller may only hand in facts it has already
authorized for one member, one explicit period and one purpose.

What it does:

* accepts only ``AuthorizedFact`` entries (kind + exact L1 ``SourceLocator`` +
  the already-read document) for the *current* member context;
* refuses a foreign member/audience/purpose record instead of filtering it
  silently (a denied record must never become a quietly missing one);
* de-duplicates exact locator replays and conflicting identities instead of
  picking a newest value;
* maps provider usage documents only through the existing
  ``worktrace_usage`` field adapter and reports UNKNOWN usage as UNKNOWN -
  never as zero;
* reports inventory completeness from an exact declared-id comparison, so
  "the scan covered the whole week" is never assumed.

A returned ``ReportInventorySnapshot.records`` is exactly what
``StudioReportProjection.build(ctx, period, records)`` consumes.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json

from integration.business_b.worktrace_usage_adapter import worktrace_usage
from xcsoa_runtime.auth import AuthContext
from xcsoa_runtime.business.coordination.p6_coordination import SourceLocator
from xcsoa_runtime.business.studio.studio_reporting import KINDS, ReportPeriod

DOMAIN_KINDS = {
    'provider_usage_receipt': 'usage',
    'active_work_interval': 'activity',
    'coordination_event': 'coordination',
}
IDENTITY_FIELDS = {
    'provider_usage_receipt': 'request_id',
    'active_work_interval': 'interval_id',
    'coordination_event': 'event_id',
}
COVERAGE_DOMAINS = ('usage', 'activity', 'coordination')
# Only an observed active interval is member work time. Wall-clock elapsed,
# agent execution or controller uptime must never be relabelled as hours.
WORK_BASIS = 'OBSERVED_ACTIVE_INTERVAL'


@dataclass(frozen=True)
class AuthorizedFact:
    """One already-authorized L1 fact, supplied by the original read owner."""
    kind: str
    locator: SourceLocator
    document: dict

    def checked(self):
        if self.kind not in KINDS or self.kind == 'report_inventory':
            raise ValueError('REPORT_SOURCE_KIND_REQUIRED')
        if type(self.locator) is not SourceLocator:
            raise ValueError('EXACT_SOURCE_LOCATOR_REQUIRED')
        if type(self.document) is not dict or self.document.get('kind') != self.kind:
            raise ValueError('AUTHORIZED_FACT_DOCUMENT_REQUIRED')
        return self


@dataclass(frozen=True)
class AuthorizedInventory:
    """The single declared coverage document for this period, already read."""
    locator: SourceLocator
    document: dict

    def checked(self):
        if type(self.locator) is not SourceLocator:
            raise ValueError('EXACT_SOURCE_LOCATOR_REQUIRED')
        if type(self.document) is not dict or self.document.get('kind') != 'report_inventory':
            raise ValueError('REPORT_INVENTORY_DOCUMENT_REQUIRED')
        return self


@dataclass(frozen=True)
class AuthorizedSources:
    """Caller-supplied, already-authorized inputs. Never a source of authority."""
    facts: tuple
    inventory: AuthorizedInventory | None = None

    def checked(self):
        if type(self.facts) is not tuple:
            raise ValueError('AUTHORIZED_FACT_INVENTORY_REQUIRED')
        for fact in self.facts:
            if type(fact) is not AuthorizedFact:
                raise ValueError('AUTHORIZED_FACT_REQUIRED')
        if self.inventory is not None and type(self.inventory) is not AuthorizedInventory:
            raise ValueError('REPORT_INVENTORY_REQUIRED')


@dataclass(frozen=True)
class ReportInventorySnapshot:
    """Exact projection inputs plus what is *not* proven, never a zero stand-in."""
    period: dict
    records: tuple
    coverage: dict
    declared_ids: dict
    observed_ids: dict
    missing_ids: dict
    unlisted_ids: dict
    usage: dict
    usage_unknown: tuple
    unknown: tuple
    complete: bool
    evidence_class: str = 'AUTHORIZED_SOURCE_INVENTORY_ONLY'

    def as_dict(self):
        return dict(period=self.period, coverage=self.coverage,
                    declared_ids=self.declared_ids, observed_ids=self.observed_ids,
                    missing_ids=self.missing_ids, unlisted_ids=self.unlisted_ids,
                    usage={key: dict(value) for key, value in self.usage.items()},
                    usage_unknown=list(self.usage_unknown), unknown=list(self.unknown),
                    complete=self.complete, evidence_class=self.evidence_class,
                    record_count=len(self.records))


def _instant(text):
    if type(text) is not str:
        raise ValueError('OFFSET_TIMESTAMP_REQUIRED')
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError('OFFSET_TIMESTAMP_REQUIRED')
    return value.astimezone(timezone.utc)


def _body_member(kind, body):
    return body.get('assignee_id') if kind == 'task_snapshot' else body.get('member_id')


def _require_member_scope(ctx, kind, body):
    """Foreign member/audience/purpose is a denial, never a silent omission."""
    if (_body_member(kind, body) != ctx.member_id
            or body.get('audience_ref') != ctx.audience_ref
            or body.get('purpose') != ctx.purpose):
        raise PermissionError('EXACT_REPORT_SCOPE_REQUIRED')


def _identity(kind, body):
    field = IDENTITY_FIELDS.get(kind)
    if field is None:
        return None
    value = body.get(field)
    if type(value) is not str or not value:
        raise ValueError('UNIQUE_RECORD_ID_REQUIRED:' + field)
    return (field, value)


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(',', ':'), allow_nan=False)


def collect_member_report_records(ctx, period, authorized_sources):
    """Return the exact ``(kind, SourceLocator)`` records for one member report.

    No source is opened here and no other member is scanned: the caller supplies
    only facts it already read under the original owner's authorization. The
    result is a snapshot, not a permission.
    """
    if type(ctx) is not AuthContext:
        raise PermissionError('ORIGINAL_CONTEXT_REQUIRED')
    if type(period) is not ReportPeriod:
        raise ValueError('EXPLICIT_REPORT_PERIOD_REQUIRED')
    if type(authorized_sources) is not AuthorizedSources:
        raise ValueError('AUTHORIZED_SOURCES_REQUIRED')
    authorized_sources.checked()

    records = []
    seen_locators = set()
    identities = {}
    usage = {}
    usage_unknown = []
    unknown = []
    observed_ids = {domain: set() for domain in COVERAGE_DOMAINS}

    for fact in authorized_sources.facts:
        fact.checked()
        _require_member_scope(ctx, fact.kind, fact.document)
        if fact.kind == 'active_work_interval':
            body = fact.document
            if body.get('basis') != WORK_BASIS:
                raise ValueError('ACTIVE_INTERVAL_OBSERVATION_REQUIRED')
            if _instant(body.get('end')) <= _instant(body.get('start')):
                raise ValueError('ACTIVE_INTERVAL_ORDER')
        if fact.locator in seen_locators:
            continue
        seen_locators.add(fact.locator)
        identity = _identity(fact.kind, fact.document)
        if identity is not None:
            field, value = identity
            previous = identities.get((fact.kind, value))
            if previous is not None:
                if _canonical(previous) != _canonical(fact.document):
                    raise ValueError('CONFLICTING_REPORT_RECORD:' + field)
                continue
            identities[(fact.kind, value)] = fact.document
            domain = DOMAIN_KINDS.get(fact.kind)
            if domain is not None:
                observed_ids[domain].add(value)
        if fact.kind == 'provider_usage_receipt':
            mapped = worktrace_usage(fact.document)
            usage[fact.document['request_id']] = mapped
            if mapped['status'] != 'OBSERVED':
                usage_unknown.append(fact.document['request_id'])
        records.append((fact.kind, fact.locator))

    declared_ids = {}
    missing_ids = {}
    unlisted_ids = {}
    coverage = {}
    inventory = authorized_sources.inventory
    if inventory is None:
        for domain in COVERAGE_DOMAINS:
            coverage[domain] = 'UNKNOWN'
            declared_ids[domain] = None
            missing_ids[domain] = None
            unlisted_ids[domain] = None
        unknown.append('REPORT_INVENTORY_MISSING')
    else:
        inventory.checked()
        _require_member_scope(ctx, 'report_inventory', inventory.document)
        body = inventory.document
        window = (body.get('period_start') == period.start
                  and body.get('period_end') == period.end)
        if not window:
            unknown.append('REPORT_INVENTORY_PERIOD_MISMATCH')
        declared = body.get('coverage') if type(body.get('coverage')) is dict else {}
        for domain in COVERAGE_DOMAINS:
            listed = body.get(domain + '_ids')
            valid_list = (type(listed) is list and all(type(x) is str for x in listed)
                          and len(listed) == len(set(listed)))
            if valid_list:
                declared_ids[domain] = list(listed)
                missing_ids[domain] = sorted(set(listed) - observed_ids[domain])
                unlisted_ids[domain] = sorted(observed_ids[domain] - set(listed))
            else:
                declared_ids[domain] = None
                missing_ids[domain] = None
                unlisted_ids[domain] = None
            if not window:
                coverage[domain] = 'UNKNOWN'
            elif (declared.get(domain) == 'COMPLETE' and valid_list
                    and not missing_ids[domain] and not unlisted_ids[domain]):
                coverage[domain] = 'COMPLETE'
            else:
                coverage[domain] = 'INCOMPLETE'
        records.append(('report_inventory', inventory.locator))

    complete = all(coverage[domain] == 'COMPLETE' for domain in COVERAGE_DOMAINS)
    return ReportInventorySnapshot(
        period=period.as_dict(), records=tuple(records), coverage=coverage,
        declared_ids=declared_ids, observed_ids={k: sorted(v) for k, v in observed_ids.items()},
        missing_ids=missing_ids, unlisted_ids=unlisted_ids, usage=usage,
        usage_unknown=tuple(sorted(usage_unknown)), unknown=tuple(unknown),
        complete=complete)
