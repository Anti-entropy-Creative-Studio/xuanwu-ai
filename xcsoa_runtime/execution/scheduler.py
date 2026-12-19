"""Due-work projection of primary Outbox intents; no second task/queue store."""
from datetime import date, datetime, timedelta, timezone
import json
from zoneinfo import ZoneInfo

LEVELS = frozenset({'SILENT', 'DIGEST', 'TODAY', 'NOW'})
TRIAGE = {'NOW': 'URGENT', 'TODAY': 'TODAY', 'DIGEST': 'WEEKLY_REVIEW'}
RANK = {'DIGEST': 1, 'TODAY': 2, 'NOW': 3}
# A row in one of these states may already have reached the recipient. It is
# never "no attention": it needs an original M11 reconciliation first.
POSSIBLE_EFFECT_STATES = frozenset({'SENDING', 'UNKNOWN_DELIVERY'})

NOT_ASSEMBLED = 'NOT_ASSEMBLED'
NO_ACK = 'NOT_IMPLIED'


def attention_key(intent):
    """The recipient/audience/purpose group one attention decision applies to."""
    return (intent['recipient_binding_id'], intent['audience_ref'], intent['purpose'])


def validate_attention_policy(attention_by_object, cooldown_ms):
    """Explicit host policy only; a missing or malformed policy is refused."""
    if (type(attention_by_object) is not dict
            or any(type(k) is not str or v not in LEVELS
                   for k, v in attention_by_object.items())
            or type(cooldown_ms) is not int or cooldown_ms < 0):
        raise ValueError('ATTENTION_POLICY_REQUIRED')


def scan_attention_history(rows, *, cooldown_ms, now_ms):
    """Recipient groups with a live cooldown or a possible external effect.

    Shared by the pending preview and the exact leased-candidate decision so the
    two can never disagree about what counts as "may already have been sent".
    """
    recent, uncertain = set(), set()
    for row in rows:
        key = attention_key(json.loads(row['intent_json']))
        if row['state'] in POSSIBLE_EFFECT_STATES:
            uncertain.add(key)
        if cooldown_ms > 0 and row['state'] == 'SENT' and row['updated_at'] >= now_ms - cooldown_ms:
            recent.add(key)
    return recent, uncertain


def suppression_reason(key, attention, *, uncertain, recent):
    """Shared priority: SILENT, then possible effect, then cooldown."""
    if attention == 'SILENT':
        return 'SILENT'
    if key in uncertain:
        return 'POSSIBLE_EFFECT_REQUIRES_RECONCILIATION'
    if key in recent:
        return 'COOLDOWN'
    return None


def _hold(reason, **extra):
    result = dict(status='HOLD', reason=reason, external_send=NOT_ASSEMBLED,
                  acknowledgement=NO_ACK)
    result.update(extra)
    return result


MAX_RULES_PER_TICK = 64
MAX_OCCURRENCES_PER_TICK = 128
MAX_HORIZON_MS = 400 * 24 * 60 * 60 * 1000
MAX_ENUMERATED_DAYS = 3700


class OccurrenceProjection(tuple):
    """Bounded tuple of occurrence candidates plus what was withheld.

    It is still a tuple of ``WakeOccurrenceV1``; the attributes only explain
    the bound and the misses so that a caller never has to guess whether an
    absent slot was suppressed, coalesced or simply beyond the horizon.
    """

    def __new__(cls, occurrences, *, status, skipped, next_candidate_ms):
        value = super().__new__(cls, occurrences)
        value.status = status
        value.skipped = skipped
        value.next_candidate_ms = next_candidate_ms
        return value

    @property
    def complete(self):
        return self.status == 'CLEAR'

    def as_dict(self):
        return dict(status=self.status,
                    occurrences=[occurrence.as_dict() for occurrence in self],
                    skipped=[dict(item) for item in self.skipped],
                    next_candidate_ms=self.next_candidate_ms,
                    external_send=NOT_ASSEMBLED, acknowledgement=NO_ACK)


def _minutes_of_day(value):
    return int(value[:2]) * 60 + int(value[3:])


def _unique_local_slot(day, minute_of_day, zone):
    """The planned local slot, or the exact reason it has no unique instant.

    A wall-clock time that repeats (DST fold) or does not exist (DST gap)
    cannot be projected without an Owner-accepted offset policy, so it is
    reported instead of guessed.
    """
    hour, minute = divmod(minute_of_day, 60)
    naive = datetime(day.year, day.month, day.day, hour, minute)
    first = naive.replace(tzinfo=zone, fold=0)
    second = naive.replace(tzinfo=zone, fold=1)
    local = first.astimezone(timezone.utc).astimezone(zone)
    if (local.year, local.month, local.day, local.hour, local.minute) != (
            day.year, day.month, day.day, hour, minute):
        raise ValueError('DST_GAP_NONEXISTENT')
    if first.utcoffset() != second.utcoffset():
        raise ValueError('DST_FOLD_AMBIGUOUS')
    return first


def _in_quiet_window(minute_of_day, window):
    start = _minutes_of_day(window['start'])
    end = _minutes_of_day(window['end'])
    if start < end:
        return start <= minute_of_day < end
    return minute_of_day >= start or minute_of_day < end


def _project_rule_slots(rule, *, now_ms, horizon_end_ms):
    """Calendar-local expansion of one approved rule inside the horizon.

    Past slots are never replayed: at most the latest one survives, and only
    while it is still inside the rule's explicit grace.
    """
    zone = ZoneInfo(rule.timezone)
    end = date.fromisoformat(rule.effective_until) if rule.effective_until else None
    minute_of_day = _minutes_of_day(rule.local_time)
    slots, skipped = [], []
    day = date.fromisoformat(rule.effective_from)
    stride = timedelta(days=3 if rule.frequency == 'EVERY_THREE_DAYS' else 1)
    produced = enumerated = 0
    while end is None or day < end:
        enumerated += 1
        if enumerated > MAX_ENUMERATED_DAYS:
            raise ValueError('RECURRENCE_WINDOW_UNBOUNDED')
        if rule.weekdays and day.weekday() not in rule.weekdays:
            day += stride
            continue
        if rule.occurrence_count is not None and produced >= rule.occurrence_count:
            break
        aware = _unique_local_slot(day, minute_of_day, zone)
        produced += 1
        slot_utc_ms = int(aware.timestamp() * 1000)
        if slot_utc_ms > horizon_end_ms:
            break
        if rule.quiet_window and _in_quiet_window(minute_of_day, rule.quiet_window):
            skipped.append(dict(rule_id=rule.rule_id,
                                slot_local=aware.isoformat(),
                                reason='QUIET_WINDOW'))
        else:
            slots.append(dict(local=aware.isoformat(), utc_ms=slot_utc_ms))
        day += stride
    past = [slot for slot in slots if slot['utc_ms'] <= now_ms]
    future = [slot for slot in slots if slot['utc_ms'] > now_ms]
    chosen = []
    if past:
        latest = past[-1]
        if now_ms - latest['utc_ms'] <= rule.catchup_grace_ms:
            chosen.append(latest)
            if len(past) > 1:
                skipped.append(dict(rule_id=rule.rule_id,
                                    slot_local=latest['local'],
                                    reason='COALESCED_MISSED',
                                    missed=len(past) - 1))
        else:
            skipped.append(dict(rule_id=rule.rule_id,
                                slot_local=latest['local'],
                                reason='CATCHUP_GRACE_EXPIRED',
                                missed=len(past)))
    chosen.extend(future)
    return chosen, skipped


class Scheduler:
    def __init__(self,outbox_owner):self.outbox=outbox_owner

    def preview_due(self,context,*,limit=32):
        return self.outbox.due(context,limit=limit)

    def project_due_occurrences(self,ctx,rules,*,now_ms,horizon_end_ms,limit=128):
        """Bounded daily/weekly occurrence candidates for approved rules.

        Pure projection over the original Task source: it reads no clock,
        writes no row, creates no Work and grants no permission. The identity
        of an occurrence is its approved schedule revision plus its planned
        local slot, so the same slot keeps one id however late it is observed,
        and ``due_at_ms`` stays the planned time rather than the discovery
        time. A rule that cannot be projected unambiguously withholds the whole
        tick instead of returning a partial set.
        """
        from xcsoa_runtime.business.coordination.task_coordination import (
            ApprovedRecurrenceV1, build_occurrence, occurrence_scope)

        if type(rules) is not tuple or not 1 <= len(rules) <= MAX_RULES_PER_TICK:
            raise ValueError('APPROVED_RECURRENCE_RULES_REQUIRED')
        if any(type(rule) is not ApprovedRecurrenceV1 for rule in rules):
            raise ValueError('APPROVED_RECURRENCE_REQUIRED')
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError('TRUSTED_NOW_REQUIRED')
        if type(horizon_end_ms) is not int or horizon_end_ms <= now_ms:
            raise ValueError('PROJECTION_HORIZON_REQUIRED')
        if horizon_end_ms - now_ms > MAX_HORIZON_MS:
            raise ValueError('PROJECTION_HORIZON_UNBOUNDED')
        if type(limit) is not int or not 1 <= limit <= MAX_OCCURRENCES_PER_TICK:
            raise ValueError('PROJECTION_LIMIT_INVALID')
        namespace, runtime_scope_sha256 = occurrence_scope(ctx)
        collected, skipped, holds = [], [], []
        for rule in sorted(rules, key=lambda item: (item.task_ref, item.rule_id)):
            if rule.rule_disposition != 'CURRENT':
                holds.append(dict(rule_id=rule.rule_id, task_ref=rule.task_ref,
                                  reason='RULE_NOT_CURRENT',
                                  disposition=rule.rule_disposition))
                continue
            if rule.purpose != ctx.purpose:
                holds.append(dict(rule_id=rule.rule_id, task_ref=rule.task_ref,
                                  reason='PURPOSE_MISMATCH'))
                continue
            try:
                slots, rule_skipped = _project_rule_slots(
                    rule, now_ms=now_ms, horizon_end_ms=horizon_end_ms)
            except ValueError as exc:
                holds.append(dict(rule_id=rule.rule_id, task_ref=rule.task_ref,
                                  reason=str(exc)))
                continue
            skipped.extend(rule_skipped)
            for slot in slots:
                collected.append(build_occurrence(
                    rule, slot_local=slot['local'], slot_utc_ms=slot['utc_ms'],
                    namespace=namespace,
                    runtime_scope_sha256=runtime_scope_sha256))
        if holds:
            return OccurrenceProjection((), status='HOLD',
                                        skipped=holds + skipped,
                                        next_candidate_ms=None)
        ordered, seen = [], set()
        for occurrence in sorted(collected, key=lambda item: (item.due_at_ms,
                                                             item.occurrence_id)):
            if occurrence.occurrence_id in seen:
                continue
            seen.add(occurrence.occurrence_id)
            ordered.append(occurrence)
        status, next_candidate_ms = 'CLEAR', None
        if len(ordered) > limit:
            next_candidate_ms = ordered[limit].due_at_ms
            ordered = ordered[:limit]
            status = 'BOUNDED'
        return OccurrenceProjection(tuple(ordered), status=status,
                                    skipped=skipped,
                                    next_candidate_ms=next_candidate_ms)

    def preview_attention(self,context,*,attention_by_object,cooldown_ms=3600000,limit=128):
        """Local notification/Owner-triage preview; does not send or mark sent.

        Attention is explicit host policy. Missing policy is SILENT. Three
        nearby due tasks for one recipient become one preview, and a recent
        primary provider fact enforces recipient-wide cooldown across revisions.
        """
        validate_attention_policy(attention_by_object,cooldown_ms)
        history=self.outbox.history(context,operation='REMIND',limit=limit)
        if not history['complete']:
            return dict(status='HOLD',reason='PRIMARY_HISTORY_INCOMPLETE',batches=[],external_send=NOT_ASSEMBLED)
        now=history['now_ms'];groups={};suppressed=[]
        recent,uncertain=scan_attention_history(history['rows'],cooldown_ms=cooldown_ms,now_ms=now)
        for row in history['rows']:
            if row['state'] not in ('PENDING','RETRY_WAIT') or row['next_attempt_at']>now:continue
            intent=json.loads(row['intent_json']);k=attention_key(intent)
            attention=attention_by_object.get(intent['object_id'],'SILENT')
            reason=suppression_reason(k,attention,uncertain=uncertain,recent=recent)
            if reason:
                suppressed.append(dict(outbox_id=row['outbox_id'],reason=reason));continue
            groups.setdefault(k,[]).append((row,intent,attention))
        batches=[]
        for k,entries in sorted(groups.items()):
            attention=max((e[2] for e in entries),key=RANK.get)
            # No version-generated duplicate item in a recipient's preview.
            objects=sorted({e[1]['object_id'] for e in entries})
            batches.append(dict(recipient_binding_id=k[0],audience_ref=k[1],purpose=k[2],
                attention=attention,triage=TRIAGE[attention],
                task_refs=objects,outbox_ids=sorted(e[0]['outbox_id'] for e in entries)))
        return dict(status='LOCAL_PREVIEW_ONLY',batches=batches,suppressed=suppressed,
                    external_send=NOT_ASSEMBLED,acknowledgement=NO_ACK)

    def authorize_attempt_candidate(self,context,exact_leased_row,current_history,*,
                                    attention_by_object,cooldown_ms=3600000,now_ms=None):
        """Read-only attention decision for ONE already-LEASED outbox row.

        The caller passes the exact leased row and the history read in the same
        original M11 transaction. Nothing here queries, claims, sends, marks,
        re-reads the provider or mints authority: ``ALLOW`` means "this exact
        candidate is not silenced, cooled down, or possibly already delivered",
        and remains subject to the original commit/lease fence.

        ``UNKNOWN_DELIVERY`` and ``SENDING`` are never treated as "not yet
        sent"; they HOLD until the original owner reconciles them.
        """
        from xcsoa_runtime.auth import AuthContext

        try:
            validate_attention_policy(attention_by_object,cooldown_ms)
        except ValueError:
            return _hold('ATTENTION_POLICY_REQUIRED')
        if type(context) is not AuthContext:
            return _hold('ORIGINAL_CONTEXT_REQUIRED')
        if (type(current_history) is not dict
                or type(current_history.get('rows')) is not list
                or type(current_history.get('now_ms')) is not int):
            return _hold('PRIMARY_HISTORY_REQUIRED')
        if current_history.get('complete') is not True:
            return _hold('PRIMARY_HISTORY_INCOMPLETE')
        snapshot_now=current_history['now_ms']
        if now_ms is None:
            now_ms=snapshot_now
        # A decision computed from an older clock is an old preview, not a fact.
        if type(now_ms) is not int or now_ms!=snapshot_now:
            return _hold('STALE_PREVIEW_SNAPSHOT')

        candidate=exact_leased_row
        if type(candidate) is not dict or not isinstance(candidate.get('outbox_id'),str):
            return _hold('MALFORMED_CANDIDATE')
        state=candidate.get('state')
        if state in POSSIBLE_EFFECT_STATES:
            return _hold('POSSIBLE_EFFECT_REQUIRES_RECONCILIATION',
                         outbox_id=candidate['outbox_id'])
        if state!='LEASED':
            return _hold('CANDIDATE_NOT_LEASED',state=state)
        required=('intent_json','version','fencing_token','lease_owner','lease_until')
        if any(candidate.get(k) is None for k in required):
            return _hold('MALFORMED_CANDIDATE')
        if (type(candidate['version']) is not int or type(candidate['fencing_token']) is not int
                or candidate['fencing_token']<1):
            return _hold('MALFORMED_CANDIDATE')

        rows=current_history['rows']
        matches=[row for row in rows if row.get('outbox_id')==candidate['outbox_id']]
        if len(matches)!=1:
            return _hold('CANDIDATE_NOT_IN_HISTORY',outbox_id=candidate['outbox_id'])
        current=matches[0]
        if (current.get('state')!='LEASED'
                or current.get('fencing_token')!=candidate['fencing_token']
                or current.get('version')!=candidate['version']
                or current.get('lease_owner')!=candidate['lease_owner']
                or current.get('lease_until')!=candidate['lease_until']):
            return _hold('CANDIDATE_SNAPSHOT_MISMATCH',outbox_id=candidate['outbox_id'])
        if type(candidate['lease_until']) is not int or now_ms>=candidate['lease_until']:
            return _hold('STALE_LEASE',outbox_id=candidate['outbox_id'])

        try:
            intent=json.loads(candidate['intent_json'])
            key=attention_key(intent)
            object_id=intent['object_id']
        except Exception:                          # noqa: BLE001
            return _hold('MALFORMED_CANDIDATE')
        if intent.get('operation')!='REMIND':
            return _hold('OPERATION_UNSUPPORTED',operation=intent.get('operation'))
        if (not all(type(x) is str and 0<len(x)<=512 for x in key)
                or type(object_id) is not str or not 0<len(object_id)<=512):
            return _hold('MALFORMED_CANDIDATE')

        attention=attention_by_object.get(object_id,'SILENT')
        recent,uncertain=scan_attention_history(rows,cooldown_ms=cooldown_ms,now_ms=now_ms)
        reason=suppression_reason(key,attention,uncertain=uncertain,recent=recent)
        if reason:
            return _hold(reason,outbox_id=candidate['outbox_id'],attention=attention)
        return dict(status='ALLOW',reason='CURRENT_ATTENTION_CLEAR',
                    outbox_id=candidate['outbox_id'],fencing_token=candidate['fencing_token'],
                    recipient_binding_id=key[0],audience_ref=key[1],purpose=key[2],
                    attention=attention,triage=TRIAGE[attention],now_ms=now_ms,
                    external_send=NOT_ASSEMBLED,acknowledgement=NO_ACK)
