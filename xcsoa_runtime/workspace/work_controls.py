"""Pure readers for the Workspace owner's M4 material, confirmation and close facts."""
import json

SCHEMA = 'WORK_INPUT_AND_CLOSE_V1'
MATERIAL = 'candidate_material_recorded'
CARD = 'candidate_confirmation_offered'
CONFIRM = 'candidate_batch_confirmed'
REJECT = 'candidate_batch_rejected'
CLAIM = 'route_claim_accepted'
REQUEST = 'work_close_requested'
PENDING = 'work_close_pending'
KINDS = frozenset((MATERIAL, CARD, CONFIRM, REJECT, CLAIM, REQUEST, PENDING))
_FIELDS = {
    MATERIAL: {'batch','capture','message','payload_hash','task','revision','audience','scope'},
    CARD: {'batch','card_id','nonce','task','revision','audience','scope','control_seq','captures'},
    CONFIRM: {'batch','card_id','nonce','task','revision','audience','scope','control_seq','captures','signed_event','payload_hash'},
    REJECT: {'batch','card_id','nonce','task','revision','audience','scope','control_seq','captures','signed_event','payload_hash'},
    CLAIM: {'batch','card_id','nonce','task','revision','audience','scope','control_seq','captures','manifest','confirmation'},
    REQUEST: {'generation','reason','anchor','pending_batches','revision'},
    PENDING: {'generation','reason','anchor','pending_batches','revision'},
}


def identity(kind, wid, body):
    from .storage import digest
    suffix = [body['generation']] if kind in (REQUEST, PENDING) else [body['batch']]
    if kind == MATERIAL:
        suffix.append(body['capture'])
    if kind in (CARD, CONFIRM, REJECT):
        suffix.append(body['card_id'])
    return kind + ':' + digest([wid, *suffix])


def validate(row):
    kind, wid, body = row['kind'], row.get('work_id'), row.get('control')
    fields = _FIELDS.get(kind, set())
    if kind in (CONFIRM, REJECT) and type(body) is dict and body.get('transport') == 'card.action.trigger':
        fields = fields | {'transport'}
    if (kind not in KINDS or row.get('required_schema') != SCHEMA or not isinstance(wid, str)
            or not wid or type(body) is not dict or set(body) != fields
            or type(body['revision']) is not int or body['revision'] < 1
            or row.get('event_id') != identity(kind, wid, body)):
        raise ValueError('WORK_CONTROL_RECORD_INVALID')
    if kind in (REQUEST, PENDING):
        if (body['reason'] not in ('WORK_STOP','IDLE_CLOSE','INTERRUPTED_INFERENCE') or body['generation'] != 1
                or type(body['generation']) is not int or type(body['pending_batches']) is not list
                or not isinstance(body['anchor'], str)):
            raise ValueError('WORK_CLOSE_RECORD_INVALID')
    else:
        task = body['task']
        if (type(task) is not dict or task.get('work_id') != wid or task.get('work_revision') != body['revision']
                or not all(isinstance(body[k], str) and body[k] for k in ('batch','scope','audience'))):
            raise ValueError('WORK_MATERIAL_TARGET_INVALID')
        if kind != MATERIAL and (type(body['control_seq']) is not int or body['control_seq'] < 0
                or type(body['captures']) is not list or not body['captures'] or len(body['captures']) > 128
                or not all(isinstance(body[k], str) and body[k] for k in ('nonce', 'card_id'))):
            raise ValueError('WORK_CARD_RECORD_INVALID')


class WorkControlIndex:
    """Rebuilt from committed facts. Authority and Source eligibility are checked at use."""
    def __init__(self):
        self.batches = {}
        self.by_work = {}
        self.close = {}

    def accept(self, row, *, publish):
        validate(row)
        kind, wid, b = row['kind'], row['work_id'], row['control']
        if kind in (REQUEST, PENDING):
            old = self.close.get(wid)
            if (kind == REQUEST and old or kind == PENDING and
                    (not old or old['kind'] != REQUEST or old['control'] != b)):
                raise ValueError('WORK_CLOSE_GENERATION_CONFLICT')
            if publish:
                self.close[wid] = row
            return
        batch = self.batches.get((wid, b['batch']))
        if wid in self.close:
            raise ValueError('WORK_CLOSE_TARGET_FENCED')
        if kind == MATERIAL:
            if batch and (batch.get('claim') or batch.get('rejected') or batch['task'] != b['task']):
                raise ValueError('WORK_MATERIAL_CHANGED')
            if publish:
                if batch is None:
                    batch = dict(task=b['task'], captures={}, cards={}, confirmed=None, rejected=None, claim=None)
                    self.batches[wid, b['batch']] = batch
                    self.by_work.setdefault(wid, set()).add(b['batch'])
                batch['captures'][b['capture']] = row
            return
        if not batch or batch['task'] != b['task'] or list(batch['captures']) != b['captures']:
            raise ValueError('WORK_CARD_CAPTURE_CHANGED')
        if kind == CARD:
            if batch.get('claim') or batch.get('confirmed') or batch.get('rejected'):
                raise ValueError('WORK_CARD_ALREADY_CLAIMED')
            if publish:
                batch['cards'][b['card_id']] = row
            return
        card = batch['cards'].get(b['card_id'])
        if not card or any(card['control'][k] != b[k] for k in _FIELDS[CARD]):
            raise ValueError('WORK_CARD_TARGET_STALE')
        if kind in (CONFIRM, REJECT):
            if batch['confirmed'] or batch['rejected']:
                raise ValueError('WORK_CARD_ALREADY_CONFIRMED')
            if publish:
                batch['confirmed' if kind == CONFIRM else 'rejected'] = row
        elif not batch['confirmed'] or b['confirmation'] != batch['confirmed']['event_id'] or batch['claim']:
            raise ValueError('WORK_BATCH_CONFIRMATION_REQUIRED')
        elif publish:
            batch['claim'] = row

def signed_card_action(ctx):
    """Recognize only the two exact, canonical text contracts on the original Feishu message."""
    from .storage import canonical
    text = ctx.envelope.message.content_text
    if not isinstance(text, str) or not text.startswith('{') or len(text) > 65536:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if type(data) is not dict or data.get('kind') not in ('request_candidate_card', 'confirm_candidate_batch'):
        return None
    kind = data['kind']
    required = {'kind', 'work_id', 'batch'} if kind == 'request_candidate_card' else {'kind', 'card'}
    if set(data) != required or canonical(data) != text:
        raise ValueError('INVALID_SIGNED_CARD_REQUEST')
    return data
