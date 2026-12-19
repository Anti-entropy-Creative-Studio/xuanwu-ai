"""Position-bound rolling group turns on the registered M4, Work and M11 owners."""
import json
import sqlite3

from xcsoa_runtime.workspace.controller import TASK_OUTCOME_KIND, _task_time_ms
from xcsoa_runtime.workspace.runtime_assembly import (
    TOPIC_DRAWER_CLARIFY_WINDOW_MS,
    TOPIC_DRAWER_FOLLOWUP_WINDOW_MS,
    TOPIC_DRAWER_INTAKE_SLACK_MS,
    RuntimeScope,
    in_group_followup_window,
)
from xcsoa_runtime.workspace.storage import digest

_TURN = 'registered_live_group_turn'


class RegisteredGroupFollowup:
    def __init__(self, binding, fence, epoch, outbox, clock_ms, request_id, *, allow_group_threads=False, peer_followups=None):
        self.binding = binding
        self.fence = fence
        self.epoch = epoch
        self.outbox = outbox
        self.clock_ms = clock_ms
        self.request_id = request_id
        self.allow_group_threads = allow_group_threads
        self.peer_followups = peer_followups

    def _drawer_enabled(self):
        return bool(getattr(self.binding.runtime, '_group_topic_drawer', False))

    def _within_window(self, anchor_ms, create_time_ms, now_ms, *, clarify_wait=False):
        if not self._drawer_enabled():
            return (in_group_followup_window(anchor_ms, create_time_ms)
                    and in_group_followup_window(anchor_ms, now_ms))
        win_ms = TOPIC_DRAWER_CLARIFY_WINDOW_MS if clarify_wait else TOPIC_DRAWER_FOLLOWUP_WINDOW_MS
        return (in_group_followup_window(anchor_ms, create_time_ms, win_ms)
                and in_group_followup_window(anchor_ms, now_ms, win_ms + TOPIC_DRAWER_INTAKE_SLACK_MS))

    def _read(self, ctx):
        runtime = self.binding.runtime
        current = self.fence.begin(ctx.envelope, runtime.adapter)
        if RuntimeScope.from_context(current) != runtime.scope:
            raise PermissionError('CURRENT_GROUP_SCOPE_REQUIRED')
        return runtime.require_context(current, 'READ')

    def _position(self, ctx):
        message = ctx.envelope.message
        topic = bool(message.thread_id or message.root_id or message.parent_id)
        if topic and not self.allow_group_threads:
            return None
        sources = self.binding.runtime.sources
        sources.require(ctx, 'READ')
        if self._drawer_enabled() and hasattr(sources.shard_store, 'proven_topic_position'):
            return sources.shard_store.proven_topic_position(ctx, 'chat-current')
        return sources.shard_store.current_group_position(ctx, 'chat-current')

    @staticmethod
    def _same_topic_coords(saved_pos, position):
        if len(saved_pos) < 3 or len(position) < 3 or saved_pos[0] != position[0]:
            return False
        same_thread = bool(position[1] and saved_pos[1] and saved_pos[1] == position[1])
        same_root = bool(position[2] and saved_pos[2] and saved_pos[2] == position[2])
        return same_thread or same_root

    @staticmethod
    def _position_matches(row, position, *, allow_root_inheritance=False):
        if position is None:
            return True
        saved_pos = tuple(row.get('position') or (position[0], None, None))
        if saved_pos == position or RegisteredGroupFollowup._same_topic_coords(saved_pos, position):
            return True
        if allow_root_inheritance and position[2] is not None and saved_pos == (position[0], None, None):
            mention_ref = (row.get('mention') or {}).get('message_ref')
            turn_ref = (row.get('turn') or {}).get('message_ref')
            if position[2] in (row.get('message_ref'), mention_ref, turn_ref):
                return True
        return False

    def _latest(self, position=None):
        journal = self.binding.runtime.controller.journal
        inherit = self._drawer_enabled()
        with journal._mutex:
            journal._borrow_committed_view()
            rows = journal._semantic_state()['by_kind'].get(_TURN, ())
            return next(
                (row for row in reversed(rows)
                 if row['policy_epoch'] == self.epoch
                 and self._position_matches(row, position, allow_root_inheritance=inherit)),
                None,
            )

    @staticmethod
    def _turn(saved):
        return saved.get('turn') or (saved['mention'] if saved.get('work_id') == saved['mention']['work_id'] else None)

    def _seed(self, read, work, revision):
        message = read.envelope.message
        source = self.binding.runtime.sources.reference(read, message.message_id)
        return dict(work_id=work, revision=revision, message_ref=message.message_id,
            message_revision=source['message_revision'], content_sha256=source['content_sha256'],
            reply_request_id=self.request_id(read.envelope.event_id, message.message_id))

    def _source_current(self, read, seed):
        current = self.binding.runtime.sources.reference(read, seed['message_ref'])
        return (current['message_revision'], current['content_sha256']) == (seed['message_revision'], seed['content_sha256'])

    @staticmethod
    def _is_clarify_wait(work):
        return bool(
            work
            and (
                work.get('state') == 'WAIT_INPUT'
                or (work.get('state') == 'PAUSED' and work.get('wait_reason') in (None, 'CLARIFY'))
            )
        )

    def _confirmed(self, read, seed):
        runtime = self.binding.runtime
        controller = runtime.controller
        wid, revision = seed['work_id'], seed['revision']
        work = controller.works.get(wid)
        clarify_wait = self._is_clarify_wait(work)
        if (not work or work['revision'] != revision or (work['state'] != 'DONE' and not clarify_wait)
                or wid in controller.journal._work_controls.close or work.get('stop_ref')
                or controller.tokens[wid].is_set()):
            return None
        sent = self.outbox.confirmed_work_reply(
            read, wid, revision, seed['reply_request_id'], include_clarification=clarify_wait
        )
        if sent is None:
            return None
        if not self._source_current(read, seed):
            return None
        if clarify_wait:
            return sent
        terminal = next((row for row in reversed(controller.journal.committed_work_events(wid))
                         if row['kind'] == TASK_OUTCOME_KIND and row['revision'] == revision
                         and row['outcome'] == 'COMPLETED'), None)
        if terminal is None:
            return None
        return max(sent, _task_time_ms(terminal['terminal_at']))

    def _check_peer_followups(self, position, message, now):
        if not getattr(self.binding.runtime, '_group_shared_30s_followup', False) or not callable(self.peer_followups):
            return False
        drawer = self._drawer_enabled()
        for peer_gf in self.peer_followups():
            if peer_gf is None or peer_gf is self:
                continue
            peer_saved = peer_gf._latest(position)
            if not peer_saved:
                continue
            peer_turn = peer_gf._turn(peer_saved)
            if peer_turn is None:
                continue
            peer_ctrl = peer_gf.binding.runtime.controller
            peer_work = peer_ctrl.works.get(peer_turn['work_id'])
            if (not peer_work or peer_work['revision'] != peer_turn['revision'] or peer_work.get('stop_ref')
                    or peer_work['id'] in peer_ctrl.journal._work_controls.close):
                continue
            peer_clarify = self._is_clarify_wait(peer_work)
            if peer_ctrl.tokens[peer_work['id']].is_set() and not peer_clarify:
                continue
            in_flight = drawer and peer_work['state'] in ('NEW', 'READY', 'RUNNING', 'WAITING')
            if peer_work['state'] != 'DONE' and not peer_clarify and not in_flight:
                continue
            peer_anchor = None
            if in_flight:
                admitted = peer_saved.get('admitted_at_ms') or peer_saved.get('interaction_ms')
                if type(admitted) is int and admitted > 0:
                    peer_anchor = admitted
            if peer_anchor is None:
                try:
                    peer_ctx = peer_ctrl._context_for(peer_work)
                    peer_confirmed = peer_gf._confirmed(peer_ctx, peer_turn)
                except Exception:
                    continue
                if peer_confirmed is None:
                    continue
                peer_anchor = max(peer_confirmed, peer_saved['interaction_ms'])
            if self._within_window(peer_anchor, message.create_time, now, clarify_wait=peer_clarify):
                return True
        return False

    def _resolve_bot_open_id(self, explicit_bot_id=None):
        if isinstance(explicit_bot_id, str) and explicit_bot_id.strip():
            return explicit_bot_id.strip()
        coord = getattr(self.binding, 'coordinator', None)
        pol_bot = getattr(getattr(coord, 'reply_policy', None), 'bot_open_id', None)
        if isinstance(pol_bot, str) and pol_bot.strip():
            return pol_bot.strip()
        rt_bot = getattr(self.binding.runtime, '_bot_open_id', None)
        return rt_bot.strip() if isinstance(rt_bot, str) and rt_bot.strip() else None

    @staticmethod
    def _has_exclusive_other_mentions(ctx, bot_open_id):
        raw_body = getattr(getattr(ctx, 'envelope', None), 'raw_body', None)
        if not raw_body:
            return False
        try:
            dto = json.loads(raw_body.decode('utf-8') if isinstance(raw_body, (bytes, bytearray)) else raw_body)
            mentions = ((dto.get('event') or {}).get('message') or {}).get('mentions') or ()
        except (ValueError, TypeError, AttributeError):
            return False
        if not mentions:
            return False
        if bot_open_id and any(((m.get('id') or {}).get('open_id') == bot_open_id) for m in mentions if isinstance(m, dict)):
            return False
        return True

    def _l1_parent_is_bot(self, read, parent_id, chat_id, bot_open_id):
        if not bot_open_id:
            return False
        sources = self.binding.runtime.sources
        shard_store = getattr(sources, 'shard_store', None)
        if shard_store is None or not hasattr(shard_store, '_connection'):
            return False
        try:
            sources.require(read, 'READ')
            with shard_store._connection(read, 'chat-current', metadata_only=True) as (db, _):
                row = db.execute(
                    'SELECT sender, chat_id, deleted FROM messages WHERE message_id=? AND chat_id=? AND deleted=0 LIMIT 1',
                    (parent_id, chat_id),
                ).fetchone()
            return bool(row is not None and row[0] == bot_open_id and row[1] == chat_id and int(row[2]) == 0)
        except (PermissionError, ValueError, sqlite3.Error, AttributeError):
            return False

    def _allowed_group_outbox_namespaces(self, read, own_ns, chat_id):
        namespaces = [own_ns]
        if not callable(self.peer_followups):
            return tuple(namespaces)
        b = getattr(read, 'binding', None)
        if b is None:
            return tuple(namespaces)
        for peer_gf in self.peer_followups():
            key = getattr(getattr(getattr(peer_gf, 'binding', None), 'scope', None), 'key', None)
            if isinstance(key, (tuple, list)) and len(key) >= 8 and key[7] == chat_id:
                p_ns = digest([b.provider, b.tenant_id, b.app_id, b.binding_id, b.version, key[5], key[6], chat_id])
                if p_ns not in namespaces:
                    namespaces.append(p_ns)
        return tuple(namespaces)

    def _outbox_parent_matches_chat(self, read, parent_id, chat_id):
        outbox = self.outbox
        conn = getattr(outbox, 'connection', None) if outbox is not None else None
        if conn is None or not hasattr(outbox, '_admit'):
            return False
        try:
            own_ns = outbox._admit(read, 'READ')
            ns_list = self._allowed_group_outbox_namespaces(read, own_ns, chat_id)
            placeholders = ','.join('?' for _ in ns_list)
            rows = conn.execute(
                f"SELECT o.namespace, o.provider_message_id, a.intent_json "
                f"FROM outbox_records o JOIN action_runs a ON o.action_run_id = a.action_run_id "
                f"WHERE o.namespace IN ({placeholders}) AND o.state='SENT' "
                f"AND (o.provider_message_id=? OR a.intent_json LIKE ?) "
                f"ORDER BY o.rowid DESC LIMIT 8",
                (*ns_list, parent_id, f'%{parent_id}%'),
            ).fetchall()
        except (PermissionError, ValueError, sqlite3.Error, AttributeError):
            return False
        for _ns, pmid, intent_raw in rows:
            try:
                intent = json.loads(intent_raw) if isinstance(intent_raw, str) else {}
            except ValueError:
                intent = {}
            if intent.get('audience_ref') != chat_id:
                continue
            if pmid == parent_id or intent.get('answer_message_id') == parent_id:
                return True
        return False

    def is_verified_quote_reply_to_bot(self, ctx, *, bot_open_id=None):
        """Return True iff ctx is a group quote-reply whose parent_id is authoritatively a bot message in the same chat."""
        message = getattr(getattr(ctx, 'envelope', None), 'message', None)
        parent_id = getattr(message, 'parent_id', None) if message is not None else None
        chat_id = getattr(message, 'chat_id', None) if message is not None else None
        if getattr(ctx, 'chat_type', None) != 'group' or not parent_id or not chat_id:
            return False
        bot_id = self._resolve_bot_open_id(bot_open_id)
        if self._has_exclusive_other_mentions(ctx, bot_id):
            return False
        read = self._read(ctx)
        if self._l1_parent_is_bot(read, parent_id, chat_id, bot_id):
            return True
        return self._outbox_parent_matches_chat(read, parent_id, chat_id)

    def is_verified_bot_root_topic_reply(self, ctx, *, bot_open_id=None):
        """Return True iff ctx is a group message inside a topic whose root_id is authored by the bot."""
        message = getattr(getattr(ctx, 'envelope', None), 'message', None)
        root_id = getattr(message, 'root_id', None) if message is not None else None
        msg_id = getattr(message, 'message_id', None) if message is not None else None
        chat_id = getattr(message, 'chat_id', None) if message is not None else None
        if getattr(ctx, 'chat_type', None) != 'group' or not root_id or root_id == msg_id or not chat_id:
            return False
        bot_id = self._resolve_bot_open_id(bot_open_id)
        if self._has_exclusive_other_mentions(ctx, bot_id):
            return False
        read = self._read(ctx)
        if self._l1_parent_is_bot(read, root_id, chat_id, bot_id):
            return True
        return self._outbox_parent_matches_chat(read, root_id, chat_id)

    def _is_bot_authored_reply_or_topic(self, read, message, bot_open_id=None):
        if getattr(message, 'parent_id', None) and self.is_verified_quote_reply_to_bot(read, bot_open_id=bot_open_id):
            return True
        if getattr(message, 'root_id', None) and self.is_verified_bot_root_topic_reply(read, bot_open_id=bot_open_id):
            return True
        return False

    def eligible(self, ctx, *, bot_open_id=None):
        read = self._read(ctx)
        event = 'live-group-turn:' + digest([self.binding.scope.key, ctx.envelope.message.message_id])
        if event in self.binding.runtime.controller.journal._event_ids:
            return False
        message = ctx.envelope.message
        now = self.clock_ms()
        if not (message.create_time <= message.event_source_time_ms <= ctx.envelope.authenticated_at <= now):
            return False
        if self._is_bot_authored_reply_or_topic(read, message, bot_open_id):
            return True
        position = self._position(read)
        if position is None:
            return False
        saved = self._latest(position)
        if not saved:
            return self._check_peer_followups(position, message, now)
        runtime = self.binding.runtime
        controller = runtime.controller
        turn = self._turn(saved)
        if turn is None or not self._source_current(read, turn):
            return False
        work = controller.works.get(turn['work_id'])
        clarify_wait = self._is_clarify_wait(work)
        if (not work or work['revision'] != turn['revision'] or work.get('stop_ref')
                or work['id'] in controller.journal._work_controls.close
                or (controller.tokens[work['id']].is_set() and not clarify_wait)
                or (work['state'] not in ('NEW', 'READY', 'RUNNING', 'WAITING', 'WAIT_INPUT', 'SWITCH_CONFIRM', 'DONE')
                    and not clarify_wait)):
            return False
        in_flight = self._drawer_enabled() and work['state'] in ('NEW', 'READY', 'RUNNING', 'WAITING')
        confirmed = None
        if work['state'] == 'DONE' or clarify_wait:
            confirmed = self._confirmed(read, turn)
        elif in_flight:
            admitted = saved.get('admitted_at_ms') or saved.get('interaction_ms')
            confirmed = admitted if (type(admitted) is int and admitted > 0) else self._confirmed(read, saved['mention'])
        else:
            confirmed = self._confirmed(read, saved['mention'])
        if confirmed is None:
            return self._check_peer_followups(position, message, now) if self._drawer_enabled() else False
        anchor = max(confirmed, saved['interaction_ms'])
        return self._within_window(anchor, message.create_time, now, clarify_wait=clarify_wait)

    def pending(self):
        if self._drawer_enabled():
            return False
        c = self.binding.runtime.controller
        work = c.works.get(c.focus)
        return bool(work and work['state'] in ('NEW', 'READY', 'RUNNING', 'WAITING', 'SWITCH_CONFIRM')
                    and not c.tokens[work['id']].is_set())

    def _resolve_remember_position(self, read, is_quote_bot):
        position = self._position(read)
        if position is not None:
            return position
        if is_quote_bot:
            return (read.conversation_ref, None, None)
        return None

    def remember(self, ctx, gate, receipt):
        if gate.gate_reason not in ('BOT_MENTION', 'REGISTERED_GROUP_FOLLOWUP') or not gate.reply_allowed:
            return
        work = receipt.get('work_id')
        handled = receipt.get('status') == 'HANDLED' and work
        pending = receipt.get('status') == 'GROUP_FOLLOWUP_PENDING' and receipt.get('group_followup_pending') is True
        if not (handled or pending):
            return
        read = self._read(ctx)
        is_quote_bot = self._is_bot_authored_reply_or_topic(read, read.envelope.message, None)
        position = self._resolve_remember_position(read, is_quote_bot)
        if position is None:
            return
        journal = self.binding.runtime.controller.journal
        message = read.envelope.message
        event = 'live-group-turn:' + digest([self.binding.scope.key, message.message_id])
        previous = self._latest(position)
        if handled:
            turn = self._seed(read, work, receipt['input_revision'])
            seed = turn
        if gate.gate_reason != 'BOT_MENTION':
            if not previous:
                if not (handled and (is_quote_bot or getattr(self.binding.runtime, '_group_shared_30s_followup', False))):
                    return
                seed = turn
            else:
                old = self._turn(previous)
                if old is None:
                    return
                old_work = self.binding.runtime.controller.works.get(old['work_id'])
                seed = old if old_work and (old_work['state'] == 'DONE' or self._is_clarify_wait(old_work)) else previous['mention']
                if pending:
                    turn, work = old, old['work_id']
        elif not handled:
            return
        if event not in journal._event_ids:
            journal.event(_TURN, event_id=event, policy_epoch=self.epoch, mention=seed,
                          turn=turn, position=list(position), work_id=work, message_ref=message.message_id,
                          admitted_at_ms=read.envelope.authenticated_at,
                          interaction_ms=read.envelope.authenticated_at if gate.gate_reason == 'REGISTERED_GROUP_FOLLOWUP' else 0)
