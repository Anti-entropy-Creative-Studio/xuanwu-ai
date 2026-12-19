"""A confirmed attachment can enter the existing M10 draft workflow under its current Owner."""
from contextlib import nullcontext
from xcsoa_runtime.auth import identifier, require_user_outbound
from xcsoa_runtime.channels.feishu.composed_card import confirmation_button, render_composed_card
from xcsoa_runtime.workspace.work_records import read_proposal_memory
from xcsoa_runtime.business.coordination.menu_proposal import delivered_proposal
from xcsoa_runtime.workspace.storage import digest
import re


def resolve(runtime, ctx, work, memory):
    p, bound, deps = read_proposal_memory(runtime, ctx, work, memory)
    if (set(p) != {'occurrence_ref','edition','artifact_id','version','expected_latest_version'}
            or type(p['occurrence_ref']) is not str or not re.fullmatch(r'attachment:[\w-]+:[0-9]+',p['occurrence_ref'])
            or type(p['edition']) is not str or not re.fullmatch(r'[a-f0-9]{64}',p['edition'])
            or not identifier(p['artifact_id']) or type(p['version']) is not int or p['version'] < 1
            or (p['expected_latest_version'] is not None and
                (type(p['expected_latest_version']) is not int or p['expected_latest_version']<1))):
        raise ValueError('ARCHIVE_PROPOSAL_PARAMETERS')
    # An arbitrary occurrence in the same channel is insufficient. The Work must
    # have mounted those exact bytes, and publication must still authorize them.
    observed = [ob for ob in work['observations'] if ob['output_type']=='DocumentMount'
                and any(row['artifact_id']==p['occurrence_ref'] and row['sha256']==p['edition']
                        for row in ob['result'].get('documents',()))]
    if not observed:
        raise PermissionError('ARCHIVE_MOUNTED_EDITION_REQUIRED')
    for ob in observed:
        deps = [*deps, *runtime.sources.result_dependencies(ob['result'])]
    runtime.sources.validate_dependencies(ctx,deps)
    bound.update(kind='REGISTERED_ARCHIVE_PROPOSAL',expires_ms=ctx.envelope.message.create_time+900_000)
    return p, bound, deps


def presentation(runtime, ctx, work, decision):
    p, bound, deps = resolve(runtime,ctx,work,decision['archive_proposal'])
    card = render_composed_card(dict(title='提交资产审批草案',elements=[
        dict(type='summary',label='资产',value=p['artifact_id']),
        dict(type='summary',label='版本',value=str(p['version'])),
        dict(type='body',text='点击确认后，将本次读取的附件提交给资产 Owner 审批。')]),decision['answer'])
    card['body']['elements'].extend([confirmation_button('确认提交草案',dict(bound,action='confirm'),primary=True),
                                    confirmation_button('取消',dict(bound,action='cancel'))])
    return card, deps


def _execute_draft(actor, binding, ctx, p, oid):
    runtime = binding.runtime
    owner = actor.host.outbox
    assets = getattr(runtime.sources, 'registered_assets', None)
    guard = assets.authorized_draft_submission(ctx) if assets is not None else nullcontext()
    with guard:
        draft = runtime.sources.draft_registered_attachment(ctx, **p)
    if draft['state'] != 'DRAFT' or draft['sha256'] != p['edition']:
        raise ValueError('M10_DRAFT_RECEIPT_REQUIRED')
    with binding.io_lock, owner._transaction():
        owner._event(oid, 'ARCHIVE_DRAFT_ACKNOWLEDGED', artifact_id=p['artifact_id'],
                     version=p['version'], edition=p['edition'])
    return draft


def callback(actor, raw, proof, *, defer=None):
    require_user_outbound()
    click=actor._history_owner().capture_adapter.accept_transport_card(raw,proof)
    if click.get('kind') != 'REGISTERED_ARCHIVE_PROPOSAL':
        raise PermissionError('ARCHIVE_ATTESTED_CLICK_REQUIRED')
    actor.current(epoch=True)
    actor._validate_current_scope(actor.source)
    binding = actor.host._bindings[actor.scope]
    runtime = binding.runtime
    owner = actor.host.outbox
    wid = click['work_id']
    assets = getattr(runtime.sources, 'registered_assets', None)
    with binding.io_lock, runtime.controller.lock:
        ctx = runtime.current_context(wid)
        runtime.require_context(ctx,'READ')
        work=runtime.controller.works[wid]
        if (work['state']!='DONE' or runtime.controller.tokens[wid].is_set() or ctx.member_id!=click['operator_id']
                or ctx.conversation_ref!=click['chat_id'] or work.get('input_pending')):
            raise PermissionError('ARCHIVE_CLICK_SCOPE')
        p, bound, _ = resolve(runtime,ctx,work,work['result']['archive_proposal'])
        if (any(click.get(k)!=v for k,v in bound.items())
                or not ctx.envelope.message.create_time <= owner._now() <= bound['expires_ms']):
            raise PermissionError('ARCHIVE_PROPOSAL_STALE')
        card, _ = presentation(runtime,ctx,work,work['result'])
        with owner._transaction():
            row = delivered_proposal(owner,runtime,ctx,work,click,card)
            oid = row['outbox_id']
            if owner.connection.execute('SELECT 1 FROM execution_events WHERE outbox_id=? AND event=?',
                    (oid,'ARCHIVE_PROPOSAL_DECIDED')).fetchone():
                return dict(toast='已处理，请勿重复点击')
            if click['action']=='confirm':
                guard = assets.authorized_draft_submission(ctx) if assets is not None else nullcontext()
                with guard:
                    runtime.sources._artifact_guard(ctx,None,'CREATE_DRAFT',dict(artifact_id=p['artifact_id'],version=p['version']))
            owner._event(oid,'ARCHIVE_PROPOSAL_DECIDED',action=click['action'],proposal_id=bound['proposal_id'],
                         event_id=click['event_id'],parameters_sha256=bound['parameters_sha256'])
    if click['action']=='confirm':
        # A missing durable result after this point requires M10 reconciliation.
        # Never repeat a claimed write or publish a CURRENT revision here.
        if callable(defer):
            defer(lambda: _execute_draft(actor, binding, ctx, p, oid))
            return dict(toast='已受理，正在提交资产草案')
        _execute_draft(actor, binding, ctx, p, oid)
        return dict(toast='资产草案已提交审批')
    return dict(toast='已取消提交')


def approval_card_presentation(*, artifact_id, version, edition, rights, shares=(),
                               work_id, proposal_id, plan_revision, expires_ms, summary_text=None):
    """Build a bounded Schema 2.0 Feishu card for admin M10 DRAFT -> CURRENT approval."""
    if (not identifier(artifact_id) or type(version) is not int or version < 1
            or not re.fullmatch(r'[a-f0-9]{64}', str(edition or ''))
            or type(rights) is not dict):
        raise ValueError('ASSET_APPROVAL_CARD_PARAMETERS_INVALID')
    params = dict(artifact_id=artifact_id, version=version, edition=edition,
                  rights=rights, shares=list(shares))
    bound = dict(
        kind='REGISTERED_ASSET_APPROVAL',
        work_id=work_id,
        proposal_id=proposal_id,
        plan_revision=plan_revision,
        parameters_sha256=digest(params),
        artifact_id=artifact_id,
        version=version,
        edition=edition,
        rights=rights,
        shares=list(shares),
        expires_ms=expires_ms,
    )
    card = render_composed_card(
        dict(
            title='工作室资产入库审批',
            elements=[
                dict(type='summary', label='资产 ID', value=artifact_id),
                dict(type='summary', label='版本', value=f'v{version}'),
                dict(type='summary', label='许可与级别',
                     value=f"{rights.get('access_label','')} / {rights.get('usage_label','')}"),
                dict(type='body', text='管理员批准后将通过 M10 推进至 CURRENT 并同步正式目录与共享授权。'),
            ],
        ),
        summary_text or f'请管理员审批资产 {artifact_id} v{version} 正式入库。',
    )
    card['body']['elements'].extend([
        confirmation_button('批准入库 (CURRENT)', dict(bound, action='approve'), primary=True),
        confirmation_button('拒绝', dict(bound, action='reject')),
    ])
    return card, bound


def _execute_admin_approval(actor, binding, ctx, click, oid):
    runtime = binding.runtime
    owner = actor.host.outbox
    assets = getattr(runtime.sources, 'registered_assets', None)
    if assets is None:
        raise PermissionError('REGISTERED_ASSETS_NOT_BOUND')
    preprocessing = getattr(binding, 'preprocessing', None)
    retrieval_index = getattr(getattr(preprocessing, 'service', None), 'retrieval_index', None)
    approval_ref = 'feishu-admin-' + digest([click['proposal_id'], click['artifact_id'], click['version'], click['event_id']])[:24]
    receipt = assets.approve_draft_to_current(
        ctx,
        artifact_id=click['artifact_id'],
        version=click['version'],
        expected_sha256=click['edition'],
        approval_ref=approval_ref,
        rights=click['rights'],
        share_targets=click.get('shares') or (),
        retrieval_index=retrieval_index,
        now_ms=owner._now(),
    )
    with binding.io_lock, owner._transaction():
        owner._event(oid, 'ASSET_APPROVAL_APPLIED', artifact_id=click['artifact_id'],
                     version=click['version'], edition=click['edition'], status=receipt['status'])
    return receipt


def admin_approval_callback(actor, raw, proof, *, defer=None):
    """Feishu admin card action bound to original M10 transition_artifact."""
    require_user_outbound()
    click = actor._history_owner().capture_adapter.accept_transport_card(raw, proof)
    if click.get('kind') != 'REGISTERED_ASSET_APPROVAL':
        raise PermissionError('ASSET_APPROVAL_ATTESTED_CLICK_REQUIRED')
    actor.current(epoch=True)
    actor._validate_current_scope(actor.source)
    if actor.host is None:
        raise PermissionError('ASSET_APPROVAL_HOST_REQUIRED')
    binding = actor.host._bindings[actor.scope]
    runtime = binding.runtime
    owner = actor.host.outbox
    assets = getattr(runtime.sources, 'registered_assets', None)
    if assets is None:
        raise PermissionError('REGISTERED_ASSETS_NOT_BOUND')
    action = click.get('action')
    if action not in ('approve', 'reject'):
        raise ValueError('ASSET_APPROVAL_ACTION_INVALID')
    with binding.io_lock, runtime.controller.lock:
        ctx = runtime.sources.context()
        runtime.require_context(ctx, 'READ')
        if (ctx.member_id != click.get('operator_id')
                or ctx.conversation_ref != click.get('chat_id')
                or ctx.member_id not in assets.admin_members):
            raise PermissionError('REGISTERED_ASSET_ADMIN_REQUIRED')
        expires_ms = click.get('expires_ms')
        if type(expires_ms) is not int or owner._now() > expires_ms:
            raise PermissionError('ASSET_APPROVAL_EXPIRED')
        params = dict(artifact_id=click['artifact_id'], version=click['version'],
                      edition=click['edition'], rights=click['rights'],
                      shares=list(click.get('shares') or ()))
        if click.get('parameters_sha256') != digest(params):
            raise PermissionError('ASSET_APPROVAL_PARAMETERS_CHANGED')
        with owner._transaction():
            rows = owner.connection.execute(
                'SELECT outbox_id FROM outbox_records WHERE provider_message_id=? AND state=?',
                (click['message_id'], 'SENT'),
            ).fetchall()
            if len(rows) != 1:
                raise PermissionError('ASSET_APPROVAL_CONFIRMED_MESSAGE_REQUIRED')
            oid = rows[0][0]
            if owner.connection.execute(
                'SELECT 1 FROM execution_events WHERE outbox_id=? AND event=?',
                (oid, 'ASSET_APPROVAL_DECIDED'),
            ).fetchone():
                return dict(toast='已审批，请勿重复点击')
            owner._event(oid, 'ASSET_APPROVAL_DECIDED', action=action,
                         proposal_id=click['proposal_id'], event_id=click['event_id'],
                         artifact_id=click['artifact_id'], version=click['version'],
                         parameters_sha256=click['parameters_sha256'])
    if action == 'approve':
        if callable(defer):
            defer(lambda: _execute_admin_approval(actor, binding, ctx, click, oid))
            return dict(toast='已批准，正在推进资产至 CURRENT')
        _execute_admin_approval(actor, binding, ctx, click, oid)
        return dict(toast='资产已批准入库')
    return dict(toast='已拒绝该资产入库')
