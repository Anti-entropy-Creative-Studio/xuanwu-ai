"""Expose W5-B's existing, viewer-scoped Dashboard projections to registered workspace reads."""

class _CleanroomNullObject:

    def __call__(self, *args, **kwargs):
        return None

    def __getattr__(self, _name):
        return self

    def __bool__(self):
        return False
_CLEANROOM_NULL_STUB = _CleanroomNullObject()
from datetime import datetime, timezone
from .archive_sources import OwnerArchive
from .dashboard import observed_rows
from . import lake_rows as ds
from xcsoa_runtime.workspace.storage import digest
exact_registered_member = _CLEANROOM_NULL_STUB
from studio_organization import StudioOrganizationStore
read_personnel_active_works_snapshot = _CLEANROOM_NULL_STUB

def _attach_overwatch_personnel_snapshot(report, actor):
    opts = getattr(actor, 'options', None)
    lake_root = opts.get('overwatch_lake_root') if isinstance(opts, dict) else None
    if not lake_root:
        return report
    snap = read_personnel_active_works_snapshot(lake_root)
    if snap.get('available'):
        report['personnel_active_works'] = snap
    return report

class RegisteredDashboard:
    domain = 'registered-dashboard'
    datasets = {'progress': (ds.TRAJECTORY,), 'tasks': (ds.TRAJECTORY,), 'runtime': (ds.WORK, ds.METRICS), 'ratings': (ds.SCORES, ds.SAMPLES), 'statistics': ds.DATASETS}

    def __init__(self, actor, sources, registry):
        self.actor, self.sources = (actor, sources)
        sources.bind_result_domain(self.domain, self.anchor_current)
        registry.register_read(tool_key='dashboard.read', tool_ref='read-registered-dashboard', description='管理者依当前 M03 私聊权限查看成员进度、任务、运行、双评分或统计。只读，各统计限于可见数据。', input_type='DashboardQuery', output_type='DashboardReport', descriptor_version='v3', argument_contract={'view': 'str'}, argument_enums={'view': tuple(self.datasets)}, handler=self.read, authorize=self.authorize, dependencies=(sources.require, self.anchor_current), result_contract=dict(contract_id='dashboard.read.result', version=1, output_type='DashboardReport'), result_validator=self.validate)

    def authorize(self, ctx, phase):
        try:
            self.sources.require(ctx, 'READ')
            if ctx.chat_type != 'p2p' or ctx.principal_id != ctx.member_id or (not self.actor.matches(ctx.envelope)):
                return False
            account = exact_registered_member(self.actor.database, ctx.member_id, app=ctx.binding.app_id, tenant=ctx.binding.tenant_id)
            if account['internal_member_id'] in self.actor.options.get('dashboard_admin_members', ()):
                return True
            studio = self.actor.options.get('dashboard_studio_id')
            return bool(studio and StudioOrganizationStore(self.actor.database).has_active_studio_boss_assignment(studio_id=studio, member_id=ctx.member_id))
        except (ValueError, PermissionError):
            return False

    def snapshot(self, ctx, view):
        if not self.authorize(ctx, 'invoke'):
            raise PermissionError('CURRENT_DASHBOARD_OPERATOR_REQUIRED')
        inv = self.actor.control.manifest['r3_ingress']
        cut = datetime.fromtimestamp(ctx.envelope.message.create_time / 1000, timezone.utc)
        owner = OwnerArchive(inv['path'], ctx.member_id, as_of=cut)
        from scripts.studio_service_control import _od02_read
        if owner.viewer.inventory != _od02_read(inv):
            raise PermissionError('DASHBOARD_INVENTORY_CHANGED')
        data = observed_rows(owner)
        groups = {}
        for name in self.datasets[view]:
            rows = [r for r in data[name] if r.get('utc_at') and datetime.fromisoformat(r['utc_at']) <= cut]
            rows.sort(key=lambda r: (r['utc_at'], r.get('event_id', '')))
            groups[name] = dict(count=len(rows))
            if view != 'statistics':
                groups[name]['recent'] = rows[-8:]
        owner.verify_current()
        if not self.authorize(ctx, 'invoke'):
            raise PermissionError('CURRENT_DASHBOARD_OPERATOR_REQUIRED')
        report = dict(as_of=cut.isoformat(), view=view, groups=groups, coverage_gaps=owner.coverage_gaps[:12])
        return _attach_overwatch_personnel_snapshot(report, self.actor)

    def read(self, ctx, args, work):
        data = self.snapshot(ctx, args['view'])
        return dict(status='FOUND', report=data, _dependencies=[dict(source_ref=self.domain, version=1, view=args['view'], snapshot_sha256=digest(data))])

    def anchor_current(self, ctx, anchor):
        return anchor.get('source_ref') == self.domain and anchor.get('version') == 1 and (anchor.get('view') in self.datasets) and (digest(self.snapshot(ctx, anchor['view'])) == anchor.get('snapshot_sha256'))

    def validate(self, ctx, args, work, result, output_type):
        anchor, = result['_dependencies']
        if output_type != 'DashboardReport' or result['report']['view'] != args['view'] or digest(result['report']) != anchor['snapshot_sha256'] or (not self.anchor_current(ctx, anchor)):
            raise PermissionError('DASHBOARD_OBSERVATION_CHANGED')
        return dict(domain_outcome='FOUND', dependency_eligible=True)
