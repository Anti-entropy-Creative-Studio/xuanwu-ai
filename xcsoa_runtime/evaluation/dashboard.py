"""Local, authenticated read-only dashboard. Run python -m xcsoa_runtime.evaluation.dashboard --help."""
import argparse
import base64
from collections import Counter, defaultdict
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import hashlib
import hmac
import json
import math
import re
import secrets
from urllib.parse import parse_qs, urlencode, urlsplit

from .dashboard_sources import RegisteredViewer, readonly_db
from . import lake_rows as ds
from .monthly_lake import disposition, manifest, materialize, month_lock, versions
from .trace_analysis import TraceIndex, component_metrics

VIEWS = {'overview':'Overview', 'messages':'Message Explorer', 'works':'Work Trace',
         'retrieval':'Retrieval Analytics','members':'Member Trajectory','monthly':'Monthly Review'}
CSS = Path(__file__).with_name('dashboard.css')
UNKNOWN = 'UNKNOWN'


def h(value):
    return escape(str(value if value is not None else UNKNOWN))


def link(label, page, **params):
    query = urlencode({k:v for k,v in params.items() if v})
    return f'<a href="/{page}{("?" + h(query)) if query else ""}">{h(label)}</a>'


def empty():
    return '<p class="empty">UNKNOWN · 当前授权范围内没有对应的来源记录。</p>'


def table(labels, rows):
    if not rows:
        return empty()
    head = ''.join(f'<th scope="col">{h(k)}</th>' for k in labels)
    body = ''.join('<tr>'+''.join('<td>'+cell+'</td>' for cell in row)+'</tr>' for row in rows)
    return '<div class="table"><table><thead><tr>'+head+'</tr></thead><tbody>'+body+'</tbody></table></div>'


def detail(label, value):
    return '<details class="detail"><summary>'+h(label)+'</summary><pre>'+h(
        json.dumps(value, ensure_ascii=False, indent=2))+'</pre></details>'


def tiles(pairs):
    return '<div class="tiles">'+''.join('<div class="tile"><span>'+h(k)+'</span><b>'+h(v)+'</b></div>'
                                         for k,v in pairs)+'</div>'


def time_label(value):
    return (value or UNKNOWN).replace('T',' ').replace('+00:00',' UTC')


def duration(value):
    return UNKNOWN if value is None else f'{value / 1000000:,.2f} ms'


def pct(rows, fraction):
    if not rows:
        return None
    return sorted(rows)[max(0, math.ceil(fraction*len(rows))-1)]


def observed_rows(owner):
    data = {name:[] for name in ds.DATASETS}
    for name,row in ds.project_journal(owner.events):
        data[name].append(row)
    for name,row in ds.owner_rows(owner.messages,owner.packets,owner.prescores,owner.deliveries):
        data[name].append(row)
    return data


def monthly_snapshot(root, month, owner):
    """Compare retained generations under one read lock and current source permissions."""
    with month_lock(root, month) as folder:
        state, latest = materialize(folder)  # verifies dataset hashes, counts and generation lineage
        if latest is None:
            return None
        visible = {dataset:{key:row for key,row in rows.items()
                            if disposition(row,owner.source_status)=='ACTIVE'} for dataset,rows in state.items()}
        if not any(visible.values()):
            return None
        complete = all(len(visible[name])==len(rows) for name,rows in state.items())
        history = []
        visible_algorithms = set()
        for generation in versions(folder):
            if int(generation.name[1:]) < latest['base_version']:
                continue
            doc = manifest(generation)
            changes = Counter()
            for dataset, current in visible.items():
                if not current or not doc['datasets'][dataset]['count']:
                    continue
                # A private-only supplement contributes neither a version entry nor totals.
                with (generation/(dataset+'.jsonl')).open('rb') as rows:
                    for line in rows:
                        row = json.loads(line)
                        if row['event_id'] in current and disposition(row,owner.source_status)=='ACTIVE':
                            changes[dataset] += 1
                            for field in ('algorithm_version','profile'):
                                if row.get(field):
                                    visible_algorithms.add(str(row[field]))
            if not changes and (not complete or not history):
                continue
            gaps = []
            known_owner_gaps = {
                'M11 Outbox unavailable':'M11 Outbox 来源不可读',
                'Continuity Owner unavailable':'Continuity 来源不可读',
                'Journal contains an incomplete or rejected record':'Journal 含未完成或未接纳的记录',
            }
            for gap in doc.get('coverage_gaps',[]):
                if gap in known_owner_gaps and (complete or gap in owner.coverage_gaps):
                    gaps.append(known_owner_gaps[gap])
                elif complete and gap in {name+':NO_OBSERVED_ROWS' for name in ds.DATASETS}:
                    gaps.append(gap)
            source_version=doc.get('source_version')
            if not isinstance(source_version,str) or not re.fullmatch(r'(?:[a-f0-9]{40}|[a-f0-9]{64}|v?\d+(?:\.\d+){1,3})',source_version):
                source_version=UNKNOWN
            history.append(dict(version=doc['version'], publication=doc['publication'],
                source_version=source_version, changes=dict(changes), gaps=gaps,
                algorithms=sorted(visible_algorithms.intersection(doc.get('algorithm_versions',[])))))
        return dict(window=latest['window'],data={k:list(rows.values()) for k,rows in visible.items()},
                    generations=history)


class Page:
    def __init__(self, viewer, owner, lake, service, page, params, admin_controller=None):
        self.viewer, self.owner, self.lake, self.service = viewer, owner, lake, service
        self.page, self.params = page, params
        self.admin_controller = admin_controller
        self.body_cut = None
        self.answers_read = set()
        self.data = observed_rows(owner)
        self.months = sorted((p.name for p in lake.iterdir() if re.fullmatch(r'\d{4}-\d{2}',p.name)
                             and p.is_dir() and not p.is_symlink()),reverse=True) if lake and lake.is_dir() else []
        self.index = TraceIndex(owner.events,messages=owner.messages,packets=owner.packets,prescores=owner.prescores,
                              deliveries=getattr(owner,"deliveries",()))

    def metric_table(self, rows):
        details = defaultdict(list)
        for row in rows:
            ns = row.get('duration_ns')
            if not isinstance(ns,(int,float)) and isinstance(row.get('provider_elapsed_seconds'),(int,float)):
                ns=int(row['provider_elapsed_seconds']*1e9)
            if isinstance(ns,(int,float)):
                details[row.get('component') or UNKNOWN].append(dict(row,duration_ns=ns))
        return table(['组件','测量数','P50','P95','P99','自身耗时 P95'],[
            [h(name), h(len(spans)), *(h(duration(pct([r['duration_ns'] for r in spans],p))) for p in (.5,.95,.99)),
             h(duration(pct([r['self_ns'] for r in spans if isinstance(r.get('self_ns'),int)],.95)))]
            for name,spans in sorted(details.items(),key=lambda x:-sum(r['duration_ns'] for r in x[1]))])

    def overview(self):
        d = self.data
        status = {}
        if self.service is not None:
            try:
                status = self.service.status()
            except Exception:
                pass
        rating_rows=[r for r in d[ds.FEEDBACK] if r.get('stage') in ('recent_memory','correction_outcome')]
        offers={r['outbox_id'] for r in rating_rows if r['kind']=='registered_feedback_offered' and r.get('outbox_id')}
        rated={r['outbox_id'] for r in rating_rows if r['kind']=='feedback' and r.get('outbox_id')}
        choices={r['outbox_id'] for r in d[ds.FEEDBACK] if r['kind']=='feedback' and
                 r.get('stage')=='correction_choice' and r.get('outbox_id')}
        metrics = component_metrics(self.owner.events)
        for r in metrics:
            seconds = r.get('provider_elapsed_seconds')
            if isinstance(seconds,(int,float)):
                r['duration_ns'] = int(seconds*1e9)
        trend = defaultdict(list)
        for r in metrics:
            if r.get('duration_ns') is not None:
                trend[(r.get('started_at') or r.get('observed_at') or UNKNOWN)[:10]].append(r['duration_ns'])
        panels = tiles([('L1 消息',len(self.owner.messages)),('已识别 Work',len({r['work_id'] for r in d[ds.WORK] if r.get('work_id')})),
                        ('模型调用',len({r['model_call_id'] for r in d[ds.CALLS] if r['kind']=='MODEL_ATTEMPTED'})),
                        ('评分已回复 / 已邀请', f'{len(offers & rated)} / {len(offers)}' if offers else UNKNOWN),
                        ('纠正操作选择',len(choices))])
        return panels+'<h2>服务与准入</h2>'+table(['本机运行状态','进程核验','准入阶段','平台验收'],
            [[h(status.get(k)) for k in ('status','process','phase','platform_acceptance')]])+'<h2>组件耗时</h2>'+self.metric_table(metrics)+(
            '<h2>每日耗时趋势</h2>'+table(['日期（UTC）','测量数','P50','P95'],
                [[h(day),h(len(vals)),h(duration(pct(vals,.5))),h(duration(pct(vals,.95)))] for day,vals in sorted(trend.items())]))

    def graph(self, graph):
        def node(n):
            kind,ref=n['type'],n['ref']
            if kind=='message':
                return link(ref,'messages',message=ref)
            if kind=='work':
                return link(ref,'works',work=ref)
            if kind=='feedback':
                return link(ref,'retrieval',feedback=ref)
            return h(ref)
        found = table(['阶段','可追溯引用'],[[h(n['type']),node(n)] for n in graph['nodes']])
        return found+detail('关系、证据事件与缺口',{'edges':graph['edges'],'stages':graph['stages']})

    def messages(self):
        mid = self.params.get('message')
        if mid:
            msg = self.viewer.message(mid,body=True)
            if msg is None:
                observed = next((r for r in self.owner.messages if r['message_ref']==mid),None)
                if observed is None:
                    return empty()
                msg=dict(observed,body=UNKNOWN)
            else:
                self.body_cut = {k:v for k,v in msg.items() if k!='body'}
            summaries = self.owner.summaries_for_message(mid)
            summary_html = ''.join('<details class="detail"><summary>'+h(item['summary_ref'])+
                '</summary><pre>'+h(item.get('body') or UNKNOWN)+'</pre></details>' for item in summaries)
            return (link('全部消息','messages')+'<h2>'+h(mid)+'</h2><p class="meta">'+h(msg.get('member_id') or msg.get('author_id'))+' · '+
                    h(time_label(msg['utc_at']))+' · '+h(msg.get('source_kind'))+'</p><p class="body">'+h(msg['body'])+
                    '</p><h2>F0 摘要版本</h2>'+(summary_html or empty())+'<h2>后续使用与反馈</h2>'+self.graph(self.index.forward(mid)))
        before = self.params.get('before')
        cursor = None
        if before:
            ms,ref=before.split('|',1)
            cursor=(int(ms),ref)
        ordered = sorted(self.owner.messages,key=lambda r:(r['event_time_ms'],r['message_ref']),reverse=True)
        rows = [r for r in ordered if not cursor or (r['event_time_ms'],r['message_ref'])<cursor][:51]
        result = table(['发生时间（UTC）','消息','作者','会话来源'],
            [[h(time_label(r['utc_at'])),link(r['message_ref'],'messages',message=r['message_ref']),
              h(r.get('member_id') or r.get('author_id')),h(r.get('source_kind'))] for r in rows[:50]])
        if len(rows)>50:
            last=rows[49]
            result+=link('较早的消息','messages',before=f"{last['event_time_ms']}|{last['message_ref']}")
        return result

    def works(self):
        wid=self.params.get('work')
        events = self.owner.events
        if not wid:
            works={r['work_id']:r for r in events if r.get('work_id') and r['kind']=='WORK_CREATED'}
            return table(['工作','原始消息','成员','开始时间'],
                 [[link(k,'works',work=k),link(r.get('message_ref',UNKNOWN),'messages',message=r.get('message_ref')),
                   h(r.get('member_id')),h(time_label(r.get('utc_at')))] for k,r in works.items()])
        rows=[r for r in events if r.get('work_id')==wid]
        if not rows:
            return empty()
        metrics=component_metrics(rows)
        spans=[s for s in metrics if isinstance(s.get('duration_ns'),int)]
        result=link('全部 Work','works')+'<h2>'+h(wid)+'</h2><h2>组件瀑布</h2>'
        timed=[s for s in spans if isinstance(s.get('start_ns'),int) and isinstance(s.get('end_ns'),int)]
        if not timed:
            beginnings={}
            for row in rows:
                position=row.get('monotonic_ns')
                clock=row.get('clock_epoch')
                key=(clock,row.get('model_call_id'))
                if not clock or not isinstance(position,int):
                    continue
                if row['kind']=='MODEL_BACKEND_STARTED':
                    beginnings[key]=position
                if row['kind']=='MODEL_BACKEND_COMPLETED' and key in beginnings and position>=beginnings[key]:
                    timed.append(dict(event_id=clock, start_ns=beginnings[key], end_ns=position,
                                      duration_ns=position-beginnings[key],component='模型后端 · Journal ACK 区间'))
        span_rows=[]
        for s in timed:
            # Compare relative positions only inside one monotonic measurement batch.
            siblings=[v for v in timed if v.get('event_id')==s.get('event_id')]
            start=min(v['start_ns'] for v in siblings)
            extent=max(1,max(v['end_ns'] for v in siblings)-start)
            offset=100*(s['start_ns']-start)/extent
            width=max(.5,100*s['duration_ns']/extent)
            bar=(f'<svg width="180" height="12" viewBox="0 0 100 8" preserveAspectRatio="none" role="img" '
                 f'aria-label="{h(duration(s["duration_ns"]))}"><rect x="{offset:.2f}" y="1" width="{width:.2f}" '
                 f'height="6" fill="#187360"/></svg>')
            span_rows.append([h(s.get('component')),bar,h(duration(s['duration_ns'])),h(duration(s.get('self_ns')))])
        result+=table(['组件','同一采集批次内的相对时间','总耗时','自身耗时'],span_rows)
        facets = [('上下文与 L1–L3',ds.CONTEXT),('工具及模型',ds.CALLS),('MAP 与双记忆',ds.MEMORY)]
        for title, name in facets:
            scoped=[r for r in self.data[name] if r.get('work_id')==wid]
            result+='<h2>'+h(title)+'</h2>'+self.records(scoped)
        result+='<h2>事件顺序</h2>'+table(['序号','时间（UTC）','事件','父事件'],
            [[h(r.get('seq')),h(time_label(r.get('utc_at'))),h(r['kind']),h(r.get('parent_event_id'))] for r in rows])
        return result

    def records(self, rows):
        if not rows:
            return empty()
        return '<div class="scroll">'+''.join(detail(str(r.get('seq') or '')+' · '+r['kind']+' · '+str(
            r.get('event_id') or ''),r) for r in rows)+'</div>'

    def answer(self, work, ref):
        root = self.viewer.work_roots().get(work)
        authorized = next((r['pending_link'] for r in self.owner.events if r.get('work_id')==work
            and r['kind']=='output_link_committed' and r['pending_link'].get('output_id')==ref), None)
        if not authorized or not root or not (root/'output.sqlite').is_file() or authorized['body_state']!='VISIBLE':
            return UNKNOWN
        with readonly_db(root/'output.sqlite') as db:
            row = db.execute("SELECT body FROM output_parts WHERE output_id=? AND body_state='VISIBLE' "
                             "AND pending_sha256=? AND body_sha256=?", (ref, next(r['pending_link_sha256']
                             for r in self.owner.events if r.get('pending_link')==authorized), authorized['body_sha256'])).fetchone()
            if row and row[0] is not None and hashlib.sha256(row[0]).hexdigest()==authorized['body_sha256']:
                self.answers_read.add(work)
                return row[0].decode('utf-8')
        return UNKNOWN

    def retrieval(self):
        feedback=self.params.get('feedback')
        if feedback:
            return link('全部检索与纠正','retrieval')+'<h2>反馈回溯</h2>'+self.graph(self.index.reverse(feedback))
        d=self.data
        result='<h2>纠正 A / B</h2>'
        pairs=[r for r in d[ds.FEEDBACK] if r['kind']=='correction_answer_delivered']
        for r in pairs:
            result+='<div class="split">'
            for label, field in [('A · 原回答','original_answer_ref'),('B · 纠正后回答','corrected_answer_ref')]:
                ref=r.get(field)
                result+='<section><h3>'+label+'</h3><p class="body">'+h(self.answer(r.get('work_id'),ref))+'</p></section>'
            result+='</div>'
        examples=d[ds.SAMPLES]
        result+=table(['回答引用','实际模型调用','反馈','来源消息'],[
            [h(r.get('answer_ref')), h(r.get('final_call_ref')),
             link(r.get('label',UNKNOWN),'retrieval',feedback=r.get('after_feedback_ref') or r.get('parent_event_id')),
             '<br>'.join(link(s['message_ref'],'messages',message=s['message_ref']) for s in r.get('sources',[])
                         if s.get('message_ref')) or UNKNOWN] for r in examples])
        result+='<h2>反馈事件</h2>'+table(['反馈','评价','Work'],[[link(r['event_id'],'retrieval',feedback=r['event_id']),
               h(r.get('value')),link(r.get('work_id',UNKNOWN),'works',work=r.get('work_id'))]
               for r in d[ds.FEEDBACK] if r['kind']=='feedback'])
        rankings=[]
        for sample in examples:
            for retrieval in sample.get('retrieval',()):
                for i,candidate in enumerate(retrieval.get('ranked',()),1):
                    if not isinstance(candidate,dict):
                        candidate={'candidate_ref':candidate}
                    rankings.append([h(sample.get('label')),h(retrieval.get('mode')),h(i),
                                     h(candidate.get('candidate_ref')),h(candidate.get('score'))])
        result+='<h2>回答使用的候选排序</h2>'+table(['评价','通道','排名','候选引用','分数'],rankings)
        for title,key in [('纠正版本与差异',ds.FEEDBACK),('检索范围与候选排名',ds.RETRIEVAL),
                          ('PreScore 与证据包',ds.SCORES),('实际 Context 消费',ds.CONTEXT),('PostScore 评价样本',ds.SAMPLES)]:
            result+='<h2>'+h(title)+'</h2>'+self.records(d[key])
        return result

    def members(self):
        rows=self.data[ds.TRAJECTORY]
        labels={'HUMAN_REVIEW':'人工 Review','OBJECTIVE_ACCEPTANCE':'作品与任务验收','MEMBER_SELF_REPORT':'成员自报',
                'MODEL_INFERENCE':'模型推断','WORK_COMPLETION':'Work 完成','TASK_STATE':'任务状态','PROJECT_STATE':'项目状态'}
        result=tiles([(name,sum(r.get('evidence_class')==key for r in rows)) for key,name in list(labels.items())[:4]])
        admin_html = self.admin_controller.render_members_admin_panel() if self.admin_controller is not None else ''
        return result+admin_html+'<h2>按时间查看依据</h2>'+table(['记录时间（UTC）','证据类别','事件','来源'],[
            [h(time_label(r['utc_at'])),h(labels.get(r['evidence_class'],r['evidence_class'])),
             h(r.get('kind')),detail('来源及版本',r)] for r in rows])

    def monthly(self):
        if not self.months:
            return empty()
        snapshots = {name:cut for name in self.months
                     if (cut:=monthly_snapshot(self.lake,name,self.owner)) and cut['generations']}
        if not snapshots:
            return empty()
        month=self.params.get('month',next(iter(snapshots)))
        if month not in snapshots:
            return empty()
        cut=snapshots[month]
        d=cut['data']
        last=cut['generations'][-1]
        months=' · '.join(link(v,'monthly',month=v) for v in snapshots)
        result='<p>'+months+'</p>'+tiles([('快照月份',month),('可见发布版本',last['version']),('时区',cut['window'].get('timezone',UNKNOWN))])
        result+='<p class="range">'+h(cut['window']['utc_start'])+' → '+h(cut['window']['utc_end'])+'</p>'
        result+='<h2>授权数据集</h2>'+table(['逻辑数据集','可见记录'],[[h(k),h(len(v))] for k,v in d.items() if v])
        result+='<h2>组件热点</h2>'+self.metric_table(d[ds.METRICS])
        fail=[r for r in d[ds.SAMPLES] if r.get('label') in ('记忆关联错误','没有解决我的问题','仍然没有解决')]
        result+='<h2>失败案例</h2>'+self.records(fail)
        version_rows=[]
        gap_rows=[]
        for name,snapshot in snapshots.items():
            for v in snapshot['generations']:
                version='v'+str(v['version'])
                version_rows.append([h(name),h(version),h(v['publication']),h(v['source_version']),
                    h(', '.join(v['algorithms']) or UNKNOWN),detail(str(sum(v['changes'].values()))+' 条可见变动',v['changes'])])
                if name==month:
                    gap_rows.extend([[h(version),h(gap)] for gap in v['gaps']])
        result+='<h2>保留版本对比</h2>'+table(['月份','快照','发布类型','源码','算法','该版增量'],version_rows)
        return result+'<h2>MANIFEST 导出缺口</h2>'+(table(['快照','缺口'],gap_rows) if gap_rows else
            '<p class="meta">当前查看范围内没有可显示的已登记缺口。</p>')

    def html(self):
        nav=''.join(f'<a href="/{route}"'+(' aria-current="page"' if route==self.page else '')+
                    f'>{label}</a>' for route,label in VIEWS.items())
        labels={'overview':'M03 / L1 / Work Journal','messages':'M03 / L1 / Trace',
                'works':'Work Journal / WorkTrace','retrieval':'F0 / Work Journal / PostScore',
                'members':'Work Journal / 轨迹事件','monthly':'Data Lake / MANIFEST'}
        return ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" '
                'content="width=device-width, initial-scale=1"><link rel="stylesheet" href="/dashboard.css">'
                '<title>'+VIEWS[self.page]+' · Tessera</title></head><body><header><strong>TESSERA / 玄武</strong>'
                '<small>Local observability</small></header><div class="layout"><nav aria-label="主导航">'+nav+
                '</nav><main><h1>'+VIEWS[self.page]+'</h1><p class="meta">'+labels[self.page]+' · 当前查看者 '+
                h(self.viewer.viewer)+'</p>'+getattr(self,self.page)()+'</main></div></body></html>')


def dashboard_server(inventory, viewer_id, *, lake=None, service=None, port=0, admin_controller=None):
    """Return an unstarted, loopback-only reader (and optional secret-key-guarded local admin) server."""
    from .archive_sources import OwnerArchive
    service_ref = (dict(path=str(service.manifest_path), sha256=service.manifest_sha256)
                   if hasattr(service, 'manifest_sha256') else None)
    password=secrets.token_urlsafe(32)
    credential='Basic '+base64.b64encode(('viewer:'+password).encode()).decode()
    csp_policy = (
        admin_controller.csp_header()
        if admin_controller is not None
        else "default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # credentials, selectors and private identifiers never enter a second log

        def answer(self, status, body, mime='text/plain; charset=utf-8'):
            self.send_response(status)
            self.send_header('Content-Type',mime)
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Security-Policy',csp_policy)
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Referrer-Policy','no-referrer')
            if status==401:
                self.send_header('WWW-Authenticate','Basic realm="Tessera local viewer"')
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}':
                return self.answer(403,b'Forbidden')
            if not hmac.compare_digest(self.headers.get('Authorization','').encode(), credential.encode()):
                return self.answer(401,b'Authentication required')
            uri=urlsplit(self.path)
            if uri.path=='/dashboard.css':
                return self.answer(200,CSS.read_bytes(),'text/css; charset=utf-8')
            view=uri.path.removeprefix('/') or 'overview'
            if view not in VIEWS:
                return self.answer(404,b'Not found')
            try:
                params={k:v[0] for k,v in parse_qs(uri.query,max_num_fields=8).items()}
                if set(params)-{'messages':{'before','message'},'works':{'work'},'monthly':{'month'},
                                'retrieval':{'feedback'}}.get(view,set()):
                    return self.answer(400,b'Invalid read selector')
                owner=OwnerArchive(inventory, viewer_id, service_ref=service_ref)
                page=Page(owner.viewer,owner,Path(lake) if lake else None,service,view,params,admin_controller=admin_controller)
                body=page.html()
                # Recheck the original authorizations before returning selected body text.
                if page.body_cut is not None:
                    current=RegisteredViewer(inventory,viewer_id)
                    if current.message(params['message'])!=page.body_cut:
                        return self.answer(403,b'Unavailable')
                if page.answers_read:
                    current=OwnerArchive(inventory,viewer_id,service_ref=service_ref)
                    if any(current.source_status(wid)!='ACTIVE' for wid in page.answers_read):
                        return self.answer(403,b'Unavailable')
                owner.verify_current()
                self.answer(200,body.encode(),'text/html; charset=utf-8')
            except PermissionError:
                self.answer(403,b'Unavailable')
            except (ValueError,IndexError):
                self.answer(400,b'Unknown or unavailable input')
            except Exception:
                self.answer(503,b'Owner projection unavailable')

        def do_POST(self):
            if admin_controller is None:
                return self.answer(405,b'Read only')
            if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}':
                return self.answer(403,b'Forbidden')
            if not hmac.compare_digest(self.headers.get('Authorization','').encode(), credential.encode()):
                return self.answer(401,b'Authentication required')
            length=int(self.headers.get('Content-Length') or '0')
            raw=self.rfile.read(min(max(length,0), 65536))
            status,payload=admin_controller.handle_post(urlsplit(self.path).path, raw)
            self.answer(status, json.dumps(payload, ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8')

        def reject(self):
            self.answer(405,b'Read only')
        do_PUT=do_PATCH=do_DELETE=reject
    return ThreadingHTTPServer(('127.0.0.1',port),Handler),password


def main():
    parser=argparse.ArgumentParser(description='Open one registered viewer\'s local dashboard (optional secret-key admin)')
    parser.add_argument('--inventory',required=True,type=Path)
    parser.add_argument('--viewer',required=True,help='Registered Feishu open_id, bound by the trusted local operator')
    parser.add_argument('--lake',type=Path)
    parser.add_argument('--port',type=int,default=0)
    parser.add_argument('--service-manifest',type=Path,help='Optional original service status manifest')
    parser.add_argument('--service-sha256')
    parser.add_argument('--admin-key-file',type=Path,help='Optional path to text admin secret key file')
    parser.add_argument('--enable-admin',action='store_true',help='Enable local M03 admin forms (auto-generates 0600 key if missing)')
    args=parser.parse_args()
    if bool(args.service_manifest)!=bool(args.service_sha256):
        parser.error('--service-manifest and --service-sha256 must be supplied together')
    service=None
    if args.service_manifest:
        from scripts.studio_service_control import ServiceControl
        service=ServiceControl(args.service_manifest,args.service_sha256)
    RegisteredViewer(args.inventory,args.viewer)
    admin_controller = _maybe_build_cli_admin_controller(args)
    server,password=dashboard_server(args.inventory,args.viewer,lake=args.lake,service=service,port=args.port,admin_controller=admin_controller)
    with server:
        print(f'http://127.0.0.1:{server.server_port}/   user: viewer   password: {password}',flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


def _maybe_build_cli_admin_controller(args):
    from .dashboard_admin import DashboardAdminController, build_m03_admin_service_from_db, resolve_or_create_admin_key
    from m03_registration.canonical_registry import resolve_registry_path
    from scripts.studio_service_control import read_json
    admin_key, key_file = resolve_or_create_admin_key(
        admin_key_file=args.admin_key_file,
        service_root=args.inventory.parent,
        auto_generate=bool(args.enable_admin),
    )
    if not admin_key:
        return None
    inv = read_json(args.inventory)
    reg_path = resolve_registry_path(inv['registry'])
    keys_dir = reg_path.parent / 'keys'
    approval_key = (keys_dir / 'approval.key').read_bytes() if (keys_dir / 'approval.key').is_file() else admin_key.encode('utf-8')
    bundle = build_m03_admin_service_from_db(
        reg_path,
        expected_app_id=inv.get('app', '<FEISHU_APP_ID>'),
        expected_tenant_id=inv.get('tenant', '19fafbff1ecc9b8e'),
        approval_key=approval_key,
    )
    if key_file is not None:
        print(f'Admin key file (0600): {key_file}', flush=True)
    return DashboardAdminController(
        admin_secret_key=admin_key,
        m03_service=bundle['service'],
        owner_open_id=args.viewer,
        roster_authority=bundle['roster_authority'],
        host_auth_authority=bundle['host_auth_authority'],
        host_grant_authority=bundle['host_grant_authority'],
    )


if __name__ == '__main__':
    main()
