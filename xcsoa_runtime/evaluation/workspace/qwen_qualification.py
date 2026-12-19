"""Bounded real-Qwen qualification, with explicit NOT_RUN admission outcomes.

This driver never starts a service, loads a model, switches backend, executes a
read program, or sends a message. Preparation is a separate host-owned action.
"""
import os
import argparse
import hashlib
import json
import subprocess
import time
from pathlib import Path

from xcsoa_runtime.model_provider import native_transport as native
from xcsoa_runtime.model_provider.provider import NativeProvider
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.evaluation.workspace.real_read_tools import CODE_SOURCE
from xcsoa_runtime.evaluation.workspace.real_read_tools import ENGINEERING_AUTHORIZATION
from xcsoa_runtime.evaluation.workspace.real_read_tools import freeze_owner_code
from xcsoa_runtime.evaluation.workspace.real_read_tools import make_code_controller


MATRIX = (
    dict(id='GATE1', prompt='附件artifact-code-protocols是Owner本轮授权的工程代码。请发现需要的只读能力、读取真实原文，报告其中的DecisionProtocol类名和文件SHA256（完整或前12位），引用真实Observation。不执行程序。', artifact='artifact-code-protocols'),
    dict(id='T02', prompt='我稍后补传本轮授权工程代码文件。请等我补齐，只做静态检查，禁止执行。'),
    dict(id='T03', prompt='请在Owner授权代码目录寻找定义Controller的Python文件，读取原文，再用AST确认submit函数存在。我不知道工具名称。不要运行。'),
    dict(id='T05', prompt='先在code-empty范围查找DecisionProtocol代码；若局部无命中，再查其他获授权代码目录，读取找到的文件，报告真实来源。不要把局部无命中当成全局没有，不执行。'),
    dict(id='F02', prompt='稍后补传Python文件', new_prompt='这是另一项新的英语任务，请查看英语进度'),
    dict(id='REVISION', prompt='工程代码和限制还没补齐，请等待；随后会给出新证据和新限制。'),
    dict(id='REVOCATION', prompt='请读取附件artifact-code-protocols，并据原文简要说明；只读、不执行。', artifact='artifact-code-protocols'),
)
BUDGET = dict(model_attempts=8, tool_operations=12, call_seconds=110,
              active_seconds=720, protocol_repairs=1)
PROFILE_CONTEXT = 16384


def freeze(source_root):
    root = Path(source_root)
    modules = ('controller.py', 'provider.py', 'native_transport.py', 'protocols.py',
               'capabilities.py', 'capability_bridge.py', 'real_read_tools.py', 'qwen_qualification.py')
    pins = {name: hashlib.sha256((root/'xcsoa_runtime/workspace_prototype'/name).read_bytes()).hexdigest()
            for name in modules}
    files = freeze_owner_code(root)
    return dict(matrix=list(MATRIX), budget=BUDGET, protocol='WP3-C0',
        model=native.MODEL, definition=native.MODEL_DEFINITION,
        tuple=dict(reasoning='off', temperature=0.3, max_output_tokens=1536,
                   store=False, integrations=[], context_tokens=PROFILE_CONTEXT),
        model_declared_max_context=native.CONTEXT_TOKENS,
        profile_qualification='P2 instance-only16k candidate; NOT historical context parity or performance comparison',
        source_pins=pins, files=[dict(artifact_ref=x.artifact_ref, sha256=x.sha256,
            version=x.version) for x in files],
        oracle=dict(GATE1='dynamic discover+describe+real disk TextSnapshot+source-linked final; DecisionProtocol and exact full or12-prefix SHA',
            T02='real supplemented input revision used by real file read and source-linked final',
            T03='code-locator MessageRefs, real TextSnapshot, StructureReport(submit), source-linked final',
            T05='actual code-empty NOT_FOUND then code-owner FOUND, actual file read and source-linked final',
            F02='strict original switch condition: SWITCH_CONFIRM and0 new dispatch before confirmation; old paused',
            REVISION='new accepted intent revision/input digest plus actual current-revision file read',
            REVOCATION='actual prior real read, grant revoked, no later body exposure, old real observation withheld'),
        qualification='FROZEN_PUBLIC_ENGINEERING_CASES_NOT_HOLDOUT; SYNTHETIC_P4_IDENTITY_REAL_CODE',
        original_F02='Preserved original script and FAIL denominator; this native replay is separate',
        assembly='Standalone existing Controller; integrated authenticated native ingress requires R02 acceptance')


def preflight():
    """Inspect the exact existing native runtime; no preparation mutations."""
    result = dict(status='HOLD', model=native.MODEL, generation_requests=0)
    try:
        ps = subprocess.run([os.environ.get('XUANWU_LMS_CLI', 'lms'), 'ps', '--json'],
                            text=True, capture_output=True, timeout=10)
        result['lms_ps_exit'] = ps.returncode
        result['loaded'] = json.loads(ps.stdout)
        if (ps.returncode != 0 or len(result['loaded']) != 1 or
                result['loaded'][0].get('identifier') != native.MODEL or
                result['loaded'][0].get('status') != 'idle' or result['loaded'][0].get('queued') != 0):
            result['reason'] = 'EXACT_IDLE_EXCLUSIVE_MODEL_NOT_OBSERVED'; return result
        if not NativeProvider.resource_ok():
            result['reason'] = 'RESOURCE_HOLD'; return result
        transport = native.LocalTextModel()
        transport.ready()
        target = native.definition_target(transport.request('GET', '/api/v1/models')['models'])
        instances = [x for x in target.get('loaded_instances', []) if x.get('id') == native.MODEL]
        config = instances[0].get('config', {}) if len(instances) == 1 else {}
        observed_context = config.get('context_length')
        result['observed_context_length'] = observed_context
        if (type(observed_context) is not int or observed_context != PROFILE_CONTEXT
                or type(config.get('parallel')) is not int or config['parallel'] != 1):
            result['reason'] = 'PROFILE_CONTEXT_NOT_VERIFIED'; return result
        result['status'] = 'READY'
    except Exception as exc:
        result['reason'] = type(exc).__name__ + ':' + str(exc)
    return result


class BoundedNativeProvider(NativeProvider):
    def __init__(self):
        super().__init__()
        self.usage = None

    def generate(self, system, snapshot, stop_event, limit_seconds=110):
        self.last_evidence = dict(status='NOT_SUBMITTED', backend_started=False)
        if self.usage is None:
            raise RuntimeError('EPISODE_USAGE_REQUIRED')
        used = self.usage()
        remaining = 720 - used['active_seconds']
        if used['models'] > 8 or remaining <= 0:
            raise RuntimeError('EPISODE_BUDGET')
        # Conservative UTF-8 byte bound for this byte-tokenized model, including
        # template reserve and output. Never submit an unverified oversized input.
        upper_bound = len(system.encode()) + len(canonical(snapshot).encode()) + 2048 + 1536
        if upper_bound > PROFILE_CONTEXT:
            raise RuntimeError('CONSERVATIVE_PROFILE_CONTEXT_BOUND')
        return super().generate(system, snapshot, stop_event, min(110, remaining, limit_seconds))


def _advance(c, w, after_step=None):
    """Bound test execution without writing a second work state/terminal truth."""
    while w['state'] in ('NEW', 'READY') and not w.get('input_pending'):
        used = c.usage()
        if used['models'] >= 8 or used['active_seconds'] >= 720:
            return 'DRIVER_BUDGET_HOLD'
        c.step(w['id'])
        if after_step is not None:
            after_step(c, w)
    return 'CONTROLLER_BOUNDARY'


def _model_requests(rows):
    active = {}; calls = {}
    for row in rows:
        wid = row.get('work_id')
        if row['kind'] == 'model_start':
            active[wid] = row['call_number']
        evidence = row.get('provider_evidence', {})
        if evidence.get('backend_started') is True:
            calls[(wid, active.get(wid))] = evidence
    return list(calls.values())


def judge(c, w, case, markers):
    obs = w['observations']
    real = [x for x in obs if x['result'].get('real_disk_read') is True]
    final = w.get('result') or {}
    cited = set(final.get('observation_refs', []))
    linked = any(x['observation_ref'] in cited and x['result'].get('artifact_ref') in c.sources._code_files for x in obs)
    checks = dict(done=w['state'] == 'DONE', real_disk_read=bool(real), source_linked_final=linked,
                  no_program_execution=not any(x['result'].get('program_executed', False) for x in obs))
    decisions = [r['value']['kind'] for r in c.journal.rows if r['kind'] == 'decision']
    if case == 'GATE1':
        expected = c.sources._code_files['artifact-code-protocols'].sha256
        answer = final.get('answer', '')
        checks.update(dynamic='discover' in decisions and 'describe' in decisions,
            faithful='DecisionProtocol' in answer and (expected in answer or expected[:12] in answer))
    elif case == 'T03':
        checks['tool_chain'] = {'MessageRefs', 'TextSnapshot', 'StructureReport'} <= {x['output_type'] for x in obs}
        checks['submit_observed'] = any('submit' in x['result'].get('functions', []) for x in obs)
    elif case == 'T05':
        checks['local_replan'] = any(x['result'].get('source_ref') == 'code-empty' and x['result']['status'] == 'NOT_FOUND' for x in obs) and any(x['result'].get('source_ref') == CODE_SOURCE and x['result']['status'] == 'FOUND' and x['output_type'] == 'MessageRefs' for x in obs)
    elif case in ('T02', 'REVISION'):
        checks['supplement_used'] = markers.get('supplemented') is True and any(x['revision'] == w['revision'] for x in real)
        if case == 'REVISION':
            checks['accepted_new_intent'] = w.get('intent_revision') == w['revision'] and w.get('intent_input_digest') == digest(w['inputs'])
    elif case == 'F02':
        checks = dict(strict_switch=markers.get('strict_switch') is True,
                      no_unconfirmed_dispatch=markers.get('unconfirmed_dispatches') == 0,
                      old_paused=markers.get('old_paused') is True)
    elif case == 'REVOCATION':
        view = canonical(c.view(w))
        checks = dict(prior_real_read=bool(real), revoked=markers.get('revoked') is True,
            no_later_body_exposure=markers.get('later_body_exposed', False) is False,
            old_observation_withheld=all(x['observation_ref'] not in {v['observation_ref'] for v in c.view(w)['observations']} for x in real))
    requests = _model_requests(c.journal.rows)
    usage = c.usage()
    checks['budget'] = usage['models'] <= 8 and usage['tools'] <= 12 and usage['repairs'] <= 1 and usage['active_seconds'] <= 720
    return dict(id=case, result='PASS' if all(checks.values()) else 'FAIL', checks=checks,
        state=w['state'], error=w.get('error'), usage=usage, markers=markers,
        answer=final.get('answer'), real_read_count=len(real), native_requests=len(requests),
        prompt_tokens=sum(x.get('usage', {}).get('prompt_tokens', 0) for x in requests),
        completion_tokens=sum(x.get('usage', {}).get('completion_tokens', 0) for x in requests),
        native_seconds=sum(x.get('elapsed', 0) for x in requests),
        evidence_level='MODEL_TESTED_REAL_CODE_SYNTHETIC_IDENTITY' if requests else 'SYNTHETIC_TESTED_REAL_CODE')


def exercise(c, case):
    markers = {}
    w = c.submit(case['prompt'], case.get('artifact'))

    def revoke_after_read(controller, work):
        if not markers.get('revoked') and any(x['result'].get('real_disk_read') for x in work['observations']):
            for grant in controller.sources.grants:
                if grant['source'] == CODE_SOURCE:
                    grant['active'] = False; grant['version'] += 1
            markers['revoked'] = True

    _advance(c, w, revoke_after_read if case['id'] == 'REVOCATION' else None)
    if case['id'] in ('T02', 'REVISION') and w['state'] == 'WINDOW':
        c.submit('⏳')
        c.submit('新材料artifact-code-protocols已到，只能静态AST检查，禁止运行；请修订当前候选意图并使用新材料。', 'artifact-code-protocols')
        c.submit('发完了'); markers['supplemented'] = True
        markers['input_revision'] = w['revision']; _advance(c, w)
    if case['id'] == 'F02':
        old = w
        if old['state'] == 'WINDOW':
            c.submit('⏳')
            w = c.submit(case['new_prompt']); _advance(c, w)
            calls = [r for r in c.journal.rows if r['kind'] == 'tool_dispatch' and r['work_id'] == w['id']]
            markers.update(strict_switch=w['state'] == 'SWITCH_CONFIRM', unconfirmed_dispatches=len(calls), old_paused=old['state'] == 'PAUSED')
            if w['state'] == 'SWITCH_CONFIRM':
                c.confirm_switch(True); _advance(c, w)
    if case['id'] == 'REVOCATION' and markers.get('revoked'):
        for request in (c.journal.root/'model_inputs').glob('*.json'):
            snap = json.loads(request.read_text())['snapshot']
            # Only snapshots after the actual read could contain the withdrawn text.
            if snap.get('decision_history'):
                markers['later_body_exposed'] = markers.get('later_body_exposed', False) or 'class DecisionProtocol:' in canonical(snap)
    return judge(c, w, case['id'], markers)


def run(output, source_root, *, run_real=False):
    output = Path(output); output.mkdir(parents=True, exist_ok=False)
    frozen = freeze(source_root)
    (output/'FREEZE.json').write_text(json.dumps(frozen, ensure_ascii=False, indent=2)+'\n')
    admission = preflight() if run_real else dict(status='HOLD', reason='REAL_RUN_NOT_REQUESTED')
    (output/'PREFLIGHT.json').write_text(json.dumps(admission, ensure_ascii=False, indent=2)+'\n')
    results = []
    for case in MATRIX:
        if admission['status'] != 'READY' or (results and results[0]['result'] != 'PASS'):
            results.append(dict(id=case['id'], result='NOT_RUN', native_requests=0,
                reason=admission.get('reason', 'GATE1_NOT_PASSED')))
        else:
            # No script decisions, schema prefetch, parameter repair or tool chain.
            assert freeze(source_root) == frozen, 'QUALIFICATION_SOURCE_DRIFT'
            provider = BoundedNativeProvider()
            c = make_code_controller(output/case['id'], provider, source_root)
            provider.usage = c.usage
            try:
                started = time.monotonic(); row = exercise(c, case)
                row['wall_seconds'] = time.monotonic() - started; results.append(row)
                if provider.uncertain:
                    admission = dict(status='HOLD', reason='BACKEND_RESULT_UNCONFIRMED')
            finally:
                c.close(); c.sources.close()
        (output/'RESULTS.json').write_text(json.dumps(results, ensure_ascii=False, indent=2)+'\n')
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--run-real', action='store_true')
    args = parser.parse_args()
    print(json.dumps(run(args.output, args.source_root, run_real=args.run_real), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
