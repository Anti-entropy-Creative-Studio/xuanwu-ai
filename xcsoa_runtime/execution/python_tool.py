"""Registered Python operation over the current Work's authorized inputs and Journal artifacts."""
import base64
from io import BytesIO
import tokenize
from dataclasses import replace
from pathlib import PurePosixPath, PureWindowsPath
import re

from xcsoa_runtime.workspace.capabilities import current_tool_call_id
from .python_sandbox import PythonSandbox, SandboxLimits


_CODE_LANGUAGES = {'.py':'python', '.pyi':'python', '.js':'javascript', '.ts':'typescript',
                   '.cpp':'cpp', '.c':'c', '.h':'c', '.sql':'sql', '.json':'json'}


def source_language(name):
    return _CODE_LANGUAGES.get(PurePosixPath(name).suffix.lower(), 'text')


def decode_source(raw, filename):
    encoding = (tokenize.detect_encoding(BytesIO(raw).readline)[0]
                if source_language(filename) == 'python' else 'utf-8-sig')
    return raw.decode(encoding)


def _attachment(gate, ctx, work, ref):
    match = re.fullmatch(r'attachment:(om_[A-Za-z0-9_-]+):([0-9]{1,9})', ref)
    if match is None:
        raise ValueError('WORK_ATTACHMENT_REF_REQUIRED')
    return gate.read_registered_occurrence(ctx, work, match[1], int(match[2]))


def requested_execution(message):
    """Use the signed user's request line. Code, quoted examples and upload bodies cannot opt in."""
    if message.raw_content_type != 'text':
        return False
    request = message.content_text.partition('```')[0].strip()
    line = re.sub(r'^(?:@\S+\s+)+', '', request).split('\n', 1)[0].strip()
    if re.search(r'不(?:要|必|用|许|得|能)?(?:实际|真的|直接|再)?(?:运行|执行)|禁止(?:运行|执行)|只(?:读|看|分析)|'
                 r"\b(?:read.only|(?:do not|don't|never) (?:run|execute)|without (?:running|executing))\b",
                 request, re.I):
        return False
    # Compound work may ask to read/fix first, then run. Match an imperative
    # clause before any quotation or inline code rather than scanning file contents.
    instruction = re.split(r'[`"“「《]', line, maxsplit=1)[0]
    clauses = re.split(r'[,，;；。]|\band then\b', instruction, flags=re.I)
    return any(re.match(r'(?:/python(?:\s|$)|(?:请|麻烦)?(?:帮我)?(?:然后|并|再|实际)*'
                        r'(?:运行|执行|重跑|用\s*python\s*(?:计算|运行|处理))'
                        r'|(?:please\s+)?(?:run|execute)\s+(?:this|the|my|python|a)\b'
                        r'|(?:please\s+)?use python to\b)', clause.strip(), re.I)
               for clause in clauses)


class RegisteredPythonTool:
    def __init__(self, sources, journal, config=None):
        self.sources, self.journal = sources, journal
        options = dict(config or {})
        python = options.pop('python', None)
        packages = options.pop('packages', ())
        self.runner = PythonSandbox(SandboxLimits(**options), python=python, packages=packages)

    @property
    def owner(self):
        return self.journal._schema_runtime.controller

    def authorize(self, ctx, phase):
        if not requested_execution(ctx.envelope.message):
            return False
        try:
            self.sources.require(ctx, 'PYTHON_TEMP_EXECUTE')
        except (PermissionError, ValueError):
            return False
        return True

    def authorize_read(self, ctx, phase):
        try:
            return self.sources.require(ctx, 'READ') is ctx
        except (PermissionError, ValueError):
            return False

    def register(self, registry):
        registry.register_temporary_execution(tool_key='python.run', tool_ref='run-current-source',
            description='Run Python in an isolated temporary process. 运行 Python、办公计算、数值计算、调试后重跑。'
                        'Choose exactly one of source (Python text), source_ref (current message or Work observation), '
                        'artifact_id (authorized text artifact or prior run file). Optional data_refs use filename=ref. '
                        'Returns stdout, stderr, traceback, exit status and generated file references. Stop terminates the run.',
            input_type='WorkMemoryEdition', output_type='PythonRunResult', descriptor_version='v4',
            input_aliases=('PythonSource','source text','Python code','source_ref','artifact_id','源码','Python 源码'),
            output_aliases=('stdout','stderr','traceback','exit code','generated file','运行结果','标准输出'),
            argument_contract={'source':'source?', 'source_ref':'str?', 'artifact_id':'str?', 'data_refs':'list[str]?'},
            argument_one_of=('source','source_ref','artifact_id'), handler=self.run, authorize=self.authorize,
            result_contract=dict(contract_id='python.run.result', version=1, output_type='PythonRunResult'),
            result_validator=self.validate_run, dependencies=[self.sources.require])
        registry.register_read(tool_key='code.read_source', tool_ref='read-code-attachment',
            description='Read a registered code attachment without running it. 只读源代码、Python 文件、保留缩进。'
                        'Use the exact attachment source_ref and a zero-based character offset. The same source_ref is accepted by run-current-source.',
            input_type='AttachmentRef', output_type='CodeSourcePage', descriptor_version='v3',
            argument_contract={'source_ref':'str','offset':'int'}, handler=self.read_source, authorize=self.authorize_read,
            result_contract=dict(contract_id='code.source.page', version=1, output_type='CodeSourcePage'),
            result_validator=self.validate_source, dependencies=[self.sources.require])
        registry.register_read(tool_key='python.read_output', tool_ref='read-run-output',
            description='Read a page of a generated file, saved source or captured Python log by its exact artifact_id. '
                        '读取获准的计算输出文件或完整终端日志。 Offset is a zero-based byte offset.',
            input_type='PythonRunResult', output_type='PythonOutputPage', descriptor_version='v3',
            argument_contract={'artifact_id':'str', 'offset':'int'}, handler=self.read_output, authorize=self.authorize_read,
            result_contract=dict(contract_id='python.output.page', version=1, output_type='PythonOutputPage'),
            result_validator=self.validate_page, dependencies=[self.sources.require])

    def read_source(self, ctx, args, work):
        filename, raw, deps = _attachment(self.owner.executor.source_view, ctx, work, args['source_ref'])
        if PurePosixPath(filename).suffix.lower() not in _CODE_LANGUAGES:
            raise ValueError('CODE_ATTACHMENT_TYPE_REQUIRED')
        source = decode_source(raw, filename)
        offset = args['offset']
        if not 0 <= offset <= len(source):
            raise ValueError('CODE_SOURCE_OFFSET')
        text = source[offset:offset + 3072]
        return dict(status='FOUND', name=PureWindowsPath(filename).name, source_ref_id=args['source_ref'],
                    offset=offset, next_offset=offset+len(text), size=len(source), text=text,
                    _dependencies=deps)

    @staticmethod
    def validate_source(ctx, args, work, result, output_type):
        if (result['status'] != 'FOUND' or result['source_ref_id'] != args['source_ref']
                or result['offset'] != args['offset']
                or not 0 <= result['offset'] <= result['next_offset'] <= result['size']
                or result['next_offset'] - result['offset'] != len(result['text'])):
            raise ValueError('CODE_SOURCE_PAGE_CONTRACT')
        return dict(domain_outcome='FOUND', dependency_eligible=True)

    def _read_saved(self, ctx, work, artifact_id):
        # Only a reference actually returned by a committed run in this Work can select a file.
        for ob in reversed(work['observations']):
            if ob['output_type'] != 'PythonRunResult' or ob['work_id'] != work['id']:
                continue
            result = ob['result']
            files = [result['source_artifact'], *result['log_refs'].values(),
                     *(entry['ref'] for entry in result['generated_files'])]
            ref = next((f for f in files if f and f['artifact_id'] == artifact_id), None)
            if ref:
                self.owner.executor.validate_observation(ctx, work, ob)
                dependencies = self.sources.result_dependencies(result)
                self.owner.executor.source_view.authorize_origin_dependencies(ctx, dependencies)
                self.journal.verify_artifacts([ref['artifact']])
                return (self.journal.root / ref['artifact']['ref']).read_bytes(), dependencies
        raise ValueError('WORK_RUN_FILE_UNAVAILABLE')

    def _input(self, ctx, work, ref, *, artifact=False, data_file=False):
        if ref.startswith('attachment:') and not artifact:
            filename, raw, deps = _attachment(self.owner.executor.source_view, ctx, work, ref)
            if not data_file and source_language(filename) != 'python':
                raise ValueError('PYTHON_SOURCE_FILE_REQUIRED')
            return raw, deps
        if ref.startswith('run-file:'):
            return self._read_saved(ctx, work, ref)
        gate = self.owner.executor.source_view
        if artifact:
            result = gate.read_artifact(ctx, ref)
            return result['text'].encode(), self.sources.result_dependencies(result)
        for ob in work['observations']:
            if ob['observation_ref'] == ref and ob['work_id'] == work['id']:
                self.owner.executor.validate_observation(ctx, work, ob, dependency=True)
                result = ob['result']
                if ob['output_type'] == 'WorkMemoryEdition':
                    data = result['body']
                elif ob['output_type'] == 'TextSnapshot':
                    data = result['text']
                elif ob['output_type'] == 'MessageSnapshot':
                    data = result['message']['content']
                else:
                    raise ValueError('PYTHON_SOURCE_TYPE')
                anchors = self.sources.result_dependencies(result)
                gate.authorize_origin_dependencies(ctx, anchors)
                return data.encode(), anchors
        if ref not in {item['message_ref'] for item in work['inputs']}:
            raise ValueError('WORK_SOURCE_NOT_SELECTED')
        result = gate.read_message(ctx, 'chat-current', ref)
        return result['message']['content'].encode(), self.sources.result_dependencies(result)

    def run(self, ctx, args, work):
        owner = self.owner
        if owner.works.get(work['id']) is not work or not self.authorize(ctx, 'invoke'):
            raise PermissionError('PYTHON_SCOPE_REQUIRED')
        gate = owner.executor.source_view
        anchor = self.sources.reference(ctx, ctx.envelope.message.message_id)
        anchors, refs = [anchor], [dict(kind='request', **anchor)]
        if 'source' in args:
            source = args['source']
        else:
            key = 'artifact_id' if 'artifact_id' in args else 'source_ref'
            source, deps = self._input(ctx, work, args[key], artifact=key == 'artifact_id')
            anchors.extend(deps)
            refs.append({key:args[key]})
        inputs = {}
        for entry in args.get('data_refs', ()):
            name, sep, ref = entry.partition('=')
            if not sep or name in inputs or PurePosixPath(name).name != name:
                raise ValueError('PYTHON_DATA_REFERENCE')
            artifact = ref.startswith('artifact:')
            inputs[name], deps = self._input(ctx, work, ref.removeprefix('artifact:'), artifact=artifact, data_file=True)
            anchors.extend(deps)
            refs.append(dict(name=name, ref=ref))
        self.sources.validate_dependencies(ctx, anchors)
        gate.authorize_origin_dependencies(ctx, anchors)
        task = owner.current_task_obligations(work['id'])['reference']['cognitive_task_id']
        call = current_tool_call_id()
        token = owner.tokens[work['id']]
        def publish(name, data):
            artifact = self.journal.artifact('python/' + call + '/' + name, data)
            return dict(artifact_id='run-file:' + call + ':' + name, artifact=artifact)
        _eff_active = (
            owner.current_usage(work).get('rev_active_seconds', work['active_seconds'])
            if work.get('_per_revision_step_budget')
            else work['active_seconds']
        )
        remaining = owner.active_limit_seconds - _eff_active
        if remaining <= 0:
            raise ValueError('WORK_ACTIVE_TIME_EXHAUSTED')
        runner = self.runner
        if remaining < runner.limits.wall_seconds:
            runner = PythonSandbox(replace(runner.limits, wall_seconds=remaining),
                                   python=runner.python, packages=runner.packages)
        result = owner.execution_loop.wait_native(lambda: runner.run(
            work_id=work['id'], task_id=task, tool_call_id=call, source=source, inputs=inputs,
            input_refs=refs, stop_requested=token.is_set, publish=publish))
        result.update(member_id=ctx.member_id, _dependencies=anchors)
        return result

    def read_output(self, ctx, args, work):
        data, deps = self._read_saved(ctx, work, args['artifact_id'])
        offset = args['offset']
        if not 0 <= offset <= len(data):
            raise ValueError('PYTHON_OUTPUT_OFFSET')
        chunk = data[offset:offset + 3072]
        return dict(status='FOUND', artifact_id=args['artifact_id'], offset=offset, size=len(data),
                    data_base64=base64.b64encode(chunk).decode(), next_offset=offset+len(chunk),
                    _dependencies=deps)

    @staticmethod
    def validate_run(ctx, args, work, result, output_type):
        status = result['status']
        if (result.get('version') != 1 or result['work_id'] != work['id']
                or result['member_id'] != ctx.member_id or not result['tool_call_id']
                or not all(isinstance(result[k], str) for k in ('stdout','stderr','traceback'))
                or status not in ('SUCCESS','FAILED','STOPPED','TIMED_OUT','OUTPUT_LIMIT','UNAVAILABLE')
                or status == 'SUCCESS' and result['exit_code'] != 0):
            raise ValueError('PYTHON_RUN_RESULT_CONTRACT')
        return dict(domain_outcome=status, dependency_eligible=status in ('SUCCESS','FAILED'))

    @staticmethod
    def validate_page(ctx, args, work, result, output_type):
        if (result.get('status') != 'FOUND' or result['artifact_id'] != args['artifact_id']
                or result['offset'] != args['offset'] or not 0 <= result['next_offset'] <= result['size']):
            raise ValueError('PYTHON_OUTPUT_PAGE_CONTRACT')
        return dict(domain_outcome='FOUND', dependency_eligible=True)
