"""Project one cited, currently readable source or run onto a Feishu 2.0 reply."""
import re

from xcsoa_runtime.channels.feishu.composed_card import enforce_card_byte_limit
from xcsoa_runtime.execution.python_tool import decode_source, source_language

# Plain text is used for the answer and labels. Only host-framed code is Markdown.
# A path can contain spaces, punctuation and quotes. For an affected line,
# redact from its first local path to the line ending; guessing the last
# component can disclose a private Windows share or the rest of a filename.
_LOCAL_PATH = re.compile(
    r"(?i)(?:(?<![a-z0-9])(?:file|smb|vscode(?:-remote)?)(?::|%3a)(?:[/\\]|%2f|%5c)|"
    r"(?<![a-z0-9_])[a-z]:(?:\\|%5c|/)|"
    r"(?<![a-z0-9_./:])(?:\\\\|~[a-z0-9_-]*[/\\]|"
    r"/(?:Users|home|var|tmp|private|working_dir|opt|etc|Library|usr|root|Volumes|System|Applications)(?:/|\\|\b)))")
_PREVIEW = 1200


def _safe_text(value):
    lines = []
    for line in value.splitlines(keepends=True):
        match = _LOCAL_PATH.search(line)
        if match:
            # Native Python source locations may retain their verified numeric line.
            frame = re.fullmatch(r'\s*File ".+", line ([0-9]+)(?:, in [^\r\n]*)?', line.rstrip('\r\n'))
            suffix = '", line ' + frame[1] if frame else ''
            ending = line[len(line.rstrip('\r\n')):]
            line = line[:match.start()] + '[路径已隐藏]' + suffix + ending
        lines.append(line)
    return ''.join(lines)


def _plain(text):
    return dict(tag='div', text=dict(tag='plain_text', content=text))


def _block(elements, label, value, language, ref, already_shortened=False):
    # Bound untrusted text before constructing a fence. Break embedded triple
    # backticks, including long runs, so code cannot introduce buttons or links.
    snippet = re.sub(r'`{3,}', lambda m: '\u200b'.join(m[0]), _safe_text(value[:_PREVIEW]))
    elements.append(_plain(label))
    elements.append(dict(tag='markdown', content=f'```{language}\n{snippet}\n```'))
    if already_shortened or len(value) > _PREVIEW:
        elements.append(_plain('仅显示片段。已保存内容可按引用读取。'))
    if ref:
        elements.append(_plain('来源引用 ' + ref))


def registered_code_card(runtime, ctx, work):
    """Only the latest explicitly cited code observation is shown alongside the final."""
    cited = work['result'].get('observation_refs', ())
    obs = next((o for o in reversed(work['observations'])
                if o['observation_ref'] in cited and o['revision'] == work['revision']
                and o['output_type'] in ('PythonRunResult', 'CodeSourcePage')), None)
    if obs is None:
        return None, []
    controller = runtime.controller
    executor = controller.executor
    executor.validate_observation(ctx, work, obs)
    result = obs['result']
    deps = runtime.sources.result_dependencies(result)
    gate = executor.source_view
    gate.authorize_origin_dependencies(ctx, deps)
    occurrences = [d for d in deps if 'resource_ordinal' in d]
    if occurrences:
        gate.require_occurrence_publish(ctx, work, occurrences)
    elements = [_plain(_safe_text(work['result']['answer'][:1600]))]
    if obs['output_type'] == 'CodeSourcePage':
        page = result['text']
        if result['offset']:
            # An arbitrary offset may land halfway through a redacted path.
            # Present only whole subsequent lines; the original remains readable.
            page = ''.join(page.splitlines(keepends=True)[1:])
        _block(elements, '源文件 · 只读', page, source_language(result['name']),
               result['source_ref_id'], result['offset'] > 0 or result['next_offset'] < result['size'])
    else:
        source = result['source_artifact']
        if source:
            controller.journal.verify_artifacts([source['artifact']])
            raw = (controller.journal.root / source['artifact']['ref']).read_bytes()
            try:
                code = decode_source(raw, 'source.py')
            except (UnicodeError, LookupError, SyntaxError):
                code = '源码编码无法解析。'
            _block(elements, 'Python 源码', code, 'python', source['artifact_id'])
        status = result['status']
        state = {'SUCCESS':'运行完成', 'FAILED':'运行报错', 'STOPPED':'已停止',
                 'UNAVAILABLE':'执行环境不可用', 'TIMED_OUT':'超时', 'OUTPUT_LIMIT':'达到输出上限'}[status]
        elements.append(_plain(f"{state} · exit {result['exit_code']} · {result['elapsed_ms']} ms"))
        for stream in ('stdout', 'stderr'):
            # Never publish infrastructure diagnostics from before the child started.
            if result['started_at'] is None or not result[stream]:
                continue
            log = result['log_refs'].get(stream)
            _block(elements, stream, result[stream], 'text', log['artifact_id'] if log else None,
                   result[stream + '_truncated'])
            if result['output_bytes_observed'][stream] > result['output_bytes_retained'][stream]:
                elements.append(_plain('达到捕获上限，仅保留已捕获字节。'))
    card = dict(schema='2.0', header=dict(title=dict(tag='plain_text', content='代码与结果')),
                body=dict(elements=elements))
    return enforce_card_byte_limit(card, fallback_title='代码与结果'), deps
