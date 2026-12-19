"""Finite Schema 2.0 presentation of a single accepted final answer."""
import copy
import json
import math
import re

FEISHU_CARD_MAX_UTF8_BYTES = 28_000
_TRUNCATION_SUFFIX = '…（内容过长已截断）'


def _utf8_size(card) -> int:
    return len(json.dumps(card, ensure_ascii=False).encode('utf-8'))


def _truncate_utf8(text: str, max_bytes: int, *, suffix: str = _TRUNCATION_SUFFIX) -> str:
    if not isinstance(text, str):
        return ''
    encoded = text.encode('utf-8')
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = suffix.encode('utf-8')
    budget = max(0, max_bytes - len(suffix_bytes))
    trimmed = encoded[:budget].decode('utf-8', 'ignore').rstrip()
    if not trimmed and budget > 0:
        trimmed = encoded[:budget].decode('utf-8', 'ignore')
    return (trimmed + suffix) if budget > 0 else suffix_bytes[:max_bytes].decode('utf-8', 'ignore')


def _is_interactive_element(el) -> bool:
    if not isinstance(el, dict):
        return False
    return el.get('tag') in ('button', 'form', 'select_static', 'multi_select_static', 'action')


def enforce_card_byte_limit(card: dict, *, max_bytes: int = FEISHU_CARD_MAX_UTF8_BYTES,
                            fallback_title: str = '消息内容') -> dict:
    """Enforce a hard UTF-8 byte ceiling on Feishu cards with progressive truncation & plain-card fallback."""
    if _utf8_size(card) <= max_bytes:
        return card
    work = copy.deepcopy(card)
    body = work.get('body') if isinstance(work.get('body'), dict) else None
    elements = body.get('elements') if body is not None else work.get('elements')
    if isinstance(elements, list):
        # Stage 1: progressively shrink table cells and drop excess table rows.
        for el in elements:
            if not isinstance(el, dict) or el.get('tag') != 'table':
                continue
            rows = el.get('rows')
            if isinstance(rows, list):
                for row in rows:
                    if isinstance(row, dict):
                        for k, v in list(row.items()):
                            if isinstance(v, str) and len(v.encode('utf-8')) > 120:
                                row[k] = _truncate_utf8(v, 120, suffix='…')
                while len(rows) > 1 and _utf8_size(work) > max_bytes:
                    rows.pop()
                if rows and _utf8_size(work) > max_bytes:
                    el['page_size'] = min(el.get('page_size', 10), max(1, len(rows)))
        if _utf8_size(work) <= max_bytes:
            return work

        # Stage 2: progressively shrink div/markdown text elements from longest down.
        for target_bytes in (8000, 4000, 2000, 1000, 500, 240):
            if _utf8_size(work) <= max_bytes:
                return work
            for el in elements:
                if not isinstance(el, dict):
                    continue
                if el.get('tag') == 'div' and isinstance(el.get('text'), dict) and isinstance(el['text'].get('content'), str):
                    if len(el['text']['content'].encode('utf-8')) > target_bytes:
                        el['text']['content'] = _truncate_utf8(el['text']['content'], target_bytes)
                elif el.get('tag') == 'markdown' and isinstance(el.get('content'), str):
                    if len(el['content'].encode('utf-8')) > target_bytes:
                        el['content'] = _truncate_utf8(el['content'], target_bytes)
        if _utf8_size(work) <= max_bytes:
            return work

        # Stage 3: drop non-interactive auxiliary elements (keeping first text div + interactive controls).
        kept = []
        first_text_kept = False
        for el in elements:
            if _is_interactive_element(el):
                kept.append(el)
            elif not first_text_kept and isinstance(el, dict) and el.get('tag') in ('div', 'markdown'):
                kept.append(el)
                first_text_kept = True
        if body is not None:
            body['elements'] = kept
        else:
            work['elements'] = kept
        if _utf8_size(work) <= max_bytes:
            return work

    # Stage 4: ultimate graceful degradation to a bounded Schema 2.0 plain-text card.
    title_text = fallback_title
    header = work.get('header')
    if isinstance(header, dict) and isinstance(header.get('title'), dict) and isinstance(header['title'].get('content'), str):
        title_text = header['title']['content']
    title_text = _truncate_utf8(title_text, 120, suffix='…') or fallback_title
    lead = ''
    orig_body = card.get('body') if isinstance(card.get('body'), dict) else None
    orig_els = orig_body.get('elements') if orig_body is not None else card.get('elements')
    if isinstance(orig_els, list):
        for el in orig_els:
            if isinstance(el, dict) and el.get('tag') == 'div' and isinstance(el.get('text'), dict):
                lead = str(el['text'].get('content', ''))
                if lead.strip():
                    break
            if isinstance(el, dict) and el.get('tag') == 'markdown' and isinstance(el.get('content'), str):
                lead = el['content']
                if lead.strip():
                    break
    if not lead.strip():
        lead = '内容过长，已自动精简展示。'
    shell = dict(schema='2.0', header=dict(title=dict(tag='plain_text', content=title_text)),
                 body=dict(elements=[dict(tag='div', text=dict(tag='plain_text', content=''))]))
    overhead = _utf8_size(shell)
    text_budget = max(64, max_bytes - overhead - 32)
    shell['body']['elements'][0]['text']['content'] = _truncate_utf8(lead, text_budget)
    while _utf8_size(shell) > max_bytes and text_budget > 32:
        text_budget = max(16, text_budget - 128)
        shell['body']['elements'][0]['text']['content'] = _truncate_utf8(lead, text_budget)
    return shell


def _text(value, limit=400):
    if type(value) is not str or not value.strip() or len(value) > limit:
        raise ValueError('CARD_TEXT')
    return {'tag': 'plain_text', 'content': value}


def _rows(value, limit):
    if type(value) is not list or not 1 <= len(value) <= limit:
        raise ValueError('CARD_ROWS')
    return value


def _number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or abs(value) > 1e12:
        raise ValueError('CARD_NUMBER')
    return value


def _body(value):
    return dict(tag='div', text=_text(value, 2200))


def _element(item, index):
    if type(item) is not dict:
        raise ValueError('CARD_ELEMENT')
    tag = item.get('type')
    fields = {'body': {'text'}, 'summary': {'label', 'value'}, 'table': {'columns', 'rows'},
              'progress': {'label', 'percent'}, 'chart': {'label', 'points'},
              'single': {'label', 'options'}, 'multiple': {'label', 'options'}}
    if type(tag) is not str or tag not in fields or set(item) != fields[tag] | {'type'}:
        raise ValueError('CARD_ELEMENT_FIELDS')
    if tag == 'body':
        return _body(item['text'])
    if tag == 'summary':
        return _body(_text(item['label'], 80)['content'] + ' · ' + _text(item['value'])['content'])
    if tag == 'table':
        columns = [dict(name=f'c{i}', display_name=_text(name, 60)['content'], data_type='text')
                   for i, name in enumerate(_rows(item['columns'], 6))]
        rows = []
        for row in _rows(item['rows'], 16):
            if type(row) is not list or len(row) != len(columns):
                raise ValueError('CARD_TABLE_WIDTH')
            rows.append({col['name']: _text(cell, 160)['content'] for col, cell in zip(columns, row)})
        return dict(tag='table', page_size=min(10, len(rows)), columns=columns, rows=rows)
    label = _text(item['label'], 80)
    if tag == 'progress':
        value = _number(item['percent'])
        if not 0 <= value <= 100:
            raise ValueError('CARD_PROGRESS_RANGE')
        return dict(tag='chart', chart_spec=dict(type='linearProgress', direction='horizontal',
                    data=[dict(id='series', values=[dict(label=label['content'], value=value / 100)])],
                    xField='value', yField='label', seriesField='label'), preview=True)
    if tag == 'chart':
        points = []
        for point in _rows(item['points'], 16):
            if type(point) is not dict or set(point) != {'label', 'value'}:
                raise ValueError('CARD_POINT')
            points.append(dict(label=_text(point['label'], 60)['content'], value=_number(point['value'])))
        return dict(tag='chart', chart_spec=dict(type='bar', title=dict(visible=True, text=label['content']),
                    data=[dict(id='series', values=points)], xField='label', yField='value'), preview=True)
    options = [dict(text=_text(option, 60), value=f'option-{i}')
               for i, option in enumerate(_rows(item['options'], 12))]
    return dict(tag='select_static' if tag == 'single' else 'multi_select_static',
                name=f'view-{index}', placeholder=label, options=options)


def render_composed_card(spec, answer):
    if (type(spec) is not dict or set(spec) != {'title', 'elements'}
            or len(json.dumps(spec, ensure_ascii=False)) > 10000):
        raise ValueError('CARD_SPEC')
    elements = [_element(item, i) for i, item in enumerate(_rows(spec['elements'], 10))]
    if type(answer) is not str or not answer.strip() or len(answer) > 16000:
        raise ValueError('CARD_FINAL_ANSWER')
    card = dict(schema='2.0', header=dict(title=_text(spec['title'], 80)),
                body=dict(elements=[dict(tag='div', text=_text(answer, 16000)), *elements]))
    return enforce_card_byte_limit(card, fallback_title=spec['title'])


def confirmation_button(label, value, *, primary=False):
    """Only a registered host builds callback values. No model-supplied platform JSON."""
    if (type(value) is not dict or not value.get('work_id') or not value.get('proposal_id')
            or type(value.get('plan_revision')) is not int
            or not re.fullmatch(r'[0-9a-f]{64}', str(value.get('parameters_sha256', '')))):
        raise ValueError('CARD_BOUND_CONFIRMATION')
    return dict(tag='button', text=_text(label, 60), type='primary' if primary else 'default',
                behaviors=[dict(type='callback', value=dict(value))])
