"""Professional reads over the existing governed Artifact and L1 occurrence owners."""
from functools import lru_cache
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import time
from typing import Any
import xml.etree.ElementTree as ET
from zipfile import ZipFile, is_zipfile
import zlib

from xcsoa_runtime.artifacts.document_source_scope import GENERATIONS, allowed_read, require_package_scope
from xcsoa_runtime.auth import identifier
from xcsoa_runtime.workspace.storage import digest

DOMAIN = 'native-document'
OPERATIONS = ('preview', 'read', 'find', 'objects', 'render', 'corroborate', 'glyphs',
              'aggregate', 'recalculate', 'notes', 'layout', 'source_span', 'pdf_block', 'candidate_object')

_MAX_COARSE_SCAN_BYTES = 2 * 1024 * 1024
_MAX_ZIP_SCAN_BYTES = 32 * 1024 * 1024
_MAX_ZIP_ENTRIES = 256
_MAX_ZIP_MEMBER_BYTES = 8 * 1024 * 1024
_MAX_ZIP_TOTAL_READ_BYTES = 16 * 1024 * 1024
MAX_BATCH_MOUNT_ARTIFACTS = 4
MAX_MOUNT_PREFETCH_BYTES = 24_576
MAX_BATCH_READ_BYTES = 32_768
MAX_BATCH_PDF_PAGES = 6
_TEXT_PREFETCH_EXTS = ('.md', '.txt', '.py', '.csv', '.json')
_OOXML_PROFILE_EXTS = frozenset({'docx', 'pptx'})
_WORD_NS = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
_NAT_READ_NUM_RE = re.compile(r'(\d+)')
_ZIP_TEXT_EXTS = frozenset({
    'md', 'markdown', 'txt', 'py', 'js', 'ts', 'tsx', 'jsx', 'json', 'jsonl',
    'csv', 'tsv', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'xml', 'html', 'htm',
    'css', 'sql', 'sh', 'bash', 'zsh', 'c', 'cpp', 'h', 'hpp', 'rs', 'go', 'java',
})
_ZIP_DELEGATED_DOC_EXTS = frozenset({'pdf', 'docx', 'xlsx', 'pptx', 'epub', 'tei', 'xbrl'})


def _sanitize_zip_member_path(raw_name: str) -> str | None:
    norm = str(raw_name or '').replace('\\', '/').strip()
    if not norm or norm.startswith('/') or norm.endswith('/'):
        return None
    parts = [p for p in norm.split('/') if p and p != '.']
    if not parts or any(p == '..' for p in parts):
        return None
    if parts[0] == '__MACOSX' or parts[-1].startswith('._'):
        return None
    return '/'.join(parts)


def _iter_safe_zip_entries(zf: ZipFile, *, max_entries: int = _MAX_ZIP_ENTRIES) -> tuple[list[dict], int, int]:
    entries: list[dict] = []
    total_valid = 0
    total_uncomp = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        clean = _sanitize_zip_member_path(info.filename)
        if clean is None:
            continue
        total_valid += 1
        total_uncomp += max(0, int(info.file_size or 0))
        if len(entries) >= max_entries:
            continue
        ext = Path(clean).suffix.lower().lstrip('.')
        readable = ext in _ZIP_TEXT_EXTS or ext in _ZIP_DELEGATED_DOC_EXTS or not ext
        entries.append(dict(
            index=total_valid - 1,
            member=clean,
            raw_filename=info.filename,
            ext=ext,
            byte_size=int(info.file_size or 0),
            compressed_size=int(info.compress_size or 0),
            readable=readable,
        ))
    return entries, total_valid, total_uncomp


def _build_zip_coarse_profile(raw_bytes: bytes, *, filename: str) -> dict | None:
    if not isinstance(raw_bytes, bytes) or not raw_bytes or len(raw_bytes) > _MAX_ZIP_SCAN_BYTES:
        return None
    bio = BytesIO(raw_bytes)
    if not is_zipfile(bio):
        return None
    bio.seek(0)
    try:
        with ZipFile(bio) as zf:
            entries, total_entries, total_uncomp = _iter_safe_zip_entries(zf)
    except Exception:
        return None
    public_entries = [{k: v for k, v in ent.items() if k != 'raw_filename'} for ent in entries[:64]]
    return dict(
        format='zip_archive',
        filename=Path(filename or 'archive.zip').name,
        total_entries=total_entries,
        total_uncompressed_bytes=total_uncomp,
        recommended_mode='SINGLE_PASS' if total_entries <= 4 else 'SELECTIVE_MEMBER_READ',
        entries=public_entries,
        chunks=[],
    )


def _read_zip_member_bounded(zf: ZipFile, raw_filename: str, *, max_bytes: int = _MAX_ZIP_MEMBER_BYTES) -> bytes:
    with zf.open(raw_filename, 'r') as fp:
        data = fp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError('ZIP_MEMBER_BYTE_LIMIT')
    return data


def _select_zip_target_entry(entries: list[dict], locator: dict) -> dict | None:
    req = str(locator.get('member') or locator.get('path') or locator.get('file') or locator.get('filename') or '').strip()
    if req:
        norm_req = req.replace('\\', '/').lstrip('./')
        exact = next((e for e in entries if e['member'] == norm_req or e['member'].casefold() == norm_req.casefold()), None)
        if exact is not None:
            return exact
        suffix_hits = [e for e in entries if e['member'].casefold().endswith('/' + norm_req.casefold()) or Path(e['member']).name.casefold() == norm_req.casefold()]
        if len(suffix_hits) == 1:
            return suffix_hits[0]
        return suffix_hits[0] if suffix_hits else None
    idx = locator.get('index')
    if isinstance(idx, int) and 0 <= idx < len(entries):
        return entries[idx]
    return entries[0] if len(entries) == 1 else None


def _read_zip_text_slice(member_name: str, raw_member: bytes, locator: dict, max_chars: int) -> dict:
    decoded = raw_member.decode('utf-8-sig', errors='replace')
    lines = decoded.splitlines()
    total_lines = len(lines)
    try:
        start_line = max(1, int(locator.get('line', 1) or 1))
    except (TypeError, ValueError):
        start_line = 1
    try:
        line_count = min(200, max(1, int(locator.get('count', 80) or 80)))
    except (TypeError, ValueError):
        line_count = 80
    if total_lines > 0 and start_line > total_lines:
        start_line = max(1, total_lines - min(line_count, total_lines) + 1)
    selected = lines[start_line - 1 : start_line - 1 + line_count]
    text = '\n'.join(selected)
    if len(text) > max_chars:
        text = text[:max_chars]
    end_line = min(total_lines, start_line + len(selected) - 1) if total_lines else 0
    return dict(
        state='FOUND',
        container_format='zip',
        member=member_name,
        byte_size=len(raw_member),
        member_sha256=hashlib.sha256(raw_member).hexdigest(),
        total_lines=total_lines,
        line_start=start_line if total_lines else 0,
        line_end=end_line,
        has_more_lines=end_line < total_lines,
        text=text,
    )


def _search_zip_entries(zf: ZipFile, entries: list[dict], query: str, stop) -> dict:
    q_cf = query.casefold()
    fname_hits = [{k: v for k, v in e.items() if k != 'raw_filename'} for e in entries if (not q_cf or q_cf in e['member'].casefold())][:32]
    content_hits: list[dict] = []
    budget_used = 0
    if q_cf:
        for ent in entries:
            if stop is not None and stop.is_set():
                raise InterruptedError('DOCUMENT_READ_STOPPED')
            if ent['ext'] not in _ZIP_TEXT_EXTS and ent['ext'] != '':
                continue
            if ent['byte_size'] <= 0 or ent['byte_size'] > _MAX_ZIP_MEMBER_BYTES:
                continue
            if budget_used + ent['byte_size'] > _MAX_ZIP_TOTAL_READ_BYTES:
                break
            try:
                raw_m = _read_zip_member_bounded(zf, ent['raw_filename'])
            except Exception:
                continue
            budget_used += len(raw_m)
            text_m = raw_m.decode('utf-8-sig', errors='replace')
            for lno, ln in enumerate(text_m.splitlines(), 1):
                if q_cf in ln.casefold():
                    content_hits.append(dict(member=ent['member'], line=lno, snippet=ln.strip()[:240]))
                    if len(content_hits) >= 24:
                        break
            if len(content_hits) >= 24:
                break
    return dict(
        state='FOUND',
        container_format='zip',
        query=query,
        total_entries=len(entries),
        filename_matches=fname_hits,
        content_matches=content_hits,
    )


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _ooxml_ext(filename: str) -> str:
    return Path(str(filename or '')).suffix.lower().lstrip('.')


def _natural_part_key(name: str) -> list[Any]:
    return [int(part) if part.isdigit() else part.lower() for part in _NAT_READ_NUM_RE.split(name)]


def _xml_join_text(elem: Any, tag_name: str | None = None, sep: str = '') -> str:
    if tag_name is not None:
        return sep.join(el.text for el in elem.iter(tag_name) if el.text).strip()
    return sep.join(el.text for el in elem.iter() if el.text and el.tag.endswith(('}t', 't'))).strip()


def _docx_is_heading(p_el: Any, text: str) -> bool:
    style_el = p_el.find(f'./{_WORD_NS}pPr/{_WORD_NS}pStyle')
    style_val = (style_el.attrib.get(f'{_WORD_NS}val') or '') if style_el is not None else ''
    return 'heading' in style_val.lower() or bool(_MD_SECTION_RE.match(text))


def _docx_table_lines(tbl: Any) -> list[str]:
    rows: list[str] = []
    for tr in tbl.findall(f'{_WORD_NS}tr'):
        cells: list[str] = []
        for tc in tr.findall(f'{_WORD_NS}tc'):
            cell_txt = ' '.join(p_txt for p in tc.findall(f'{_WORD_NS}p') if (p_txt := _xml_join_text(p, f'{_WORD_NS}t'))).strip()
            if cell_txt:
                cells.append(cell_txt)
        if cells:
            rows.append(' | '.join(cells))
    return rows


def _docx_iter_blocks(container: Any):
    sdt_tag = f'{_WORD_NS}sdt'
    sdt_content_tag = f'{_WORD_NS}sdtContent'
    for child in list(container):
        if child.tag == sdt_tag:
            inner = child.find(sdt_content_tag)
            if inner is not None:
                yield from _docx_iter_blocks(inner)
            continue
        yield child


def _docx_emit_block(node: Any, lines: list[str], outline: list[dict], collect_outline: bool) -> None:
    if node.tag == f'{_WORD_NS}p':
        p_txt = _xml_join_text(node, f'{_WORD_NS}t')
        if p_txt:
            lines.append(p_txt)
            if collect_outline and _docx_is_heading(node, p_txt):
                outline.append(dict(paragraph=len(lines), title=p_txt[:96]))
        return
    if node.tag == f'{_WORD_NS}tbl':
        lines.extend(_docx_table_lines(node))


def _docx_xml_lines(xml_bytes: bytes, *, collect_outline: bool = False) -> tuple[list[str], list[dict]]:
    root = ET.fromstring(xml_bytes)
    body = root.find(f'{_WORD_NS}body')
    container = body if body is not None else root
    lines: list[str] = []
    outline: list[dict] = []
    for node in _docx_iter_blocks(container):
        _docx_emit_block(node, lines, outline, collect_outline)
    return lines, outline


def _append_docx_affix_lines(zf: ZipFile, part_names: list[str], out: list[str]) -> None:
    seen = set(out)
    for part in part_names[:8]:
        try:
            affix_lines, _ = _docx_xml_lines(_read_zip_member_bounded(zf, part))
        except Exception:
            continue
        for ln in affix_lines:
            if ln and ln not in seen:
                seen.add(ln)
                out.append(ln)


def _extract_docx_lines(zf: ZipFile) -> tuple[list[str], list[dict]]:
    names = zf.namelist()
    if 'word/document.xml' not in names:
        return [], []
    headers = sorted((n for n in names if n.startswith('word/header') and n.endswith('.xml')), key=_natural_part_key)
    footers = sorted((n for n in names if n.startswith('word/footer') and n.endswith('.xml')), key=_natural_part_key)
    lines: list[str] = []
    _append_docx_affix_lines(zf, headers, lines)
    body_lines, outline = _docx_xml_lines(_read_zip_member_bounded(zf, 'word/document.xml'), collect_outline=True)
    offset = len(lines)
    lines.extend(body_lines)
    shifted = [dict(paragraph=int(o['paragraph']) + offset, title=o['title']) for o in outline]
    _append_docx_affix_lines(zf, footers, lines)
    return lines, shifted


def _extract_pptx_slide_lines(xml_bytes: bytes) -> list[str]:
    root = ET.fromstring(xml_bytes)
    paras = [p_txt for el in root.iter() if el.tag.endswith('}p') and (p_txt := _xml_join_text(el))]
    if paras:
        return paras
    fallback = _xml_join_text(root, sep=' ')
    return [fallback] if fallback else []


def _extract_pptx_lines(zf: ZipFile) -> tuple[list[str], list[dict]]:
    slides = sorted(
        (n for n in zf.namelist() if n.startswith('ppt/slides/slide') and n.endswith('.xml')),
        key=_natural_part_key,
    )[:120]
    lines: list[str] = []
    outline: list[dict] = []
    for idx, slide_name in enumerate(slides, 1):
        try:
            slide_lines = _extract_pptx_slide_lines(_read_zip_member_bounded(zf, slide_name))
        except Exception:
            continue
        if not slide_lines:
            continue
        title = f'Slide {idx}: {slide_lines[0][:72]}'
        lines.append(f'[Slide {idx}]')
        outline.append(dict(paragraph=len(lines), title=title))
        lines.extend(slide_lines)
    return lines, outline


def _xlsx_shared_strings(zf: ZipFile) -> list[str]:
    if 'xl/sharedStrings.xml' not in zf.namelist():
        return []
    try:
        root = ET.fromstring(_read_zip_member_bounded(zf, 'xl/sharedStrings.xml'))
    except Exception:
        return []
    return [_xml_join_text(si) for si in root.iter() if si.tag.endswith('}si')]


def _xlsx_cell_value(cell: Any, shared: list[str]) -> str:
    ctype = str(cell.attrib.get('t') or '')
    if ctype == 'inlineStr':
        return _xml_join_text(cell)
    val_el = next((ch for ch in cell if ch.tag.endswith(('}v', 'v'))), None)
    raw = (val_el.text or '').strip() if val_el is not None else ''
    if ctype == 's' and raw.isdigit() and int(raw) < len(shared):
        return shared[int(raw)]
    if ctype == 'b':
        return {'1': 'TRUE', '0': 'FALSE'}.get(raw, raw)
    return raw


def _xlsx_sheet_lines(sheet_label: str, xml_bytes: bytes, shared: list[str]) -> list[str]:
    root = ET.fromstring(xml_bytes)
    rows: list[str] = []
    for row in root.iter():
        if not row.tag.endswith('}row'):
            continue
        vals = [cv for c in row if c.tag.endswith('}c') and (cv := _xlsx_cell_value(c, shared))]
        if vals:
            rows.append(' | '.join(vals))
    return [f'[Sheet: {sheet_label}]', *rows] if rows else []


def _extract_xlsx_lines(zf: ZipFile) -> tuple[list[str], list[dict]]:
    shared = _xlsx_shared_strings(zf)
    sheets = sorted(
        (n for n in zf.namelist() if n.startswith('xl/worksheets/sheet') and n.endswith('.xml')),
        key=_natural_part_key,
    )[:32]
    lines: list[str] = []
    outline: list[dict] = []
    for idx, sheet_name in enumerate(sheets, 1):
        label = Path(sheet_name).stem or f'sheet{idx}'
        try:
            sheet_lines = _xlsx_sheet_lines(label, _read_zip_member_bounded(zf, sheet_name), shared)
        except Exception:
            continue
        if sheet_lines:
            outline.append(dict(paragraph=len(lines) + 1, title=f'Sheet {label}'))
            lines.extend(sheet_lines)
    return lines, outline


_OOXML_EXTRACTORS = {
    'docx': _extract_docx_lines,
    'pptx': _extract_pptx_lines,
    'xlsx': _extract_xlsx_lines,
}


def _extract_ooxml_document_lines(raw_bytes: bytes, ext: str) -> tuple[list[str], list[dict]] | None:
    extractor = _OOXML_EXTRACTORS.get(ext)
    if extractor is None or not raw_bytes or not is_zipfile(BytesIO(raw_bytes)):
        return None
    try:
        with ZipFile(BytesIO(raw_bytes)) as ozf:
            lines, outline = extractor(ozf)
    except Exception:
        return None
    return (lines, outline) if lines else None


def _extract_ooxml_text_fallback(raw_member: bytes, ext: str, max_chars: int) -> dict | None:
    extracted = _extract_ooxml_document_lines(raw_member, ext)
    if extracted is None:
        return None
    lines, _ = extracted
    joined = '\n'.join(lines)[:max_chars]
    return dict(state='FOUND', fallback='STDLIB_OOXML_XML', paragraph_count=len(lines), text=joined)


def _iter_bounded_ooxml_pieces(lines: list[str]):
    for line_no, ln in enumerate(lines, 1):
        for piece_b in _utf8_safe_split_bytes(ln.encode('utf-8', errors='replace'), _MAX_SPAN_CHUNK_BYTES):
            yield line_no, piece_b.decode('utf-8', errors='replace'), len(piece_b)


def _flush_ooxml_chunk(chunks: list[dict], buf_lines: list[str], start_line: int, title: str) -> None:
    if not buf_lines:
        return
    text = '\n'.join(buf_lines)
    raw_b = text.encode('utf-8', errors='replace')
    score, tier, anchors = _score_text_semantic_density(text)
    chunks.append(dict(
        chunk_id=f'C{len(chunks) + 1}',
        title=title[:96],
        line_start=start_line,
        line_end=start_line + len(buf_lines) - 1,
        char_count=len(text),
        byte_length=len(raw_b),
        estimated_tokens=max(1, len(raw_b) // 3),
        span_sha256=_sha256_hex(raw_b),
        semantic_density_score=score,
        density_tier=tier,
        high_density_anchors=anchors,
        text=text,
    ))


def _split_ooxml_logical_chunks(lines: list[str], outline: list[dict], default_title: str) -> list[dict]:
    headings = {int(o['paragraph']): str(o['title']) for o in outline}
    chunks: list[dict] = []
    buf: list[str] = []
    buf_bytes = 0
    start_line = 1
    cur_title = default_title
    for line_no, piece, plen in _iter_bounded_ooxml_pieces(lines):
        sep_len = 1 if buf else 0
        if buf and buf_bytes + sep_len + plen > _MAX_SPAN_CHUNK_BYTES:
            _flush_ooxml_chunk(chunks, buf, start_line, cur_title)
            buf, buf_bytes, start_line = [], 0, line_no
            cur_title = headings.get(line_no) or cur_title
        if line_no in headings and not buf:
            cur_title = headings[line_no]
        buf.append(piece)
        buf_bytes += plen + (1 if len(buf) > 1 else 0)
    _flush_ooxml_chunk(chunks, buf, start_line, cur_title)
    return chunks


def _build_ooxml_coarse_profile(raw_bytes: bytes, *, filename: str) -> dict | None:
    ext = _ooxml_ext(filename)
    if ext not in _OOXML_PROFILE_EXTS:
        return None
    extracted = _extract_ooxml_document_lines(raw_bytes, ext)
    if extracted is None:
        return None
    lines, outline = extracted
    full_chunks = _split_ooxml_logical_chunks(lines, outline, Path(filename).name)
    public_chunks = [{k: v for k, v in ch.items() if k != 'text'} for ch in full_chunks]
    joined = '\n'.join(lines)
    overall_score, overall_tier, top_anchors = _score_text_semantic_density(joined)
    est_tokens = max(1, len(joined.encode('utf-8', errors='replace')) // 3)
    rec_mode = 'SINGLE_PASS' if len(public_chunks) == 1 else 'MAP_CHUNKS'
    return dict(
        format=ext,
        total_bytes=len(raw_bytes),
        total_chars=len(joined),
        paragraph_count=len(lines),
        total_lines=len(lines),
        estimated_tokens=est_tokens,
        overall_density_score=overall_score,
        density_tier=overall_tier,
        top_high_density_anchors=top_anchors,
        section_outline=outline[:24],
        chunk_count=len(public_chunks),
        recommended_mode=rec_mode,
        estimated_map_nodes=1 if rec_mode == 'SINGLE_PASS' else min(5, len(public_chunks) + 1),
        chunks=public_chunks,
    )


def _prefetch_ooxml_chunks(
    raw: bytes,
    fname: str,
    prefetch_chunks: tuple[str, ...],
    budget_box: list[int],
) -> list[dict]:
    ext = _ooxml_ext(fname)
    if ext not in _OOXML_PROFILE_EXTS or not prefetch_chunks or budget_box[0] <= 0:
        return []
    extracted = _extract_ooxml_document_lines(raw, ext)
    if extracted is None:
        return []
    wanted = {str(c).strip().upper() for c in prefetch_chunks if str(c).strip()}
    out: list[dict] = []
    for ch in _split_ooxml_logical_chunks(*extracted, Path(fname).name):
        blen = int(ch['byte_length'])
        if ch['chunk_id'] not in wanted or blen <= 0 or blen > budget_box[0]:
            continue
        budget_box[0] = max(0, budget_box[0] - blen)
        out.append(dict(chunk_id=ch['chunk_id'], text=ch['text'], span_sha256=ch['span_sha256'], byte_length=blen))
    return out


def _is_exact_ooxml_native_request(ext: str, operation: str, locator: dict) -> bool:
    keys = set(locator)
    if operation == 'preview' and not keys:
        return True
    if operation == 'source_span' and {'byte_from', 'byte_to_exclusive', 'span_sha256'} <= keys:
        return True
    if ext in ('docx', 'pptx'):
        return (
            (operation == 'objects' and 'part' in keys)
            or (operation == 'read' and {'part', 'object_id'} <= keys)
            or (ext == 'pptx' and operation == 'notes' and 'part' in keys)
        )
    if ext == 'xlsx':
        return (
            (operation in ('read', 'render', 'aggregate') and {'sheet', 'range'} <= keys)
            or (operation == 'layout' and 'sheet' in keys)
            or (operation == 'recalculate' and {'sheet', 'cell'} <= keys)
        )
    return False


def _ooxml_normalize_chunk_ids(locator: dict) -> list[str]:
    raw_items: list[Any] = []
    cids = locator.get('chunk_ids')
    if isinstance(cids, (list, tuple)):
        raw_items.extend(cids)
    cid = locator.get('chunk_id')
    if cid is not None and str(cid).strip():
        raw_items.append(cid)
    out: list[str] = []
    for item in raw_items:
        s = str(item).strip().upper()
        norm = f'C{s}' if s.isdigit() else s
        if norm and norm not in out:
            out.append(norm)
    return out[:8]


def _ooxml_select_chunks(chunks: list[dict], req_ids: list[str]) -> tuple[list[dict], list[dict]]:
    by_id = {ch['chunk_id']: ch for ch in chunks}
    ordered = [by_id[k] for k in req_ids if k in by_id] if req_ids else list(chunks)
    candidates = ordered if ordered else chunks[:1]
    selected: list[dict] = []
    continuations: list[dict] = []
    used = 0
    for idx, ch in enumerate(candidates):
        if selected and used + int(ch['byte_length']) > MAX_BATCH_READ_BYTES:
            continuations.extend(dict(chunk_id=rem['chunk_id']) for rem in candidates[idx:])
            break
        selected.append(ch)
        used += int(ch['byte_length'])
    return selected, continuations


def _ooxml_read_value(ext: str, lines: list[str], chunks: list[dict], locator: dict) -> dict:
    req_ids = _ooxml_normalize_chunk_ids(locator)
    if 'line' in locator and not req_ids:
        sliced = _read_zip_text_slice(f'document.{ext}', '\n'.join(lines).encode('utf-8'), locator, MAX_BATCH_READ_BYTES)
        sel_lines = str(sliced['text']).splitlines()
        return dict(
            state='FOUND', format=ext, source_mode='HOST_OOXML_LOGICAL_TEXT',
            total_lines=sliced['total_lines'], line_first=sliced['line_start'], line_last=sliced['line_end'],
            lines=sel_lines, has_more_lines=sliced['has_more_lines'], text=sliced['text'],
        )
    selected, continuations = _ooxml_select_chunks(chunks, req_ids)
    items = [
        dict(
            chunk_id=ch['chunk_id'], title=ch['title'], line_start=ch['line_start'], line_end=ch['line_end'],
            span_sha256=ch['span_sha256'], byte_length=ch['byte_length'], text=ch['text'],
        )
        for ch in selected
    ]
    joined = '\n\n'.join(ch['text'] for ch in selected)
    return dict(
        state='FOUND', format=ext, source_mode='HOST_OOXML_LOGICAL_CHUNKS',
        chunk_count=len(chunks), chunk_ids=[ch['chunk_id'] for ch in selected],
        batch_mode=bool(req_ids), items=items, continuation_locators=continuations,
        total_bytes=sum(int(ch['byte_length']) for ch in selected), text=joined,
    )


def _ooxml_find_value(ext: str, lines: list[str], query: str, filename: str) -> dict:
    q_cf = query.casefold()
    matches = [
        dict(line=idx, snippet=ln[:240])
        for idx, ln in enumerate(lines, 1)
        if q_cf and q_cf in ln.casefold()
    ][:24]
    if matches:
        summary = '\n'.join(f'L{m["line"]}: {m["snippet"]}' for m in matches)
    else:
        summary = '\n'.join(lines[:30]) if not q_cf else f'No matches for "{query}" in {filename}.'
    return dict(
        state='FOUND', format=ext, source_mode='HOST_OOXML_LOGICAL_FIND',
        query=query, total_lines=len(lines), match_count=len(matches), matches=matches, text=summary,
    )


def _read_ooxml_document(
    data: bytes, *, artifact_id: str, edition: str, filename: str, operation: str, locator: dict,
) -> tuple[dict, None] | None:
    ext = _ooxml_ext(filename)
    extracted = _extract_ooxml_document_lines(data, ext)
    if extracted is None:
        return None
    lines, outline = extracted
    if operation == 'find':
        val = _ooxml_find_value(ext, lines, str(locator.get('query') or '').strip(), Path(filename).name)
    else:
        chunks = _split_ooxml_logical_chunks(lines, outline, Path(filename).name)
        val = _ooxml_read_value(ext, lines, chunks, locator)
    receipt = dict(
        protocol='xuanwu.r02.read/1', artifact_id=artifact_id, version=edition, sha256=edition,
        format=ext, operation=operation, locator=locator, value=val, media_sha256=None,
    )
    return receipt, None


def _try_ooxml_error_fallback(
    data: bytes, *, artifact_id: str, edition: str, filename: str, operation: str, locator: dict, exc: ValueError, known: bool,
) -> tuple[dict, None] | None:
    if known or not str(exc).startswith('DOCUMENT_READER_'):
        return None
    return _read_ooxml_document(data, artifact_id=artifact_id, edition=edition, filename=filename, operation=operation, locator=locator)


def _read_zip_container_document(data: bytes, *, artifact_id: str, edition: str, operation: str, locator: dict, stop, limits: dict):
    from xcsoa_runtime.artifacts.native_document_read import read_native_document

    bio = BytesIO(data)
    if not is_zipfile(bio):
        raise ValueError('INVALID_ZIP_ARCHIVE')
    bio.seek(0)
    max_out = int(limits.get('max_output_bytes', 65536))
    max_chars = max(2048, min(24000, max_out // 3))
    with ZipFile(bio) as zf:
        entries, total_entries, total_uncomp = _iter_safe_zip_entries(zf)
        public_entries = [{k: v for k, v in e.items() if k != 'raw_filename'} for e in entries[:128]]
        if operation in ('preview', 'objects'):
            val = dict(
                state='FOUND',
                container_format='zip',
                total_entries=total_entries,
                total_uncompressed_bytes=total_uncomp,
                entries=public_entries,
            )
            return dict(
                protocol='xuanwu.r02.read/1', artifact_id=artifact_id, version=edition,
                sha256=edition, format='zip', operation=operation, locator=locator,
                value=val, media_sha256=None,
            ), None
        if operation in ('find', 'find_blocks'):
            q = str(locator.get('query') or '').strip()
            val = _search_zip_entries(zf, entries, q, stop)
            return dict(
                protocol='xuanwu.r02.read/1', artifact_id=artifact_id, version=edition,
                sha256=edition, format='zip', operation=operation, locator=locator,
                value=val, media_sha256=None,
            ), None
        target_ent = _select_zip_target_entry(entries, locator)
        if target_ent is None:
            previews = []
            used = 0
            for ent in entries[:6]:
                if (ent['ext'] in ('md', 'markdown', 'txt', 'json', 'csv', 'py') or 'readme' in ent['member'].lower()) and 0 < ent['byte_size'] <= 262144:
                    if used + ent['byte_size'] > 524288:
                        break
                    try:
                        raw_p = _read_zip_member_bounded(zf, ent['raw_filename'], max_bytes=262144)
                        used += len(raw_p)
                        previews.append(dict(member=ent['member'], head=raw_p.decode('utf-8-sig', errors='replace')[:800]))
                    except Exception:
                        continue
                    if len(previews) >= 3:
                        break
            val = dict(
                state='FOUND',
                container_format='zip',
                total_entries=total_entries,
                total_uncompressed_bytes=total_uncomp,
                entries=public_entries,
                entry_previews=previews,
            )
            return dict(
                protocol='xuanwu.r02.read/1', artifact_id=artifact_id, version=edition,
                sha256=edition, format='zip', operation=operation, locator=locator,
                value=val, media_sha256=None,
            ), None
        raw_member = _read_zip_member_bounded(zf, target_ent['raw_filename'])
    ext = target_ent['ext']
    if ext in _ZIP_DELEGATED_DOC_EXTS:
        inner_op = str(locator.get('inner_operation') or ('read' if operation == 'read' else 'preview'))
        inner_args = {k: v for k, v in locator.items() if k not in ('member', 'path', 'file', 'filename', 'index', 'inner_operation')}
        if inner_op == 'read' and ext == 'pdf' and 'page' not in inner_args:
            inner_args['page'] = 1
        if inner_op == 'read' and ext in ('docx', 'pptx', 'xlsx') and not inner_args:
            inner_op = 'preview'
        try:
            inner_receipt, image = read_native_document(
                raw_member, artifact_id=artifact_id, edition=edition,
                filename=Path(target_ent['member']).name, operation=inner_op,
                arguments=inner_args, stop=stop, **limits,
            )
            inner_val = inner_receipt.get('value')
            inner_fmt = inner_receipt.get('format', ext)
            media_sha = inner_receipt.get('media_sha256')
        except ValueError as exc:
            fb_val = _extract_ooxml_text_fallback(raw_member, ext, max_chars) if str(exc).startswith('DOCUMENT_READER_') else None
            if fb_val is None:
                raise
            inner_val, inner_fmt, image, media_sha = fb_val, ext, None, None
        wrapped_val = dict(
            state='FOUND' if isinstance(inner_val, dict) else 'INCOMPLETE',
            container_format='zip',
            member=target_ent['member'],
            member_sha256=hashlib.sha256(raw_member).hexdigest(),
            inner_format=inner_fmt,
            inner_operation=inner_op,
            inner_value=inner_val,
        )
        return dict(
            protocol='xuanwu.r02.read/1', artifact_id=artifact_id, version=edition,
            sha256=edition, format='zip', operation=operation, locator=locator,
            value=wrapped_val, media_sha256=media_sha,
        ), image
    val = _read_zip_text_slice(target_ent['member'], raw_member, locator, max_chars)
    return dict(
        protocol='xuanwu.r02.read/1', artifact_id=artifact_id, version=edition,
        sha256=edition, format='zip', operation=operation, locator=locator,
        value=val, media_sha256=None,
    ), None

_MAX_SPAN_CHUNK_BYTES = 14_336
_SOFT_MOUNT_REASONS = frozenset({
    'DOCUMENT_SOURCE_UNAVAILABLE',
    'DOCUMENT_OCCURRENCE_UNAVAILABLE',
    'DOCUMENT_OCCURRENCE_UNVERIFIED',
    'DOCUMENT_BYTES_UNAVAILABLE',
    'ATTACHMENT_OCCURRENCE_REQUIRED',
    'ONE_CURRENT_DOCUMENT_REQUIRED',
})
_MD_SECTION_RE = re.compile(
    r'^\s*(?:#{1,6}\s+.+|[一二三四五六七八九十百]+、[ \t]*\S.*|(?:第[一二三四五六七八九十百0-9]+[章节部分篇])[ \t：:]*\S.*)$'
)
_HIGH_DENSITY_TERM_RE = re.compile(
    r'`([^`\r\n]{2,48})`|\*\*([^*\r\n]{2,36})\*\*|「([^」\r\n]{2,32})」|“([^”\r\n]{2,32})”'
)
_ASSERTION_CUES = (
    '结论', '核心', '边界', '反例', '验证', '区别', '定义', '约束', '不变量', '因果',
    '因此', '而非', '严禁', '必须', '模式', '瓶颈', '证据', '修订', '承载力', '心智模型',
)


def _utf8_safe_split_bytes(raw_part: bytes, max_bytes: int) -> list[bytes]:
    """Split an oversized raw byte buffer strictly at valid UTF-8 character boundaries."""
    if len(raw_part) <= max_bytes:
        return [raw_part]
    pieces: list[bytes] = []
    pos = 0
    n = len(raw_part)
    while pos < n:
        end = min(pos + max_bytes, n)
        if end < n:
            while end > pos and (raw_part[end] & 0xC0) == 0x80:
                end -= 1
            if end == pos:
                end = min(pos + max_bytes, n)
        pieces.append(raw_part[pos:end])
        pos = end
    return pieces


def _score_text_semantic_density(text: str) -> tuple[float, str, list[str]]:
    """Deterministic Stage-1.5 single-cell semantic density estimator (0.0..1.0)."""
    stripped = text.strip()
    if not stripped:
        return 0.0, 'LOW', []
    raw_b = stripped.encode('utf-8', errors='replace')
    comp_ratio = min(1.0, len(zlib.compress(raw_b, level=6)) / max(1, len(raw_b)))
    code_spans = len(re.findall(r'`[^`\n]+`|```[\s\S]*?```', stripped))
    math_spans = len(re.findall(r'\$[^$\n]+\$|\\\(|\\\[|\\to\b|\\frac\b', stripped))
    numbered_items = len(re.findall(r'(?m)^\s*(?:\d+[.、)）]|[-*•]|[一二三四五六七八九十]+、)\s+', stripped))
    cue_hits = sum(stripped.count(cue) for cue in _ASSERTION_CUES)
    kilo_chars = max(0.25, len(stripped) / 1000.0)
    structural_density = min(
        1.0,
        (code_spans * 0.06 + math_spans * 0.08 + numbered_items * 0.04 + cue_hits * 0.035) / kilo_chars,
    )
    score = round(min(1.0, 0.45 * comp_ratio + 0.55 * structural_density + (0.12 if len(stripped) >= 120 else 0.0)), 3)
    tier = 'HIGH' if score >= 0.62 else ('MEDIUM' if score >= 0.38 else 'LOW')
    anchors: list[str] = []
    for match in _HIGH_DENSITY_TERM_RE.finditer(stripped):
        term = next((g.strip() for g in match.groups() if g and g.strip()), '')
        if term and term not in anchors:
            anchors.append(term)
        if len(anchors) >= 6:
            break
    return score, tier, anchors


def build_coarse_document_profile(raw_bytes: bytes, *, filename: str) -> dict | None:
    """Ultra-low-resolution Python coarse-read, semantic-density probe, and lossless source_span planner."""
    if not isinstance(raw_bytes, bytes) or not raw_bytes or len(raw_bytes) > _MAX_COARSE_SCAN_BYTES:
        return None
    lower_name = str(filename or '').lower()
    if lower_name.endswith(('.md', '.txt', '.py', '.csv', '.json')):
        try:
            decoded_full = raw_bytes.decode('utf-8-sig')
        except UnicodeDecodeError:
            return None
        raw_lines = raw_bytes.splitlines(keepends=True)
        if not raw_lines:
            return None
        outline: list[dict] = []
        raw_sections: list[dict] = []
        cur_bytes = bytearray()
        cur_title = Path(filename).name
        cur_start_line = 1
        cur_byte_start = 0
        running_byte = 0
        in_fence = False
        for idx, line_b in enumerate(raw_lines, 1):
            line_str = line_b.decode('utf-8', errors='replace').lstrip('\ufeff')
            stripped = line_str.strip()
            if stripped.startswith('```'):
                in_fence = not in_fence
            is_heading = (not in_fence) and bool(_MD_SECTION_RE.match(stripped))
            if is_heading:
                clean_h = re.sub(r'^\s*#{1,6}\s*', '', stripped).strip()[:96]
                outline.append(dict(line=idx, title=clean_h))
                if cur_bytes:
                    raw_sections.append(dict(
                        title=cur_title,
                        byte_from=cur_byte_start,
                        byte_to_exclusive=running_byte,
                        line_start=cur_start_line,
                        line_end=idx - 1,
                        raw=bytes(cur_bytes),
                    ))
                    cur_bytes = bytearray()
                    cur_byte_start = running_byte
                    cur_start_line = idx
                cur_title = clean_h or cur_title
            cur_bytes.extend(line_b)
            running_byte += len(line_b)
        if cur_bytes:
            raw_sections.append(dict(
                title=cur_title,
                byte_from=cur_byte_start,
                byte_to_exclusive=running_byte,
                line_start=cur_start_line,
                line_end=len(raw_lines),
                raw=bytes(cur_bytes),
            ))

        merged_raw_chunks: list[dict] = []
        if len(raw_bytes) <= _MAX_SPAN_CHUNK_BYTES:
            merged_raw_chunks.append(dict(
                title=outline[0]['title'] if outline else Path(filename).name,
                byte_from=0,
                byte_to_exclusive=len(raw_bytes),
                line_start=1,
                line_end=len(raw_lines),
                raw=raw_bytes,
            ))
        else:
            acc_bytes = bytearray()
            acc_start_b = 0
            acc_start_line = 1
            acc_end_line = 1
            acc_titles: list[str] = []

            def _flush_acc():
                nonlocal acc_bytes, acc_titles
                if not acc_bytes:
                    return
                merged_raw_chunks.append(dict(
                    title=' / '.join(acc_titles[:2]) if acc_titles else Path(filename).name,
                    byte_from=acc_start_b,
                    byte_to_exclusive=acc_start_b + len(acc_bytes),
                    line_start=acc_start_line,
                    line_end=acc_end_line,
                    raw=bytes(acc_bytes),
                ))
                acc_bytes = bytearray()
                acc_titles = []

            for sec in raw_sections:
                sec_raw = sec['raw']
                if len(sec_raw) > _MAX_SPAN_CHUNK_BYTES:
                    _flush_acc()
                    sub_b = bytearray()
                    sub_start_b = sec['byte_from']
                    sub_start_l = sec['line_start']
                    cur_l = sec['line_start']
                    for lb in sec_raw.splitlines(keepends=True):
                        for piece in _utf8_safe_split_bytes(lb, _MAX_SPAN_CHUNK_BYTES):
                            if sub_b and len(sub_b) + len(piece) > _MAX_SPAN_CHUNK_BYTES:
                                merged_raw_chunks.append(dict(
                                    title=sec['title'],
                                    byte_from=sub_start_b,
                                    byte_to_exclusive=sub_start_b + len(sub_b),
                                    line_start=sub_start_l,
                                    line_end=cur_l,
                                    raw=bytes(sub_b),
                                ))
                                sub_start_b += len(sub_b)
                                sub_start_l = cur_l
                                sub_b = bytearray()
                            sub_b.extend(piece)
                        cur_l += 1
                    if sub_b:
                        merged_raw_chunks.append(dict(
                            title=sec['title'],
                            byte_from=sub_start_b,
                            byte_to_exclusive=sub_start_b + len(sub_b),
                            line_start=sub_start_l,
                            line_end=sec['line_end'],
                            raw=bytes(sub_b),
                        ))
                    acc_start_b = sec['byte_to_exclusive']
                    acc_start_line = sec['line_end'] + 1
                else:
                    if acc_bytes and len(acc_bytes) + len(sec_raw) > _MAX_SPAN_CHUNK_BYTES:
                        next_b = acc_start_b + len(acc_bytes)
                        _flush_acc()
                        acc_start_b = next_b
                        acc_start_line = sec['line_start']
                    if not acc_bytes:
                        acc_start_b = sec['byte_from']
                        acc_start_line = sec['line_start']
                    acc_bytes.extend(sec_raw)
                    acc_end_line = sec['line_end']
                    if sec['title'] and sec['title'] not in acc_titles:
                        acc_titles.append(sec['title'])
            _flush_acc()

        chunks_out: list[dict] = []
        for c_idx, ch in enumerate(merged_raw_chunks, 1):
            c_text = ch['raw'].decode('utf-8', errors='replace')
            c_score, c_tier, c_anchors = _score_text_semantic_density(c_text)
            chunks_out.append(dict(
                chunk_id=f'C{c_idx}',
                title=ch['title'],
                byte_from=ch['byte_from'],
                byte_to_exclusive=ch['byte_to_exclusive'],
                span_sha256=hashlib.sha256(ch['raw']).hexdigest(),
                line_start=ch['line_start'],
                line_end=ch['line_end'],
                char_count=len(c_text),
                estimated_tokens=max(1, len(ch['raw']) // 3),
                semantic_density_score=c_score,
                density_tier=c_tier,
                high_density_anchors=c_anchors,
            ))
        overall_score, overall_tier, top_anchors = _score_text_semantic_density(decoded_full)
        rec_mode = 'SINGLE_PASS' if len(chunks_out) == 1 else 'MAP_CHUNKS'
        return dict(
            format=Path(filename).suffix.lower().lstrip('.') or 'text',
            total_bytes=len(raw_bytes),
            total_chars=len(decoded_full),
            total_lines=len(raw_lines),
            estimated_tokens=max(1, len(raw_bytes) // 3),
            overall_density_score=overall_score,
            density_tier=overall_tier,
            top_high_density_anchors=top_anchors,
            section_outline=outline[:24],
            chunk_count=len(chunks_out),
            recommended_mode=rec_mode,
            estimated_map_nodes=1 if rec_mode == 'SINGLE_PASS' else min(5, len(chunks_out) + 1),
            chunks=chunks_out,
        )

    return _build_ooxml_coarse_profile(raw_bytes, filename=filename)


def _candidate_read(obj, request):
    """Translate package coordinates to one known reader operation on the original."""
    kind, pos, payload = obj['kind'], obj['locator'], obj['payload']
    if kind == 'score':
        args = dict(part=pos['part'], measure_index=pos['measure_index'],
                    question=request.get('question', 'divisions'))
        if 'staff' in request:
            args['staff'] = request['staff']
        return 'read', args
    if kind == 'tei':
        return 'read', {'chapter_order': pos['chapter_order']}
    if kind in ('svd', 'wav'):
        return 'read', pos
    generation = obj['parse_generation']
    if generation == 'r021.pdf.blocks.v1':
        if ('block' in pos and 'text' in payload and payload.get('native_text_digest')
                and payload.get('view') != 'source_reference_only' and 'third_party_credit' not in payload.get('risk', ())):
            return 'pdf_block', dict(page=pos['page'], native_block=pos['block'],
                                     native_text_digest=payload['native_text_digest'])
        if kind == 'page':
            return 'read', {'page': pos['page']}
    native = payload.get('native_locator', {})
    span_fields = ('byte_from', 'byte_to_exclusive', 'span_sha256')
    if generation == 'r021.stem.1' and all(key in native for key in span_fields):
        args = {key:native[key] for key in span_fields}
        if pos.get('member'):
            args.update(member=pos['member'], member_sha256=payload['member_sha256'])
        return 'source_span', args
    if (generation == 'r021-hum.1' and kind == 'written_measure'
            and 'event' in request and 'measure_element' in native):
        return 'read', dict(measure_element=native['measure_element'], event=request['event'])
    return None, None


@lru_cache(maxsize=1)
def reviewed_editions():
    # This shipping catalog identifies research editions. It grants no rights.
    catalog = Path(__file__).with_name('reading_research_editions.json')
    return frozenset(json.loads(catalog.read_text(encoding='utf-8'))['known_research_editions'])


class NativeDocumentTools:
    def __init__(self, sources, journal, session, *, settings, current_gate, on_demand_pull=None):
        self.sources = sources
        self.journal = journal
        self.session = session
        self.settings = settings
        self.current_gate = current_gate
        self.on_demand_pull = on_demand_pull
        self._known_editions = reviewed_editions().union(settings.get('known_research_editions', ()))
        self._known_editions = set(self._known_editions)
        self._known_editions.update(settings.get('source_profiles', {}))

    def _scope(self, edition):
        policies = self.settings.get('source_profiles', {})
        if edition in policies or edition in self.settings.get('known_research_editions', ()):
            self._known_editions.add(edition)
        return edition in self._known_editions, policies.get(edition)

    def authorize(self, ctx, phase):
        self.sources.require(ctx, 'READ')
        return ctx.member_id in self.settings.get('members', ())

    def _authorize_chat_message(self, ctx, row, gate):
        """Enforce U01 CE-24 single-author isolation in P2P while permitting M03-authorized group attachments."""
        if not row or row.get('archival_status') != 'STORED':
            raise PermissionError('DOCUMENT_SOURCE_UNAVAILABLE')
        if row.get('chat_id', ctx.conversation_ref) != ctx.conversation_ref:
            raise PermissionError('DOCUMENT_SOURCE_UNAVAILABLE')
        if row.get('member_id') == ctx.member_id:
            return
        if getattr(ctx, 'chat_type', None) != 'group':
            raise PermissionError('DOCUMENT_SOURCE_UNAVAILABLE')
        archive_grant = getattr(gate, 'archive_grant', None) if gate is not None else None
        if not callable(archive_grant) or not archive_grant(ctx, row):
            raise PermissionError('DOCUMENT_SOURCE_UNAVAILABLE')

    def _try_on_demand_pull(self, ctx, message_id, ordinal):
        puller = getattr(self, 'on_demand_pull', None)
        if not callable(puller):
            return False
        return bool(puller(ctx, message_id, ordinal))

    def _resolve_attachment_once(self, ctx, artifact_id, message_id, ordinal, row):
        gate = self.current_gate()
        self._authorize_chat_message(ctx, row, gate)
        message_anchor = {k: row[k] for k in ('source_ref', 'source_version', 'message_ref', 'message_revision', 'content_sha256')}
        gate.require_registered_position(ctx)
        gate.authorize_origin_dependencies(ctx, [message_anchor])
        origin = row.get('origin') or {}
        resources = origin.get('resources', ())
        if ordinal >= len(resources) or resources[ordinal].get('type') != 'file':
            raise ValueError('DOCUMENT_OCCURRENCE_UNAVAILABLE')
        resource = resources[ordinal]
        storage = self.session.raw_mgr
        storage_id = row.get('artifact_ref') if (len(resources) == 1 and origin.get('raw_content_type') != 'post') else None
        if not storage_id:
            from xcsoa_runtime.evidence.l1 import source_message_resources
            try:
                registered = source_message_resources.read(self.session.store, ctx, self.session.source_ref,
                                                           message_id, issuer=self.session.receipt_auth)
            except ValueError as exc:
                if str(exc) in (
                    'MULTI_RESOURCE_ORIGIN_REQUIRED',
                    'RESOURCE_SCHEMA_NOT_PROVISIONED',
                    'RESOURCE_SET_NOT_CURRENTLY_REGISTERED',
                ):
                    raise ValueError('DOCUMENT_BYTES_UNAVAILABLE') from None
                raise
            reg_resources = registered.get('resources', ())
            if ordinal >= len(reg_resources):
                raise ValueError('DOCUMENT_OCCURRENCE_UNAVAILABLE')
            entry = reg_resources[ordinal]
            binding = entry.get('binding')
            if not binding or binding.get('state') != 'VERIFIED' or entry.get('file_key') != resource.get('file_key'):
                raise ValueError('DOCUMENT_OCCURRENCE_UNVERIFIED')
            storage_id = binding['storage_ref_id']
        loc = storage.visibility_locator(storage_id) if storage_id else None
        from xcsoa_runtime.evidence.l1.raw_storage_contract import namespace_hash_for_identity
        namespace = namespace_hash_for_identity(*self.sources.shard_store.namespace.key)
        if (not loc or loc['state'] not in ('PROMOTED_TO_EVIDENCE','SHARED_OBSERVED')
                or (loc['namespace_hash'], loc['chat_id'], loc['message_id'], loc['file_key'], loc['resource_type'])
                != (namespace, ctx.conversation_ref, message_id, resource['file_key'], 'file')
                or loc['byte_size'] > self.settings['max_bytes']):
            raise ValueError('DOCUMENT_BYTES_UNAVAILABLE')
        return dict(artifact_id=artifact_id, version=row['message_revision'], sha256=loc['content_sha256'],
                    filename=resource['file_name'], size=loc['byte_size']), loc, storage_id

    def _lookup_expected_sha_for_occurrence(self, runtime, work_id, message_id):
        works = getattr(getattr(runtime, 'controller', None), 'works', None)
        work = works.get(work_id) if isinstance(works, dict) and work_id else None
        if not isinstance(work, dict):
            return None
        pinned = work.get('_ctx_pinned_att_handles')
        entries = pinned.get('entries') if isinstance(pinned, dict) else ()
        for ent in entries or ():
            if isinstance(ent, dict) and ent.get('message_ref') == message_id and ent.get('sha256'):
                return str(ent['sha256'])
        for rec in work.get('_quoted_turn_records') or ():
            qatt = rec.get('quoted_attachment') if isinstance(rec, dict) else None
            if isinstance(qatt, dict) and message_id in (qatt.get('message_ref'), qatt.get('provider_message_id')) and qatt.get('sha256'):
                return str(qatt['sha256'])
        return None

    def _resolve_ephemeral_or_peer_attachment(self, ctx, artifact_id, message_id, ordinal):
        resolver = getattr(self.sources, 'resolve_authorized_attachment_bytes', None)
        if not callable(resolver):
            return None
        runtime = getattr(self.journal, '_schema_runtime', None)
        work_id = getattr(getattr(runtime, 'controller', None), 'focus', None)
        expected_sha = self._lookup_expected_sha_for_occurrence(runtime, work_id, message_id)
        try:
            resolved = resolver(
                ctx, message_id, ordinal, work_id=work_id, max_bytes=self.settings['max_bytes'], expected_sha256=expected_sha
            )
        except TypeError:
            resolved = resolver(ctx, message_id, ordinal, work_id=work_id, max_bytes=self.settings['max_bytes'])
        if not isinstance(resolved, dict) or not isinstance(resolved.get('raw_bytes'), (bytes, bytearray)):
            return None
        raw = bytes(resolved['raw_bytes'])
        if not raw or len(raw) > self.settings['max_bytes']:
            raise ValueError('DOCUMENT_BYTE_LIMIT')
        sha = hashlib.sha256(raw).hexdigest()
        meta = dict(
            artifact_id=artifact_id,
            version=int(resolved.get('version') or 1),
            sha256=sha,
            filename=str(resolved.get('file_name') or f'attachment_{ordinal}.bin'),
            size=len(raw),
        )
        if resolved.get('chat_id'):
            meta['chat_id'] = str(resolved['chat_id'])
        return meta, dict(_ephemeral_bytes=raw, content_sha256=sha, byte_size=len(raw)), None

    def _attachment(self, ctx, artifact_id):
        parts = artifact_id.split(':')
        if len(parts) != 3 or parts[0] != 'attachment':
            raise ValueError('ATTACHMENT_OCCURRENCE_REQUIRED')
        _, message_id, ordinal_text = parts
        if not identifier(message_id) or not ordinal_text.isdecimal() or len(ordinal_text) > 2:
            raise ValueError('ATTACHMENT_OCCURRENCE_REQUIRED')
        ordinal = int(ordinal_text)
        row = self.sources._read_current_message(ctx, 'chat-current', message_id)
        if row is not None:
            try:
                return self._resolve_attachment_once(ctx, artifact_id, message_id, ordinal, row)
            except ValueError as exc:
                if str(exc) not in ('DOCUMENT_OCCURRENCE_UNVERIFIED', 'DOCUMENT_BYTES_UNAVAILABLE'):
                    raise
        if self._try_on_demand_pull(ctx, message_id, ordinal):
            row = self.sources._read_current_message(ctx, 'chat-current', message_id)
            return self._resolve_attachment_once(ctx, artifact_id, message_id, ordinal, row)
        bridged = self._resolve_ephemeral_or_peer_attachment(ctx, artifact_id, message_id, ordinal)
        if bridged is not None:
            return bridged
        return self._resolve_attachment_once(ctx, artifact_id, message_id, ordinal, row)

    def _metadata(self, ctx, artifact_id):
        if not self.authorize(ctx, 'invoke'):
            raise PermissionError('DOCUMENT_READ_UNAUTHORIZED')
        if artifact_id.startswith('attachment:'):
            return self._attachment(ctx, artifact_id)[0]
        if artifact_id not in self.settings.get('artifact_ids', ()):
            raise PermissionError('DOCUMENT_SOURCE_UNAVAILABLE')
        rows = self.sources.resolve_current_artifact(ctx, artifact_id)
        if len(rows) != 1:
            raise ValueError('ONE_CURRENT_DOCUMENT_REQUIRED')
        row = rows[0]
        if (row['state'] != 'CURRENT' or row['usage_label'] != 'SANCTIONED_RETRIEVAL'
                or row['access_label'] == 'UNKNOWN' or row['license_ref'] == 'UNKNOWN'):
            raise PermissionError('DOCUMENT_SOURCE_UNAVAILABLE')
        return {k:row[k] for k in ('artifact_id', 'version', 'sha256', 'filename')}

    def _bytes(self, ctx, artifact_id, edition):
        if artifact_id.startswith('attachment:'):
            if not self.authorize(ctx,'invoke'):
                raise PermissionError('DOCUMENT_READ_UNAUTHORIZED')
            meta, loc, storage_id = self._attachment(ctx, artifact_id)
        else:
            meta = self._metadata(ctx, artifact_id)
        if meta['sha256'] != edition:
            raise ValueError('WRONG_DOCUMENT_EDITION')
        if artifact_id.startswith('attachment:'):
            if isinstance(loc, dict) and '_ephemeral_bytes' in loc:
                raw = loc['_ephemeral_bytes']
                if hashlib.sha256(raw).hexdigest() != edition:
                    raise ValueError('WRONG_DOCUMENT_EDITION')
            else:
                raw = self.session.raw_mgr.read_published_bytes_bounded(
                    loc['relpath'], max_bytes=self.settings['max_bytes'], expected_sha256=edition,
                    expected_byte_size=loc['byte_size'], storage_ref_id=storage_id)
        else:
            raw = self.sources.read_artifact_version(ctx, artifact_id, meta['version'], edition)
        if len(raw) > self.settings['max_bytes']:
            raise ValueError('DOCUMENT_BYTE_LIMIT')
        return meta, raw

    def anchor(self, meta):
        anchor = dict(source_ref=DOMAIN, version=meta['version'], object_id=meta['artifact_id'], sha256=meta['sha256'])
        known, grant = self._scope(meta['sha256'])
        if known:
            # The original result-domain validator also runs at the disclosure boundary.
            anchor['research_scope_sha256'] = digest(grant)
        return anchor

    def attachment_for_draft(self, ctx, occurrence_ref, edition):
        known, policy = self._scope(edition)
        if known and not (isinstance(policy, dict) and policy.get('archive_original_authorized') is True
                          and policy.get('authorize_ingest') is not False and policy.get('ingestion_authorized') is not False):
            raise PermissionError('ORIGINAL_ARCHIVE_RIGHTS_REQUIRED')
        metadata, raw = self._bytes(ctx, occurrence_ref, edition)
        return metadata, raw, self.anchor(metadata)

    def validate_anchor(self, ctx, anchor):
        return self.anchor(self._metadata(ctx, anchor['object_id'])) == {
            k:v for k,v in anchor.items() if k != 'source_evidence'}

    def _prefetch_coarse_chunks_inline(
        self,
        raw: bytes,
        meta: dict,
        coarse: dict,
        prefetch_chunks: tuple[str, ...],
        budget_box: list[int],
    ) -> list[dict]:
        """Inline-read requested text coarse chunks within `budget_box[0]` bytes without touching frozen readers."""
        from xcsoa_runtime.artifacts.native_document_read import read_native_document
        fname = str(meta.get('filename') or '')
        if not fname.lower().endswith(_TEXT_PREFETCH_EXTS) or not prefetch_chunks or budget_box[0] <= 0:
            return _prefetch_ooxml_chunks(raw, fname, prefetch_chunks, budget_box)
        wanted = {str(c).strip().upper() for c in prefetch_chunks if str(c).strip()}
        chunks = [c for c in (coarse.get('chunks') or ()) if isinstance(c, dict)]
        return self._read_wanted_prefetch_spans(raw, meta, chunks, wanted, budget_box, read_native_document)

    def _read_wanted_prefetch_spans(self, raw, meta, chunks, wanted, budget_box, read_fn) -> list[dict]:
        out: list[dict] = []
        for ch in chunks:
            cid = str(ch.get('chunk_id') or '').upper()
            span_len = max(0, int(ch.get('byte_to_exclusive', 0)) - int(ch.get('byte_from', 0)))
            if cid not in wanted or span_len <= 0 or span_len > budget_box[0]:
                continue
            loc = {'byte_from': int(ch['byte_from']), 'byte_to_exclusive': int(ch['byte_to_exclusive']), 'span_sha256': str(ch['span_sha256'])}
            rec, _ = read_fn(raw, artifact_id=meta['artifact_id'], edition=meta['sha256'], filename=meta['filename'], operation='source_span', arguments=loc)
            val = rec.get('value') if isinstance(rec, dict) else {}
            txt = str((val or {}).get('text') or '')
            if txt:
                budget_box[0] = max(0, budget_box[0] - len(txt.encode('utf-8')))
                out.append({'chunk_id': cid, 'text': txt, 'span_sha256': str(ch['span_sha256']), 'byte_length': len(txt.encode('utf-8'))})
        return out

    def _enrich_mount_coarse_profile(self, ctx, meta, *, prefetch_chunks: tuple[str, ...] = (), budget_box: list[int] | None = None):
        fname = str(meta.get('filename') or '').lower()
        is_zip = fname.endswith('.zip')
        if not is_zip and not fname.endswith(('.md', '.txt', '.py', '.csv', '.json', '.docx', '.pptx')):
            return meta
        size = meta.get('size')
        size_cap = _MAX_ZIP_SCAN_BYTES if is_zip else _MAX_COARSE_SCAN_BYTES
        if isinstance(size, int) and size > size_cap:
            return meta
        try:
            _, raw = self._bytes(ctx, meta['artifact_id'], meta['sha256'])
            coarse = (
                _build_zip_coarse_profile(raw, filename=meta.get('filename') or '')
                if is_zip
                else build_coarse_document_profile(raw, filename=meta.get('filename') or '')
            )
            if coarse is not None:
                enriched = dict(meta, coarse_profile=coarse)
                if not is_zip and prefetch_chunks and budget_box is not None:
                    prefetched = self._prefetch_coarse_chunks_inline(raw, meta, coarse, prefetch_chunks, budget_box)
                    if prefetched:
                        enriched['prefetched_chunks'] = prefetched
                return enriched
        except Exception:
            pass
        return meta

    def _resolve_mount_artifact_ids(self, ctx, args) -> list[str]:
        raw_batch = args.get('artifact_ids')
        if isinstance(raw_batch, (list, tuple)) and raw_batch:
            return list(dict.fromkeys(str(x).strip() for x in raw_batch if str(x).strip()))[:MAX_BATCH_MOUNT_ARTIFACTS]
        if 'artifact_id' in args and str(args['artifact_id'] or '').strip():
            return [str(args['artifact_id']).strip()]
        return self._resolve_mount_ids_from_message(ctx, args.get('message_id', ctx.envelope.message.message_id))

    def _resolve_mount_ids_from_message(self, ctx, message_id) -> list[str]:
        row = self.sources._read_current_message(ctx, 'chat-current', message_id)
        if row is None and self._try_on_demand_pull(ctx, message_id, None):
            row = self.sources._read_current_message(ctx, 'chat-current', message_id)
        if row is not None:
            self._authorize_chat_message(ctx, row, self.current_gate())
            resources = (row.get('origin') or {}).get('resources', ())
            return [f'attachment:{message_id}:{i}' for i, r in enumerate(resources) if r.get('type') == 'file']
        bridged0 = self._resolve_ephemeral_or_peer_attachment(ctx, f'attachment:{message_id}:0', message_id, 0)
        if bridged0 is not None:
            return [f'attachment:{message_id}:0']
        self._authorize_chat_message(ctx, row, self.current_gate())
        return []

    def _resolve_mount_prefetch_chunks(self, args) -> tuple[str, ...]:
        if 'prefetch_chunks' not in args or args.get('prefetch_chunks') is None:
            return ('C1', 'C2')
        raw = args.get('prefetch_chunks')
        if not isinstance(raw, (list, tuple)):
            return ()
        return tuple(str(c).strip().upper() for c in raw if str(c).strip())[:6]

    def mount(self, ctx, args, work):
        if not self.authorize(ctx, 'invoke'):
            raise PermissionError('DOCUMENT_READ_UNAUTHORIZED')
        dual_track = getattr(self.sources, '_dual_track_pre_expand', False) is True
        try:
            ids = self._resolve_mount_artifact_ids(ctx, args)
            if not ids:
                raise ValueError('DOCUMENT_OCCURRENCE_UNAVAILABLE')
            base_metadata = [self._metadata(ctx, ref) for ref in ids]
            deps = [self.anchor(m) for m in base_metadata]
            prefetch_chunks = self._resolve_mount_prefetch_chunks(args)
            budget_box = [MAX_MOUNT_PREFETCH_BYTES]
            enriched = [self._enrich_mount_coarse_profile(ctx, m, prefetch_chunks=prefetch_chunks, budget_box=budget_box) for m in base_metadata]
            return dict(status='FOUND', documents=enriched, _dependencies=deps)
        except (PermissionError, ValueError) as exc:
            code = str(exc)
            if dual_track and code in _SOFT_MOUNT_REASONS:
                return dict(
                    status='UNAVAILABLE',
                    reason=code,
                    requested=dict(args),
                    documents=[],
                    _dependencies=[],
                    dependency_eligible=False,
                )
            raise

    def _build_batch_read_targets(self, data: bytes, meta: dict, operation: str, locator: dict) -> tuple[str, list[dict]]:
        raw_cids = locator.get('chunk_ids')
        if isinstance(raw_cids, list) and raw_cids:
            return self._resolve_chunk_id_batch_targets(data, meta, raw_cids)
        raw_pages = locator.get('pages')
        if isinstance(raw_pages, list) and raw_pages and operation == 'read':
            targets = [{'page': max(1, int(p))} for p in raw_pages[:MAX_BATCH_PDF_PAGES]]
            return 'read', targets
        return '', []

    def _resolve_chunk_id_batch_targets(self, data: bytes, meta: dict, raw_cids: list) -> tuple[str, list[dict]]:
        coarse = build_coarse_document_profile(data, filename=str(meta.get('filename') or ''))
        by_id = {
            str(c.get('chunk_id') or '').upper(): c
            for c in ((coarse or {}).get('chunks') or ())
            if isinstance(c, dict)
        }
        targets: list[dict] = []
        for raw_c in raw_cids[:8]:
            key = f'C{raw_c}' if str(raw_c).isdigit() else str(raw_c).strip().upper()
            ch = by_id.get(key)
            if ch is not None and {'byte_from', 'byte_to_exclusive', 'span_sha256'} <= set(ch):
                targets.append({
                    'chunk_id': key,
                    'byte_from': int(ch['byte_from']),
                    'byte_to_exclusive': int(ch['byte_to_exclusive']),
                    'span_sha256': str(ch['span_sha256']),
                })
        return 'source_span', targets

    def _execute_batch_native_read(
        self,
        data: bytes,
        meta: dict,
        artifact_id: str,
        edition: str,
        operation: str,
        batch_op: str,
        targets: list[dict],
        stop,
        limits: dict,
        known: bool,
        policy: Any,
    ) -> dict:
        from xcsoa_runtime.artifacts.native_document_read import read_native_document
        items: list[dict] = []
        continuations: list[dict] = []
        used_bytes = 0
        for idx, tgt in enumerate(targets):
            if stop.is_set():
                raise InterruptedError('DOCUMENT_READ_STOPPED')
            clean_tgt = {k: v for k, v in tgt.items() if k != 'chunk_id'}
            eff_op, eff_tgt = allowed_read(policy, batch_op, clean_tgt) if known else (batch_op, clean_tgt)
            if eff_op is None:
                raise PermissionError('SOURCE_PROJECTION_NOT_AUTHORIZED')
            rec, _ = read_native_document(data, artifact_id=artifact_id, edition=edition, filename=meta['filename'], operation=eff_op, arguments=eff_tgt, stop=stop, **limits)
            item_bytes = len(json.dumps(rec.get('value'), ensure_ascii=False).encode('utf-8'))
            if used_bytes + item_bytes > MAX_BATCH_READ_BYTES and items:
                continuations.extend(targets[idx:])
                break
            items.append({'locator': tgt, 'value': rec.get('value'), 'byte_length': item_bytes})
            used_bytes += item_bytes
        val = {'state': 'FOUND' if items else 'NOT_FOUND', 'batch_mode': True, 'items': items, 'total_bytes': used_bytes, 'continuation_locators': continuations}
        return dict(artifact_id=artifact_id, version=edition, sha256=edition, operation=operation, native_operation=batch_op, locator={'batch_count': len(targets)}, value=val, media_sha256=None)

    def _invoke_native_read_with_ooxml_fallback(self, data, meta, artifact_id, edition, operation, locator, stop, limits, known, policy):
        from xcsoa_runtime.artifacts.native_document_read import read_native_document
        native_op, target = (allowed_read(policy, operation, locator) if known else (operation, locator))
        if native_op is None:
            raise PermissionError('SOURCE_PROJECTION_NOT_AUTHORIZED')
        fname = str(meta.get('filename') or '')
        try:
            receipt, image = read_native_document(data, artifact_id=artifact_id, edition=edition,
                filename=fname, operation=native_op, arguments=target, stop=stop, **limits)
        except ValueError as exc:
            fallback = _try_ooxml_error_fallback(
                data, artifact_id=artifact_id, edition=edition, filename=fname,
                operation=operation, locator=locator, exc=exc, known=known,
            )
            if fallback is None:
                raise
            return fallback
        if native_op != operation:
            receipt.update(operation=operation, native_operation=native_op)
        return receipt, image

    def _read_standard_or_ooxml(self, data, meta, artifact_id, edition, operation, locator, stop, limits, known, policy):
        fname = str(meta.get('filename') or '')
        ext = _ooxml_ext(fname)
        if not known and ext in _OOXML_EXTRACTORS and not _is_exact_ooxml_native_request(ext, operation, locator):
            ooxml_res = _read_ooxml_document(
                data, artifact_id=artifact_id, edition=edition, filename=fname, operation=operation, locator=locator,
            )
            if ooxml_res is not None:
                return ooxml_res
        batch_op, batch_targets = self._build_batch_read_targets(data, meta, operation, locator)
        if batch_op and batch_targets:
            return self._execute_batch_native_read(
                data, meta, artifact_id, edition, operation, batch_op, batch_targets, stop, limits, known, policy,
            ), None
        return self._invoke_native_read_with_ooxml_fallback(
            data, meta, artifact_id, edition, operation, locator, stop, limits, known, policy,
        )

    def read(self, ctx, args, work):
        from xcsoa_runtime.artifacts.native_document_read import read_native_document, evidence_state
        started = time.monotonic()
        artifact_id, edition = args['artifact_id'], args['edition']
        operation = args['operation']
        locator = json.loads(args.get('arguments', '{}'))
        if not isinstance(locator, dict):
            raise ValueError('DOCUMENT_LOCATOR_REQUIRED')
        meta, data = self._bytes(ctx, artifact_id, edition)
        deps = [self.anchor(meta)]
        controller = self.journal._schema_runtime.controller
        stop = controller.tokens[work['id']]
        limits = {key: self.settings[key] for key in ('timeout', 'max_output_bytes', 'max_result_bytes', 'memory_bytes')
                  if key in self.settings}
        bytes_read = len(data)
        known, policy = self._scope(edition)
        if operation == 'candidate_object':
            from xcsoa_runtime.context.derived.native_asset import read_candidate
            if locator['package_id'] not in self.settings.get('artifact_ids', ()):
                raise PermissionError('REVIEWED_PACKAGE_SOURCE_REQUIRED')
            package, packed = self._bytes(ctx, locator['package_id'], locator['package_edition'])
            bytes_read += len(packed)
            candidate = read_candidate(packed, native_sha256=edition, locator=locator['locator'])
            manifest = candidate.manifest
            if manifest['parse_generation'] in GENERATIONS:
                require_package_scope(policy, manifest, package)
            obj = candidate.locate(locator['locator'], native_sha256=edition)
            deps.append(self.anchor(package))
            native_operation, target = _candidate_read(obj, locator)
            if known or obj['parse_generation'] in GENERATIONS:
                native_operation, target = allowed_read(policy, native_operation, target,
                    generation=obj['parse_generation'], page_navigation=obj['kind']=='page')
            if target is None:
                native = dict(state='LOCATOR_ONLY', reason='USE_NATIVE_OBJECT_READER')
            else:
                verified, _ = read_native_document(data, artifact_id=artifact_id, edition=edition,
                    filename=meta['filename'], operation=native_operation, arguments=target, stop=stop, **limits)
                native = verified['value']
            scope = {k: manifest[k] for k in ('license', 'ingestion_authorized', 'content_scope',
                     'completeness_scope', 'semantic_coverage', 'restrictions') if manifest.get(k) is not None}
            attribution = manifest.get('attribution')
            restrictions = attribution.get('restrictions') if isinstance(attribution, dict) else None
            if restrictions:
                scope['restrictions'] = restrictions
            receipt = dict(artifact_id=artifact_id, version=edition, sha256=edition, operation=operation,
                           locator=obj['locator'], parse_generation=obj['parse_generation'], value=native,
                           package_scope=scope, package_kind=obj['kind'], native_operation=native_operation,
                           native_locator=target, original_reread=target is not None, media_sha256=None)
            image = None
        elif str(meta.get('filename') or '').lower().endswith('.zip') and not known:
            receipt, image = _read_zip_container_document(
                data, artifact_id=artifact_id, edition=edition,
                operation=operation, locator=locator, stop=stop, limits=limits,
            )
        else:
            receipt, image = self._read_standard_or_ooxml(
                data, meta, artifact_id, edition, operation, locator, stop, limits, known, policy,
            )
        if stop.is_set():
            raise InterruptedError('DOCUMENT_READ_STOPPED')
        result = dict(status=evidence_state(receipt['value']), evidence=receipt, _dependencies=deps)
        if image is not None:
            # Only a selected observation can expose this derived blob. Never put base64 in a text prompt.
            if digest(image) != receipt['media_sha256']:
                raise ValueError('DOCUMENT_RENDER_MISMATCH')
            from xcsoa_runtime.workspace.capabilities import current_tool_call_id
            result['media'] = self.journal.artifact('artifacts/document-' + current_tool_call_id() + '.png', image)
        self.sources.validate_dependencies(ctx, deps)
        result['read_cost'] = dict(source_bytes=bytes_read, render_bytes=len(image) if image else 0,
                                   elapsed_ms=round((time.monotonic()-started)*1000))
        return result

    def validate(self, ctx, args, work, result, output_type):
        if output_type == 'DocumentMount' and result.get('status') == 'UNAVAILABLE':
            return dict(domain_outcome='UNAVAILABLE', dependency_eligible=False)
        if output_type == 'DocumentEvidence':
            evidence = result['evidence']
            if (evidence['artifact_id'],evidence['version'],evidence['operation']) != (
                    args['artifact_id'],args['edition'],args['operation']):
                raise ValueError('DOCUMENT_RESULT_MISMATCH')
        self.sources.validate_dependencies(ctx, result['_dependencies'])
        return dict(domain_outcome=result['status'], dependency_eligible=result['status']=='FOUND')

    def register(self, registry):
        self.sources.bind_result_domain(DOMAIN, self.validate_anchor)
        for key, ref, description, args, output, handler, enums in (
            ('document.mount','mount-native-document',
             '挂载附件或获准的知识原件，支持 artifact_ids 批量挂载（<=4）及 prefetch_chunks 内联预取（<=24KB），返回文件名、artifact_id、精确原件 sha256 版次及超低分辨率章节语义密度切片索引。',
             {'message_id':'str?', 'artifact_id':'str?', 'artifact_ids':'list[str]?', 'prefetch_chunks':'list[str]?'}, 'DocumentMount', self.mount, {}),
            ('document.native_read','read-native-document',
             '读取 PDF Office Excel Word PPT 财报 XBRL 乐谱 TEI 或 Markdown/文本。先从 mount 取 artifact_id 和 sha256 作 edition。arguments 是 JSON 对象字符串。preview 用 {}；PDF find 用 query/start/page_limit，read 和 render 用 page 及可选 region=[x0,y0,x1,y1]；XLSX read 用 sheet/range，aggregate 加 key_column/key_value，recalculate 用 sheet/cell；DOCX/PPTX objects 用 part，read 用 part/object_id；财报 read 用 fact_id；乐谱 read 用 part/measure_index/question(divisions或rest_onset)/可选staff。candidate_object 用 package_id/package_edition/locator 定位源版后回读原件。pdf_block 用 page/native_block，source_span 用原件字节范围及摘要（支持按 mount 返回的 chunk_id 一步读取完整章节切片）。',
             {'artifact_id':'str','edition':'str','operation':'str','arguments':'str?'}, 'DocumentEvidence', self.read,
             {'operation':OPERATIONS})):
            registry.register_read(tool_key=key, tool_ref=ref, description=description,
                descriptor_version='v4', input_type='DocumentObjectRef', output_type=output,
                output_aliases=('原生证据',) if output=='DocumentEvidence' else ('附件',),
                argument_contract=args, argument_enums=enums, handler=handler, authorize=self.authorize,
                dependencies=(self._metadata,self.validate_anchor),
                result_contract=dict(contract_id=key+'.result',version=1,output_type=output),
                result_validator=self.validate)


def install_document_reads(sources, registry, journal, session, settings, *, on_demand_pull=None):
    if (type(settings.get('members')) not in (list,tuple)
            or not all(identifier(m) for m in settings['members'])
            or type(settings.get('max_bytes')) is not int or not 0 < settings['max_bytes'] <= 100_000_000):
        raise ValueError('REGISTERED_DOCUMENT_LIMITS_REQUIRED')
    if settings.get('artifact_ids') and not hasattr(sources,'_artifact_authorize'):
        def read_current(ctx, binding, phase, operation):
            if ctx.member_id not in settings['members'] or phase not in ('LOOKUP','READ','READ_BYTES'):
                return False
            if binding is None:
                return operation['artifact_id'] in settings['artifact_ids']
            return (binding['artifact_id'] in settings['artifact_ids'] and binding['state']=='CURRENT'
                    and binding['usage_label']=='SANCTIONED_RETRIEVAL' and binding['access_label']!='UNKNOWN'
                    and binding['license_ref']!='UNKNOWN' and binding['size'] <= settings['max_bytes'])
        sources.bind_artifact_lifecycle(authorize_artifact=read_current, approve_transition=lambda *_:False,
                                        max_bytes=settings['max_bytes'])
    ports = NativeDocumentTools(sources, journal, session, settings=settings,
        current_gate=lambda:journal._schema_runtime.controller.executor.source_view,
        on_demand_pull=on_demand_pull)
    ports.register(registry)
    sources._native_attachment_for_draft = ports.attachment_for_draft
    sources._native_document_tools = ports
    return ports
