"""Real document renditions over original source, Journal and Registry ports.

This module owns no ACL, CURRENT pointer, registry database or Outbox. Rendering
creates an ephemeral result. Formal registration and publication labels require
an explicit original-owner receipt. A transport consumes bytes, never a path.
"""
from dataclasses import dataclass, asdict, field
import base64
import hashlib
import io
import json
import math
from pathlib import Path
import re
import subprocess
from xml.sax.saxutils import escape

from resource_normalizer import normalize_resource, SourceRef, ResourceStatus
from xcsoa_runtime.auth import identifier
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.business.teaching.studio_material_binding import SourceAnchor

FORMATS = {
    'docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'pdf': 'application/pdf', 'md': 'text/markdown; charset=utf-8',
    'json': 'application/json',
    'xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
}
ELIGIBILITY = frozenset({'production', 'internal-reference', 'research-only', 'unknown'})


def _text(value):
    return (type(value) is str and bool(value.strip())
            and not any(ord(c) < 32 and c not in '\n\t' for c in value))


# The first supported generator input is the existing approved current-chat
# anchor, including message identity/revision. No shortened parallel source DTO.
DocumentSource = SourceAnchor


@dataclass(frozen=True)
class DocumentSheet:
    name: str
    rows: tuple

    def __post_init__(self):
        if (not _text(self.name) or len(self.name) > 31
                or re.search(r"[\\/*?:\[\]]", self.name)
                or self.name.startswith("'") or self.name.endswith("'")
                or type(self.rows) is not tuple or not self.rows
                or any(type(row) is not tuple or not row for row in self.rows)
                or len({len(row) for row in self.rows}) != 1):
            raise ValueError('RECTANGULAR_NAMED_SHEET_REQUIRED')
        for row in self.rows:
            for value in row:
                if (value is not None and type(value) not in (str, int, float, bool)
                        or type(value) is float and not math.isfinite(value)
                        or type(value) is str and ('\x00' in value or len(value) > 32767)):
                    raise ValueError('TYPED_SCALAR_CELL_REQUIRED')


@dataclass(frozen=True)
class DocumentInput:
    title: str
    paragraphs: tuple
    sources: tuple
    version: int = 1
    sheets: tuple = ()

    def __post_init__(self):
        if (not _text(self.title) or '\n' in self.title
                or type(self.paragraphs) is not tuple or not self.paragraphs
                or not all(_text(x) for x in self.paragraphs)
                or type(self.sources) is not tuple or not self.sources
                or any(type(s) is not DocumentSource for s in self.sources)
                or len({canonical(asdict(s)) for s in self.sources}) != len(self.sources)
                or type(self.version) is not int or self.version < 1
                or type(self.sheets) is not tuple
                or any(type(s) is not DocumentSheet for s in self.sheets)
                or len({s.name.casefold() for s in self.sheets}) != len(self.sheets)
                or any(s.name.casefold() == 'provenance' for s in self.sheets)):
            raise ValueError('DOCUMENT_INPUT_CONTRACT')

    def envelope(self):
        return json.loads(canonical(dict(schema='XUANWU_DOCUMENT_V1', **asdict(self))))

    @classmethod
    def from_envelope(cls, value):
        """Closed JSON Schema v1 validator; arbitrary JSON Schemas are unsupported.

        Exactly implements document_artifacts.schema.json, including extra-field
        rejection. Reconstructing typed DTOs validates every nested constraint.
        """
        if (type(value) is not dict or set(value) !=
                {'schema', 'title', 'paragraphs', 'sources', 'version', 'sheets'}
                or value['schema'] != 'XUANWU_DOCUMENT_V1'
                or any(type(value[k]) is not list for k in ('paragraphs', 'sources', 'sheets'))):
            raise ValueError('DOCUMENT_JSON_SCHEMA')
        try:
            sources = tuple(DocumentSource(**s) for s in value['sources'])
            if any(type(s) is not dict or set(s) != {'name', 'rows'}
                   or type(s['rows']) is not list or any(type(row) is not list for row in s['rows'])
                   for s in value['sheets']):
                raise ValueError('DOCUMENT_JSON_SCHEMA')
            sheets = tuple(DocumentSheet(s['name'], tuple(tuple(row) for row in s['rows']))
                           for s in value['sheets'])
            return cls(value['title'], tuple(value['paragraphs']), sources,
                       value['version'], sheets)
        except (TypeError, KeyError) as exc:
            raise ValueError('DOCUMENT_JSON_SCHEMA') from exc


def _json(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError('DUPLICATE_JSON_KEY')
            result[k] = v
        return result
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('NONFINITE_JSON')))


def _source_lines(document):
    return tuple(f'{s.source_ref} {s.message_ref} v{s.source_version} r{s.message_revision} SHA256 {s.content_sha256}'
                 for s in document.sources)


def _markdown(document):
    return ('# ' + document.title + '\n\n' + '\n\n'.join(document.paragraphs)
            + '\n\n## Sources\n\n' + '\n'.join('- ' + s for s in _source_lines(document))
            + f'\n\nVersion {document.version}\n').encode('utf-8')


def _docx(document):
    from docx import Document
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor
    doc = Document()
    for style_name in ('Title', 'Heading 1', 'Normal'):
        style = doc.styles[style_name]
        style.font.color.rgb = RGBColor(0, 0, 0)
        style.font.name = 'Arial'
        fonts = style.element.get_or_add_rPr().get_or_add_rFonts()
        for name in ('asciiTheme', 'eastAsiaTheme', 'hAnsiTheme', 'cstheme'):
            fonts.attrib.pop(qn('w:' + name), None)
        fonts.set(qn('w:eastAsia'), 'Hiragino Sans GB')
        for border in style.element.iter(qn('w:pBdr')):
            border.getparent().remove(border)
    doc.styles['Normal'].font.name = 'Arial'
    doc.styles['Normal'].font.size = Pt(11)
    doc.add_paragraph(document.title, 'Title')
    for text in document.paragraphs:
        doc.add_paragraph(text)
    doc.add_paragraph('Sources', 'Heading 1')
    for text in _source_lines(document):
        doc.add_paragraph(text)
    doc.add_paragraph(f'Version {document.version}')
    doc.core_properties.title = document.title
    doc.core_properties.version = str(document.version)
    doc.core_properties.identifier = digest(document.envelope())
    stream = io.BytesIO()
    doc.save(stream)
    return stream.getvalue()


def _pdf(document):
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    pdfmetrics.registerFont(UnicodeCIDFont('STSong-Light'))
    body = ParagraphStyle('Body', fontName='STSong-Light', fontSize=11,
                          leading=17, spaceAfter=10, wordWrap='CJK')
    heading = ParagraphStyle('Title', parent=body, fontSize=18, leading=25, spaceAfter=16)
    # Source hashes wrap as characters; a long hash must not overflow the page.
    source = ParagraphStyle('Source', parent=body, fontSize=8, leading=12, splitLongWords=True)
    stream = io.BytesIO()
    doc = SimpleDocTemplate(stream, title=document.title, author='Xuanwu',
                           leftMargin=54, rightMargin=54, topMargin=54, bottomMargin=54)
    flow = [Paragraph(escape(document.title), heading)]
    flow += [Paragraph(escape(text).replace('\n', '<br/>'), body) for text in document.paragraphs]
    flow += [Spacer(1, 8), Paragraph('Sources', body)]
    flow += [Paragraph(escape(text), source) for text in _source_lines(document)]
    flow += [Paragraph(f'Version {document.version}', body)]
    doc.build(flow)
    return stream.getvalue()


class NodeXlsxRenderer:
    """Host-configured optional Artifact Tool backend; fixed program, no shell."""
    def __init__(self, *, node_executable, module_directory, timeout_seconds=120):
        self.node = str(node_executable)
        self.modules = str(module_directory)
        self.timeout = timeout_seconds

    def __call__(self, document):
        from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
        result = run_isolated_subprocess([self.node, str(Path(__file__).with_name('document_xlsx.mjs')),
                                          self.modules], subprocess_mod=subprocess,
                                         input=canonical(document.envelope()),
                                         text=True, capture_output=True, check=True, timeout=self.timeout)
        frames = [line.removeprefix('XUANWU_XLSX_RESULT=') for line in result.stdout.splitlines()
                  if line.startswith('XUANWU_XLSX_RESULT=')]
        if len(frames) != 1:
            raise ValueError('XLSX_BACKEND_FRAME_REQUIRED')
        value = _json(frames[0].encode())
        return (base64.b64decode(value['xlsx'], validate=True),
                tuple(base64.b64decode(p, validate=True) for p in value['previews']))


def validate_rendition(raw, format_name, document):
    """Reopen actual bytes and compare contents, then reuse the L1 parser."""
    if type(raw) is not bytes or not raw or format_name not in FORMATS:
        raise ValueError('ACTUAL_FORMAT_BYTES_REQUIRED')
    previews = ()
    if format_name == 'json':
        parsed = _json(raw)
        if DocumentInput.from_envelope(parsed) != document:
            raise ValueError('JSON_DOCUMENT_CHANGED')
    elif format_name == 'md':
        if raw != _markdown(document):
            raise ValueError('MARKDOWN_DOCUMENT_CHANGED')
    elif format_name == 'docx':
        from docx import Document
        doc = Document(io.BytesIO(raw))
        expected = (document.title, *document.paragraphs, 'Sources', *_source_lines(document),
                    f'Version {document.version}')
        if (tuple(p.text for p in doc.paragraphs) != expected
                or doc.core_properties.version != str(document.version)
                or doc.core_properties.identifier != digest(document.envelope())):
            raise ValueError('DOCX_DOCUMENT_CHANGED')
    elif format_name == 'pdf':
        from pypdf import PdfReader
        import pypdfium2 as pdfium
        reader = PdfReader(io.BytesIO(raw), strict=True)
        compact = lambda text: ''.join(text.split())
        text = compact(''.join(p.extract_text() for p in reader.pages))
        if not all(compact(t) in text for t in (document.title, *document.paragraphs,
                                              *_source_lines(document), f'Version {document.version}')):
            raise ValueError('PDF_DOCUMENT_CHANGED')
        images = []
        with pdfium.PdfDocument(raw) as pdf:
            for page in pdf:
                try:
                    bitmap = page.render(scale=1.2)
                    try:
                        image = bitmap.to_pil()
                        if image.convert('L').getextrema()[0] >= 250:
                            raise ValueError('PDF_RENDER_BLANK')
                        buffer = io.BytesIO()
                        image.save(buffer, format='PNG')
                        images.append(buffer.getvalue())
                    finally:
                        bitmap.close()
                finally:
                    page.close()
        previews = tuple(images)
    else:
        from openpyxl import load_workbook
        workbook = load_workbook(io.BytesIO(raw), read_only=True, data_only=False)
        try:
            if workbook.sheetnames != [s.name for s in document.sheets] + ['Provenance']:
                raise ValueError('XLSX_SHEETS_CHANGED')
            for sheet in document.sheets:
                rows = tuple(tuple(c.value for c in row) for row in workbook[sheet.name].iter_rows())
                if rows != sheet.rows or any(c.data_type == 'f' for row in workbook[sheet.name] for c in row):
                    raise ValueError('XLSX_DATA_CHANGED')
            rows = tuple(tuple(c.value for c in row) for row in workbook['Provenance'].iter_rows())
            expected = (('Source', 'Message', 'Source version', 'Message revision', 'SHA256'),
                        *((s.source_ref, s.message_ref, s.source_version, s.message_revision,
                           s.content_sha256) for s in document.sources))
            if rows != expected:
                raise ValueError('XLSX_PROVENANCE_CHANGED')
        finally:
            workbook.close()
    if format_name in ('docx', 'pdf', 'xlsx'):
        source = SourceRef('generated-document', 'host-export', 'rendition',
                           'rendition.' + format_name, 'file')
        normalized = normalize_resource(raw, source)
        if normalized.status != ResourceStatus.SUCCESS:
            raise ValueError('ORIGINAL_L1_PARSER_REJECTED')
    return previews


@dataclass(frozen=True)
class ValidatedArtifact:
    artifact_id: str
    version: int
    format: str
    content_sha256: str
    document_json: str = field(repr=False)
    scope_sha256: str
    purpose: str
    audience_ref: str
    raw: bytes = field(repr=False)

    def metadata(self):
        return dict(schema='XUANWU_GENERATED_ARTIFACT_V1', artifact_id=self.artifact_id,
                    version=self.version, format=self.format, mime_type=FORMATS[self.format],
                    content_sha256=self.content_sha256, bytes=len(self.raw),
                    document_sha256=digest(_json(self.document_json.encode())),
                    source_bindings=_json(self.document_json.encode())['sources'],
                    scope_sha256=self.scope_sha256, purpose=self.purpose,
                    audience_ref=self.audience_ref, lifecycle='ephemeral', confirmed=False,
                    current=False, source_status='derived', commercial_eligibility='unknown')


class ArtifactRegistrationUnknown(RuntimeError):
    """Original registry may have committed; inspect there before any retry."""


class DocumentArtifactAdapter:
    def __init__(self, sources, *, authorize_artifact, xlsx_renderer=None):
        if not callable(authorize_artifact):
            raise ValueError('ORIGINAL_AUTHORIZATION_PORT_REQUIRED')
        self.sources = sources
        self.authorize_artifact = authorize_artifact
        self.xlsx_renderer = xlsx_renderer

    def _admit(self, ctx, document, phase):
        self.sources.require(ctx, 'READ')
        self.sources.validate_dependencies(ctx, [asdict(s) for s in document.sources])
        if self.authorize_artifact(ctx, document.envelope(), phase) is not True:
            raise PermissionError('CURRENT_ARTIFACT_AUTHORIZATION_REQUIRED')
        return digest(list(self.sources.scope_key(ctx)))

    def generate(self, ctx, document, format_name):
        if type(document) is not DocumentInput or format_name not in FORMATS:
            raise ValueError('DOCUMENT_FORMAT_REQUIRED')
        scope = self._admit(ctx, document, 'GENERATE')
        if format_name == 'xlsx':
            if not document.sheets or self.xlsx_renderer is None:
                raise ValueError('XLSX_BACKEND_AND_SHEETS_REQUIRED')
            raw, _ = self.xlsx_renderer(document)
        else:
            raw = {'docx': _docx, 'pdf': _pdf, 'md': _markdown,
                   'json': lambda d: canonical(d.envelope()).encode()}[format_name](document)
        validate_rendition(raw, format_name, document)
        if self._admit(ctx, document, 'GENERATE') != scope:
            raise PermissionError('ARTIFACT_SCOPE_CHANGED')
        artifact = ValidatedArtifact('', document.version, format_name, digest(raw),
            canonical(document.envelope()), scope, ctx.purpose, ctx.audience_ref, raw)
        return ValidatedArtifact('artifact-' + digest(artifact.metadata()),
            artifact.version, artifact.format, artifact.content_sha256, artifact.document_json,
            artifact.scope_sha256, artifact.purpose, artifact.audience_ref, raw)

    def verify(self, ctx, artifact, phase='READ'):
        if type(artifact) is not ValidatedArtifact:
            raise ValueError('VALIDATED_ARTIFACT_REQUIRED')
        document = DocumentInput.from_envelope(_json(artifact.document_json.encode()))
        scope = self._admit(ctx, document, phase)
        blank = ValidatedArtifact('', artifact.version, artifact.format, artifact.content_sha256,
            artifact.document_json, artifact.scope_sha256, artifact.purpose, artifact.audience_ref, artifact.raw)
        if (scope != artifact.scope_sha256 or ctx.purpose != artifact.purpose
                or ctx.audience_ref != artifact.audience_ref or artifact.version != document.version
                or digest(artifact.raw) != artifact.content_sha256
                or artifact.artifact_id != 'artifact-' + digest(blank.metadata())):
            raise ValueError('ARTIFACT_BINDING_CHANGED')
        validate_rendition(artifact.raw, artifact.format, document)
        if self._admit(ctx, document, phase) != scope:
            raise PermissionError('ARTIFACT_SCOPE_CHANGED')
        return artifact.metadata()

    def export_ephemeral(self, ctx, artifact, *, journal):
        metadata = self.verify(ctx, artifact, 'EXPORT')
        # Journal is the existing host-owned immutable byte spool; fixed safe name.
        file_ref = journal.artifact('exports/' + artifact.artifact_id + '.' + artifact.format, artifact.raw)
        return dict(metadata, file=file_ref, registry_status='NOT_REGISTERED')

    def register_formal(self, ctx, artifact, *, registry_port):
        self.verify(ctx, artifact, 'REGISTER')
        if registry_port.authorize_generated(ctx, artifact, 'REGISTER') is not True:
            raise PermissionError('ORIGINAL_REGISTRY_AUTHORIZATION_REQUIRED')
        try:
            receipt = registry_port.register_generated(ctx, artifact)
            self.verify(ctx, artifact, 'REGISTER')
            return self._registered(ctx, artifact, registry_port, receipt)
        except Exception as exc:
            raise ArtifactRegistrationUnknown('REGISTRY_OUTCOME_UNKNOWN_INSPECT_ORIGINAL_OWNER_NO_RETRY') from exc

    def _registered(self, ctx, artifact, registry_port, receipt=None):
        if registry_port.authorize_generated(ctx, artifact, 'READ') is not True:
            raise PermissionError('ORIGINAL_REGISTRY_AUTHORIZATION_REQUIRED')
        # Publication labels are a separate projection from C11's byte binding
        # resolver resolve_current(ctx, id) -> tuple[ArtifactFileBinding, ...].
        current = registry_port.resolve_publication(ctx, artifact.artifact_id)
        required = {'artifact_id', 'version', 'content_sha256', 'registry_ref', 'lifecycle',
                    'confirmed', 'current', 'source_status', 'commercial_eligibility'}
        if (type(current) is not dict or set(current) != required
                or any(current.get(k) != getattr(artifact, k) for k in ('artifact_id', 'version', 'content_sha256'))
                or not identifier(current['registry_ref']) or current['lifecycle'] != 'formal'
                or type(current['confirmed']) is not bool or type(current['current']) is not bool
                or current['source_status'] not in ('source', 'derived', 'unknown')
                or current['commercial_eligibility'] not in ELIGIBILITY
                or receipt is not None and receipt != current):
            raise ValueError('ORIGINAL_REGISTRY_RECEIPT_REQUIRED')
        return dict(current)

    def delivery_payload(self, ctx, artifact, *, registry_port=None,
                         allow_ephemeral=False, require_commercial=False):
        metadata = self.verify(ctx, artifact, 'DELIVERY')
        if type(allow_ephemeral) is not bool or type(require_commercial) is not bool:
            raise ValueError('EXPLICIT_DELIVERY_POLICY_REQUIRED')
        if registry_port is not None:
            registered = self._registered(ctx, artifact, registry_port)
            if not registered['confirmed'] or not registered['current']:
                raise ValueError('CONFIRMED_CURRENT_ARTIFACT_REQUIRED')
            metadata.update(registered)
        elif not allow_ephemeral:
            raise ValueError('FORMAL_REGISTRY_REQUIRED')
        if require_commercial and metadata['commercial_eligibility'] != 'production':
            raise PermissionError('COMMERCIAL_ELIGIBILITY_NOT_CONFIRMED')
        self.verify(ctx, artifact, 'DELIVERY')
        if registry_port is not None and self._registered(ctx, artifact, registry_port) != registered:
            raise ValueError('ARTIFACT_PUBLICATION_CHANGED')
        return dict(metadata, raw=artifact.raw, dispatch_allowed=False,
                    transport_owner='EXISTING_OUTBOX', delivery_status='NOT_SENT')


class _ControlledDocumentExportPort:
    """Host-bound controlled Office/Markdown export port (docx/xlsx/pdf/md) with zero meeting dependencies."""

    def __init__(self, sources, journal):
        self.sources = sources
        self.journal = journal

    def authorize(self, ctx, _phase):
        try:
            self.sources.require(ctx, 'READ')
            return True
        except (PermissionError, ValueError):
            return False

    def export_document(self, ctx, arguments, work):
        self.sources.require(ctx, 'READ')
        fmt = str(arguments.get('format') or '').lower().strip()
        if fmt not in ('docx', 'xlsx', 'pdf', 'md'):
            raise ValueError('UNSUPPORTED_EXPORT_FORMAT')
        title = str(arguments.get('title') or '导出文档').strip()[:120]
        runtime = getattr(self.journal, '_schema_runtime', None)
        body_text = str(arguments.get('body') or '').strip()
        deps = []
        if arguments.get('memory_name') and runtime is not None:
            ver = int(arguments.get('memory_version') or 1)
            edition = runtime.work_store.read_memory(
                ctx, work['id'], dict(work_id=work['id'], name=arguments['memory_name'], version=ver)
            )
            body_text = edition['body']
            deps.extend(edition['dependencies'])
        if not deps and runtime is not None:
            deps = runtime.controller._input_dependencies(work, ctx=ctx)
        doc_sources = []
        for d in deps:
            if 'message_ref' in d and 'content_sha256' in d:
                doc_sources.append(DocumentSource(
                    source_ref=d.get('source_ref', 'chat-current'),
                    source_version=int(d.get('source_version', d.get('version', 1))),
                    message_ref=d['message_ref'],
                    message_revision=int(d.get('message_revision', 1)),
                    content_sha256=d['content_sha256'],
                ))
        if not doc_sources:
            raise ValueError('EXPORT_SOURCE_ANCHOR_REQUIRED')
        paragraphs = tuple(p.strip() for p in (body_text or title).splitlines() if p.strip()) or (title,)
        sheets = (DocumentSheet('Sheet1', (('Title', title), ('Content', paragraphs[0][:500]))),) if fmt == 'xlsx' else ()
        doc_in = DocumentInput(title=title, paragraphs=paragraphs, sources=tuple(doc_sources), version=1, sheets=sheets)
        raw_bytes = _markdown(doc_in) if fmt == 'md' else _docx(doc_in) if fmt == 'docx' else _xlsx(doc_in) if fmt == 'xlsx' else _pdf(doc_in)
        art_ref = self.journal.artifact(f"exports/{work['id']}-r{work.get('revision', 1)}.{fmt}", raw_bytes)
        return dict(
            status='FOUND',
            format=fmt,
            title=title,
            byte_size=len(raw_bytes),
            content_sha256=hashlib.sha256(raw_bytes).hexdigest(),
            artifact_ref=art_ref,
            _dependencies=deps,
        )

    def validate_result(self, ctx, arguments, work, result, output_type):
        if type(result) is not dict or result.get('status') != 'FOUND' or output_type != 'ControlledDocumentExport':
            raise ValueError('EXPORT_RESULT_CONTRACT_INVALID')
        if result.get('format') not in ('docx', 'xlsx', 'pdf', 'md') or not result.get('_dependencies'):
            raise ValueError('EXPORT_RESULT_CONTRACT_INVALID')
        return dict(domain_outcome='FOUND', dependency_eligible=True)


def register_controlled_export_tool(sources, registry, journal):
    """Register bounded controlled Office/Markdown export tool (docx/xlsx/pdf/md) without meeting dependencies."""
    port = _ControlledDocumentExportPort(sources, journal)
    return registry.register_read(
        tool_key='artifact.export_document',
        tool_ref='export-controlled-document',
        description='将获准工作记忆或当前分析导出为受控办公文档（docx/xlsx/pdf/md），经 M11_OUTBOX 鉴权交付。',
        argument_contract={'format': 'str', 'title': 'str', 'memory_name': 'str?', 'memory_version': 'int?', 'body': 'str?'},
        argument_enums={'format': ('docx', 'xlsx', 'pdf', 'md')},
        descriptor_version='v4',
        input_type='WorkMemoryEdition',
        output_type='ControlledDocumentExport',
        handler=port.export_document,
        authorize=port.authorize,
        result_contract=dict(contract_id='runtime.result.ControlledDocumentExport', version=1, output_type='ControlledDocumentExport'),
        result_validator=port.validate_result,
        dependencies=(sources.require,),
    )
