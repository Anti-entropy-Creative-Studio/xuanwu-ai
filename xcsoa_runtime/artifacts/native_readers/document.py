"""Signature detection and exact bounded native selectors."""
from io import BytesIO
from zipfile import ZipFile, is_zipfile

def identify(data, suffix):
    if not isinstance(data, bytes) or not 0 < len(data) <= 128 * 1024**2:
        raise ValueError("source byte budget")
    if data.startswith((b"\x89PNG\r\n\x1a\n",b"\xff\xd8\xff")):
        return "image"
    if data.startswith(b"SQLite format 3\0"):
        return "sqlite"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if is_zipfile(BytesIO(data)):
        with ZipFile(BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) > 10000 or sum(row.file_size for row in members) > 256 * 1024**2:
                raise ValueError("container budget")
            names = {row.filename for row in members}
            if len(names) != len(members):
                raise ValueError("ambiguous container")
            if "[Content_Types].xml" in names:
                formats = [kind for path,kind in (("xl/workbook.xml","xlsx"),("ppt/presentation.xml","pptx"),
                           ("word/document.xml","docx")) if path in names]
                if len(formats) != 1:
                    raise ValueError("ambiguous OOXML root")
                return formats[0]
            if suffix == "mscz" and any(n.endswith(".mscx") for n in names):
                return suffix
            if suffix in ("zip","cldf-ea") and any(n.endswith("/cldf/StructureDataset-metadata.json") for n in names):
                return "cldf-ea"
            if suffix in ("zip","epub") and any(n.endswith("/src/META-INF/container.xml") for n in names):
                return "epub"
            if "META-INF/container.xml" in names and suffix in ("mxl","epub"):
                return suffix
        raise ValueError("unsupported container")
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if suffix in {"xml","htm","xhtml","html","ixbrl","xbrl","svd","mei","tei","mscx","musicxml"}:
        from lxml import etree
        # Format detection needs just the first element; native reads parse their own structure.
        try:
            _, root = next(etree.iterparse(BytesIO(data), events=("start",), resolve_entities=False,
                                           no_network=True, load_dtd=False, huge_tree=False))
        except StopIteration as error:
            raise ValueError("EMPTY_XML") from error
        tag = etree.QName(root)
        known = {"TEI":"tei","device":"svd","score-partwise":"musicxml","museScore":"mscx","mei":"mei"}
        if tag.localname == "xbrl" and tag.namespace == "http://www.xbrl.org/2003/instance":
            return "xbrl"
        if tag.localname.lower()=="html" and any(v in ("http://www.xbrl.org/2013/inlineXBRL","http://www.xbrl.org/2008/inlineXBRL") for v in root.nsmap.values()):
            return "ixbrl"
        if tag.localname in known:
            return known[tag.localname]
        raise ValueError("unsupported XML vocabulary")
    if suffix in {"csv","json","md","txt","thy","py"}:
        return suffix
    raise ValueError("unsupported source format")


def arg_keys(locator, allowed, required=()):
    if type(locator) is not dict or set(locator) - set(allowed) or set(required) - set(locator):
        raise ValueError("invalid locator fields")


def _pdf(data, operation, loc, digest):
    from .pdf_native import PdfNative
    with PdfNative(data, version=digest) as reader:
        if operation == "pdf_geometry":
            arg_keys(loc, ("page",))
            value = {"state":"LOCATOR_ONLY","pages":reader.pages,"scope":"page geometry"}
            if "page" in loc:
                value["locator"] = reader.locate(loc["page"])
            return value, None
        if operation == "preview":
            arg_keys(loc, ())
            return reader.preview(), None
        if operation in ("find", "find_blocks"):
            arg_keys(loc, ("query", "start", "page_limit"), ("query",))
            hit = reader.find(**loc)
            if operation == "find_blocks" and hit['state'] == 'FOUND':
                objects = reader.objects(hit['locator']['physical_page'], limit=200)
                hit['blocks'] = []
                for block in objects['objects']:
                    x0,y0,x1,y1 = block['locator']['bbox']
                    if block['kind']=='text' and any(min(x1,b[2])>max(x0,b[0]) and min(y1,b[3])>max(y0,b[1])
                                                     for b in hit.get('boxes', ())):
                        hit['blocks'].append(block)
                hit['blocks_truncated'] = objects['truncated']
            return hit, None
        fields = {"read": ("region", "char_limit"), "objects": ("limit",),
                  "render": ("region", "pixels_per_unit"), "glyphs": ("start", "limit"),
                  "corroborate": ("region", "pixels_per_unit")}
        if operation not in fields:
            raise ValueError("unsupported PDF operation")
        arg_keys(loc, ("page", *fields[operation]), ("page",))
        options = dict(loc)
        number = options.pop("page")
        if operation == "corroborate":
            # OCR is a separate observation. Both observations retain the same page/box.
            options.setdefault("region", None)
        value = getattr(reader, operation)(number, **options)
        return value if operation == "render" else (value, None)


def _office(path, kind, operation, loc):
    from . import office_native as office
    if operation == "preview":
        arg_keys(loc, ())
        return office.office_preview(path), None
    if operation == "read":
        required = {"xlsx": ("sheet", "range"), "csv": ("start",),
                    "docx": ("part", "object_id"), "pptx": ("part", "object_id")}[kind]
        arg_keys(loc, (*required, "limit") if kind == "csv" else required, required)
        return office.office_read(path, loc), None
    if kind in ("docx", "pptx") and operation == "objects":
        arg_keys(loc, ("part", "offset", "limit"), ("part",))
        return office.objects_page(path, **loc), None
    if kind == "pptx" and operation == "notes":
        arg_keys(loc, ("part",), ("part",))
        return office.slide_notes(path, **loc), None
    if kind == "xlsx" and operation == "layout":
        arg_keys(loc, ("sheet",), ("sheet",))
        return office.xlsx_layout(path, **loc), None
    if kind == "xlsx" and operation == "render":
        arg_keys(loc, ("sheet", "range"), ("sheet", "range"))
        image = office.xlsx_grid_preview(path, loc["sheet"], loc["range"])
        return {"layer": "visual", "view": "visible_cell_grid", "sheet": loc["sheet"],
                "range": loc["range"], "print_layout": "NOT_VERIFIED"}, image
    if kind == "xlsx" and operation == "aggregate":
        arg_keys(loc, ("sheet", "range", "key_column", "key_value"), ("sheet", "range"))
        if ("key_column" in loc) != ("key_value" in loc):
            raise ValueError("incomplete equality predicate")
        return office.numeric_query(path, loc["sheet"], loc["range"], key_column=loc.get("key_column"),
                                    key_value=loc.get("key_value")), None
    if kind == "csv" and operation == "aggregate":
        arg_keys(loc, ("column", "where_column", "equals"), ("column",))
        if ("where_column" in loc) != ("equals" in loc):
            raise ValueError("incomplete equality predicate")
        return office.csv_numeric_query(path, **loc), None
    if kind == "xlsx" and operation == "recalculate":
        arg_keys(loc, ("sheet", "cell"), ("sheet", "cell"))
        return office.recalc_single_sum(path, loc["sheet"], loc["cell"]), None
    raise ValueError("unsupported Office operation")


def _image(data, operation, loc):
    from PIL import Image
    with Image.open(BytesIO(data)) as im:
        if im.width * im.height > 32_000_000:
            raise ValueError("image pixel budget")
        value = {"size": list(im.size), "image_format": im.format,
                 "pixel_origin": "stored raster, upper left", "exif_orientation": im.getexif().get(274, 1)}
        if operation == "preview":
            arg_keys(loc, ())
            return value, None
        if operation != "render":
            raise ValueError("unsupported image operation")
        arg_keys(loc, ("region", "max_edge"))
        bounds = loc.get("region", [0, 0, im.width, im.height])
        edge = loc.get("max_edge", 720)
        if (type(bounds) is not list or len(bounds) != 4 or any(type(n) is not int for n in bounds)
                or not 0 <= bounds[0] < bounds[2] <= im.width or not 0 <= bounds[1] < bounds[3] <= im.height
                or type(edge) is not int or not 1 <= edge <= 1500):
            raise ValueError("image region or output budget")
        with im.crop(bounds) as area, BytesIO() as out:
            area.thumbnail((edge, edge))
            area.save(out, format="PNG")
            return dict(value, region=bounds, render_size=list(area.size)), out.getvalue()


def _text(data, operation, loc):
    lines = data.decode("utf-8-sig").splitlines()
    if operation == "preview":
        arg_keys(loc, ())
        return {"line_count": len(lines), "head": [s[:200] for s in lines[:3]]}, None
    if operation == "read":
        arg_keys(loc, ("line", "count"), ("line",))
        first, count = loc["line"], loc.get("count", 1)
        if type(first) is not int or type(count) is not int or not 1 <= first <= len(lines) or not 1 <= count <= 40:
            raise ValueError("line outside bounded range")
        last = min(first + count - 1, len(lines))
        return {"line_first": first, "line_last": last, "lines": lines[first-1:last]}, None
    raise ValueError("unsupported text operation")


def read_selected(path, suffix, operation, loc):
    data = path.read_bytes()
    from hashlib import sha256
    digest = sha256(data).hexdigest()
    if operation == "source_span":
        from .source_span import read_source_span
        return digest, "source-span", read_source_span(data, digest, loc), None
    kind = identify(data, suffix)
    if kind == "pdf" and operation == "pdf_block":
        from .pdf_block import read_pdf_block
        value, media = read_pdf_block(data, loc), None
    elif kind == "pdf":
        value, media = _pdf(data, operation, loc, digest)
    elif kind in ("csv", "xlsx", "docx", "pptx"):
        # 'kind' is signature-checked, and the worker owns this private input.
        typed = path.with_suffix("." + kind)
        path.rename(typed)
        value, media = _office(typed, kind, operation, loc)
    elif kind in ("xbrl", "ixbrl"):
        from .finance_native import Filing
        filing = Filing(data, version=digest)
        if operation == "preview":
            arg_keys(loc, ())
            numeric = [key for key, node in filing.by_id.items() if node.get("contextRef") and node.get("unitRef")]
            value = {"numeric_fact_count": len(numeric), "first_fact_ids": numeric[:24]}
        elif operation == "read":
            arg_keys(loc, ("fact_id",), ("fact_id",))
            value = filing.fact(loc["fact_id"])
        else:
            raise ValueError("unsupported filing operation")
        media = None
    elif kind in ("md", "txt"):
        value, media = _text(data, operation, loc)
    elif kind == "image":
        value, media = _image(data, operation, loc)
    else:
        from .asset_port import asset_read
        value, media = asset_read(data, kind, operation, loc), None
    return digest, kind, value, media
