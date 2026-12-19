"""PDF native reader for already authorized immutable bytes. Never follows PDF actions.

Page numbers are 1-based. Regions use unrotated PDF user space (left, bottom,
right, top). Bitmap previews use displayed pixels with a top-left origin.
"""
from __future__ import annotations

import ctypes
import hashlib
import io
import itertools
import math
import subprocess
import threading
from collections import OrderedDict
from contextlib import closing
from functools import wraps

import pypdfium2 as pdfium
import pypdfium2.raw as raw

# PDFium requires process-wide serialization, also for distinct document handles.
_PDF_LOCK = threading.RLock()
ENGINE = f"pypdfium2/{pdfium.PYPDFIUM_INFO} pdfium/{pdfium.PDFIUM_INFO}"
SPACE = "pdf_user_unrotated_left_bottom_right_top"
OBJECT_TYPES = {1: "text", 2: "path", 3: "image", 4: "shading", 5: "form"}


def serialized(fn):
    @wraps(fn)
    def guarded(*args, **kwargs):
        with _PDF_LOCK:
            return fn(*args, **kwargs)
    return guarded


def bounded_int(value, low, high, name):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} outside supported bounds")
    return value


def check_box(region, page_box):
    if region is None:
        return tuple(page_box)
    if len(region) != 4 or not all(isinstance(x, (int, float)) and math.isfinite(x) for x in region):
        raise ValueError("region must contain four finite coordinates")
    l, b, r, t = map(float, region)
    pl, pb, pr, pt = page_box
    if not pl <= l < r <= pr or not pb <= b < t <= pt:
        raise ValueError("region outside effective page box")
    return l, b, r, t


class PdfNative:
    """A short-lived authorized mount. Use in the owner's isolated worker process."""

    @serialized
    def __init__(self, data: bytes, *, version=None, cache_bytes: int = 0):
        if not isinstance(data, bytes) or len(data) > (128 << 20):
            raise ValueError("expected at most 128 MiB of authorized PDF bytes")
        self.version = version or hashlib.sha256(data).hexdigest()
        self.cache_limit = bounded_int(cache_bytes, 0, 32 << 20, "cache_bytes")
        self._doc = pdfium.PdfDocument(data)
        self.pages = len(self._doc)
        self._cache = OrderedDict()
        self.cache_size = 0
        self.metrics = {"text_pages": 0, "render_calls": 0, "cache_hits": 0, "rendered_pixels": 0}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @serialized
    def close(self):
        self._doc.close()
        self._cache.clear()
        self.cache_size = 0

    def _page(self, number):
        bounded_int(number, 1, self.pages, "physical_page")
        return self._doc[number - 1]

    def _locator(self, number, region=None):
        loc = {"sha256": self.version, "physical_page": number,
               "pdf_page_label": self._doc.get_page_label(number - 1) or None,
               "coord_space": SPACE}
        if region is not None:
            loc["bbox"] = list(region)
        return loc

    @serialized
    def locate(self, number, region=None):
        """Resolve an already identified page/region without creating a textpage or raster."""
        with closing(self._page(number)) as page:
            return self._locator(number, check_box(region, page.get_bbox()))

    @serialized
    def preview(self, bookmark_limit=24):
        bounded_int(bookmark_limit, 0, 100, "bookmark_limit")
        marks = []
        for bm in itertools.islice(self._doc.get_toc(max_depth=8), bookmark_limit + 1):
            dest = bm.get_dest()
            index = dest.get_index() if dest else None
            marks.append({"level": bm.level, "title": bm.get_title()[:256],
                          "physical_page": index + 1 if index is not None and index >= 0 else None})
        return {"sha256": self.version, "pages": self.pages, "bookmarks": marks[:bookmark_limit],
                "bookmark_view_truncated": len(marks) > bookmark_limit,
                "bookmark_depth_limit": 8, "engine": ENGINE}

    @serialized
    def read(self, number, region=None, char_limit=4000):
        bounded_int(char_limit, 1, 20000, "char_limit")
        with closing(self._page(number)) as page, closing(page.get_textpage()) as chars:
            region = check_box(region, page.get_bbox())
            self.metrics["text_pages"] += 1
            # Bound allocation before requesting a whole rectangular string.
            n = chars.count_chars()
            if n > 250000:
                return {"locator": self._locator(number, region), "state": "PAGE_CHAR_BUDGET",
                        "native_char_count": n, "text": ""}
            text = chars.get_text_bounded(*region, errors="replace")
            return {"locator": self._locator(number, region),
                    "state": "NO_NATIVE_TEXT" if not text.strip() else
                    ("OUTPUT_TRUNCATED" if len(text) > char_limit else "NATIVE_TEXT"),
                    "text": text[:char_limit], "native_char_count": n,
                    "returned_chars": min(len(text), char_limit),
                    "rotation": page.get_rotation(), "media_box": list(page.get_mediabox()),
                    "effective_box": list(page.get_bbox()), "layer": "native",
                    "reading_order": "engine_order_unverified"}

    @serialized
    def objects(self, number, limit=48):
        bounded_int(limit, 1, 200, "object_limit")
        with closing(self._page(number)) as page:
            rows = []
            for i, obj in enumerate(itertools.islice(page.get_objects(max_depth=1), limit + 1)):
                box = obj.get_bounds()
                rows.append({"ordinal_0": i, "kind": OBJECT_TYPES.get(obj.type, "unknown"),
                             "locator": self._locator(number, box)})
            return {"objects": rows[:limit], "truncated": len(rows) > limit,
                    "scope": "top_level_only", "engine": ENGINE}

    @serialized
    def glyphs(self, number, start=0, limit=80):
        """Page-local PDFium character indices, including synthetic spaces/breaks."""
        bounded_int(start, 0, 10**8, "char_start")
        bounded_int(limit, 1, 256, "char_limit")
        with closing(self._page(number)) as page, closing(page.get_textpage()) as chars:
            total = chars.count_chars()
            if start > total:
                raise ValueError("char_start past native page")
            end = min(total, start + limit)
            rows = []
            for i in range(start, end):
                code = raw.FPDFText_GetUnicode(chars, i)
                rows.append({"native_index": i, "unicode": chr(code) if 0 < code <= 0x10ffff else None,
                             "bbox": list(chars.get_charbox(i))})
            return {"locator": self._locator(number), "engine": ENGINE, "chars": rows,
                    "next_index": end if end < total else None, "total_native_chars": total}

    @serialized
    def find(self, query, *, start=1, page_limit=4, cancelled=lambda: False):
        """Return first native hit. Unsearched or non-text pages stay explicit."""
        if not isinstance(query, str) or not query.strip() or len(query) > 256 or "\x00" in query:
            raise ValueError("invalid native query")
        bounded_int(start, 1, self.pages, "start")
        bounded_int(page_limit, 1, 32, "page_limit")
        skipped = []
        scanned = []
        for number in range(start, min(self.pages + 1, start + page_limit)):
            if cancelled():
                return {"state": "CANCELLED", "next_page": number, "scanned": scanned, "gaps": skipped}
            try:
                with closing(self._page(number)) as page, closing(page.get_textpage()) as chars:
                    self.metrics["text_pages"] += 1
                    if chars.count_chars() == 0:
                        skipped.append({"page": number, "state": "NO_NATIVE_TEXT"})
                    else:
                        with closing(chars.search(query)) as search:
                            match = search.get_next()
                        if match:
                            index, count = match
                            rect_count = chars.count_rects(index, count)
                            rects = [list(chars.get_rect(i)) for i in range(min(rect_count, 32))]
                            return {"state": "FOUND", "locator": self._locator(number),
                                    "index_kind": "engine_native_char", "engine": ENGINE,
                                    "layer": "native_visibility_unverified",
                                    "index": index, "length": count, "boxes": rects,
                                    "boxes_truncated": rect_count > 32, "scanned": scanned + [number],
                                    "gaps": skipped, "quote": chars.get_text_range(index, count, errors="replace")}
            except pdfium.PdfiumError as err:
                skipped.append({"page": number, "state": "PAGE_ERROR", "reason": str(err)[:180]})
            scanned.append(number)
        stop = scanned[-1]
        return {"state": "NATIVE_RANGE_SCANNED", "scanned": scanned, "gaps": skipped,
                "next_page": stop + 1 if stop < self.pages else None, "range_start": start}

    @staticmethod
    def _device_box(page, region, scale):
        width, height = [math.ceil(v * scale) for v in page.get_size()]
        if width > 1000000 or height > 1000000:
            raise ValueError("page dimension exceeds render budget")
        positions = []
        for x, y in ((region[0], region[1]), (region[2], region[3])):
            px, py = ctypes.c_int(), ctypes.c_int()
            if not raw.FPDF_PageToDevice(page, 0, 0, width, height, 0, x, y,
                                         ctypes.byref(px), ctypes.byref(py)):
                raise ValueError("page coordinate conversion failed")
            positions.append((px.value, py.value))
        x0, x1 = sorted(x for x, _ in positions)
        y0, y1 = sorted(y for _, y in positions)
        x0, y0, x1, y1 = max(0, x0), max(0, y0), min(width, x1), min(height, y1)
        if x1 <= x0 or y1 <= y0 or (x1 - x0) * (y1 - y0) > 6000000:
            raise ValueError("region exceeds render pixel budget or is empty")
        return (x0, y0, x1, y1), (width, height)

    @serialized
    def render(self, number, region=None, *, pixels_per_unit=2):
        """Return preview metadata plus PNG bytes; model receives an authorized image ref."""
        if type(pixels_per_unit) not in (int, float) or not math.isfinite(pixels_per_unit) or not 0.25 <= pixels_per_unit <= 6:
            raise ValueError("unsupported raster scale")
        with closing(self._page(number)) as page:
            region = check_box(region, page.get_bbox())
            scale = pixels_per_unit
            key = (number, region, scale)
            if key in self._cache:
                info, data = self._cache[key]
                self._cache.move_to_end(key)
                self.metrics["cache_hits"] += 1
                return {**info, "cache_hit": True}, data
            box, (width, height) = self._device_box(page, region, scale)
            x0, y0, x1, y1 = box
            # render() ceils each cut independently. A subpixel epsilon prevents an
            # integer trim from rounding one pixel up after division by scale.
            cuts = [max(0, (px - 1e-7) / scale) for px in (x0, height - y1, width - x1, y0)]
            with closing(page.render(scale=scale, crop=cuts, may_draw_forms=False,
                                     draw_annots=False, limit_image_cache=True)) as bitmap:
                image = bitmap.to_pil()
                out = io.BytesIO()
                image.save(out, "PNG")
                image.close()
                data = out.getvalue()
                size = (bitmap.width, bitmap.height)
            info = {"locator": self._locator(number, region), "layer": "visual",
                    "engine": ENGINE, "pixels_per_user_unit": scale, "pixel_size": size,
                    "display_crop_px": box, "display_page_px": [width, height],
                    "rotation": page.get_rotation(), "sha256_png": hashlib.sha256(data).hexdigest(),
                    "annotations_and_interactive_forms": "excluded"}
            self.metrics["render_calls"] += 1
            self.metrics["rendered_pixels"] += size[0] * size[1]
            if len(data) <= self.cache_limit:
                while self.cache_size + len(data) > self.cache_limit:
                    _, (_, evicted) = self._cache.popitem(last=False)
                    self.cache_size -= len(evicted)
                self._cache[key] = (info, data)
                self.cache_size += len(data)
            return {**info, "cache_hit": False}, data

    @staticmethod
    def _resolve_tesseract():
        import os as _os
        import shutil as _shutil
        from pathlib import Path as _Path
        for candidate in (
            _os.environ.get("XUANWU_TESSERACT_BIN"),
            _shutil.which("tesseract"),
            "/opt/homebrew/bin/tesseract",
            "/usr/local/bin/tesseract",
        ):
            if not candidate:
                continue
            p = _Path(candidate)
            try:
                if p.is_file() and _os.access(p, _os.X_OK):
                    return str(p)
            except OSError:
                continue
        return None

    @staticmethod
    def _run_pg_isolated(argv, *, input=None, capture_output=False, text=None, timeout=None, check=False):
        try:
            from xcsoa_runtime.execution.isolated_subprocess import run_isolated_subprocess
            return run_isolated_subprocess(
                argv, subprocess_mod=subprocess, input=input,
                capture_output=capture_output, text=text, timeout=timeout, check=check,
            )
        except ImportError:
            import os as _os
            import signal as _signal
            stdout = subprocess.PIPE if capture_output else None
            stderr = subprocess.PIPE if capture_output else None
            stdin = subprocess.PIPE if input is not None else subprocess.DEVNULL
            with subprocess.Popen(
                argv, stdin=stdin, stdout=stdout, stderr=stderr, text=text, start_new_session=True
            ) as proc:
                try:
                    out, err = proc.communicate(input=input, timeout=timeout)
                except BaseException:
                    try:
                        _os.killpg(proc.pid, _signal.SIGKILL)
                    except OSError:
                        proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                    raise
                if check and proc.returncode:
                    raise subprocess.CalledProcessError(proc.returncode, argv, output=out, stderr=err)
                return subprocess.CompletedProcess(argv, proc.returncode, out, err)

    @classmethod
    def _available_ocr_langs(cls, binary):
        proc = cls._run_pg_isolated(
            [binary, "--list-langs"],
            capture_output=True, text=True, timeout=5, check=True,
        )
        langs = set()
        for line in (proc.stdout or "").splitlines():
            token = line.strip()
            if not token or token.lower().startswith("list of available languages"):
                continue
            langs.add(token)
        return langs

    def corroborate(self, number, region, *, pixels_per_unit=3):
        """Explicit local OCR preferring chi_sim+eng; never emit -l eng gibberish for Chinese/scanned pages."""
        native = self.read(number, region)
        info, png = self.render(number, region, pixels_per_unit=pixels_per_unit)
        result = {"native": native, "visual": info, "resolution": "VISUAL_REVIEW_REQUIRED"}
        binary = self._resolve_tesseract()
        if not binary:
            return {**result, "ocr_state": "OCR_UNAVAILABLE", "reason": "TESSERACT_NOT_FOUND"}
        try:
            langs = self._available_ocr_langs(binary)
        except (OSError, subprocess.SubprocessError) as err:
            return {**result, "ocr_state": "OCR_UNAVAILABLE", "reason": type(err).__name__}
        has_chi = "chi_sim" in langs
        has_eng = "eng" in langs
        native_text = native.get("text", "")
        needs_chinese = (
            native.get("state") == "NO_NATIVE_TEXT"
            or any("\u4e00" <= ch <= "\u9fff" for ch in native_text)
        )
        if has_chi:
            selected_lang = "chi_sim+eng" if has_eng else "chi_sim"
        elif needs_chinese or not has_eng:
            return {
                **result,
                "ocr_state": "OCR_LANG_UNAVAILABLE",
                "reason": "CHI_SIM_LANG_PACK_MISSING",
                "available_langs": sorted(langs),
            }
        else:
            selected_lang = "eng"
        try:
            proc = self._run_pg_isolated(
                [binary, "stdin", "stdout", "-l", selected_lang, "--psm", "6"],
                input=png, capture_output=True, timeout=15, check=True,
            )
        except (OSError, subprocess.SubprocessError) as err:
            return {**result, "ocr_state": "OCR_UNAVAILABLE", "reason": type(err).__name__}
        text = proc.stdout.decode("utf8", "replace").strip()
        agree = " ".join(text.split()) == " ".join(native_text.split())
        out = {
            **result,
            "ocr": text[:4000],
            "ocr_truncated": len(text) > 4000,
            "ocr_state": "NO_OCR_TEXT" if not text else (
                "OCR_ONLY" if native["state"] == "NO_NATIVE_TEXT" else (
                    "OCR_NATIVE_AGREE" if agree else "OCR_NATIVE_DIFFER"
                )
            ),
            "ocr_config": f"tesseract -l {selected_lang} --psm 6",
        }
        if not has_chi:
            out["ocr_missing_langs"] = ["chi_sim"]
        return out
