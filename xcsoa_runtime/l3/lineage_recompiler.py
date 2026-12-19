"""Cross-generation WorkID lineage + bilingual (zh-Hans/en-US) evidence OCR + Chinese dossier recompiler.

* ``extract_bilingual_evidence_ocr``: images go through macOS ``Vision`` (``VNRecognizeTextRequest``,
  ``recognitionLanguages = ["zh-Hans", "en-US"]``, ``.accurate`` + language correction) via a small
  Swift helper compiled once into a private cache; if Vision is unavailable it falls back to
  ``tesseract <img> stdout -l chi_sim+eng --psm 6``. Text documents are read natively; PDFs reuse
  the frozen-zone ``pdf_native`` reader read-only (zero modification of ``native_readers/``).
* ``compile_chinese_verification_dossier``: compiles origin contract (WRK1), previous wake episode and
  previous evidence (WRK2 / ATT1) and the current evidence (ATT2) into a three-part Chinese dossier with
  deterministic anti-replay flags. Physical handles always keep a pure decimal suffix so they remain
  valid ``HostHandleRegistry`` handles; Chinese role badges come from ``l3_playbooks_v1.json``.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import time
from typing import Any

IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".webp", ".heic", ".gif", ".bmp", ".tiff")
TEXT_SUFFIXES = (".txt", ".md", ".csv", ".json")

_VISION_SWIFT_SOURCE = r'''
import Foundation
import Vision
import AppKit
let args = CommandLine.arguments
guard args.count >= 2, let img = NSImage(contentsOfFile: args[1]),
      let cg = img.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    print("{\"error\":\"IMAGE_UNREADABLE\"}"); exit(2)
}
let req = VNRecognizeTextRequest()
req.recognitionLevel = .accurate
req.usesLanguageCorrection = true
req.recognitionLanguages = ["zh-Hans", "en-US"]
let handler = VNImageRequestHandler(cgImage: cg, options: [:])
do { try handler.perform([req]) } catch { print("{\"error\":\"VISION_FAILED\"}"); exit(3) }
var lines: [String] = []
for obs in (req.results ?? []) { if let t = obs.topCandidates(1).first { lines.append(t.string) } }
let data = try! JSONSerialization.data(withJSONObject: ["lines": lines, "engine": "macos_vision"], options: [])
print(String(data: data, encoding: .utf8)!)
'''


def _vision_cache_dir() -> pathlib.Path:
    base = os.environ.get("XUANWU_L3_OCR_CACHE") or str(pathlib.Path.home() / ".cache" / "xuanwu_l3_ocr")
    return pathlib.Path(base)


def ensure_vision_helper() -> pathlib.Path | None:
    """Compile (once) and return the Vision OCR helper binary, or None when unavailable."""
    swiftc = shutil.which("swiftc")
    if swiftc is None:
        return None
    digest = hashlib.sha256(_VISION_SWIFT_SOURCE.encode("utf-8")).hexdigest()[:16]
    cache = _vision_cache_dir()
    binary = cache / f"vision_ocr_{digest}"
    if binary.is_file() and os.access(binary, os.X_OK):
        return binary
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    src = cache / f"vision_ocr_{digest}.swift"
    src.write_text(_VISION_SWIFT_SOURCE, encoding="utf-8")
    proc = subprocess.run([swiftc, "-O", str(src), "-o", str(binary)], capture_output=True, text=True, timeout=180)
    return binary if proc.returncode == 0 and binary.is_file() else None


def _ocr_with_vision(path: pathlib.Path) -> tuple[list[str], str] | None:
    helper = ensure_vision_helper()
    if helper is None:
        return None
    proc = subprocess.run([str(helper), str(path)], capture_output=True, text=True, timeout=60)
    try:
        data = json.loads(proc.stdout.strip() or "{}")
    except ValueError:
        return None
    if proc.returncode != 0 or "lines" not in data:
        return None
    return [str(x) for x in data["lines"]], "macos_vision"


def _ocr_with_tesseract(path: pathlib.Path) -> tuple[list[str], str] | None:
    exe = shutil.which("tesseract")
    if exe is None:
        return None
    proc = subprocess.run([exe, str(path), "stdout", "-l", "chi_sim+eng", "--psm", "6"],
                          capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        return None
    return [ln for ln in proc.stdout.splitlines() if ln.strip()], "tesseract_chi_sim_eng"


def _read_document_lines(path: pathlib.Path) -> tuple[list[str], str]:
    suffix = path.suffix.lower()
    if suffix in TEXT_SUFFIXES:
        return [ln for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()], "native_text"
    if suffix == ".pdf":
        try:
            from xcsoa_runtime.artifacts.native_readers import pdf_native  # read-only reuse of frozen reader

            reader = getattr(pdf_native, "extract_text", None)
            if callable(reader):
                return [ln for ln in str(reader(str(path))).splitlines() if ln.strip()], "native_pdf"
        except Exception:
            pass
        found = _ocr_with_tesseract(path)
        return found if found else ([], "pdf_unreadable")
    return [], "unsupported_document"


def _ocr_lines(path: pathlib.Path, mime_type: str) -> tuple[list[str], str]:
    is_image = path.suffix.lower() in IMAGE_SUFFIXES or str(mime_type or "").startswith("image/")
    if not is_image:
        return _read_document_lines(path)
    for engine in (_ocr_with_vision, _ocr_with_tesseract):
        found = engine(path)
        if found is not None:
            return found
    return [], "ocr_unavailable"


def _patterns(catalog: dict[str, Any]) -> dict[str, re.Pattern[str]]:
    raw = catalog.get("ocr_patterns") or {}
    return {k: re.compile(str(v), re.IGNORECASE) for k, v in raw.items()}


def extract_dates(text: str, catalog: dict[str, Any], *, now_ms: int) -> list[str]:
    pats = _patterns(catalog)
    year = time.strftime("%Y", time.localtime(int(now_ms or time.time() * 1000) / 1000))
    found: list[str] = []
    for m in pats["iso_date"].finditer(text) if "iso_date" in pats else ():
        found.append(f"{int(m.group(1)):04d}-{int(m.group(2)):02d}-{int(m.group(3)):02d}")
    for m in pats["month_day_cn"].finditer(text) if "month_day_cn" in pats else ():
        found.append(f"{year}-{int(m.group(1)):02d}-{int(m.group(2)):02d}")
    return list(dict.fromkeys(found))


def extract_numeric_metrics(text: str, catalog: dict[str, Any], *, key: str = "numeric_metric") -> list[dict[str, Any]]:
    pat = _patterns(catalog).get(key)
    if pat is None:
        return []
    found = [{"value": int(m.group(1)), "unit": m.group(2).lower()} for m in pat.finditer(text)]
    if key != "numeric_metric":
        return found
    for en, zh in (catalog.get("ocr_field_semantic_map") or {}).items():
        for m in re.finditer(re.escape(en) + r"\s*[:\uff1a]?\s*(\d{1,5})", text, re.IGNORECASE):
            found.append({"value": int(m.group(1)), "unit": str(zh)})
    return found


def unit_family(unit: str, catalog: dict[str, Any]) -> str:
    fams = catalog.get("metric_unit_families") or {}
    low = str(unit or "").lower()
    return next((fam for fam, units in fams.items() if low in [str(u).lower() for u in units]), low)


def field_semantic_mapping(text: str, catalog: dict[str, Any]) -> list[str]:
    mapping = catalog.get("ocr_field_semantic_map") or {}
    low = text.lower()
    return [f"{en} -> {zh}" for en, zh in mapping.items() if en.lower() in low]


def extract_bilingual_evidence_ocr(
    file_path: pathlib.Path | str,
    mime_type: str = "",
    *,
    catalog: dict[str, Any],
    work_id: str = "",
    message_id: str = "",
    file_name: str = "",
    now_ms: int = 0,
) -> dict[str, Any]:
    """Return an ``EvidenceOcrRecord`` dict for one uploaded image/document."""
    path = pathlib.Path(file_path)
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    t0 = time.perf_counter()
    lines, engine = _ocr_lines(path, mime_type)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    text = "\n".join(lines)
    captured = int(now_ms or time.time() * 1000)
    return {
        "evidence_id": "ev_" + sha[:16] + "_" + str(captured),
        "work_id": str(work_id or ""),
        "message_id": str(message_id or ""),
        "file_name": str(file_name or path.name),
        "mime_type": str(mime_type or ""),
        "size_bytes": len(raw),
        "sha256": sha,
        "ocr_engine": engine,
        "ocr_elapsed_ms": elapsed_ms,
        "raw_bilingual_text": text[:6000],
        "extracted_dates": extract_dates(text, catalog, now_ms=captured),
        "extracted_numeric_metrics": extract_numeric_metrics(text, catalog),
        "field_mapping": field_semantic_mapping(text, catalog),
        "captured_at_ms": captured,
    }


def _text_overlap(a: str, b: str) -> float:
    def grams(s: str) -> set[str]:
        s = re.sub(r"\s+", "", s or "")
        return {s[i:i + 2] for i in range(max(0, len(s) - 1))}
    ga, gb = grams(a), grams(b)
    return len(ga & gb) / max(1, len(ga | gb)) if ga and gb else 0.0


def anti_replay_flags(curr: dict[str, Any] | None, prev: dict[str, Any] | None, *, today_key: str) -> list[str]:
    """Deterministic diff flags: NO_ATTACHMENT / HASH_REPLAY / NO_PROGRESS / UNREADABLE."""
    if curr is None:
        return ["NO_ATTACHMENT"]
    flags: list[str] = []
    if prev is not None and curr.get("sha256") == prev.get("sha256"):
        flags.append("HASH_REPLAY")
    text = str(curr.get("raw_bilingual_text") or "").strip()
    if not text:
        flags.append("UNREADABLE")
    has_today = today_key in (curr.get("extracted_dates") or ())
    if prev is not None and text and not has_today and _text_overlap(text, str(prev.get("raw_bilingual_text") or "")) >= 0.9:
        flags.append("NO_PROGRESS")
    return flags


class L3LineageAndOcrRecompiler:
    """Builds numeric handles with Chinese role badges and the three-part Chinese dossier."""

    def __init__(self, catalog: dict[str, Any]) -> None:
        self.catalog = catalog
        self.badges = dict(catalog.get("handle_role_badges") or {})
        self.labels = dict(catalog.get("dossier_labels") or {})

    def handle_table(self, *, origin_work_id: str, prev_episode: dict[str, Any] | None,
                     prev_evidence: dict[str, Any] | None, curr_evidence: dict[str, Any] | None) -> list[dict[str, str]]:
        rows = [{"handle": "WRK1", "role": "origin_contract", "ref": origin_work_id}]
        if prev_episode:
            rows.append({"handle": "WRK2", "role": "prev_wake_episode", "ref": str(prev_episode.get("work_id") or "")})
        att_idx = 0
        for role, ev in (("prev_evidence_ocr", prev_evidence), ("curr_evidence_ocr", curr_evidence)):
            if ev:
                att_idx += 1
                rows.append({"handle": f"ATT{att_idx}", "role": role, "ref": str(ev.get("evidence_id") or "")})
        for r in rows:
            r["badge"] = f"{r['handle']}【{self.badges.get(r['role'], r['role'])}】"
        return rows

    def _evidence_block(self, ev: dict[str, Any] | None) -> list[str]:
        lb = self.labels
        if not ev:
            return [lb.get("first_submission", "")]
        return [
            f"{lb.get('file_name')}：{ev.get('file_name')}",
            f"{lb.get('sha_prefix')}：{str(ev.get('sha256') or '')[:12]}",
            f"{lb.get('ocr_excerpt')}：{str(ev.get('raw_bilingual_text') or '').strip()[:400] or lb.get('none')}",
            f"{lb.get('dates_found')}：{'、'.join(ev.get('extracted_dates') or ()) or lb.get('none')}",
            f"{lb.get('metrics_found')}：{'、'.join(str(m['value']) + m['unit'] for m in ev.get('extracted_numeric_metrics') or ()) or lb.get('none')}",
            f"{lb.get('field_mapping')}：{'；'.join(ev.get('field_mapping') or ()) or lb.get('none')}",
        ]

    def compile_chinese_verification_dossier(
        self,
        *,
        obligation: dict[str, Any],
        prev_episode: dict[str, Any] | None,
        prev_evidence: dict[str, Any] | None,
        curr_evidence: dict[str, Any] | None,
        flags: list[str],
        cycle_due_text: str = "",
        extra_alerts: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        lb = self.labels
        table = self.handle_table(origin_work_id=str(obligation.get("origin_work_id") or ""), prev_episode=prev_episode,
                                  prev_evidence=prev_evidence, curr_evidence=curr_evidence)
        by_role = {r["role"]: r for r in table}
        curr_handle = by_role.get("curr_evidence_ocr", {}).get("badge", "ATT?")
        prev_handle = by_role.get("prev_evidence_ocr", {}).get("badge", lb.get("none"))
        wake_handle = by_role.get("prev_wake_episode", {}).get("badge", lb.get("none"))
        review = lb.get("leader_review_yes") if obligation.get("requires_leader_review") else lb.get("leader_review_no")
        sec1 = [lb.get("section_origin", "").format(handle=by_role["origin_contract"]["badge"]),
                f"{lb.get('pass_standard')}：{obligation.get('pass_standard_text') or lb.get('none')}",
                f"{lb.get('required_evidence')}：{'、'.join(obligation.get('required_evidence_kinds') or ())}",
                f"{lb.get('leader_review')}：{review}",
                f"{lb.get('cycle_due')}：{cycle_due_text or lb.get('none')}"]
        sec2 = [lb.get("section_prev", "").format(wake_handle=wake_handle, prev_handle=prev_handle)]
        if prev_episode:
            sec2.append(f"{lb.get('prev_wake_at')}：{prev_episode.get('local_time') or ''}（{prev_episode.get('wake_reason') or ''}）")
            sec2.append(f"{lb.get('prev_verdict')}：{prev_episode.get('verdict') or lb.get('none')}")
        sec2 += self._evidence_block(prev_evidence)
        alert_map = {"HASH_REPLAY": "alert_hash_replay", "NO_PROGRESS": "alert_no_progress",
                     "NO_ATTACHMENT": "alert_no_attachment", "UNREADABLE": "alert_unreadable"}
        alerts = [lb.get(alert_map[f], f) for f in flags if f in alert_map] + list(extra_alerts)
        sec3 = [lb.get("section_curr", "").format(curr_handle=curr_handle)]
        sec3 += self._evidence_block(curr_evidence) if curr_evidence else []
        sec3 += alerts or [lb.get("verdict_ok", "")]
        text = "\n".join([lb.get("header", ""), *sec1, "", *sec2, "", *sec3])
        return {"dossier_text": text, "handle_table": table, "alerts": alerts, "flags": list(flags)}
