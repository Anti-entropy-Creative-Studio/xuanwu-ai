"""E2E Proof 03: Passive WAL checkpoint, polymorphic DOCX/PNG attachments, 4-way RRF & lossless hinge."""
from __future__ import annotations

import io
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile
import zlib

from xcsoa_runtime.personal_solo_attachments import (
    _extract_personal_attachment_summary,
    _resolve_sandboxed_attachment_bytes,
)
from xcsoa_runtime.personal_solo_daemon import PersonalSoloLedgerStore
from xcsoa_runtime.retrieval_core.unified_hybrid_orchestrator import UnifiedHybridOrchestrator
from xcsoa_runtime.tessera.hinge_lossless_guard import build_verbatim_literal_footer, verify_wm_preserves_critical_literals


def _minimal_png_bytes() -> bytes:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x80\x90\xa0" * 2 for _ in range(2))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def _minimal_docx_bytes(text: str) -> bytes:
    buf = io.BytesIO()
    ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", f'<w:document xmlns:w="{ns}"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>')
    return buf.getvalue()


class Test03L1StorageAttachmentsAndHybridRrf(unittest.TestCase):
    def test_passive_wal_checkpoint_and_undelivered_reply_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = PersonalSoloLedgerStore(root)
            ledger.record_user_message(message_id="om_demo_1", chat_id="chat_demo_1", sender_id="owner", content="测试存储隔离")
            ledger.record_delivery_receipt(
                message_id="om_demo_1", output_id="out_demo_1", status="REJECTED_OUTBOUND_GATE",
                error_code="21001", human_hint="请切换团队租户",
            )
            self.assertIn("reply:om_demo_1", ledger.undelivered_reply_message_ids())
            with ledger._connect(ledger.ledger_path) as conn:
                ok_ckpt = ledger._maybe_passive_wal_checkpoint(conn, force=True)
            self.assertTrue(ok_ckpt)

    def test_polymorphic_docx_png_traversal_block_rrf_and_lossless_footer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            att_dir = root / "attachments"
            att_dir.mkdir(parents=True, exist_ok=True)
            docx_bytes = _minimal_docx_bytes("核心里程碑指标 4096")
            png_bytes = _minimal_png_bytes()
            docx_path = att_dir / "brief.docx"
            docx_path.write_bytes(docx_bytes)
            s_docx = _extract_personal_attachment_summary(
                {"file_name": "brief.docx"},
                "file",
                docx_bytes,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                root,
            )
            self.assertIn("4096", str(s_docx or ""))
            s_png = _extract_personal_attachment_summary(
                {"image_key": "img_1"},
                "image",
                png_bytes,
                "image/png",
                root,
            )
            self.assertTrue(bool(s_png))
            raw_evil = _resolve_sandboxed_attachment_bytes({"local_path": str(root / "../escape.txt")}, None, root)
            self.assertIsNone(raw_evil)
            orch = UnifiedHybridOrchestrator(max_cache_entries=512)
            calls = [0]
            def _compute():
                calls[0] += 1
                return ({"id": "d1", "text": "潮汕牛肉火锅口味记忆", "score": 0.9},)
            st1, h1 = orch.recall_four_way_fenced(
                query="牛肉火锅", scope_id="s1", principal_id="owner", cabin_epoch=1, m03_bitmap={"s1": 1}, compute_fn=_compute,
            )
            st2, h2 = orch.recall_four_way_fenced(
                query="牛肉火锅", scope_id="s1", principal_id="owner", cabin_epoch=1, m03_bitmap={"s1": 1}, compute_fn=_compute,
            )
            self.assertEqual(calls[0], 1)
            self.assertEqual(st1, "COMPUTED_AND_CACHED")
            self.assertEqual(st2, "CACHE_HIT")
            self.assertTrue(h1 and h2)
            raw_obs = "项目截止 2026-12-31 关键编号 XW-ANCHOR-9042 预算 12800 元"
            footer = build_verbatim_literal_footer(raw_obs)
            ok_lit, missing = verify_wm_preserves_critical_literals(raw_obs, footer)
            self.assertTrue(ok_lit, f"Missing literals: {missing}")
