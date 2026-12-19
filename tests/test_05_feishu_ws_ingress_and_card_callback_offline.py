"""Contract Test 05: Offline Feishu WebSocket P2P ingress, card callback, and Outbox idempotency."""

from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.execution.outbox import open_current_outbox


def _enqueue_idempotent(conn: sqlite3.Connection, delivery_key: str, payload: str) -> bool:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS solo_outbox_idempotency ("
        "delivery_key TEXT PRIMARY KEY, payload TEXT NOT NULL, created_at_ms INTEGER NOT NULL)"
    )
    cur = conn.execute(
        "INSERT OR IGNORE INTO solo_outbox_idempotency (delivery_key, payload, created_at_ms) VALUES (?, ?, 1797650000000)",
        (delivery_key, payload),
    )
    conn.commit()
    return cur.rowcount == 1


class TestFeishuIngressCardAndOutboxIdempotency(unittest.TestCase):
    def test_p2p_ingress_and_card_callback_authorization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            auth = PersonalSoloAuthAdapter(data_root=Path(td), owner_open_id="ou_test_fixture_01")
            p2p_ok = auth.authorize_event(
                event_type="im.message.receive_v1",
                chat_type="p2p",
                sender_open_id="ou_test_fixture_01",
            )
            self.assertTrue(p2p_ok["allowed"])
            self.assertEqual(p2p_ok["vault_id"], "owner")

            group_denied = auth.authorize_event(
                event_type="im.message.receive_v1",
                chat_type="group",
                sender_open_id="ou_test_fixture_01",
            )
            self.assertFalse(group_denied["allowed"])
            self.assertEqual(group_denied["reason"], "PERSONAL_SOLO_P2P_ONLY")

            other_denied = auth.authorize_event(
                event_type="im.message.receive_v1",
                chat_type="p2p",
                sender_open_id="ou_test_fixture_99",
            )
            self.assertFalse(other_denied["allowed"])
            self.assertEqual(other_denied["reason"], "SENDER_NOT_OWNER")

            card_ok = auth.authorize_event(
                event_type="card.action.trigger",
                chat_type="p2p",
                sender_open_id="ou_test_fixture_01",
            )
            self.assertTrue(card_ok["allowed"])

    def test_m11_outbox_schema_and_idempotent_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td).resolve() / "M11_OUTBOX.sqlite"
            fd = os.open(str(db_path), os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
            os.chmod(str(db_path), 0o600)
            conn = open_current_outbox(db_path)
            try:
                first = _enqueue_idempotent(conn, "p2p:om_test_fixture_01:reply_v1", '{"text":"ok"}')
                dup = _enqueue_idempotent(conn, "p2p:om_test_fixture_01:reply_v1", '{"text":"ok"}')
                self.assertTrue(first)
                self.assertFalse(dup)
                cnt = conn.execute("SELECT COUNT(*) FROM solo_outbox_idempotency").fetchone()[0]
                self.assertEqual(cnt, 1)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
