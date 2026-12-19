"""Contract Test 02: L1 five-type SQLite storage and read-only ledger indexer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parents[1]
INDEXER_SCRIPT = REPO_ROOT / "portal" / "readonly_full_ledger_indexer.py"


def _create_l1_fixture(root: Path) -> None:
    scope_dir = root / "R3" / "Workspace" / "ScopedWorkRecords" / "a1b2c3d4e5f60001"
    scope_dir.mkdir(parents=True, exist_ok=True)
    wr = sqlite3.connect(str(scope_dir / "work_records.sqlite"))
    try:
        wr.execute("CREATE TABLE works (work_id TEXT PRIMARY KEY, member_id TEXT, message_ref TEXT, identity_json TEXT, created_at TEXT, closed_at TEXT, state TEXT, outcome TEXT, aggregates_json TEXT, work_revision INTEGER)")
        wr.execute("CREATE TABLE applied_events (seq INTEGER PRIMARY KEY, event_type TEXT)")
        wr.execute("CREATE TABLE trace_index (id INTEGER PRIMARY KEY, work_id TEXT)")
        wr.execute('INSERT INTO works VALUES (\'work-solo-001\', \'owner\', \'om_test_fixture_01\', \'{"chat_id":"oc_test_fixture_01"}\', \'2026-12-19T10:00:00+08:00\', \'2026-12-19T10:01:00+08:00\', \'CLOSED\', \'COMPLETED\', \'{}\', 2)')
        wr.execute("INSERT INTO applied_events VALUES (1, 'INBOUND'), (2, 'OUTPUT')")
        wr.execute("INSERT INTO trace_index VALUES (1, 'work-solo-001')")
        wr.commit()
    finally:
        wr.close()

    raw_shard = root / "Raw" / "scopes" / "scope_a1b2" / "shards" / "2026-12" / "msg.sqlite"
    raw_shard.parent.mkdir(parents=True, exist_ok=True)
    rc = sqlite3.connect(str(raw_shard))
    try:
        rc.execute('CREATE TABLE "raw_events" (id INTEGER PRIMARY KEY, payload TEXT)')
        rc.execute("CREATE TABLE messages (message_id TEXT PRIMARY KEY, chat_id TEXT, sender TEXT, content TEXT, event_time_ms INTEGER, deleted INTEGER DEFAULT 0)")
        rc.execute('INSERT INTO "raw_events" VALUES (1, "{}")')
        rc.execute("INSERT INTO messages VALUES ('om_test_fixture_01', 'oc_test_fixture_01', 'ou_test_fixture_01', 'hello personal solo', 1797650000000, 0)")
        rc.commit()
    finally:
        rc.close()


class TestL1StorageAndReadOnlyLedger(unittest.TestCase):
    def test_ro_immutable_uri_and_indexer_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _create_l1_fixture(root)
            from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri
            wr_path = root / "R3" / "Workspace" / "ScopedWorkRecords" / "a1b2c3d4e5f60001" / "work_records.sqlite"
            uri = sqlite_readonly_uri(wr_path, immutable=True)
            conn = sqlite3.connect(uri, uri=True)
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM works").fetchone()[0]
                self.assertEqual(cnt, 1)
                with self.assertRaises(sqlite3.OperationalError):
                    conn.execute("INSERT INTO applied_events VALUES (99, 'ILLEGAL_WRITE')")
            finally:
                conn.close()

            env = dict(os.environ)
            env["XUANWU_DATA_DIR"] = str(root)
            env["XUANWU_STUDIO_DATA_DIR"] = str(root)
            env["XUANWU_SERVICE_DIR"] = str(root / "service")
            env["XUANWU_RUNTIME_REPO_DIR"] = str(REPO_ROOT)
            env["PYTHONUTF8"] = "1"
            res = subprocess.run([sys.executable, "-B", str(INDEXER_SCRIPT)], env=env, capture_output=True, text=True, encoding="utf-8", timeout=20)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            snap = json.loads(res.stdout)
            self.assertEqual(snap["totals"]["works_total"], 1)
            self.assertEqual(snap["totals"]["applied_events"], 2)
            self.assertEqual(snap["totals"]["raw_messages"], 1)


if __name__ == "__main__":
    unittest.main()
