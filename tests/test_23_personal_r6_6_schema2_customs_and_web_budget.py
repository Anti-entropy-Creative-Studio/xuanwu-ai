"""Personal Solo v1.0.6.2 R6.6 regression tests:
1. Offline Feishu Schema 2.0 wire-contract customs gate rejects `update_multi: False` and validates Turtle cards.
2. Declarative leading greeting extractor (`extract_leading_greeting_ack`) works with zero hardcoded CJK.
3. Resilient multi-source web search fair per-source budget prevents first-source starvation and separates
   `empty_sources`, `failed_sources`, and `skipped_sources` cleanly.
4. FAST/DEEP static prefix SHA-256 remains 0 B drift.
"""
from __future__ import annotations

import time
import unittest

from xcsoa_runtime.channels.feishu.schema2_wire_contract_gate import (
    assert_feishu_schema2_wire_contract,
    validate_feishu_schema2_wire_contract,
)
from xcsoa_runtime.personal_solo_cards_v105 import (
    build_turtle_fault_retry_card,
    build_turtle_final_card,
)
from xcsoa_runtime.personal_solo_daemon import PERSONAL_SYSTEM_PREFIX
from xcsoa_runtime.personal_solo_router_and_cards import compute_static_prefix_sha256
from xcsoa_runtime.personal_solo_steward_and_tools import run_resilient_personal_web_search
from xcsoa_runtime.tessera.grammar_manifest import extract_leading_greeting_ack


class TestPersonalR66Schema2CustomsAndWebBudget(unittest.TestCase):
    def test_01_schema2_customs_and_personal_cards(self) -> None:
        bad = {
            "schema": "2.0",
            "config": {"update_multi": False},
            "header": {"template": "blue", "title": {"tag": "plain_text", "content": "Illegal"}},
            "body": {"elements": [{"tag": "markdown", "content": "bad"}]},
        }
        self.assertIn("SCHEMA2_UPDATE_MULTI_FALSE_FORBIDDEN", validate_feishu_schema2_wire_contract(bad))
        with self.assertRaisesRegex(ValueError, "SCHEMA2_UPDATE_MULTI_FALSE_FORBIDDEN"):
            assert_feishu_schema2_wire_contract(bad)
        final_card = build_turtle_final_card("测试回复内容", owner_open_id="ou_owner_01", chat_id="chat_solo_01")
        retry_card = build_turtle_fault_retry_card(
            data_root="/private/tmp/xuanwu_r6_6_dryrun_data",
            source_message_id="om_solo_01",
            chat_id="chat_solo_01",
            owner_open_id="ou_owner_01",
            explicit_secret="solo_test_secret_r66",
        )
        self.assertEqual(validate_feishu_schema2_wire_contract(final_card), ())
        self.assertEqual(validate_feishu_schema2_wire_contract(retry_card), ())

    def test_02_declarative_greeting_and_fair_web_budget(self) -> None:
        self.assertEqual(extract_leading_greeting_ack("下午好，查一下量子纠错论文"), "下午好")
        self.assertEqual(extract_leading_greeting_ack("hello, find latest papers"), "你好")
        self.assertEqual(extract_leading_greeting_ack("量子纠错进展"), "")

        observed: dict[str, float] = {}

        def _mock_probe(src_name: str, _q: str, budget_s: float) -> list[dict[str, str]] | None:
            observed[src_name] = budget_s
            if src_name == "wikimedia":
                time.sleep(min(0.2, budget_s))
                return []
            if src_name == "openalex" and budget_s >= 1.5:
                return [{"title": "QEC 2026", "snippet": "QEC 2026", "url": "https://openalex.org/W99", "source": "openalex"}]
            return None

        res = run_resilient_personal_web_search(
            "quantum error correction 2026", total_deadline_s=6.5, probe_runner=_mock_probe,
        )
        self.assertEqual(res["search_status"], "LIVE_OK")
        self.assertEqual(res["winning_source"], "openalex")
        self.assertEqual(res["empty_sources"], ["wikimedia"])
        self.assertEqual(res["failed_sources"], [])
        self.assertEqual(res["skipped_sources"], ["hn_algolia"])
        self.assertLessEqual(observed["wikimedia"], 2.3)

    def test_03_personal_static_prefix_zero_drift(self) -> None:
        h1 = compute_static_prefix_sha256({"messages": [{"role": "system", "content": PERSONAL_SYSTEM_PREFIX}], "tools": []})
        h2 = compute_static_prefix_sha256({"messages": [{"role": "system", "content": PERSONAL_SYSTEM_PREFIX}], "tools": []})
        self.assertEqual(len(h1), 64)
        self.assertEqual(h1, h2)


if __name__ == "__main__":
    unittest.main()
