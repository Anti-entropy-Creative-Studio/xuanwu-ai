"""Personal Solo v1.0.6.3 R6.7-PLUS Positive/Negative Dual-Control Regression Suite:
1. pinned_sni_transport allows non-IP domain DNS TUN Fake-IP (198.18.0.0/15) while blocking raw IP literals,
   CGNAT (100.64.0.0/10), RFC 1918 private, loopback, and link-local addresses.
2. Domestic direct-connect cn.bing.com RSS parser blocks <=2MiB DTD/ENTITY payloads (including >64KB padded prefix)
   and routes CJK general web queries through ("bing_cn_rss", "wikimedia", "openalex", "hn_algolia") while preserving
   English general web route order.
3. DashScope native search request builder injects search_options={"forced_search": True, "search_strategy": "turbo"}
   on Step 1 web fallback while keeping PERSONAL_SYSTEM_PREFIX 0 B drift.
4. Outbound safety closures: guard_non_empty_feishu_post_content (WIN-FS-08), scrub_outbound_diagnostic_filenames
   (fault_*.json masking), and unified_choice_card update_multi: True with zero Dingbats.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace as NS
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from xcsoa_runtime.channels.feishu.schema2_wire_contract_gate import (
    assert_feishu_schema2_wire_contract,
)
from xcsoa_runtime.channels.feishu.unified_choice_card import (
    build_greyed_out_patch_card,
    build_schema2_form_card,
)
from xcsoa_runtime.model_provider.cloud_route_presets import (
    ResolvedModelRoute,
    build_dashscope_chat_request,
)
from xcsoa_runtime.model_provider.pinned_sni_transport import (
    PinnedTransportError,
    _resolve_validated_ips,
)
from xcsoa_runtime.personal_solo_cards_v105 import (
    guard_non_empty_feishu_post_content,
    sanitize_human_surface_text,
    scrub_outbound_diagnostic_filenames,
)
from xcsoa_runtime.personal_solo_daemon import PERSONAL_SYSTEM_PREFIX
from xcsoa_runtime.personal_solo_router_and_cards import compute_static_prefix_sha256
from xcsoa_runtime.personal_solo_security import _encode_proactive_p2p_body
from xcsoa_runtime.personal_solo_steward_and_tools import (
    PUBLIC_WEB_ROUTE_ORDER_TABLE,
    _parse_bing_rss_items,
    build_personal_aihot_digest_card,
    run_resilient_personal_web_search,
)

_DINGBAT_EMOJI_RE = re.compile(r"[\U0001f300-\U0001faff\u2600-\u27bf\u60a8]")


class TestPersonalR67PlusTunBingBailianAndScrub(unittest.TestCase):
    def test_01_pinned_sni_allows_domain_tun_fake_ip_and_blocks_raw_ip_and_non_public(self) -> None:
        ips, is_local = _resolve_validated_ips(
            "https", "cn.bing.com", 443, lambda _h, _p: ["198.18.0.42"], allow_loopback=False,
        )
        self.assertEqual(ips, ["198.18.0.42"])
        self.assertFalse(is_local)
        for scheme in ("https", "http"):
            with self.assertRaises(PinnedTransportError):
                _resolve_validated_ips(scheme, "198.18.0.42", 443, lambda _h, _p: ["198.18.0.42"], allow_loopback=False)
        for blocked_ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254"):
            with self.assertRaises(PinnedTransportError):
                _resolve_validated_ips("https", "cn.bing.com", 443, lambda _h, _p, ip=blocked_ip: [ip], allow_loopback=False)

    def test_02_bing_cn_rss_dtd_block_and_cjk_route_order(self) -> None:
        self.assertEqual(
            PUBLIC_WEB_ROUTE_ORDER_TABLE["GENERAL_WEB_CJK"],
            ("bing_cn_rss", "wikimedia", "openalex", "hn_algolia"),
        )
        padded_entity = (b" " * 70_000) + b'<?xml version="1.0"?><!ENTITY xxe "bad"><rss/>'
        oversize_xml = b"<rss>" + (b"a" * 2_100_000) + b"</rss>"
        self.assertEqual(_parse_bing_rss_items(padded_entity), [])
        self.assertEqual(_parse_bing_rss_items(oversize_xml), [])

        valid_xml = (
            '<?xml version="1.0" encoding="utf-8"?><rss><channel><item>'
            "<title>2026 全国大学生英语竞赛报名通知</title>"
            "<link>https://cn.bing.com/news/neccs_2026</link>"
            "<description>官方报名入口与考试时间说明</description>"
            "</item></channel></rss>"
        ).encode("utf-8")
        parsed = _parse_bing_rss_items(valid_xml)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["source"], "bing_cn_rss")

        res = run_resilient_personal_web_search(
            "查询一下大英赛报名时间",
            total_deadline_s=5.0,
            probe_runner=lambda src, _q, _b: parsed if src == "bing_cn_rss" else None,
        )
        self.assertEqual(res["search_status"], "LIVE_OK")
        self.assertEqual(res["winning_source"], "bing_cn_rss")

        miss = run_resilient_personal_web_search(
            "查询冷门未收录词条",
            total_deadline_s=4.0,
            probe_runner=lambda _src, _q, _b: [],
        )
        self.assertEqual(miss["search_status"], "NO_MATCH")
        self.assertNotIn("已标记启用", miss["degraded_notice"])

    def test_03_bailian_dashscope_forced_search_and_static_prefix_zero_drift(self) -> None:
        route = NS(
            model="qwen3.8-flash",
            endpoint_url="https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
            timeout_s=30.0,
        )
        req_forced = build_dashscope_chat_request(
            route, [{"role": "system", "content": PERSONAL_SYSTEM_PREFIX}, {"role": "user", "content": "今日热点"}],
            enable_search=True, force_search=True,
        )
        self.assertTrue(req_forced["payload"]["enable_search"])
        self.assertEqual(
            req_forced["payload"]["search_options"],
            {"forced_search": True, "search_strategy": "turbo"},
        )
        h_before = compute_static_prefix_sha256({"messages": [{"role": "system", "content": PERSONAL_SYSTEM_PREFIX}], "tools": []})
        h_after = compute_static_prefix_sha256({"messages": [req_forced["payload"]["messages"][0]], "tools": []})
        self.assertEqual(h_before, h_after)

    def test_04_outbound_post_guard_fault_scrub_and_schema2_update_multi(self) -> None:
        self.assertFalse(guard_non_empty_feishu_post_content({}))
        self.assertFalse(guard_non_empty_feishu_post_content({"zh_cn": {"content": [[{"tag": "text", "text": "  "}]]}}))
        valid_post = {"zh_cn": {"title": "通知", "content": [[{"tag": "text", "text": "正常富文本内容"}]]}}
        self.assertTrue(guard_non_empty_feishu_post_content(valid_post))
        with self.assertRaises(ValueError):
            _encode_proactive_p2p_body({"zh_cn": {"content": []}})
        msg_type, encoded_post = _encode_proactive_p2p_body(valid_post)
        self.assertEqual(msg_type, "post")
        self.assertIn("正常富文本内容", encoded_post)

        raw_fault = "本轮诊断快照 fault_20261223_ab12.json 已写入本地目录"
        self.assertEqual(scrub_outbound_diagnostic_filenames(raw_fault), "本轮诊断快照 本地诊断记录 已写入本地目录")
        self.assertNotIn("fault_", sanitize_human_surface_text(raw_fault))
        self.assertIn("本地诊断记录", sanitize_human_surface_text(raw_fault))

        grey_card = build_greyed_out_patch_card(original_title="已处理", chosen_label="确认执行", now_ms=1798100000000)
        form_card = build_schema2_form_card(title="表单", intro_markdown="说明", form_name="f1", fields=[], buttons=[])
        hot_card = build_personal_aihot_digest_card(limit=2, timeout_s=0.2)
        for card in (grey_card, form_card, hot_card):
            self.assertTrue(card["config"]["update_multi"])
            assert_feishu_schema2_wire_contract(card)
            self.assertIsNone(_DINGBAT_EMOJI_RE.search(json.dumps(card, ensure_ascii=False)))


if __name__ == "__main__":
    unittest.main()
