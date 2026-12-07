#!/usr/bin/env python3
"""Game 独立规则组与 Clash 纯 IP 嗅探的回归测试。"""

import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from build import build_clash_stash, build_ini_based_client, validate_with_mihomo

TEMPLATES_DIR = ROOT / "templates"
GAME_RULES_URL = "https://fastly.jsdelivr.net/gh/Weicoz/claude-citadel@main/rules/game.list"


class TestGameRouting(unittest.TestCase):

    def setUp(self):
        self.profile = {
            "claude_exits": {
                "custom_proxies": [
                    {"name": "🇺🇸 测试出口", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ]
            },
            "relays": {
                "custom_proxies": [
                    {"name": "🇯🇵 测试日本", "type": "ss", "server": "198.51.100.2", "port": 8388,
                     "cipher": "aes-256-gcm", "password": "test"}
                ]
            },
            "network": {
                "sniffer": {
                    "enable": True,
                    "force-dns-mapping": True,
                    "parse-pure-ip": True,
                    "override-destination": True,
                    "sniff": {
                        "HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                        "TLS": {"ports": [443, 8443]},
                        "QUIC": {"ports": [443, 8443]},
                    },
                    "skip-domain": ["+.push.apple.com"],
                }
            },
            "custom_rules": {
                "final": {
                    "rules": ["PROCESS-NAME,MuMuNxDevice.exe,Game"],
                }
            },
            "diy_groups": [
                {
                    "name": "Game",
                    "type": "select",
                    "proxies": [
                        "⚡ 自动择优", "🇭🇰 香港节点", "🇯🇵 日本节点", "🇸🇬 新加坡节点",
                        "🇹🇼 台湾节点", "🇺🇸 美国节点", "🔀 中转节点", "🛟 Fallback", "DIRECT",
                    ],
                    "include-all": True,
                    "rules": ["DST-PORT,3333"],
                    "remote_rulesets": [GAME_RULES_URL],
                }
            ],
        }

    def test_clash_game_group_sniffer_and_rule_position(self):
        cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", self.profile, "clash")
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertIn("Game", groups)
        self.assertEqual(groups["Game"]["proxies"][0], "⚡ 自动择优")
        self.assertEqual(groups["Game"]["proxies"][-1], "DIRECT")
        self.assertTrue(groups["Game"]["include-all"])
        self.assertTrue(cfg["sniffer"]["enable"])
        self.assertTrue(cfg["sniffer"]["parse-pure-ip"])
        self.assertEqual(cfg["mixed-port"], 7897)

        rule = "RULE-SET,claude-citadel-diy-Game-1,Game"
        self.assertIn(rule, cfg["rules"])
        self.assertIn("DST-PORT,3333,Game", cfg["rules"])
        self.assertGreater(cfg["rules"].index("DST-PORT,3333,Game"), cfg["rules"].index(rule))
        self.assertLess(
            cfg["rules"].index(rule),
            cfg["rules"].index("RULE-SET,claude-citadel-proxy-supplement,🇺🇸 海外出口"),
            "Game 规则必须先于通用海外补充规则，避免 onstove.com 再次落入海外出口",
        )
        final_rule = "PROCESS-NAME,MuMuNxDevice.exe,Game"
        self.assertIn(final_rule, cfg["rules"])
        self.assertGreater(cfg["rules"].index(final_rule), cfg["rules"].index("GEOIP,CN,DIRECT"))
        self.assertLess(
            cfg["rules"].index(final_rule),
            next(i for i, r in enumerate(cfg["rules"]) if r.startswith("MATCH")),
            "MuMu 进程兜底必须在国内直连与 GEOIP 之后、MATCH 之前",
        )
        provider = cfg["rule-providers"]["claude-citadel-diy-Game-1"]
        self.assertEqual(provider["url"], GAME_RULES_URL)
        self.assertEqual(provider["behavior"], "classical")

        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
            yaml.dump(cfg, f, allow_unicode=True)
            path = Path(f.name)
        try:
            self.assertTrue(validate_with_mihomo(path))
        finally:
            path.unlink(missing_ok=True)

    def test_ini_clients_game_group_and_ruleset(self):
        for client, template in (
            ("surge", "surge.conf"),
            ("loon", "loon.conf"),
            ("shadowrocket", "shadowrocket.conf"),
        ):
            with self.subTest(client=client):
                out = build_ini_based_client(TEMPLATES_DIR / template, self.profile, client)
                self.assertIn("Game = select,", out)
                self.assertIn(GAME_RULES_URL, out)

        qx = build_ini_based_client(TEMPLATES_DIR / "qx.conf", self.profile, "qx")
        self.assertIn("static=Game,", qx)
        self.assertIn(GAME_RULES_URL, qx)

    def test_game_list_contains_epic_seven_domains(self):
        content = (ROOT / "rules" / "game.list").read_text(encoding="utf-8")
        for domain in [
            "playstove.com",
            "onstove.vn",
            "81plug.com",
            "singular.net",
            "d21zm6x6sd0z6.cloudfront.net",
            "d2eq8hyjn4yxr6.cloudfront.net",
            "d2psesh1x3i95y.cloudfront.net",
        ]:
            self.assertIn(domain, content)


if __name__ == "__main__":
    unittest.main()
