#!/usr/bin/env python3
"""Game 独立规则组与 Clash 纯 IP 嗅探的回归测试。"""

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from build import build_clash_stash, build_ini_based_client, validate_with_mihomo

TEMPLATES_DIR = ROOT / "templates"
GAME_GROUP_NAME = "🕹️ Game"
GAME_PROBE_URL = "http://cp.cloudflare.com/generate_204"
GAME_EXPECTED_STATUS = "204"
GAME_RULES_URL = "https://fastly.jsdelivr.net/gh/Weicoz/claude-citadel@main/rules/game.list"

GAME_SHORTCUT_PROXIES = [
    "🐱 miaona",
    "❤️ liangxin",
    "💠 nvenix",
    "✈️ Amy",
    "⚡ miaona 自动择优",
    "⚡ liangxin 自动择优",
    "⚡ nvenix 自动择优",
    "⚡ Amy 自动择优",
    "🇭🇰 香港节点",
    "🇯🇵 日本节点",
    "🇸🇬 新加坡节点",
    "🇹🇼 台湾节点",
    "🇺🇸 美国节点",
    "🔀 中转节点",
    "🇺🇸 海外出口",
    "⚡ 自动择优",
    "🛟 Fallback",
    "DIRECT",
]


def _fake_fetch_subscription_nodes(sub, timeout=30):
    name = sub.get("name", "sub")
    return [
        {
            "name": f"🇭🇰 {name} 香港 01",
            "type": "ss",
            "server": "198.51.100.10",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "test",
        },
        {
            "name": f"🇯🇵 {name} 日本 01",
            "type": "ss",
            "server": "198.51.100.11",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "test",
        },
    ]


class TestGameRouting(unittest.TestCase):

    def setUp(self):
        self.profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "chain_all_relay_nodes": True,
                "custom_proxies": [
                    {
                        "name": "波特兰 SOCKS5",
                        "type": "socks5",
                        "server": "198.51.100.1",
                        "port": 1080,
                        "dialer-proxy": "🔀 中转节点",
                    },
                    {
                        "name": "波特兰 HTTP",
                        "type": "http",
                        "server": "198.51.100.1",
                        "port": 8080,
                        "dialer-proxy": "🔀 中转节点",
                    },
                ],
            },
            "relays": {
                "order": ["nvenix", "liangxin", "miaona", "Amy"],
                "exclude_from_auto": ["Amy"],
                "subscriptions": [
                    {"name": "nvenix", "emoji": "💠", "url": "https://example.invalid/nvenix"},
                    {"name": "liangxin", "emoji": "❤️", "url": "https://example.invalid/liangxin"},
                    {"name": "miaona", "emoji": "🐱", "url": "https://example.invalid/miaona"},
                ],
                "custom_proxies": [
                    {
                        "name": "[Amy] 🇭🇰 香港 01",
                        "type": "ss",
                        "server": "198.51.100.2",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "test",
                    },
                    {
                        "name": "[Amy] 🇯🇵 日本 01",
                        "type": "ss",
                        "server": "198.51.100.3",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "test",
                    },
                    {
                        "name": "[Amy] 链式中转测试",
                        "type": "ss",
                        "server": "198.51.100.4",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "test",
                        "dialer-proxy": "🔀 中转节点",
                    },
                ],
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
                    "rules": [f"PROCESS-NAME,MuMuNxDevice.exe,{GAME_GROUP_NAME}"],
                }
            },
            "diy_groups": [
                {
                    "name": "🕸️ 私有组网",
                    "type": "select",
                    "proxies": [
                        {
                            "name": "EasyTier SOCKS5",
                            "type": "socks5",
                            "server": "127.0.0.1",
                            "port": 15555,
                        }
                    ],
                    "rules": ["IP-CIDR,10.144.144.0/24,no-resolve"],
                },
                {
                    "name": "⚡ Amy 自动择优",
                    "type": "url-test",
                    "filter": "(?i)Amy",
                },
                {
                    "name": "✈️ Amy",
                    "type": "select",
                    "proxies": [],
                    "filter": "(?i)Amy",
                },
                {
                    "name": GAME_GROUP_NAME,
                    "type": "select",
                    "url": GAME_PROBE_URL,
                    "expected-status": GAME_EXPECTED_STATUS,
                    "include_relay_nodes": True,
                    "proxies": list(GAME_SHORTCUT_PROXIES),
                    "rules": ["DST-PORT,3333"],
                    "remote_rulesets": [GAME_RULES_URL],
                },
            ],
        }

    def _assert_clean_game_group(self, cfg, client_type):
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertIn(GAME_GROUP_NAME, groups)
        self.assertNotIn("Game", groups)
        game = groups[GAME_GROUP_NAME]
        relay = groups["🔀 中转节点"]

        # 显式配置的 select 组测速地址与状态码按需透传；未配置的其他 select 组不受影响
        self.assertEqual(game.get("url"), GAME_PROBE_URL)
        self.assertEqual(game.get("expected-status"), GAME_EXPECTED_STATUS)
        for untouched in ("🕸️ 私有组网", "✈️ Amy"):
            self.assertNotIn("url", groups[untouched])
            self.assertNotIn("expected-status", groups[untouched])

        # 顶层 proxies 确实包含会被 include-all 污染的各类节点，证明测试覆盖有效
        top_names = [p["name"] for p in cfg["proxies"]]
        self.assertTrue(any(n.startswith("🔗 ") for n in top_names))
        self.assertTrue(any("→ 波特兰" in n for n in top_names))
        self.assertIn("波特兰 SOCKS5", top_names)
        self.assertIn("波特兰 HTTP", top_names)
        self.assertIn("EasyTier SOCKS5", top_names)

        # Game 组禁止 include-all，改为干净的 use + 策略组快捷入口 + 普通静态机场节点
        self.assertNotIn("include-all", game)
        self.assertNotIn("include-all-proxies", game)
        self.assertNotIn("include-all-providers", game)

        proxies = game["proxies"]
        self.assertEqual(proxies[0], "🐱 miaona")
        self.assertEqual(len(GAME_SHORTCUT_PROXIES), 18)
        self.assertIn("🇺🇸 海外出口", proxies)
        self.assertEqual(proxies.index("🇺🇸 海外出口"), proxies.index("🔀 中转节点") + 1)
        self.assertEqual(proxies[len(GAME_SHORTCUT_PROXIES) - 1], "DIRECT")
        self.assertEqual(proxies[: len(GAME_SHORTCUT_PROXIES)], GAME_SHORTCUT_PROXIES)

        if client_type == "stash":
            # Stash 内联带 [机场名] 前缀的订阅节点（避免 Stash 忽略 additional-prefix 与过滤规则）
            self.assertNotIn("use", game)
            tail = proxies[len(GAME_SHORTCUT_PROXIES) :]
            self.assertIn("[nvenix] 🇭🇰 nvenix 香港 01", tail)
            self.assertIn("[liangxin] 🇯🇵 liangxin 日本 01", tail)
            self.assertIn("[miaona] 🇭🇰 miaona 香港 01", tail)
            self.assertIn("[Amy] 🇭🇰 香港 01", tail)
            self.assertIn("[Amy] 🇯🇵 日本 01", tail)
        else:
            self.assertEqual(game["use"], ["nvenix_1", "liangxin_2", "miaona_3"])
            self.assertEqual(game["use"], relay["use"])
            self.assertEqual(
                proxies[len(GAME_SHORTCUT_PROXIES) :],
                ["[Amy] 🇭🇰 香港 01", "[Amy] 🇯🇵 日本 01"],
            )
            self.assertEqual(len(proxies), 20)

        # 严禁混入 🔗 隐藏节点、→ 链式落地节点、波特兰出口、EasyTier、以及带 dialer-proxy 的自定义中转节点
        self.assertEqual([n for n in proxies if n.startswith("🔗")], [])
        self.assertEqual([n for n in proxies if "→" in n], [])
        self.assertEqual([n for n in proxies if "波特兰" in n], [])
        self.assertEqual([n for n in proxies if "EasyTier" in n], [])
        self.assertNotIn("[Amy] 链式中转测试", proxies)

        self.assertEqual(cfg["mixed-port"], 7897)
        rule = f"RULE-SET,claude-citadel-diy-Game-1,{GAME_GROUP_NAME}"
        port_rule = f"DST-PORT,3333,{GAME_GROUP_NAME}"
        self.assertIn(rule, cfg["rules"])
        self.assertIn(port_rule, cfg["rules"])
        self.assertFalse(any(r.endswith(",Game") for r in cfg["rules"]), "不得残留旧未带图标的 ,Game 规则目标")
        self.assertGreater(cfg["rules"].index(port_rule), cfg["rules"].index(rule))
        self.assertLess(
            cfg["rules"].index(rule),
            cfg["rules"].index("RULE-SET,claude-citadel-proxy-supplement,🇺🇸 海外出口"),
            "Game 规则必须先于通用海外补充规则，避免 onstove.com 再次落入海外出口",
        )
        provider = cfg["rule-providers"]["claude-citadel-diy-Game-1"]
        self.assertEqual(provider["url"], GAME_RULES_URL)
        self.assertEqual(provider["behavior"], "classical")

        final_rule = f"PROCESS-NAME,MuMuNxDevice.exe,{GAME_GROUP_NAME}"
        if client_type == "clash":
            self.assertTrue(cfg["sniffer"]["enable"])
            self.assertTrue(cfg["sniffer"]["parse-pure-ip"])
            self.assertIn(final_rule, cfg["rules"])
            self.assertGreater(cfg["rules"].index(final_rule), cfg["rules"].index("GEOIP,CN,DIRECT"))
            self.assertLess(
                cfg["rules"].index(final_rule),
                next(i for i, r in enumerate(cfg["rules"]) if r.startswith("MATCH")),
                "MuMu 进程兜底必须在国内直连与 GEOIP 之后、MATCH 之前",
            )
        else:
            self.assertNotIn(final_rule, cfg["rules"])

        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
            yaml.dump(cfg, f, allow_unicode=True)
            path = Path(f.name)
        try:
            self.assertTrue(validate_with_mihomo(path))
        finally:
            path.unlink(missing_ok=True)

    @mock.patch("build.fetch_subscription_nodes", side_effect=_fake_fetch_subscription_nodes)
    def test_clash_mobile_stash_game_group_excludes_chain_and_exit_nodes(self, _mock_fetch):
        for client_type, template_name in (
            ("clash", "clash.yaml"),
            ("clash-mobile", "clash.yaml"),
            ("stash", "stash.yaml"),
        ):
            with self.subTest(client=client_type):
                cfg = build_clash_stash(TEMPLATES_DIR / template_name, self.profile, client_type)
                self._assert_clean_game_group(cfg, client_type)

    @mock.patch("build.fetch_subscription_nodes", side_effect=_fake_fetch_subscription_nodes)
    def test_include_relay_nodes_overrides_include_all_and_avoids_direct_first(self, _mock_fetch):
        profile = copy.deepcopy(self.profile)
        game_def = next(g for g in profile["diy_groups"] if g["name"] == GAME_GROUP_NAME)
        game_def["include-all"] = True
        game_def["proxies"] = []
        game_def.pop("url", None)
        game_def.pop("expected-status", None)

        amy_select = next(g for g in profile["diy_groups"] if g["name"] == "✈️ Amy")
        amy_select["url"] = GAME_PROBE_URL
        amy_select["expected-status"] = 204

        cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", profile, "clash")
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        game = groups[GAME_GROUP_NAME]
        self.assertNotIn("include-all", game)
        self.assertNotIn("url", game)
        self.assertNotIn("expected-status", game)
        self.assertEqual(game["use"], ["nvenix_1", "liangxin_2", "miaona_3"])
        self.assertEqual(game["proxies"], ["[Amy] 🇭🇰 香港 01", "[Amy] 🇯🇵 日本 01", "DIRECT"])

        self.assertEqual(groups["✈️ Amy"]["url"], GAME_PROBE_URL)
        self.assertEqual(groups["✈️ Amy"]["expected-status"], "204")

    def test_ini_clients_game_group_and_ruleset(self):
        for client, template in (
            ("surge", "surge.conf"),
            ("loon", "loon.conf"),
            ("shadowrocket", "shadowrocket.conf"),
        ):
            with self.subTest(client=client):
                out = build_ini_based_client(TEMPLATES_DIR / template, self.profile, client)
                game_line = next(line for line in out.splitlines() if line.startswith(f"{GAME_GROUP_NAME} = select,"))
                self.assertIn("🔀 中转节点, 🇺🇸 海外出口,", game_line)
                self.assertIn(f"DST-PORT,3333,{GAME_GROUP_NAME}", out)
                self.assertIn(GAME_RULES_URL, out)

        qx = build_ini_based_client(TEMPLATES_DIR / "qx.conf", self.profile, "qx")
        qx_game_line = next(line for line in qx.splitlines() if line.startswith(f"static={GAME_GROUP_NAME},"))
        self.assertIn("🔀 中转节点, 🇺🇸 海外出口,", qx_game_line)
        self.assertIn(f"dst-port, 3333, {GAME_GROUP_NAME}", qx)
        self.assertIn(GAME_RULES_URL, qx)

    def test_game_list_contains_epic_seven_domains(self):
        lines = [
            line.strip()
            for line in (ROOT / "rules" / "game.list").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertEqual(len(lines), 13)
        content = "\n".join(lines)
        for domain in [
            "onstove.com",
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
