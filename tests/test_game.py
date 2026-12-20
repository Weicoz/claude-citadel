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

from build import (
    build_clash_stash,
    build_ini_based_client,
    prepare_runtime_context,
    validate_re2_regex,
    validate_with_mihomo,
)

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


def _fake_placeholder_subscription_nodes(sub, timeout=30):
    name = sub.get("name", "sub")
    if name == "alpha":
        return [
            {"name": "JP Standard 01", "type": "ss", "server": "198.51.100.21", "port": 8388, "cipher": "aes-256-gcm", "password": "test"},
            {"name": "SG Standard 02", "type": "ss", "server": "198.51.100.22", "port": 8388, "cipher": "aes-256-gcm", "password": "test"},
            {"name": "JP ExcludedTag 03", "type": "ss", "server": "198.51.100.23", "port": 8388, "cipher": "aes-256-gcm", "password": "test"},
        ]
    if name == "beta":
        return [
            {"name": "[Region US] Direct 1", "type": "ss", "server": "198.51.100.31", "port": 8388, "cipher": "aes-256-gcm", "password": "test"},
            {"name": "[Region US] Direct 2", "type": "ss", "server": "198.51.100.32", "port": 8388, "cipher": "aes-256-gcm", "password": "test"},
        ]
    return [
        {"name": "HK Unselected 01", "type": "ss", "server": "198.51.100.41", "port": 8388, "cipher": "aes-256-gcm", "password": "test"},
    ]


class TestDynamicProviderFilterGroup(unittest.TestCase):
    """通用动态 provider 过滤组、RE2 校验、父组前列挂载与三端兼容性测试（仅使用虚构占位符）。"""

    FILTER_GROUP_NAME = "✅ Filtered Pool"
    FILTER_REGEX = r"(^\[alpha\] |\[Region US\] Direct 1$)"
    EXCLUDE_REGEX = "ExcludedTag"

    def setUp(self):
        self.profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "chain_all_relay_nodes": False,
                "custom_proxies": [
                    {
                        "name": "Demo Exit SOCKS5",
                        "type": "socks5",
                        "server": "198.51.100.1",
                        "port": 1080,
                        "dialer-proxy": "🔀 中转节点",
                    },
                ],
            },
            "relays": {
                "order": ["alpha", "beta", "gamma"],
                "subscriptions": [
                    {"name": "alpha", "emoji": "🔷", "url": "https://example.invalid/alpha"},
                    {"name": "beta", "emoji": "🔶", "id": "relay_beta_2", "url": "https://example.invalid/beta"},
                    {"name": "gamma", "emoji": "🟣", "url": "https://example.invalid/gamma"},
                ],
                "custom_proxies": [
                    {
                        "name": "[Manual] HK 01",
                        "type": "ss",
                        "server": "198.51.100.9",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "test",
                    },
                ],
            },
            "diy_groups": [
                {
                    "name": self.FILTER_GROUP_NAME,
                    "type": "select",
                    "url": GAME_PROBE_URL,
                    "expected-status": GAME_EXPECTED_STATUS,
                    "mount_to": GAME_GROUP_NAME,
                    "use": ["alpha", "relay_beta_2"],
                    "filter": self.FILTER_REGEX,
                    "exclude-filter": self.EXCLUDE_REGEX,
                },
                {
                    "name": GAME_GROUP_NAME,
                    "type": "select",
                    "url": GAME_PROBE_URL,
                    "expected-status": GAME_EXPECTED_STATUS,
                    "include_relay_nodes": True,
                    "proxies": [
                        "🔷 alpha",
                        "🔶 beta",
                        "🟣 gamma",
                        "🔀 中转节点",
                        "DIRECT",
                    ],
                    "rules": ["DST-PORT,3333"],
                    "remote_rulesets": [GAME_RULES_URL],
                },
            ],
        }

    def _validate_yaml(self, cfg):
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
            yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
            path = Path(f.name)
        try:
            self.assertTrue(validate_with_mihomo(path))
        finally:
            path.unlink(missing_ok=True)

    @mock.patch("build.fetch_subscription_nodes", side_effect=_fake_placeholder_subscription_nodes)
    def test_clash_and_clash_mobile_dynamic_provider_filter_and_parent_mount(self, _mock_fetch):
        for client_type in ("clash", "clash-mobile"):
            with self.subTest(client=client_type):
                cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", self.profile, client_type)
                groups = {g["name"]: g for g in cfg["proxy-groups"]}
                group_names = [g["name"] for g in cfg["proxy-groups"]]

                self.assertIn(self.FILTER_GROUP_NAME, groups)
                self.assertIn(GAME_GROUP_NAME, groups)
                # 挂载子组紧跟父组落位，且不污染常规中转与无关业务组
                self.assertEqual(
                    group_names.index(self.FILTER_GROUP_NAME),
                    group_names.index(GAME_GROUP_NAME) + 1,
                )
                for unrelated in ("🔀 中转节点", "🤖 OpenAI", "🍎 Apple", "🎮 Steam"):
                    self.assertNotIn(self.FILTER_GROUP_NAME, groups[unrelated].get("proxies", []))

                game = groups[GAME_GROUP_NAME]
                self.assertEqual(game["proxies"][0], self.FILTER_GROUP_NAME)
                self.assertEqual(
                    game["proxies"][1:6],
                    ["🔷 alpha", "🔶 beta", "🟣 gamma", "🔀 中转节点", "DIRECT"],
                )
                self.assertIn("[Manual] HK 01", game["proxies"])
                self.assertEqual(game["use"], ["alpha_1", "relay_beta_2", "gamma_3"])

                flt_grp = groups[self.FILTER_GROUP_NAME]
                self.assertEqual(flt_grp["use"], ["alpha_1", "relay_beta_2"])
                self.assertNotIn("gamma_3", flt_grp["use"])
                self.assertEqual(flt_grp["filter"], self.FILTER_REGEX)
                self.assertEqual(flt_grp["exclude-filter"], self.EXCLUDE_REGEX)
                self.assertNotIn("proxies", flt_grp)
                self.assertEqual(flt_grp["url"], GAME_PROBE_URL)
                self.assertEqual(flt_grp["expected-status"], GAME_EXPECTED_STATUS)

                # 原有游戏规则集与端口规则保持不变
                self.assertIn(f"RULE-SET,claude-citadel-diy-Game-1,{GAME_GROUP_NAME}", cfg["rules"])
                self.assertIn(f"DST-PORT,3333,{GAME_GROUP_NAME}", cfg["rules"])
                self._validate_yaml(cfg)

    @mock.patch("build.fetch_subscription_nodes", side_effect=_fake_placeholder_subscription_nodes)
    def test_provider_name_resolution_survives_order_rebalance(self, _mock_fetch):
        profile = copy.deepcopy(self.profile)
        profile["relays"]["order"] = ["gamma", "beta", "alpha"]
        cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", profile, "clash")
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        # alpha 移到第 3 位变成 alpha_3，按订阅名引用仍自动对齐当前 provider ID
        self.assertEqual(groups[self.FILTER_GROUP_NAME]["use"], ["alpha_3", "relay_beta_2"])
        self._validate_yaml(cfg)

    @mock.patch("build.fetch_subscription_nodes", side_effect=_fake_placeholder_subscription_nodes)
    def test_stash_inlined_and_non_inlined_compatibility(self, _mock_fetch):
        # 1. Stash 内联模式：按 filter + exclude-filter 精确静态展开 3 个节点，不依赖 Stash 的 exclude-filter
        ctx = prepare_runtime_context(self.profile, fetch_subs=True, inline_subs=True)
        stash_inlined = build_clash_stash(TEMPLATES_DIR / "stash.yaml", self.profile, "stash", runtime_ctx=ctx)
        groups = {g["name"]: g for g in stash_inlined["proxy-groups"]}
        flt_grp = groups[self.FILTER_GROUP_NAME]
        self.assertEqual(
            flt_grp["proxies"],
            [
                "[alpha] JP Standard 01",
                "[alpha] SG Standard 02",
                "[beta] [Region US] Direct 1",
            ],
        )
        self.assertNotIn("use", flt_grp)
        self.assertNotIn("filter", flt_grp)
        self.assertNotIn("exclude-filter", flt_grp)
        self.assertEqual(groups[GAME_GROUP_NAME]["proxies"][0], self.FILTER_GROUP_NAME)
        self._validate_yaml(stash_inlined)

        # 2. Stash 未内联模式：回退到 use + filter + exclude-filter 且仍通过 mihomo -t
        stash_remote = build_clash_stash(TEMPLATES_DIR / "stash.yaml", self.profile, "stash")
        groups_remote = {g["name"]: g for g in stash_remote["proxy-groups"]}
        flt_remote = groups_remote[self.FILTER_GROUP_NAME]
        self.assertEqual(flt_remote["use"], ["alpha_1", "relay_beta_2"])
        self.assertEqual(flt_remote["filter"], self.FILTER_REGEX)
        self.assertEqual(flt_remote["exclude-filter"], self.EXCLUDE_REGEX)
        self._validate_yaml(stash_remote)

    @mock.patch("build.fetch_subscription_nodes", side_effect=_fake_placeholder_subscription_nodes)
    def test_ini_clients_loon_inlined_and_non_inlined_skip(self, _mock_fetch):
        ctx = prepare_runtime_context(self.profile, fetch_subs=True, inline_subs=True)
        loon_out = build_ini_based_client(TEMPLATES_DIR / "loon.conf", self.profile, "loon", runtime_ctx=ctx)
        flt_line = next(line for line in loon_out.splitlines() if line.startswith(f"{self.FILTER_GROUP_NAME} = select,"))
        self.assertIn("[alpha] JP Standard 01", flt_line)
        self.assertIn("[alpha] SG Standard 02", flt_line)
        self.assertIn("[beta] [Region US] Direct 1", flt_line)
        self.assertNotIn("ExcludedTag", flt_line)
        self.assertNotIn("Direct 2", flt_line)
        game_line = next(line for line in loon_out.splitlines() if line.startswith(f"{GAME_GROUP_NAME} = select,"))
        self.assertTrue(game_line.startswith(f"{GAME_GROUP_NAME} = select, {self.FILTER_GROUP_NAME},"))

        # 非内联 INI 端跳过空的远端过滤组，且不在父组留下悬空引用
        for client, tpl in (("surge", "surge.conf"), ("shadowrocket", "shadowrocket.conf"), ("qx", "qx.conf")):
            with self.subTest(client=client):
                out = build_ini_based_client(TEMPLATES_DIR / tpl, self.profile, client)
                self.assertNotIn(self.FILTER_GROUP_NAME, out)

    def test_re2_validation_rejects_unsupported_assertions_and_accepts_valid_re2(self):
        for bad in (
            r"^(?!.*ExcludedTag).*$",
            r"(?=.*alpha)node",
            r"(?<=prefix)node",
            r"(?<!prefix)node",
            r"(?>atomic)",
            r"(alpha)\1",
            r"[unclosed",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_re2_regex(bad, "filter", "DemoGroup")

        for good in (
            r"(?i)alpha|beta",
            r"(?:foo|bar)",
            r"(?P<tag>alpha)",
            r"(^\[alpha\] |\[Region US\] Direct 1$)",
            r"\(\?!literal\)",
            r"[(?!)]",
        ):
            with self.subTest(good=good):
                self.assertEqual(validate_re2_regex(good, "filter", "DemoGroup"), good)

        bad_profile = copy.deepcopy(self.profile)
        bad_profile["diy_groups"][0]["filter"] = r"^(?!.*ExcludedTag).*$"
        with self.assertRaises(ValueError):
            build_clash_stash(TEMPLATES_DIR / "clash.yaml", bad_profile, "clash")

        bad_exc_profile = copy.deepcopy(self.profile)
        bad_exc_profile["diy_groups"][0]["exclude-filter"] = r"(?<=bad)tag"
        with self.assertRaises(ValueError):
            build_clash_stash(TEMPLATES_DIR / "clash.yaml", bad_exc_profile, "clash")

    @mock.patch("build.fetch_subscription_nodes", side_effect=_fake_placeholder_subscription_nodes)
    def test_aliases_and_multiple_mounted_subgroups_preserve_order(self, _mock_fetch):
        profile = copy.deepcopy(self.profile)
        profile["diy_groups"] = [
            {
                "name": "✅ Pool A",
                "type": "select",
                "parent_group": GAME_GROUP_NAME,
                "providers": ["alpha"],
                "filter": r"^\[alpha\] ",
                "exclude_filter": "ExcludedTag",
            },
            {
                "name": "⚡ Pool B Auto",
                "type": "url-test",
                "parent_groups": [GAME_GROUP_NAME],
                "providers": ["relay_beta_2"],
                "filter": r"Direct 1$",
                "lazy": True,
            },
            profile["diy_groups"][1],
        ]
        cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", profile, "clash")
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertEqual(groups[GAME_GROUP_NAME]["proxies"][:2], ["✅ Pool A", "⚡ Pool B Auto"])
        self.assertEqual(groups["✅ Pool A"]["use"], ["alpha_1"])
        self.assertEqual(groups["✅ Pool A"]["exclude-filter"], "ExcludedTag")
        self.assertEqual(groups["⚡ Pool B Auto"]["use"], ["relay_beta_2"])
        self.assertTrue(groups["⚡ Pool B Auto"]["lazy"])
        self._validate_yaml(cfg)


if __name__ == "__main__":
    unittest.main()
