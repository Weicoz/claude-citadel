#!/usr/bin/env python3
"""全平台多客户端自动化测试套件：验证 6 大客户端输出、分层规则注入、代理链与离线内核校验。"""

import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from build import build_clash_stash, build_ini_based_client, validate_with_mihomo

TEMPLATES_DIR = ROOT / "templates"


class TestClaudeCitadelBuilder(unittest.TestCase):

    def setUp(self):
        self.clash_tpl = TEMPLATES_DIR / "clash.yaml"
        self.stash_tpl = TEMPLATES_DIR / "stash.yaml"
        self.surge_tpl = TEMPLATES_DIR / "surge.conf"
        self.loon_tpl = TEMPLATES_DIR / "loon.conf"
        self.shadowrocket_tpl = TEMPLATES_DIR / "shadowrocket.conf"
        self.qx_tpl = TEMPLATES_DIR / "qx.conf"

    def test_six_clients_generation(self):
        """测试 6 大主流客户端配置全部正确生成且结构完整。"""
        profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "custom_proxies": [
                    {"name": "🇺🇸 波特兰出口", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ]
            },
            "relays": {
                "subscriptions": [
                    {"name": "猫咪云", "emoji": "🐱", "url": "https://sub.a.com/sub"},
                    {"name": "良心云", "emoji": "❤️", "url": "https://sub.b.com/sub"}
                ],
                "custom_proxies": [
                    {"name": "🇯🇵 自建日本直连", "type": "ss", "server": "198.51.100.2", "port": 8388}
                ]
            },
            "custom_rules": {
                "direct": {
                    "rules": ["DOMAIN-SUFFIX,mycompany.internal"]
                },
                "relay": {
                    "rules": ["DOMAIN-SUFFIX,custom-blocked.com"]
                },
                "claude_exit": {
                    "rules": ["DOMAIN-SUFFIX,custom-claude-api.com"]
                }
            }
        }

        # 1. Clash
        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        self.assertIn("🇺🇸 波特兰出口", [p["name"] for p in clash_cfg["proxies"]])
        self.assertEqual(clash_cfg["proxies"][0].get("dialer-proxy"), "🔀 中转节点")
        self.assertIn("DOMAIN-SUFFIX,mycompany.internal,DIRECT", clash_cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,custom-claude-api.com,🇺🇸 海外出口", clash_cfg["rules"])

        # 2. Stash
        stash_cfg = build_clash_stash(self.stash_tpl, profile, "stash")
        self.assertIn("DOMAIN-SUFFIX,mycompany.internal,DIRECT", stash_cfg["rules"])

        # 3. Surge
        surge_out = build_ini_based_client(self.surge_tpl, profile, "surge")
        self.assertIn("🇺🇸 波特兰出口", surge_out)
        self.assertIn('underlying-proxy="🔀 中转节点"', surge_out)
        self.assertIn("DOMAIN-SUFFIX,mycompany.internal,DIRECT", surge_out)
        self.assertIn("猫咪云 = select, policy-path=", surge_out)

        # 4. Loon
        loon_out = build_ini_based_client(self.loon_tpl, profile, "loon")
        self.assertIn("🇺🇸 波特兰出口", loon_out)
        self.assertIn("DOMAIN-SUFFIX,mycompany.internal,DIRECT", loon_out)
        self.assertIn("🇺🇸 波特兰出口 = 🔀 中转节点", loon_out)

        # 5. Shadowrocket
        sr_out = build_ini_based_client(self.shadowrocket_tpl, profile, "shadowrocket")
        self.assertIn("🇺🇸 波特兰出口", sr_out)
        self.assertIn('chain="🔀 中转节点"', sr_out)
        self.assertIn("DOMAIN-SUFFIX,mycompany.internal,DIRECT", sr_out)
        self.assertIn("猫咪云 = select, policy-path=", sr_out)

        # 6. Quantumult X
        qx_out = build_ini_based_client(self.qx_tpl, profile, "qx")
        self.assertIn("tag=🇺🇸 波特兰出口", qx_out)
        self.assertIn("host-suffix, mycompany.internal, direct", qx_out)
        self.assertIn("host-suffix, custom-claude-api.com, 🇺🇸 海外出口", qx_out)

    def test_shared_cdns_use_overseas_service_before_claude(self):
        """共享 CDN 优先走海外服务；Cloudflare 自有域走海外出口，测速域直连。"""
        # cdn.jsdelivr.net 在国内长期不稳定，配置内统一改用 fastly.jsdelivr.net；
        # cdn 域名仍由 gfw 规则集的 +.jsdelivr.net 兜底。
        hosts = ("fastly.jsdelivr.net", "unpkg.com")
        dedicated = yaml.safe_load((ROOT / "rules/claude.yaml").read_text())["payload"]
        plain = [line for line in (ROOT / "rules/claude.list").read_text().splitlines()
                 if line and not line.startswith("#")]
        self.assertEqual(dedicated, plain)
        for host in hosts:
            self.assertNotIn(f"DOMAIN,{host}", dedicated)
        for client in ("clash", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "stash"):
                    rules = build_clash_stash(TEMPLATES_DIR / f"{client}.yaml", {}, client)["rules"]
                    guard = next(i for i, rule in enumerate(rules)
                                 if rule.startswith("PROCESS-NAME,claude,"))
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()
                    guard = next(i for i, rule in enumerate(rules) if "claude.ai" in rule)
                for host in hosts:
                    if client == "qx":
                        rule = f"host, {host}, 🌐 海外服务"
                    elif client == "stash" and host == "fastly.jsdelivr.net":
                        # Stash 拉不到规则集时下载代理不可用，镜像直连最稳
                        rule = f"DOMAIN,{host},DIRECT"
                    else:
                        rule = f"DOMAIN,{host},🌐 海外服务"
                    self.assertEqual(rules.count(rule), 1)
                    self.assertLess(rules.index(rule), guard)
                if client == "qx":
                    cp_rule = "host, cp.cloudflare.com, direct"
                    cf_rule = "host-suffix, cloudflare.com, 🇺🇸 海外出口"
                    cf_extra = ("host-suffix, cloudflare-dns.com, 🇺🇸 海外出口",
                                "host-suffix, cloudflarestatus.com, 🇺🇸 海外出口")
                    amy_rule = "host-suffix, amytele.co, 🌐 海外服务"
                    t3_rules = tuple(f"host-suffix, {d}, 🌐 海外服务"
                                     for d in ("t3.codes", "t3.chat", "argotunnel.com"))
                else:
                    cp_rule = "DOMAIN,cp.cloudflare.com,DIRECT"
                    cf_rule = "DOMAIN-SUFFIX,cloudflare.com,🇺🇸 海外出口"
                    cf_extra = ("DOMAIN-SUFFIX,cloudflare-dns.com,🇺🇸 海外出口",
                                "DOMAIN-SUFFIX,cloudflarestatus.com,🇺🇸 海外出口")
                    amy_rule = "DOMAIN-SUFFIX,amytele.co,🌐 海外服务"
                    t3_rules = tuple(f"DOMAIN-SUFFIX,{d},🌐 海外服务"
                                     for d in ("t3.codes", "t3.chat", "argotunnel.com"))
                self.assertEqual(rules.count(cp_rule), 1)
                self.assertEqual(rules.count(cf_rule), 1)
                for extra in cf_extra:
                    self.assertEqual(rules.count(extra), 1)
                self.assertEqual(rules.count(amy_rule), 1)
                for t3_rule in t3_rules:
                    self.assertEqual(rules.count(t3_rule), 1)
                self.assertLess(rules.index(cp_rule), rules.index(cf_rule))

    def test_antigravity_hosts_follow_google_ai(self):
        """agy/Gemini CLI 的 Google AI 域走 🚀 Google AI，不能落进 gfw 的 googleapis 通配。"""
        domains = ("daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com",
                   "antigravity-pa.googleapis.com", "antigravity.googleapis.com",
                   "antigravity.google.com", "aicode.googleapis.com",
                   "aiplatform.googleapis.com", "aistudio.google.com")
        for client in ("clash", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "stash"):
                    rules = build_clash_stash(TEMPLATES_DIR / f"{client}.yaml", {}, client)["rules"]
                    guard = next(i for i, rule in enumerate(rules)
                                 if rule.startswith("RULE-SET,claude-citadel-gfw,"))
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()
                    guard = None
                for domain in domains:
                    if client == "qx":
                        rule = f"host-suffix, {domain}, 🚀 Google AI"
                    else:
                        rule = f"DOMAIN-SUFFIX,{domain},🚀 Google AI"
                    self.assertEqual(rules.count(rule), 1, domain)
                    if guard is not None:
                        self.assertLess(rules.index(rule), guard, domain)

    def test_reddit_hosts_follow_overseas_exit(self):
        """Reddit 全部域走 🇺🇸 海外出口，不能落进 gfw 规则集的 🌐 海外服务，也不得有其他去向。"""
        domains = ("reddit.com", "redd.it", "redditstatic.com", "redditmedia.com",
                   "redditmail.com", "redditstatus.com", "redditinc.com", "redditspace.com",
                   "reddithelp.com")
        for client in ("clash", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "stash"):
                    rules = build_clash_stash(TEMPLATES_DIR / f"{client}.yaml", {}, client)["rules"]
                    guard = next(i for i, rule in enumerate(rules) if rule.startswith("RULE-SET,"))
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()
                    guard = next((i for i, rule in enumerate(rules) if rule.startswith("RULE-SET,")), None)
                if client == "qx":
                    expected = [f"host-suffix, {d}, 🇺🇸 海外出口" for d in domains]
                else:
                    expected = [f"DOMAIN-SUFFIX,{d},🇺🇸 海外出口" for d in domains]
                self.assertEqual([r for r in rules if "redd" in r.lower()], expected)
                if guard is not None:
                    for rule in expected:
                        self.assertLess(rules.index(rule), guard, rule)

    def test_kazumi_sources_split_by_domestic_reachability(self):
        """Kazumi 源按国内直连可达性分流：可达走直连，仅代理可达走海外服务。"""
        direct = ("baimaodm.com", "girigirilove.com", "dmbus.cc", "xfdm.pro", "xifanacg.com",
                  "dcc3.com", "dmmiku.com", "vdm5.com", "moonci.com", "mwcy.net", "agedm.io",
                  "lmm85.com", "2kdm.com", "akianime.cc", "dalvdm.cc", "ezdmw.org", "sorani.net")
        proxied = ("7sefun.top", "omofun03.top", "libvio.cc", "libvio.site", "mgnacg.com")
        for client in ("clash", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "stash"):
                    rules = build_clash_stash(TEMPLATES_DIR / f"{client}.yaml", {}, client)["rules"]
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()
                if client == "qx":
                    for domain in direct:
                        self.assertEqual(rules.count(f"host-suffix, {domain}, direct"), 1, domain)
                    for domain in proxied:
                        self.assertEqual(rules.count(f"host-suffix, {domain}, 🌐 海外服务"), 1, domain)
                else:
                    for domain in direct:
                        self.assertEqual(rules.count(f"DOMAIN-SUFFIX,{domain},DIRECT"), 1, domain)
                    for domain in proxied:
                        self.assertEqual(rules.count(f"DOMAIN-SUFFIX,{domain},🌐 海外服务"), 1, domain)

    def test_relay_order_priority(self):
        """relays.order 决定链路组合与机场组顺序，未列出的来源排在最后。"""
        profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "chain_all_relay_nodes": True,
                "custom_proxies": [
                    {"name": "🇺🇸 波特兰", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ],
            },
            "relays": {
                "order": ["乙机场", "甲机场"],
                "custom_proxies": [
                    {"name": "[甲机场] 香港 01", "type": "ss", "server": "198.51.100.2", "port": 8388},
                    {"name": "[乙机场] 日本 01", "type": "ss", "server": "198.51.100.3", "port": 8388},
                ],
            },
        }
        cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        picker = next(g for g in cfg["proxy-groups"] if g["name"] == "📍 🇺🇸 波特兰 链路")
        members = picker["proxies"]
        self.assertEqual(members[0], "🇺🇸 波特兰")
        yi = next(i for i, m in enumerate(members) if m.startswith("[乙机场]"))
        jia = next(i for i, m in enumerate(members) if m.startswith("[甲机场]"))
        self.assertLess(yi, jia, "order 里先列出的来源必须排在前面")

    def test_relay_chain_toggle_disabled(self):
        """测试禁用代理链时，节点保持直连拨号。"""
        profile = {
            "claude_exits": {
                "use_relay_chain": False,
                "custom_proxies": [
                    {"name": "🇺🇸 直连住宅IP", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ]
            }
        }
        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        self.assertNotIn("dialer-proxy", clash_cfg["proxies"][0])

        surge_out = build_ini_based_client(self.surge_tpl, profile, "surge")
        self.assertNotIn("underlying-proxy", surge_out)

        loon_out = build_ini_based_client(self.loon_tpl, profile, "loon")
        self.assertNotIn("🇺🇸 直连住宅IP = 🔀 中转节点", loon_out)

    def test_custom_rules_with_no_resolve_and_qx_format(self):
        """测试带 no-resolve 的规则解析与 QX 格式自动转换。"""
        profile = {
            "custom_rules": {
                "direct": {
                    "rules": ["IP-CIDR,10.0.0.0/8,no-resolve", "DOMAIN-SUFFIX,internal.corp,DIRECT"]
                }
            }
        }
        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        self.assertIn("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", clash_cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,internal.corp,DIRECT", clash_cfg["rules"])

        qx_out = build_ini_based_client(self.qx_tpl, profile, "qx")
        self.assertIn("ip-cidr, 10.0.0.0/8, direct", qx_out)
        self.assertIn("host-suffix, internal.corp, direct", qx_out)

    def test_empty_profile_validation(self):
        """测试空配置文件时不产生死循环策略组，且能安全通过 Mihomo 内核校验。"""
        cfg_clash = build_clash_stash(self.clash_tpl, {}, client_type="clash")
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
            yaml.dump(cfg_clash, f, allow_unicode=True)
            p = Path(f.name)
        try:
            self.assertTrue(validate_with_mihomo(p))
        finally:
            if p.is_file():
                p.unlink()

    def test_mihomo_offline_syntax_pass(self):
        """测试生成配置 100% 通过 mihomo -t 离线静态校验。"""
        profile = {
            "claude_exits": {
                "custom_proxies": [
                    {"name": "🇺🇸 波特兰专用出口", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ]
            },
            "relays": {
                "subscriptions": [
                    {"name": "测试机场1", "emoji": "🐱", "url": "https://sub.test1.com/sub"}
                ]
            }
        }
        cfg_clash = build_clash_stash(self.clash_tpl, profile, client_type="clash")
        cfg_stash = build_clash_stash(self.stash_tpl, profile, client_type="stash")

        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f_clash:
            yaml.dump(cfg_clash, f_clash, allow_unicode=True)
            f_clash_path = Path(f_clash.name)

        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f_stash:
            yaml.dump(cfg_stash, f_stash, allow_unicode=True)
            f_stash_path = Path(f_stash.name)

        try:
            self.assertTrue(validate_with_mihomo(f_clash_path))
            self.assertTrue(validate_with_mihomo(f_stash_path))
        finally:
            if f_clash_path.is_file():
                f_clash_path.unlink()
            if f_stash_path.is_file():
                f_stash_path.unlink()

    def test_mesh_proxies_and_regional_groups(self):
        """测试 EasyTier 等组网独立节点不污染常规中转池，并验证 Apple/Steam 包含日美新等区域组。"""
        profile = {
            "mesh_proxies": [
                {"name": "EasyTier SOCKS5", "type": "socks5", "server": "127.0.0.1", "port": 15555}
            ],
            "custom_rules": {
                "mesh": {
                    "rules": ["IP-CIDR,10.200.0.0/16,no-resolve"]
                }
            }
        }
        cfg_clash = build_clash_stash(self.clash_tpl, profile, client_type="clash")
        groups = {g["name"]: g for g in cfg_clash["proxy-groups"]}

        # 1. 验证 EasyTier 节点在 🕸️ 组网访问 中，但绝不在 🔀 中转节点 或 ⚡ 自动择优 中
        self.assertIn("EasyTier SOCKS5", groups["🕸️ 组网访问"]["proxies"])
        self.assertNotIn("EasyTier SOCKS5", groups["🔀 中转节点"]["proxies"])
        self.assertNotIn("EasyTier SOCKS5", groups["⚡ 自动择优"]["proxies"])

        # 2. 验证 Apple 与 Steam 包含日、美、新、港等策略组
        for g_name in ["🍎 Apple", "🎮 Steam"]:
            self.assertIn("🇯🇵 日本节点", groups[g_name]["proxies"])
            self.assertIn("🇺🇸 美国节点", groups[g_name]["proxies"])
            self.assertIn("🇸🇬 新加坡节点", groups[g_name]["proxies"])
            self.assertIn("🇭🇰 香港节点", groups[g_name]["proxies"])

        # 3. 验证规则注入正确指向 🕸️ 组网访问
        self.assertIn("IP-CIDR,10.200.0.0/16,🕸️ 组网访问,no-resolve", cfg_clash["rules"])

        # 4. 验证 Surge / Loon / SR / QX 包含组网节点且 Apple/Steam 包含区域节点
        surge_out = build_ini_based_client(self.surge_tpl, profile, client_type="surge")
        self.assertIn("EasyTier SOCKS5", surge_out)
        # 组网节点必须是默认项，DIRECT 只作兜底排在末尾，否则规则命中后仍走直连
        self.assertIn("🕸️ 组网访问 = select, EasyTier SOCKS5, DIRECT", surge_out)
        mesh = next(g for g in cfg_clash["proxy-groups"] if g["name"] == "🕸️ 组网访问")
        self.assertEqual(mesh["proxies"][0], "EasyTier SOCKS5", "组网组默认项不能是 DIRECT")
        self.assertEqual(mesh["proxies"][-1], "DIRECT")
        self.assertIn("🇺🇸 海外出口", groups["🍎 Apple"]["proxies"])
        self.assertIn("🍎 Apple = select, DIRECT, 🔀 中转节点, ⚡ 自动择优, 🇺🇸 海外出口, 🇭🇰 香港节点, 🇯🇵 日本节点, 🇺🇸 美国节点, 🇸🇬 新加坡节点, 🇹🇼 台湾节点", surge_out)

    def test_per_node_dialer_proxy_and_custom_hop(self):
        """测试节点级独立代理链开关，以及显式指定经过特定前置中转节点/策略组。"""
        profile = {
            "claude_exits": {
                "use_relay_chain": True,  # 全局虽然开启，但允许节点级独立覆盖或指定
                "custom_proxies": [
                    {
                        "name": "🇺🇸 专属出口A (指定走Amy择优)",
                        "type": "socks5",
                        "server": "198.51.100.1",
                        "port": 1080,
                        "dialer-proxy": "⚡ Amy 自动择优"  # 👈 显式指定经过特定组
                    },
                    {
                        "name": "🇺🇸 专属出口B (指定走具体节点)",
                        "type": "socks5",
                        "server": "198.51.100.2",
                        "port": 1080,
                        "relay": "[Amy] 🇭🇰 香港 01"  # 👈 友好别名 relay
                    },
                    {
                        "name": "🇺🇸 专属出口C (显式直连)",
                        "type": "socks5",
                        "server": "198.51.100.3",
                        "port": 1080,
                        "dialer-proxy": False  # 👈 覆盖全局开启，强制直连
                    },
                    {
                        "name": "🇺🇸 专属出口D (继承全局中转)",
                        "type": "socks5",
                        "server": "198.51.100.4",
                        "port": 1080
                    }
                ]
            }
        }

        # 1. Clash 验证
        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        clash_proxies = {p["name"]: p for p in clash_cfg["proxies"]}

        self.assertEqual(clash_proxies["🇺🇸 专属出口A (指定走Amy择优)"].get("dialer-proxy"), "⚡ Amy 自动择优")
        self.assertEqual(clash_proxies["🇺🇸 专属出口B (指定走具体节点)"].get("dialer-proxy"), "[Amy] 🇭🇰 香港 01")
        self.assertNotIn("dialer-proxy", clash_proxies["🇺🇸 专属出口C (显式直连)"])
        self.assertEqual(clash_proxies["🇺🇸 专属出口D (继承全局中转)"].get("dialer-proxy"), "🔀 中转节点")

        # 2. Surge 验证 (underlying-proxy)
        surge_out = build_ini_based_client(self.surge_tpl, profile, "surge")
        self.assertIn('🇺🇸 专属出口A (指定走Amy择优) = socks5, 198.51.100.1, 1080, underlying-proxy="⚡ Amy 自动择优"', surge_out)
        self.assertIn('🇺🇸 专属出口B (指定走具体节点) = socks5, 198.51.100.2, 1080, underlying-proxy="[Amy] 🇭🇰 香港 01"', surge_out)
        self.assertIn('🇺🇸 专属出口C (显式直连) = socks5, 198.51.100.3, 1080\n', surge_out)
        self.assertIn('🇺🇸 专属出口D (继承全局中转) = socks5, 198.51.100.4, 1080, underlying-proxy="🔀 中转节点"', surge_out)

        # 3. Shadowrocket 验证 (chain)
        sr_out = build_ini_based_client(self.shadowrocket_tpl, profile, "shadowrocket")
        self.assertIn('🇺🇸 专属出口A (指定走Amy择优) = socks5, 198.51.100.1, 1080, chain="⚡ Amy 自动择优"', sr_out)
        self.assertIn('🇺🇸 专属出口B (指定走具体节点) = socks5, 198.51.100.2, 1080, chain="[Amy] 🇭🇰 香港 01"', sr_out)
        self.assertIn('🇺🇸 专属出口C (显式直连) = socks5, 198.51.100.3, 1080\n', sr_out)
        self.assertIn('🇺🇸 专属出口D (继承全局中转) = socks5, 198.51.100.4, 1080, chain="🔀 中转节点"', sr_out)

        # 4. Loon 验证 ([Proxy Chain])
        loon_out = build_ini_based_client(self.loon_tpl, profile, "loon")
        self.assertIn("🇺🇸 专属出口A (指定走Amy择优) = ⚡ Amy 自动择优", loon_out)
        self.assertIn("🇺🇸 专属出口B (指定走具体节点) = [Amy] 🇭🇰 香港 01", loon_out)
        self.assertNotIn("🇺🇸 专属出口C (显式直连) =", loon_out.split("[Proxy Chain]")[1].split("[Proxy Group]")[0])
        self.assertIn("🇺🇸 专属出口D (继承全局中转) = 🔀 中转节点", loon_out)

    def test_custom_fallback_and_group_order(self):
        """测试在 diy_groups 中自定义 🛟 Fallback 策略组的节点优先级顺序与去重。"""
        profile = {
            "relays": {
                "subscriptions": [
                    {"name": "良心专线", "emoji": "❤️", "url": "https://sub.liangxin.com/sub"},
                    {"name": "TNT专线", "emoji": "🚀", "url": "https://sub.tnt.com/sub"},
                    {"name": "猫咪云", "emoji": "🐱", "url": "https://sub.miaona.com/sub"},
                ]
            },
            "diy_groups": [
                {
                    "name": "⚡ Amy 自动择优",
                    "type": "url-test",
                    "proxies": ["Amy 01", "Amy 02"]
                },
                {
                    "name": "🛟 Fallback",
                    "type": "fallback",
                    "proxies": [
                        "⚡ 良心专线 自动择优",
                        "⚡ TNT专线 自动择优",
                        "⚡ 猫咪云 自动择优",
                        "⚡ Amy 自动择优"
                    ]
                }
            ]
        }

        # 1. Clash 验证
        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        groups = {g["name"]: g for g in clash_cfg["proxy-groups"]}
        self.assertIn("🛟 Fallback", groups)
        fb_group = groups["🛟 Fallback"]
        self.assertEqual(fb_group["proxies"], [
            "⚡ 良心专线 自动择优",
            "⚡ TNT专线 自动择优",
            "⚡ 猫咪云 自动择优",
            "⚡ Amy 自动择优"
        ])
        self.assertNotIn("use", fb_group)
        # 验证 🛟 Fallback 没有被重复添加
        all_fb = [g for g in clash_cfg["proxy-groups"] if g["name"] == "🛟 Fallback"]
        self.assertEqual(len(all_fb), 1)

        # 2. Surge 验证
        surge_out = build_ini_based_client(self.surge_tpl, profile, "surge")
        self.assertIn("🛟 Fallback = fallback, ⚡ 良心专线 自动择优, ⚡ TNT专线 自动择优, ⚡ 猫咪云 自动择优, ⚡ Amy 自动择优, url=", surge_out)

        # 3. Shadowrocket 验证
        sr_out = build_ini_based_client(self.shadowrocket_tpl, profile, "shadowrocket")
        self.assertIn("🛟 Fallback = fallback,⚡ 良心专线 自动择优,⚡ TNT专线 自动择优,⚡ 猫咪云 自动择优,⚡ Amy 自动择优,url=", sr_out)

    def test_golden_ratio_health_check_parameters(self):
        """测试健康检查参数：HTTPS gstatic 204、3000ms 超时、80ms 容差、60s 主探、max-failed-times=2 与后台温备。"""
        profile = {
            "relays": {
                "subscriptions": [
                    {"name": "主用机场", "emoji": "❤️", "url": "https://sub.primary.com/sub"},
                    {"name": "备用机场", "emoji": "🚀", "url": "https://sub.standby.com/sub"},
                ]
            }
        }

        # 1. Clash / Mihomo 校验
        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        providers = clash_cfg["proxy-providers"]

        # 主用机场：60s 探测，后台保活
        p_primary = providers[list(providers.keys())[0]]
        self.assertEqual(p_primary["health-check"]["url"], "https://www.gstatic.com/generate_204")
        self.assertEqual(p_primary["health-check"]["expected-status"], "204")
        self.assertEqual(p_primary["health-check"]["interval"], 60)
        self.assertEqual(p_primary["health-check"]["timeout"], 3000)
        self.assertFalse(p_primary["health-check"]["lazy"])

        # 备用机场：300s 探测，强制温备 (lazy: false)
        p_standby = providers[list(providers.keys())[1]]
        self.assertEqual(p_standby["health-check"]["interval"], 300)
        self.assertFalse(p_standby["health-check"]["lazy"])

        # 策略组校验：HTTPS 204、3000ms、80ms 容差、max-failed-times=2
        groups = {g["name"]: g for g in clash_cfg["proxy-groups"]}
        g_auto = groups["⚡ 自动择优"]
        self.assertEqual(g_auto["url"], "https://www.gstatic.com/generate_204")
        self.assertEqual(g_auto["expected-status"], "204")
        self.assertEqual(g_auto["interval"], 60)
        self.assertEqual(g_auto["timeout"], 3000)
        self.assertEqual(g_auto["tolerance"], 80)
        self.assertEqual(g_auto["max-failed-times"], 2)

        for g in clash_cfg["proxy-groups"]:
            if g.get("type") in ("url-test", "fallback"):
                self.assertEqual(g.get("max-failed-times"), 2, f"{g['name']} 缺少 max-failed-times=2")

        # Stash 不支持 Mihomo 专有 max-failed-times，必须条件省略
        stash_cfg = build_clash_stash(self.stash_tpl, profile, "stash")
        for g in stash_cfg["proxy-groups"]:
            if g.get("type") in ("url-test", "fallback"):
                self.assertNotIn("max-failed-times", g, f"Stash {g['name']} 不应写入 max-failed-times")
                self.assertEqual(g["url"], "https://www.gstatic.com/generate_204")
                self.assertEqual(g["timeout"], 3000)

        # 自选节点组校验：不包含自动择优组，纯净展示单节点
        g_select = groups["❤️ 主用机场"]
        self.assertNotIn("proxies", g_select)
        self.assertEqual(g_select["use"], [list(providers.keys())[0]])

    def test_rule_providers_proxy_routing(self):
        """规则集按正常分流走中转组；订阅保持直连；格式声明与去重正确。"""
        profile = {
            "claude_exits": {
                "use_relay_chain": False,
                "custom_proxies": [
                    {"name": "🇺🇸 专属出口", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ],
            },
            "relays": {
                "subscriptions": [
                    {"name": "测试机场", "url": "https://sub.example.com/api/v1/client/subscribe?token=x"}
                ],
            },
            "custom_rules": {
                "claude_exit": {
                    "remote_rulesets": ["https://raw.githubusercontent.com/test/claude.yaml"],
                    # 与模板内置规则重复，用于验证去重
                    "rules": ["DOMAIN-SUFFIX,ipify.org,🇺🇸 海外出口"],
                },
                "direct": {
                    "remote_rulesets": ["https://raw.githubusercontent.com/test/direct.yaml"]
                },
                "relay": {
                    "remote_rulesets": ["https://raw.githubusercontent.com/test/relay.yaml"]
                },
            },
            "diy_groups": [
                {
                    "name": "🏢 公司专网",
                    "type": "select",
                    "remote_rulesets": ["https://raw.githubusercontent.com/test/corp.yaml"],
                    "proxies": [
                        {"name": "🏢 公司前置", "type": "socks5", "server": "192.0.2.10", "port": 1080}
                    ],
                }
            ],
        }
        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        stash_cfg = build_clash_stash(self.stash_tpl, profile, "stash")

        # 规则集走正常中转组，且该组必须真实存在
        for cfg, label in ((clash_cfg, "clash"), (stash_cfg, "stash")):
            group_names = {g["name"] for g in cfg["proxy-groups"]}
            self.assertIn("🔀 中转节点", group_names, f"{label} 缺少中转组")

        # 四个注入分支都要覆盖到
        tags = set(clash_cfg["rule-providers"])
        for expected in (
            "claude-citadel-custom-claude-1",
            "claude-citadel-custom-direct-1",
            "claude-citadel-custom-relay-1",
        ):
            self.assertIn(expected, tags, f"缺少注入分支 {expected}")
        self.assertTrue(
            any(t.startswith("claude-citadel-diy-") for t in tags), "缺少 DIY 策略组规则集分支"
        )

        # Clash: 规则集按正常分流走中转组，不得回退 DIRECT
        for rp_name, rp in clash_cfg["rule-providers"].items():
            self.assertEqual(rp.get("proxy"), "🔀 中转节点", f"{rp_name} 下载出口错误")

        # 负例：任何 rule-provider 的 proxy 必须是已存在的策略组名
        group_names = {g["name"] for g in clash_cfg["proxy-groups"]}
        for rp_name, rp in clash_cfg["rule-providers"].items():
            self.assertIn(rp.get("proxy"), group_names, f"{rp_name} 指向不存在的组")

        # 订阅下载必须保持 DIRECT：若指向依赖订阅节点的组，会形成自举环
        for pp_name, pp in clash_cfg["proxy-providers"].items():
            self.assertEqual(pp.get("proxy"), "DIRECT", f"{pp_name} 订阅下载应直连")

        # 注入规则与模板规则重复时只保留一份
        self.assertEqual(
            clash_cfg["rules"].count("DOMAIN-SUFFIX,ipify.org,🇺🇸 海外出口"), 1, "规则未去重"
        )

        # 去重只针对完全一致的行；标志或大小写不同代表不同语义，注入版保持置顶
        dedup_cfg = build_clash_stash(
            self.clash_tpl,
            {"custom_rules": {"direct": {"rules": [
                "GEOIP,CN,DIRECT,no-resolve",
                "IP-CIDR,10.0.0.0/8,DIRECT,src",
                "PROCESS-NAME,Claude,DIRECT",
            ]}}},
            "clash",
        )
        dedup_rules = dedup_cfg["rules"]
        self.assertIn("GEOIP,CN,DIRECT,no-resolve", dedup_rules, "注入的更严格版本丢失")
        self.assertIn("GEOIP,CN,DIRECT", dedup_rules, "模板版本不应被删除")
        self.assertLess(
            dedup_rules.index("GEOIP,CN,DIRECT,no-resolve"),
            dedup_rules.index("GEOIP,CN,DIRECT"),
            "注入规则应置于模板规则之前",
        )
        self.assertIn("IP-CIDR,10.0.0.0/8,DIRECT,src", dedup_rules, "src 规则被误合并")
        self.assertIn("PROCESS-NAME,Claude,DIRECT", dedup_rules, "大小写敏感规则被误合并")
        self.assertIn("PROCESS-NAME,claude,🇺🇸 海外出口", dedup_rules, "模板小写规则被误删")

        # 上游规则集格式声明：Loyalsoldier/blackmatrix7 的 .txt 实际是 YAML payload
        expected_formats = {
            "claude-citadel-apple": ("domain", "yaml"),
            "claude-citadel-direct": ("domain", "yaml"),
            "claude-citadel-gfw": ("domain", "yaml"),
            "claude-citadel-telegram": ("ipcidr", "yaml"),
            "claude-citadel-cn-ip": ("ipcidr", "yaml"),
        }
        for name, (behavior, fmt) in expected_formats.items():
            rp = clash_cfg["rule-providers"][name]
            self.assertEqual(rp["behavior"], behavior, f"{name} behavior 错误")
            self.assertEqual(rp["format"], fmt, f"{name} format 错误")

        # Stash 侧：同样的格式声明、no-resolve 与镜像地址
        for name, (behavior, fmt) in expected_formats.items():
            rp = stash_cfg["rule-providers"][name]
            self.assertEqual((rp["behavior"], rp["format"]), (behavior, fmt), f"stash {name} 声明错误")
        for name in ("claude-citadel-telegram", "claude-citadel-cn-ip"):
            self.assertTrue(
                any(r.startswith(f"RULE-SET,{name},") and r.endswith(",no-resolve")
                    for r in stash_cfg["rules"]),
                f"stash {name} 缺少 no-resolve",
            )
        for name, rp in stash_cfg["rule-providers"].items():
            if name.startswith(("claude-citadel-custom-", "claude-citadel-diy-")):
                continue  # 用户自定义远端规则集保持原地址
            # cdn.jsdelivr.net 在国内网络常被阻断，Stash 又无法为 rule-providers 指定代理，
            # 因此统一走 Stash 官方文档示例使用的 fastly.jsdelivr.net 镜像。
            self.assertIn("fastly.jsdelivr.net", rp["url"], f"stash {name} 未使用 fastly 镜像")
            self.assertNotIn("cdn.jsdelivr.net", rp["url"], f"stash {name} 仍指向 cdn.jsdelivr.net")

        # ipcidr 规则集必须带 no-resolve，避免无谓解析
        for name in ("claude-citadel-telegram", "claude-citadel-cn-ip"):
            self.assertTrue(
                any(r.startswith(f"RULE-SET,{name},") and r.endswith(",no-resolve")
                    for r in clash_cfg["rules"]),
                f"{name} 缺少 no-resolve",
            )

        # Stash 不支持 rule-providers 的 proxy 字段
        for rp_name, rp in stash_cfg["rule-providers"].items():
            self.assertNotIn("proxy", rp, f"Stash {rp_name} 不应包含 proxy 字段")

        # 规则集镜像必须直连，且在 gfw 等 RULE-SET 之前命中，避免规则集下载依赖机场节点存活
        stash_rules = stash_cfg["rules"]
        self.assertIn("DOMAIN,fastly.jsdelivr.net,DIRECT", stash_rules, "stash 缺少规则集镜像直连规则")
        mirror_idx = stash_rules.index("DOMAIN,fastly.jsdelivr.net,DIRECT")
        gfw_idx = next(i for i, r in enumerate(stash_rules) if r.startswith("RULE-SET,claude-citadel-gfw,"))
        self.assertLess(mirror_idx, gfw_idx, "stash 规则集镜像直连规则被 gfw 规则集抢先命中")


    def test_ini_remote_rules_order(self):
        """Loon / QX 远端规则集按 claude→direct→relay 顺序注入；无自定义规则时不残留空段。"""
        profile = {
            "custom_rules": {
                "claude_exit": {"remote_rulesets": ["https://example.com/claude.list"]},
                "direct": {"remote_rulesets": ["https://example.com/direct.list"]},
                "relay": {"remote_rulesets": ["https://example.com/relay.list"]},
            }
        }
        for tpl, client in ((self.loon_tpl, "loon"), (self.qx_tpl, "qx")):
            text = build_ini_based_client(tpl, profile, client)
            pos = [text.find(f"https://example.com/{name}.list") for name in ("claude", "direct", "relay")]
            self.assertTrue(all(p >= 0 for p in pos), f"{client} 缺少注入的远端规则集")
            self.assertEqual(pos, sorted(pos), f"{client} 远端规则集注入顺序错误")

        empty_loon = build_ini_based_client(self.loon_tpl, {}, "loon")
        self.assertNotIn("[Remote Rule]", empty_loon, "无自定义规则时残留空段")

    def test_business_groups_expanded(self):
        """业务组必须包含全局自动择优、Fallback、各机场自动择优与机场自选组。"""
        profile = {"relays": {"subscriptions": [
            {"name": "机场A", "emoji": "✈️", "url": "https://sub.example.com/a"},
            {"name": "机场B", "emoji": "❤️", "url": "https://sub.example.com/b"},
        ]}}
        cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        for name in ("🌐 海外服务", "🤖 OpenAI", "📧 邮件收件", "🍎 Apple", "🔗 直连改道"):
            members = groups[name]["proxies"]
            for expected in (
                "⚡ 自动择优", "🛟 Fallback",
                "⚡ 机场A 自动择优", "✈️ 机场A",
                "⚡ 机场B 自动择优", "❤️ 机场B",
            ):
                self.assertIn(expected, members, f"{name} 缺少 {expected}")
            if name == "🔗 直连改道":
                self.assertEqual(members[0], "DIRECT", "直连改道应默认 DIRECT")
            elif "DIRECT" in members:
                self.assertEqual(members[-1], "DIRECT", f"{name} 的 DIRECT 应位于末尾")

    def test_network_overrides_and_cn_domains(self):
        """profile 的 network 覆盖生效；Clash 使用 MRS 版国内域名规则集。"""
        public_domains = ("qpic.cn", "weixin.qq.com", "woshipm.com", "ebrun.com", "dsb.cn", "yangkeduo.com")
        for template, client in ((self.clash_tpl, "clash"), (self.stash_tpl, "stash")):
            for profile_data in ({}, {"network": {"fake_ip_filter_extra": ["+.qpic.cn"]}}):
                config = build_clash_stash(template, profile_data, client)
                for domain in public_domains:
                    self.assertEqual(config["dns"]["fake-ip-filter"].count("+." + domain), 1,
                                     f"{client} 的公域DNS排除缺失或重复：{domain}")
        profile = {
            "network": {
                "tun_exclude_address": ["203.0.113.7/32"],
                "fake_ip_filter_extra": ["+.example-mesh.test"],
            }
        }
        clash = build_clash_stash(self.clash_tpl, profile, "clash")
        self.assertEqual(clash["tun"]["route-exclude-address"], ["203.0.113.7/32"])
        self.assertIn("+.example-mesh.test", clash["dns"]["fake-ip-filter"])

        profile["network"]["nameserver_policy_extra"] = {
            "+.example.test": ["https://223.5.5.5/dns-query"]
        }
        clash2 = build_clash_stash(self.clash_tpl, profile, "clash")
        self.assertEqual(
            clash2["dns"]["nameserver-policy"]["+.example.test"],
            ["https://223.5.5.5/dns-query"],
        )

        # 邮件与 Discord 的显式规则、IMAP 端口定向
        for rule in (
            "DOMAIN-SUFFIX,gmail.com,🌐 海外服务",
            "DOMAIN,mail.google.com,🌐 海外服务",
            "PROCESS-NAME,Discord.exe,🌐 海外服务",
            "DST-PORT,993,📧 邮件收件",
            "DST-PORT,995,📧 邮件收件",
        ):
            self.assertIn(rule, clash["rules"], f"缺少规则 {rule}")

        rp = clash["rule-providers"]["cn-domains"]
        self.assertEqual(rp["format"], "mrs")
        self.assertEqual(rp["behavior"], "domain")
        self.assertIn("RULE-SET,cn-domains,DIRECT", clash["rules"])

    def test_steamloopback_and_localhost_direct_whitelist(self):
        """steamloopback.host 与 localhost 必须同时进入 fake-ip-filter、sniffer.skip-domain 与顶部直连区且不重复。"""
        profile = {
            "network": {
                "fake_ip_filter_extra": ["steamloopback.host", "localhost"],
                "sniffer": {
                    "enable": True,
                    "force-dns-mapping": True,
                    "parse-pure-ip": True,
                    "override-destination": True,
                    "skip-domain": ["+.push.apple.com", "localhost"],
                },
            }
        }
        for template, client in (
            (self.clash_tpl, "clash"),
            (self.clash_tpl, "clash-mobile"),
            (self.stash_tpl, "stash"),
        ):
            cfg = build_clash_stash(template, profile, client)
            filters = cfg["dns"]["fake-ip-filter"]
            for domain in ("steamloopback.host", "localhost"):
                self.assertEqual(filters.count(domain), 1, f"{client} fake-ip-filter 缺失或重复：{domain}")
            rules = cfg["rules"]
            local_idx = rules.index("DOMAIN-SUFFIX,local,DIRECT")
            steam_idx = rules.index("RULE-SET,claude-citadel-steam,🎮 Steam")
            for rule in ("DOMAIN,steamloopback.host,DIRECT", "DOMAIN,localhost,DIRECT"):
                self.assertEqual(rules.count(rule), 1, f"{client} 规则缺失或重复：{rule}")
                idx = rules.index(rule)
                self.assertGreater(idx, local_idx)
                self.assertLess(idx, steam_idx)
            if client in ("clash", "clash-mobile"):
                skip = cfg["sniffer"]["skip-domain"]
                for domain in ("steamloopback.host", "localhost"):
                    self.assertEqual(skip.count(domain), 1, f"{client} sniffer.skip-domain 缺失或重复：{domain}")

    def test_cross_client_hardening(self):
        """各端都必须具备等价的防泄漏加固项。"""
        clash = build_clash_stash(self.clash_tpl, {}, "clash")
        stash = build_clash_stash(self.stash_tpl, {}, "stash")
        for cfg, label in ((clash, "clash"), (stash, "stash")):
            # 不得拦截 STUN 端口，避免影响通话与游戏语音
            self.assertFalse(
                any(r.startswith("DST-PORT,3478,REJECT") for r in cfg["rules"]),
                f"{label} 不应拦截 STUN 端口",
            )
            self.assertTrue(cfg["tun"]["enable"], f"{label} TUN 未启用")
            self.assertTrue(cfg["tun"]["auto-route"], f"{label} 未接管全部路由")
            self.assertTrue(cfg["tun"]["strict-route"], f"{label} 未启用严格路由")
            self.assertIn("any:53", cfg["tun"]["dns-hijack"], f"{label} 未劫持 DNS")

        surge = build_ini_based_client(self.surge_tpl, {}, "surge")
        for key in (
            "include-all-networks = true",
            "include-local-networks = false",
            "udp-policy-not-supported-behaviour = REJECT",
            "tun-excluded-routes =",
        ):
            self.assertIn(key, surge, f"Surge 缺少 {key}")

        loon = build_ini_based_client(self.loon_tpl, {}, "loon")
        self.assertIn("bypass-tun =", loon, "Loon 缺少 bypass-tun")
        self.assertIn("hijack-dns = *:53", loon, "Loon 缺少 DNS 劫持")

        qx = build_ini_based_client(self.qx_tpl, {}, "qx")
        self.assertIn("udp_drop_list = STUN", qx, "QX 缺少 STUN 丢弃")
        self.assertIn("excluded_routes =", qx, "QX 缺少 excluded_routes")
        self.assertIn("fallback_udp_policy = reject", qx, "QX 缺少 UDP 回退策略")

    def test_shadowrocket_hardening(self):
        """Shadowrocket 模板必须包含移动端防泄漏加固参数。"""
        text = build_ini_based_client(self.shadowrocket_tpl, {}, "shadowrocket")
        for line in (
            "compatibility-mode = 3",
            "include-all-networks = true",
            "include-local-networks = false",
            "hijack-dns = *:53",
            "stun-response-ip = 1.1.1.1",
            "stun-response-ipv6 = ::1",
            "udp-policy-not-supported-behaviour = REJECT",
        ):
            self.assertIn(line, text, f"Shadowrocket 缺少 {line}")

    def test_chain_all_relay_nodes_expands_fixed_exits(self):
        """chain_all_relay_nodes 开启后，每个前置节点 × 每个出口展开为固定链路条目。"""
        from unittest import mock
        import build as build_module

        profile = {
            "claude_exits": {
                "chain_all_relay_nodes": True,
                "use_relay_chain": True,
                "custom_proxies": [
                    {"name": "波特兰 SOCKS5", "type": "socks5", "server": "198.51.100.1", "port": 1080},
                    {"name": "波特兰 HTTP", "type": "http", "server": "198.51.100.1", "port": 8080},
                ],
            },
            "relays": {
                "subscriptions": [{"name": "猫咪云", "emoji": "🐱", "url": "https://sub.a.com/sub"}],
                "custom_proxies": [
                    {"name": "🇯🇵 自建日本直连", "type": "ss", "server": "198.51.100.2", "port": 8388}
                ],
            },
        }
        fake_nodes = [
            {"name": "香港-01", "type": "ss", "server": "198.51.100.3", "port": 8388},
            {"name": "[猫咪云] 澳门-01", "type": "ss", "server": "198.51.100.4", "port": 8388},
        ]

        with mock.patch.object(build_module, "fetch_subscription_nodes", return_value=fake_nodes):
            config = build_clash_stash(self.clash_tpl, profile, "clash")

        group = next(g for g in config["proxy-groups"] if g["name"] == "🇺🇸 海外出口")
        names = group["proxies"]
        # 每个出口 4 条：原出口 → 自动择优 → Fallback → 链路子组；组合条目不再直接铺进主组
        self.assertEqual(len(names), 8, f"组内条目数不符: {names}")
        self.assertEqual(names[0], "波特兰 SOCKS5")
        self.assertEqual(names[1], "⚡ 波特兰 SOCKS5 自动择优")
        self.assertEqual(names[2], "🛟 波特兰 SOCKS5 Fallback")
        self.assertEqual(names[3], "📍 波特兰 SOCKS5 链路")
        self.assertEqual(names[4], "波特兰 HTTP")

        groups = {g["name"]: g for g in config["proxy-groups"]}
        link = groups["📍 波特兰 SOCKS5 链路"]
        self.assertEqual(link["type"], "select")
        # 3 个前置节点 → 3 条组合；订阅节点名已带前缀时不得重复拼接
        self.assertEqual(link["proxies"], [
            "波特兰 SOCKS5",
            "🇯🇵 自建日本直连 → 波特兰 SOCKS5",
            "[猫咪云] 香港-01 → 波特兰 SOCKS5",
            "[猫咪云] 澳门-01 → 波特兰 SOCKS5",
        ])

        auto = groups["⚡ 波特兰 SOCKS5 自动择优"]
        self.assertEqual(auto["type"], "url-test")
        self.assertEqual(len(auto["proxies"]), 4, "自动择优组应覆盖原出口与全部组合")
        self.assertIn("[猫咪云] 澳门-01 → 波特兰 SOCKS5", auto["proxies"])
        fallback = groups["🛟 波特兰 SOCKS5 Fallback"]
        self.assertEqual(fallback["type"], "fallback")
        self.assertTrue(auto.get("lazy"), "自动择优组应开启 lazy，避免后台空转")
        self.assertTrue(fallback.get("lazy"), "Fallback 组应开启 lazy，避免后台空转")
        self.assertEqual(fallback["proxies"], auto["proxies"], "Fallback 与自动择优成员应一致")
        self.assertEqual(fallback["proxies"][0], "波特兰 SOCKS5", "原出口（中转链路）应作为首选项")

        proxies = {p["name"]: p for p in config["proxies"]}
        self.assertEqual(proxies["[猫咪云] 香港-01 → 波特兰 SOCKS5"]["dialer-proxy"], "🔗 [猫咪云] 香港-01")
        self.assertEqual(proxies["🇯🇵 自建日本直连 → 波特兰 SOCKS5"]["dialer-proxy"], "🇯🇵 自建日本直连")
        self.assertNotIn("benchmark-url", proxies["🇯🇵 自建日本直连 → 波特兰 SOCKS5"], "组合条目应裁掉单点测速字段")
        self.assertIn("🔗 [猫咪云] 香港-01", proxies, "订阅节点未内联为隐藏静态节点")

        # 内联节点不得混入中转池，避免污染测速与地区组
        relay_group = next(g for g in config["proxy-groups"] if g["name"] == "🔀 中转节点")
        self.assertNotIn("🔗 [猫咪云] 香港-01", relay_group.get("proxies") or [])

    def test_chain_groups_configurable(self):
        """chain_groups 可自定义命名与探测参数，也可逐个关闭。"""
        from unittest import mock
        import build as build_module

        base = {
            "claude_exits": {
                "chain_all_relay_nodes": True,
                "use_relay_chain": True,
                "custom_proxies": [
                    {"name": "波特兰 SOCKS5", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ],
            },
            "relays": {
                "custom_proxies": [
                    {"name": "🇯🇵 自建日本直连", "type": "ss", "server": "198.51.100.2", "port": 8388}
                ]
            },
        }
        fake_nodes = [{"name": "香港-01", "type": "ss", "server": "198.51.100.3", "port": 8388}]

        custom = {
            "chain_groups": {
                "names": {"auto_select": "FAST {exit}", "fallback": "FB {exit}",
                          "picker": "PICK {exit}", "combo": "{node} @ {exit}"},
                "probe": {"url": "https://probe.example.com", "expected_status": "200",
                          "interval": 600, "timeout": 2500, "tolerance": 50},
                "lazy": False,
            }
        }
        profile = {**base, "claude_exits": {**base["claude_exits"], **custom}}
        with mock.patch.object(build_module, "fetch_subscription_nodes", return_value=fake_nodes):
            config = build_clash_stash(self.clash_tpl, profile, "clash")

        groups = {g["name"]: g for g in config["proxy-groups"]}
        exit_group = groups["🇺🇸 海外出口"]["proxies"]
        self.assertEqual(exit_group, ["波特兰 SOCKS5", "FAST 波特兰 SOCKS5", "FB 波特兰 SOCKS5",
                                      "PICK 波特兰 SOCKS5"])
        auto = groups["FAST 波特兰 SOCKS5"]
        self.assertEqual(auto["url"], "https://probe.example.com")
        self.assertEqual(auto["expected-status"], "200")
        self.assertEqual(auto["interval"], 600)
        self.assertEqual(auto["timeout"], 2500)
        self.assertEqual(auto["tolerance"], 50)
        self.assertFalse(auto.get("lazy"), "lazy 关闭后不应写入该字段")
        link_names = groups["PICK 波特兰 SOCKS5"]["proxies"]
        self.assertEqual(link_names, ["波特兰 SOCKS5", "🇯🇵 自建日本直连 @ 波特兰 SOCKS5"], "组合名模板未生效")

        # 三个组全关时退回扁平列表，行为等同未分层
        flat = {
            "chain_groups": {"auto_select": False, "fallback": False, "picker": False},
        }
        profile = {**base, "claude_exits": {**base["claude_exits"], **flat}}
        with mock.patch.object(build_module, "fetch_subscription_nodes", return_value=fake_nodes):
            config = build_clash_stash(self.clash_tpl, profile, "clash")
        exit_group = next(g for g in config["proxy-groups"] if g["name"] == "🇺🇸 海外出口")["proxies"]
        self.assertEqual(exit_group, ["波特兰 SOCKS5", "🇯🇵 自建日本直连 → 波特兰 SOCKS5"])

    def test_chain_all_relay_nodes_default_off(self):
        """未开启开关时，出口组保持原样，不拉订阅、不生成组合。"""
        profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "custom_proxies": [
                    {"name": "波特兰 SOCKS5", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ],
            },
            "relays": {"subscriptions": [{"name": "猫咪云", "url": "https://sub.a.com/sub"}]},
        }
        config = build_clash_stash(self.clash_tpl, profile, "clash")
        group = next(g for g in config["proxy-groups"] if g["name"] == "🇺🇸 海外出口")
        self.assertEqual(group["proxies"], ["波特兰 SOCKS5"])

    def test_ini_cncidr_and_validator(self):
        """ini 四端使用 Surge 格式的 cn CIDR；内核校验失败时必须返回 False。"""
        for tpl, client in (
            (self.surge_tpl, "surge"),
            (self.shadowrocket_tpl, "shadowrocket"),
            (self.qx_tpl, "qx"),
        ):
            text = build_ini_based_client(tpl, {}, client)
            self.assertIn("surge-rules/release/ruleset/cncidr.txt", text, f"{client} 未使用 Surge 格式规则集")
            self.assertNotIn("clash-rules/release/cncidr.txt", text, f"{client} 仍在用 Clash 格式规则集")

        bad = Path(tempfile.mkstemp(suffix=".yaml")[1])
        bad.write_text("rules:\n- BOGUS-RULE,foo\n", encoding="utf-8")
        try:
            self.assertFalse(validate_with_mihomo(bad), "坏配置应校验失败")
        finally:
            bad.unlink(missing_ok=True)

    def test_relays_exclude_from_auto(self):
        """exclude_from_auto 命中的来源不得进入自动择优与 Fallback（含出口链路组），但保留在手动组。"""
        from unittest import mock
        import build as build_module

        profile = {
            "claude_exits": {
                "chain_all_relay_nodes": True,
                "use_relay_chain": True,
                "custom_proxies": [
                    {"name": "波特兰 SOCKS5", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ],
            },
            "relays": {
                "order": ["常规机场", "珍贵机场", "Amy"],
                "exclude_from_auto": ["Amy", "珍贵机场"],
                "subscriptions": [
                    {"name": "常规机场", "emoji": "🐱", "url": "https://sub.normal.com/sub"},
                    {"name": "珍贵机场", "emoji": "💎", "url": "https://sub.vip.com/sub"},
                ],
                "custom_proxies": [
                    {"name": "[Amy] 🇭🇰 香港 01", "type": "ss", "server": "198.51.100.2", "port": 8388},
                    {"name": "🇯🇵 自建日本直连", "type": "ss", "server": "198.51.100.3", "port": 8388},
                ],
            },
            "diy_groups": [
                {"name": "⚡ Amy 自动择优", "type": "url-test", "filter": "(?i)Amy"},
                {"name": "✈️ Amy", "type": "select", "filter": "(?i)Amy"},
            ],
        }

        def fake_fetch(sub):
            if sub["name"] == "常规机场":
                return [{"name": "香港-01", "type": "ss", "server": "198.51.100.4", "port": 8388}]
            return [{"name": "日本-01", "type": "ss", "server": "198.51.100.5", "port": 8388}]

        for tpl, client in ((self.clash_tpl, "clash"), (self.stash_tpl, "stash")):
            with self.subTest(client=client), mock.patch.object(
                build_module, "fetch_subscription_nodes", side_effect=fake_fetch
            ):
                cfg = build_clash_stash(tpl, profile, client)
                groups = {g["name"]: g for g in cfg["proxy-groups"]}

                # 全局自动择优、协议分层自动组与 Fallback：排除 Amy 与 珍贵机场，保留 常规机场 与 未排除手动节点
                g_auto = groups["⚡ 自动择优"]
                g_fb = groups["🛟 Fallback"]
                if client == "stash":
                    self.assertIsNone(g_auto.get("use"))
                    self.assertEqual(g_auto.get("proxies"), ["[常规机场] 香港-01", "🇯🇵 自建日本直连"])
                    self.assertNotIn("[珍贵机场] 日本-01", g_auto.get("proxies") or [])
                    self.assertEqual(groups["⚡ 中转 TCP 择优"].get("proxies"), ["[常规机场] 香港-01"])
                    self.assertNotIn("⚡ 中转 Hy2 择优", groups)
                    self.assertEqual(g_fb.get("proxies"), ["⚡ 中转 TCP 择优", "🇯🇵 自建日本直连"])
                else:
                    expected_use = ["sub_1_1"] if "sub_1_1" in cfg["proxy-providers"] else [
                        pid for pid in cfg["proxy-providers"] if pid.endswith("_1")
                    ]
                    self.assertEqual(g_auto.get("use"), expected_use)
                    self.assertEqual(g_auto.get("proxies"), ["🇯🇵 自建日本直连"])
                    self.assertEqual(groups["⚡ 中转 TCP 择优"].get("use"), expected_use)
                    self.assertEqual(groups["⚡ 中转 Hy2 择优"].get("use"), expected_use)
                    self.assertNotIn("use", g_fb)
                    self.assertEqual(
                        g_fb.get("proxies"),
                        ["⚡ 中转 TCP 择优", "⚡ 中转 Hy2 择优", "🇯🇵 自建日本直连"],
                    )
                for g_name in ("⚡ 自动择优", "⚡ 中转 TCP 择优", "⚡ 中转 Hy2 择优", "🛟 Fallback"):
                    if g_name in groups:
                        self.assertNotIn("[Amy] 🇭🇰 香港 01", groups[g_name].get("proxies") or [])

                # 出口链路自动择优与 Fallback：排除 Amy 与 珍贵机场链路，保留原出口与未排除链路
                for g_name in ("⚡ 波特兰 SOCKS5 自动择优", "🛟 波特兰 SOCKS5 Fallback"):
                    members = groups[g_name]["proxies"]
                    self.assertEqual(members, [
                        "波特兰 SOCKS5",
                        "[常规机场] 香港-01 → 波特兰 SOCKS5",
                        "🇯🇵 自建日本直连 → 波特兰 SOCKS5",
                    ])

                # 手动选择组仍保留 Amy 与 珍贵机场，方便显式点选
                picker = groups["📍 波特兰 SOCKS5 链路"]["proxies"]
                self.assertIn("[Amy] 🇭🇰 香港 01 → 波特兰 SOCKS5", picker)
                self.assertIn("[珍贵机场] 日本-01 → 波特兰 SOCKS5", picker)
                self.assertIn("[Amy] 🇭🇰 香港 01", groups["✈️ Amy"]["proxies"])
                self.assertIn("[Amy] 🇭🇰 香港 01", groups["⚡ Amy 自动择优"]["proxies"])
                self.assertIn("[Amy] 🇭🇰 香港 01", groups["🔀 中转节点"]["proxies"])
                self.assertIn("[Amy] 🇭🇰 香港 01", groups["🇭🇰 香港节点"]["proxies"])

        # 仅剩被排除的手动节点 + 常规订阅时，自动择优与 Fallback 不得留空 proxies 列表，且需通过内核校验
        only_amy_custom = {
            "relays": {
                "exclude_from_auto": ["Amy"],
                "subscriptions": [{"name": "nvenix", "emoji": "💠", "url": "https://sub.normal.com/sub"}],
                "custom_proxies": [
                    {
                        "name": "[Amy] 🇭🇰 香港 01",
                        "type": "ss",
                        "server": "198.51.100.2",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "dummy-test-password",
                    }
                ],
            }
        }
        cfg_clean = build_clash_stash(self.clash_tpl, only_amy_custom, "clash")
        groups_clean = {g["name"]: g for g in cfg_clean["proxy-groups"]}
        for g_name in ("⚡ 自动择优", "⚡ 中转 TCP 择优", "⚡ 中转 Hy2 择优"):
            self.assertEqual(groups_clean[g_name]["use"], ["nvenix_1"])
            self.assertNotIn("proxies", groups_clean[g_name])
        self.assertNotIn("use", groups_clean["🛟 Fallback"])
        self.assertEqual(groups_clean["🛟 Fallback"]["proxies"], ["⚡ 中转 TCP 择优", "⚡ 中转 Hy2 择优"])

        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
            yaml.dump(cfg_clean, f, allow_unicode=True, sort_keys=False)
            tmp_path = Path(f.name)
        try:
            self.assertTrue(validate_with_mihomo(tmp_path))
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_overseas_service_and_apple_push_rules(self):
        """常规海外服务域名走 🌐 海外服务，Apple 推送域走 🍎 Apple，避免落进 MATCH 海外出口。"""
        overseas_domains = (
            "axiom.co",
            "system-stats.com",
            "pcloud.com",
            "paseo.sh",
            "obsidian.md",
            "npmjs.org",
            "ohmygame.ai",
            "usemagpie.ai",
            "pythonhosted.org",
            "pypi.org",
            "alpinelinux.org",
        )
        for client in ("clash", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "stash"):
                    rules = build_clash_stash(TEMPLATES_DIR / f"{client}.yaml", {}, client)["rules"]
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()
                for domain in overseas_domains:
                    rule = (
                        f"host-suffix, {domain}, 🌐 海外服务"
                        if client == "qx"
                        else f"DOMAIN-SUFFIX,{domain},🌐 海外服务"
                    )
                    self.assertEqual(rules.count(rule), 1, f"{client} 缺少或重复规则: {rule}")
                apple_push_rule = (
                    "host-suffix, push.apple.com, 🍎 Apple"
                    if client == "qx"
                    else "DOMAIN-SUFFIX,push.apple.com,🍎 Apple"
                )
                self.assertEqual(rules.count(apple_push_rule), 1, f"{client} 缺少或重复规则: {apple_push_rule}")

    def test_yyapi_and_openrouter_rules(self):
        """yyapi.cloud（含 www 子域）与 openrouter.ai 归入 🌐 海外服务。"""
        overseas_domains = ("yyapi.cloud", "openrouter.ai")
        for client in ("clash", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "stash"):
                    rules = build_clash_stash(TEMPLATES_DIR / f"{client}.yaml", {}, client)["rules"]
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()
                for domain in overseas_domains:
                    rule = (
                        f"host-suffix, {domain}, 🌐 海外服务"
                        if client == "qx"
                        else f"DOMAIN-SUFFIX,{domain},🌐 海外服务"
                    )
                    self.assertEqual(rules.count(rule), 1, f"{client} 缺少或重复规则: {rule}")

    def test_onorca_overseas_service_rule(self):
        """onorca.dev（含 relay.onorca.dev）全端归入 🌐 海外服务且位于兜底规则之前。"""
        for client in ("clash", "clash-mobile", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "clash-mobile", "stash"):
                    tpl = TEMPLATES_DIR / ("clash.yaml" if client == "clash-mobile" else f"{client}.yaml")
                    rules = build_clash_stash(tpl, {}, client)["rules"]
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()
                rule = (
                    "host-suffix, onorca.dev, 🌐 海外服务"
                    if client == "qx"
                    else "DOMAIN-SUFFIX,onorca.dev,🌐 海外服务"
                )
                self.assertEqual(rules.count(rule), 1, f"{client} 缺少或重复规则: {rule}")
                fallback_idx = next(
                    i for i, line in enumerate(rules)
                    if line.startswith(("MATCH,", "FINAL,", "final,"))
                )
                self.assertLess(rules.index(rule), fallback_idx, f"{client} 规则位于兜底规则之后")

    def test_mobile_clash_stash_loon_wireguard_isolation(self):
        """桌面 Clash 保留本地直连排除；移动端 Stash / Loon / Android Clash-Bettbox 下发 WireGuard 并移除虚拟网段排除。"""
        dummy_priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        dummy_pub = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        profile = {
            "network": {
                "tun_exclude_address": [
                    "198.51.100.10/32",
                    "10.10.10.0/24",
                    "10.20.20.0/24",
                ],
                "mobile_tun_exclude_remove": ["10.10.10.0/24"],
            },
            "diy_groups": [
                {
                    "name": "🕸️ 私有组网",
                    "type": "select",
                    "remote_rulesets": ["https://raw.githubusercontent.com/test/mesh.yaml"],
                    "proxies": [
                        {
                            "name": "EasyTier SOCKS5",
                            "type": "socks5",
                            "server": "127.0.0.1",
                            "port": 10808,
                            "clients": ["clash", "surge"],
                        },
                        {
                            "name": "EasyTier WG",
                            "type": "wireguard",
                            "server": "198.51.100.10",
                            "port": 51820,
                            "ip": "10.10.11.2",
                            "private-key": dummy_priv,
                            "public-key": dummy_pub,
                            "allowed-ips": ["10.10.10.0/24", "10.10.11.0/24"],
                            "udp": True,
                            "mtu": 1380,
                            "keepalive": 25,
                            "benchmark-url": "http://10.10.10.10/",
                            "benchmark-timeout": 5,
                            "clients": ["stash", "loon"],
                        },
                        {
                            "name": "EasyTier WG",
                            "type": "wireguard",
                            "server": "198.51.100.10",
                            "port": 51820,
                            "ip": "10.10.11.3",
                            "private-key": dummy_priv,
                            "public-key": dummy_pub,
                            "allowed-ips": ["10.10.10.0/24", "10.10.11.0/24"],
                            "udp": True,
                            "mtu": 1380,
                            "keepalive": 25,
                            "benchmark-url": "http://10.10.10.10/",
                            "benchmark-timeout": 5,
                            "benchmark-disabled": True,
                            "clients": ["clash-mobile"],
                        },
                    ],
                    "rules": [
                        {"rule": "IP-CIDR,10.20.20.0/24,no-resolve", "clients": ["clash", "surge"]},
                        "IP-CIDR,10.10.10.0/24,no-resolve",
                        {"rule": "PROCESS-NAME,easytier-core,DIRECT", "clients": ["clash", "surge"]},
                    ],
                }
            ],
        }

        # 1. 桌面 Clash 与 Surge 保留全部桌面入口及公司网/进程规则
        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        self.assertEqual(
            clash_cfg["tun"]["route-exclude-address"],
            ["198.51.100.10/32", "10.10.10.0/24", "10.20.20.0/24"],
        )
        self.assertEqual([p["name"] for p in clash_cfg["proxies"]], ["EasyTier SOCKS5"])
        self.assertNotIn("clients", clash_cfg["proxies"][0])
        self.assertEqual(clash_cfg["find-process-mode"], "strict")
        self.assertIn("IP-CIDR,10.20.20.0/24,🕸️ 私有组网,no-resolve", clash_cfg["rules"])
        self.assertIn("IP-CIDR,10.10.10.0/24,🕸️ 私有组网,no-resolve", clash_cfg["rules"])
        self.assertIn("PROCESS-NAME,easytier-core,DIRECT", clash_cfg["rules"])

        surge_out = build_ini_based_client(self.surge_tpl, profile, "surge")
        self.assertIn("EasyTier SOCKS5 = socks5, 127.0.0.1, 10808", surge_out)
        self.assertIn("🕸️ 私有组网 = select, EasyTier SOCKS5, DIRECT", surge_out)
        self.assertIn("IP-CIDR,10.20.20.0/24,🕸️ 私有组网,no-resolve", surge_out)
        self.assertIn("PROCESS-NAME,easytier-core,DIRECT", surge_out)

        # 2. Android Clash / Bettbox (clash-mobile) 移除 10.10.10.0/24 排除、开启 ICMP、过滤公司网规则
        mobile_cfg = build_clash_stash(self.clash_tpl, profile, "clash-mobile")
        self.assertEqual(
            mobile_cfg["tun"]["route-exclude-address"],
            ["198.51.100.10/32", "10.20.20.0/24"],
        )
        self.assertEqual(mobile_cfg["find-process-mode"], "off")
        self.assertIs(mobile_cfg["tun"]["disable-icmp-forwarding"], False)
        self.assertEqual([p["name"] for p in mobile_cfg["proxies"]], ["EasyTier WG"])
        m_wg = mobile_cfg["proxies"][0]
        self.assertEqual(m_wg["ip"], "10.10.11.3")
        self.assertEqual(m_wg["keepalive"], 25)
        self.assertIs(m_wg["udp"], True)
        self.assertIn("allowed-ips", m_wg)
        self.assertNotIn("clients", m_wg)
        for key in ("benchmark-url", "benchmark-timeout", "benchmark-disabled"):
            self.assertNotIn(key, m_wg, "benchmark-* 仅 Stash 使用，其他客户端必须剥离")
        self.assertIn("IP-CIDR,10.10.10.0/24,🕸️ 私有组网,no-resolve", mobile_cfg["rules"])
        self.assertTrue(all("10.20.20.0/24" not in r for r in mobile_cfg["rules"]))
        self.assertNotIn("PROCESS-NAME,easytier-core,DIRECT", mobile_cfg["rules"])
        for rp in mobile_cfg["rule-providers"].values():
            self.assertEqual(rp.get("proxy"), "🔀 中转节点")

        # 3. Stash 移除 10.10.10.0/24 排除、剔除 allowed-ips/udp、过滤公司网规则
        stash_cfg = build_clash_stash(self.stash_tpl, profile, "stash")
        self.assertEqual(
            stash_cfg["tun"]["route-exclude-address"],
            ["198.51.100.10/32", "10.20.20.0/24"],
        )
        self.assertEqual([p["name"] for p in stash_cfg["proxies"]], ["EasyTier WG"])
        s_wg = stash_cfg["proxies"][0]
        self.assertEqual(s_wg["ip"], "10.10.11.2")
        self.assertEqual(s_wg["keepalive"], 25)
        self.assertEqual(s_wg["mtu"], 1380)
        self.assertNotIn("allowed-ips", s_wg)
        self.assertNotIn("udp", s_wg)
        self.assertNotIn("clients", s_wg)
        self.assertEqual(s_wg["benchmark-url"], "http://10.10.10.10/")
        self.assertEqual(s_wg["benchmark-timeout"], 5)
        self.assertIn("IP-CIDR,10.10.10.0/24,🕸️ 私有组网,no-resolve", stash_cfg["rules"])
        self.assertTrue(all("10.20.20.0/24" not in r for r in stash_cfg["rules"]))
        self.assertNotIn("PROCESS-NAME,easytier-core,DIRECT", stash_cfg["rules"])

        # 4. Loon 无引号 endpoint + keepalive=25 + 过滤桌面规则
        loon_out = build_ini_based_client(self.loon_tpl, profile, "loon")
        expected_wg = (
            f'EasyTier WG = wireguard, interface-ip=10.10.11.2, '
            f'private-key="{dummy_priv}", mtu=1380, keepalive=25, '
            f'peers=[{{public-key="{dummy_pub}", allowed-ips="10.10.10.0/24, 10.10.11.0/24", '
            f'endpoint=198.51.100.10:51820}}]'
        )
        self.assertIn(expected_wg, loon_out)
        self.assertNotIn("EasyTier SOCKS5", loon_out)
        self.assertIn("🕸️ 私有组网 = select, EasyTier WG, DIRECT", loon_out)
        self.assertIn("IP-CIDR,10.10.10.0/24,🕸️ 私有组网,no-resolve", loon_out)
        self.assertNotIn("10.20.20.0/24", loon_out)
        self.assertNotIn("PROCESS-NAME,easytier-core,DIRECT", loon_out)

        # 5. mihomo 静态校验 clash-mobile 与 stash
        for cfg in (mobile_cfg, stash_cfg):
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
                yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
                tmp_path = Path(f.name)
            try:
                self.assertTrue(validate_with_mihomo(tmp_path))
            finally:
                tmp_path.unlink(missing_ok=True)

    def test_diy_group_clients_isolation(self):
        """diy_groups 配置 clients 时，仅目标客户端注入节点、策略组与置顶规则。"""
        profile = {
            "diy_groups": [
                {
                    "name": "🕸️ Tailscale",
                    "type": "select",
                    "clients": ["clash-mobile", "stash", "loon"],
                    "proxies": [
                        {
                            "name": "Tailscale",
                            "type": "tailscale",
                            "hostname": "clash-mobile",
                            "udp": True,
                            "clients": ["clash-mobile"],
                        },
                        {
                            "name": "Tailscale",
                            "type": "tailscale",
                            "hostname": "stash-mobile",
                            "clients": ["stash"],
                        },
                        {
                            "name": "Tailscale",
                            "type": "tailscale",
                            "hostname": "loon-mobile",
                            "accept-routes": True,
                            "magic-dns": True,
                            "udp": True,
                            "clients": ["loon"],
                        },
                    ],
                    "rules": ["IP-CIDR,100.64.0.0/10,no-resolve"],
                }
            ]
        }

        clash_cfg = build_clash_stash(self.clash_tpl, profile, "clash")
        self.assertNotIn("Tailscale", [p.get("name") for p in clash_cfg.get("proxies", [])])
        self.assertNotIn("🕸️ Tailscale", [g.get("name") for g in clash_cfg.get("proxy-groups", [])])
        self.assertNotIn("IP-CIDR,100.64.0.0/10,🕸️ Tailscale,no-resolve", clash_cfg["rules"])

        for client, tpl in (
            ("surge", self.surge_tpl),
            ("shadowrocket", self.shadowrocket_tpl),
            ("qx", self.qx_tpl),
        ):
            ini_out = build_ini_based_client(tpl, profile, client)
            self.assertNotIn("🕸️ Tailscale", ini_out, f"{client} 不应注入移动端专属 DIY 组")
            self.assertNotIn("Tailscale =", ini_out, f"{client} 不应注入 Tailscale 节点")

        loon_out = build_ini_based_client(self.loon_tpl, profile, "loon")
        self.assertIn(
            "Tailscale = tailscale, hostname=loon-mobile, accept-routes=true, magic-dns=true, udp=true",
            loon_out,
        )
        self.assertIn("🕸️ Tailscale = select, Tailscale, DIRECT", loon_out)
        loon_rules = loon_out.split("[Rule]", 1)[1].splitlines()
        diy_rule = "IP-CIDR,100.64.0.0/10,🕸️ Tailscale,no-resolve"
        self.assertIn(diy_rule, loon_rules)
        final_idx = next(i for i, line in enumerate(loon_rules) if line.startswith("FINAL,"))
        self.assertLess(loon_rules.index(diy_rule), final_idx)

        for client, tpl, expected_host in (
            ("clash-mobile", self.clash_tpl, "clash-mobile"),
            ("stash", self.stash_tpl, "stash-mobile"),
        ):
            cfg = build_clash_stash(tpl, profile, client)
            ts_proxies = [p for p in cfg["proxies"] if p.get("name") == "Tailscale"]
            self.assertEqual(len(ts_proxies), 1, f"{client} 缺少 Tailscale 节点")
            self.assertEqual(ts_proxies[0].get("type"), "tailscale")
            self.assertEqual(ts_proxies[0].get("hostname"), expected_host)
            self.assertNotIn("clients", ts_proxies[0])
            if client == "clash-mobile":
                self.assertIs(ts_proxies[0].get("udp"), True)

            ts_group = next((g for g in cfg["proxy-groups"] if g.get("name") == "🕸️ Tailscale"), None)
            self.assertIsNotNone(ts_group, f"{client} 缺少 🕸️ Tailscale 策略组")
            self.assertEqual(ts_group["proxies"], ["Tailscale", "DIRECT"])

            tpl_rule = "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"
            self.assertIn(diy_rule, cfg["rules"])
            self.assertIn(tpl_rule, cfg["rules"])
            self.assertLess(cfg["rules"].index(diy_rule), cfg["rules"].index(tpl_rule))

            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
                yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
                tmp_path = Path(f.name)
            try:
                self.assertTrue(validate_with_mihomo(tmp_path))
            finally:
                tmp_path.unlink(missing_ok=True)

    def test_stash_dns_and_mobile_process_rule_hygiene(self):
        """Stash DNS 符合官方规范；移动端剔除桌面进程规则；非 Stash 端剔除全部 benchmark-* 字段。"""
        profile = {
            "claude_exits": {
                "use_relay_chain": False,
                "custom_proxies": [
                    {
                        "name": "🇺🇸 测试出口",
                        "type": "socks5",
                        "server": "198.51.100.1",
                        "port": 1080,
                        "benchmark-url": "http://cp.cloudflare.com/generate_204",
                        "benchmark-timeout": 10,
                    }
                ],
            },
            "relays": {
                "custom_proxies": [
                    {
                        "name": "[Amy] 🇭🇰 香港 01",
                        "type": "anytls",
                        "server": "198.51.100.2",
                        "port": 443,
                        "password": "pw",
                        "benchmark-url": "http://www.apple.com/library/test/success.html",
                        "benchmark-timeout": 10,
                    }
                ]
            },
            "custom_rules": {
                "direct": {
                    "rules": [
                        "PROCESS-NAME,UURemote.exe",
                        "PROCESS-NAME-REGEX,^UURemote.*$",
                        "DOMAIN,app.example.com",
                    ]
                }
            },
            "diy_groups": [
                {
                    "name": "🕸️ Tailscale",
                    "type": "select",
                    "clients": ["clash-mobile", "stash"],
                    "proxies": [
                        {
                            "name": "Tailscale",
                            "type": "tailscale",
                            "hostname": "stash-mobile",
                            "benchmark-url": "http://100.64.0.10/",
                            "benchmark-timeout": 5,
                            "clients": ["stash"],
                        },
                        {
                            "name": "Tailscale",
                            "type": "tailscale",
                            "hostname": "clash-mobile",
                            "benchmark-url": "http://100.64.0.10/",
                            "benchmark-timeout": 5,
                            "clients": ["clash-mobile"],
                        },
                    ],
                    "rules": ["IP-CIDR,100.64.0.0/10,no-resolve"],
                }
            ],
        }

        stash = build_clash_stash(self.stash_tpl, profile, "stash")
        dns = stash["dns"]
        self.assertNotIn("direct-nameserver", dns)
        self.assertNotIn("respect-rules", dns)
        self.assertNotIn("follow-rule", dns)
        self.assertEqual(dns["default-nameserver"], ["223.5.5.5", "119.29.29.29"])
        self.assertEqual(dns["proxy-server-nameserver"], ["223.5.5.5", "119.29.29.29"])
        self.assertEqual(
            dns["nameserver"],
            ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
        )
        self.assertFalse(any(r.startswith(("PROCESS-NAME-REGEX,", "PROCESS-PATH-REGEX,")) for r in stash["rules"]))
        self.assertFalse(any("UURemote" in r for r in stash["rules"]))
        self.assertIn("DOMAIN,app.example.com,DIRECT", stash["rules"])

        stash_ts = next(p for p in stash["proxies"] if p["name"] == "Tailscale")
        self.assertEqual(stash_ts["benchmark-url"], "http://100.64.0.10/")
        self.assertEqual(stash_ts["benchmark-timeout"], 5)

        clash = build_clash_stash(self.clash_tpl, profile, "clash")
        mobile = build_clash_stash(self.clash_tpl, profile, "clash-mobile")
        self.assertIn("PROCESS-NAME,UURemote.exe,DIRECT", clash["rules"])
        self.assertFalse(any("UURemote" in r for r in mobile["rules"]))
        for label, cfg in (("clash", clash), ("clash-mobile", mobile)):
            for p in cfg["proxies"]:
                self.assertNotIn("benchmark-url", p, f"{label} 节点不应残留 benchmark-url: {p['name']}")
                self.assertNotIn("benchmark-timeout", p, f"{label} 节点不应残留 benchmark-timeout: {p['name']}")

        surge = build_ini_based_client(self.surge_tpl, profile, "surge")
        self.assertIn("PROCESS-NAME,UURemote.exe,DIRECT", surge)
        for client, tpl in (("loon", self.loon_tpl), ("shadowrocket", self.shadowrocket_tpl), ("qx", self.qx_tpl)):
            ini_out = build_ini_based_client(tpl, profile, client)
            self.assertNotIn("UURemote", ini_out, f"{client} 不应注入桌面进程规则")

    def test_ini_exit_auth_loon_groups_qx_syntax_and_skip_proxy(self):
        """INI 四端保留出口鉴权、Loon 策略组接入订阅、国内 DoH、skip-proxy 放通组网段、QX 语法与过滤公告节点。"""
        import build as build_module

        profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "custom_proxies": [
                    {
                        "name": "测试出口 SOCKS5",
                        "type": "socks5",
                        "server": "198.51.100.1",
                        "port": 1080,
                        "username": "u_test",
                        "password": "p_secret",
                        "udp": False,
                    },
                    {
                        "name": "测试出口 HTTP",
                        "type": "http",
                        "server": "198.51.100.1",
                        "port": 8080,
                        "username": "u_test",
                        "password": "p_secret",
                    },
                ],
            },
            "relays": {
                "exclude_from_auto": ["sub_excluded"],
                "subscriptions": [
                    {"name": "sub_a", "url": "https://sub.example.com/a"},
                    {"name": "sub_excluded", "url": "https://sub.example.com/ex"},
                ],
                "custom_proxies": [
                    {"name": "[Amy] 香港 01", "type": "anytls", "server": "198.51.100.9", "port": 443, "password": "pw"}
                ],
            },
            "diy_groups": [
                {"name": "⚡ Amy 自动择优", "type": "url-test", "filter": "(?i)Amy"},
                {"name": "✈️ Amy", "type": "select", "proxies": [], "filter": "(?i)Amy"},
                {"name": "⚡ 测试测速组", "type": "url-test", "proxies": ["DIRECT"]},
            ],
        }

        surge = build_ini_based_client(self.surge_tpl, profile, "surge")
        self.assertIn('测试出口 SOCKS5 = socks5, 198.51.100.1, 1080, u_test, p_secret, underlying-proxy="🔀 中转节点"', surge)
        self.assertIn('测试出口 HTTP = http, 198.51.100.1, 8080, u_test, p_secret, underlying-proxy="🔀 中转节点"', surge)
        self.assertIn("doh-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query", surge)
        surge_skip = next(l for l in surge.splitlines() if l.startswith("skip-proxy"))
        self.assertNotIn("10.0.0.0/8", surge_skip)
        self.assertNotIn("100.64.0.0/10", surge_skip)
        self.assertNotIn("⚡ Amy 自动择优", surge)
        self.assertNotIn("✈️ Amy", surge)

        loon = build_ini_based_client(self.loon_tpl, profile, "loon")
        self.assertIn('测试出口 SOCKS5 = socks5,198.51.100.1,1080,u_test,"p_secret"', loon)
        self.assertIn('测试出口 HTTP = http,198.51.100.1,8080,u_test,"p_secret"', loon)
        self.assertIn("doh-server = https://dns.alidns.com/dns-query,https://doh.pub/dns-query", loon)
        self.assertIn("🔀 中转节点 = select,sub_a,sub_excluded,⚡ 自动择优,🛟 Fallback", loon)
        self.assertIn("⚡ 自动择优 = url-test,sub_a,url=", loon)
        self.assertIn("🛟 Fallback = fallback,sub_a,url=", loon)
        self.assertIn("[Amy] 香港 01 = anytls,198.51.100.9,443,pw", loon)
        self.assertIn("⚡ Amy 自动择优 = url-test, [Amy] 香港 01,", loon)

        sr = build_ini_based_client(self.shadowrocket_tpl, profile, "shadowrocket")
        self.assertIn('测试出口 SOCKS5 = socks5, 198.51.100.1, 1080, u_test, p_secret, chain="🔀 中转节点"', sr)
        sr_skip = next(l for l in sr.splitlines() if l.startswith("skip-proxy"))
        self.assertNotIn("100.64.0.0/10", sr_skip)
        self.assertNotIn("⚡ Amy 自动择优", sr)

        qx = build_ini_based_client(self.qx_tpl, profile, "qx")
        self.assertIn("socks5=198.51.100.1:1080, username=u_test, password=p_secret, tag=测试出口 SOCKS5", qx)
        self.assertIn("http=198.51.100.1:8080, username=u_test, password=p_secret, tag=测试出口 HTTP", qx)
        self.assertIn("url-latency-benchmark=⚡ 测试测速组, direct, check-interval=", qx)
        self.assertNotIn("url-test=", qx)
        self.assertNotIn("⚡ Amy 自动择优", qx)

        for junk in ("⚠️节点不通请发工单", "⚠️节点频繁故障请发工单", "📣 TG频道｜@example_channel"):
            self.assertIsNotNone(build_module._EXCLUDE_NAME_RE.search(junk), f"应过滤公告假节点: {junk}")

    def test_tailscale_overseas_and_interactive_node(self):
        """tailscale.com / tailscale.io 全端归入 🌐 海外服务；省略 auth-key 时交互式节点与 ts.net 规则正确输出。"""
        for client in ("clash", "clash-mobile", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "clash-mobile", "stash"):
                    tpl = TEMPLATES_DIR / ("clash.yaml" if client == "clash-mobile" else f"{client}.yaml")
                    rules = build_clash_stash(tpl, {}, client)["rules"]
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()
                fallback_idx = next(
                    i for i, line in enumerate(rules)
                    if line.startswith(("MATCH,", "FINAL,", "final,"))
                )
                for domain in ("tailscale.com", "tailscale.io"):
                    rule = (
                        f"host-suffix, {domain}, 🌐 海外服务"
                        if client == "qx"
                        else f"DOMAIN-SUFFIX,{domain},🌐 海外服务"
                    )
                    self.assertEqual(rules.count(rule), 1, f"{client} 缺少或重复规则: {rule}")
                    self.assertLess(rules.index(rule), fallback_idx, f"{client} 规则位于兜底规则之后")

        profile = {
            "diy_groups": [
                {
                    "name": "🕸️ Tailscale",
                    "type": "select",
                    "clients": ["clash-mobile", "stash", "loon"],
                    "proxies": [
                        {
                            "name": "Tailscale",
                            "type": "tailscale",
                            "hostname": "clash-mobile",
                            "state-dir": "./tailscale",
                            "accept-routes": True,
                            "udp": True,
                            "clients": ["clash-mobile"],
                        },
                        {
                            "name": "Tailscale",
                            "type": "tailscale",
                            "hostname": "stash-mobile",
                            "benchmark-url": "http://100.64.144.134/",
                            "benchmark-timeout": 5,
                            "clients": ["stash"],
                        },
                        {
                            "name": "Tailscale",
                            "type": "tailscale",
                            "hostname": "loon-mobile",
                            "accept-routes": True,
                            "magic-dns": True,
                            "udp": True,
                            "server-dns": "223.5.5.5,119.29.29.29",
                            "clients": ["loon"],
                        },
                    ],
                    "rules": [
                        "DOMAIN-SUFFIX,ts.net",
                        "IP-CIDR,100.64.0.0/10,no-resolve",
                    ],
                }
            ]
        }

        cm = build_clash_stash(self.clash_tpl, profile, "clash-mobile")
        cm_ts = next(p for p in cm["proxies"] if p["name"] == "Tailscale")
        self.assertNotIn("auth-key", cm_ts)
        self.assertIn("DOMAIN-SUFFIX,ts.net,🕸️ Tailscale", cm["rules"])
        self.assertLess(
            cm["rules"].index("IP-CIDR,100.64.0.0/10,🕸️ Tailscale,no-resolve"),
            cm["rules"].index("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"),
        )

        st = build_clash_stash(self.stash_tpl, profile, "stash")
        st_ts = next(p for p in st["proxies"] if p["name"] == "Tailscale")
        self.assertNotIn("auth-key", st_ts)
        self.assertEqual(st_ts.get("benchmark-url"), "http://100.64.144.134/")
        self.assertIn("DOMAIN-SUFFIX,ts.net,🕸️ Tailscale", st["rules"])

        ln = build_ini_based_client(self.loon_tpl, profile, "loon")
        self.assertIn(
            'Tailscale = tailscale, server-dns="223.5.5.5,119.29.29.29", hostname=loon-mobile, accept-routes=true, magic-dns=true, udp=true',
            ln,
        )
        self.assertNotIn("auth-key=", ln)
        self.assertIn("DOMAIN-SUFFIX,ts.net,🕸️ Tailscale", ln)

    def test_traffic_userinfo_badge_and_hysteresis_sorting(self):
        """解析 subscription-userinfo、生成 (已用/总流量/比例%) 标签，且滞回防抖与耗尽沉底生效。"""
        import build as build_module

        gib = 1024 ** 3
        hdr_nv = f"upload={int(16 * gib)}; download={int(105.6 * gib)}; total={int(200 * gib)}; expire=1999999999"
        hdr_mn = f"upload={int(5 * gib)}; download={int(95.1 * gib)}; total={int(100 * gib)}; expire=1999999999"
        hdr_tb = f"upload=0; download={int(512 * gib)}; total={int(2048 * gib)}; expire=1999999999"
        hdr_exp = f"upload=0; download={int(50 * gib)}; total={int(200 * gib)}; expire=1600000000"
        t_nv = build_module.parse_subscription_userinfo(hdr_nv, now=1700000000)
        t_mn = build_module.parse_subscription_userinfo(hdr_mn, now=1700000000)
        t_tb = build_module.parse_subscription_userinfo(hdr_tb, now=1700000000)
        t_exp = build_module.parse_subscription_userinfo(hdr_exp, now=1700000000)

        self.assertEqual(build_module.format_traffic_badge(t_nv), "(122/200G/61%)")
        self.assertEqual(build_module.format_traffic_badge(t_mn), "(100/100G/100%)")
        self.assertEqual(build_module.format_traffic_badge(t_tb), "(512G/2T/25%)")
        self.assertEqual(build_module.format_traffic_badge(t_exp), "(50/200G/25%过期)")
        self.assertEqual(build_module.format_traffic_badge({"remaining_gb": 78.4, "expired": False}), "(剩78G)")
        self.assertTrue(t_mn["exhausted"])
        self.assertFalse(t_nv["exhausted"])

        # 滞回防抖：差距 < 15G 不交换；差距 >= 15G 前移；前移后差距回落到 8G 不弹回
        tmap_close = {
            "a": {"remaining_gb": 50.0, "used_gb": 50.0, "exhausted": False, "expired": False},
            "b": {"remaining_gb": 60.0, "used_gb": 40.0, "exhausted": False, "expired": False},
        }
        order1, subs1 = build_module.compute_traffic_balanced_order(
            ["a", "b", "amy"], ["a", "b"], ["a", "b"], tmap_close, min_diff_gb=15, excluded={"amy"}
        )
        self.assertEqual(order1, ["a", "b", "amy"])
        self.assertEqual(subs1, ["a", "b"])

        tmap_promote = {
            "a": {"remaining_gb": 44.0, "used_gb": 56.0, "exhausted": False, "expired": False},
            "b": {"remaining_gb": 60.0, "used_gb": 40.0, "exhausted": False, "expired": False},
        }
        order2, subs2 = build_module.compute_traffic_balanced_order(
            ["a", "b", "amy"], subs1, ["a", "b"], tmap_promote, min_diff_gb=15, excluded={"amy"}
        )
        self.assertEqual(order2, ["b", "a", "amy"])
        self.assertEqual(subs2, ["b", "a"])

        # b 消耗后剩 52G，a 仍 44G（差 8G < 15G），必须保持 ["b", "a"] 不弹回 ["a", "b"]
        tmap_hold = {
            "a": {"remaining_gb": 44.0, "used_gb": 56.0, "exhausted": False, "expired": False},
            "b": {"remaining_gb": 52.0, "used_gb": 48.0, "exhausted": False, "expired": False},
        }
        order3, subs3 = build_module.compute_traffic_balanced_order(
            ["a", "b", "amy"], subs2, ["a", "b"], tmap_hold, min_diff_gb=15, excluded={"amy"}
        )
        self.assertEqual(order3, ["b", "a", "amy"])
        self.assertEqual(subs3, ["b", "a"])

        # 三机场场景：已耗尽直接沉底，未耗尽按阈值提升（跳过中间项）
        tmap_three = {
            "a": {"remaining_gb": 0.0, "used_gb": 100.0, "exhausted": True, "expired": False},
            "b": {"remaining_gb": 30.0, "used_gb": 70.0, "exhausted": False, "expired": False},
            "c": {"remaining_gb": 50.0, "used_gb": 50.0, "exhausted": False, "expired": False},
        }
        order4, subs4 = build_module.compute_traffic_balanced_order(
            ["a", "b", "c", "amy"], ["a", "b", "c"], ["a", "b", "c"], tmap_three, min_diff_gb=15, excluded={"amy"}
        )
        self.assertEqual(order4, ["c", "b", "a", "amy"])
        self.assertEqual(subs4, ["c", "b", "a"])

    def test_stash_and_loon_inline_prefixed_nodes_and_traffic_group_labels(self):
        """Stash 与 Loon 内联订阅节点补齐 [机场名] 前缀、过滤公告假节点、按流量重排并同步改写引用组名。"""
        from unittest import mock
        import build as build_module

        fake_subs = {
            "https://sub.example.com/nv": [
                {"name": "剩余流量：40 GB", "type": "anytls", "server": "1.1.1.1", "port": 443, "password": "p"},
                {"name": "⚠️节点不通请发工单", "type": "anytls", "server": "1.1.1.1", "port": 443, "password": "p"},
                {"name": "🇭🇰 香港01", "type": "anytls", "server": "nv.example.com", "port": 15433, "password": "pw1", "udp": True, "sni": "www.sony.com", "skip-cert-verify": True},
            ],
            "https://sub.example.com/mn": [
                {"name": "🇯🇵 日本01", "type": "ss", "server": "mn.example.com", "port": 10931, "cipher": "aes-128-gcm", "password": "pw2", "udp": True},
            ],
        }
        profile = {
            "relays": {
                "order": ["nvenix", "miaona", "Amy"],
                "exclude_from_auto": ["Amy"],
                "traffic_balance": {
                    "enable": True,
                    "min_diff_gb": 15,
                    "show_traffic_in_group": True,
                },
                "subscriptions": [
                    {
                        "name": "nvenix",
                        "emoji": "💠",
                        "url": "https://sub.example.com/nv",
                        "_traffic": {"used_gb": 160.0, "remaining_gb": 40.0, "total_gb": 200.0, "exhausted": False, "expired": False},
                    },
                    {
                        "name": "miaona",
                        "emoji": "🐱",
                        "url": "https://sub.example.com/mn",
                        "_traffic": {"used_gb": 20.0, "remaining_gb": 80.0, "total_gb": 100.0, "exhausted": False, "expired": False},
                    },
                ],
                "custom_proxies": [
                    {"name": "[Amy] 🇭🇰 香港 01", "type": "anytls", "server": "amy.example.com", "port": 20300, "password": "pw3", "udp": True, "sni": "cdn.example.com", "skip-cert-verify": True},
                ],
            },
            "diy_groups": [
                {
                    "name": "🕹️ Game",
                    "type": "select",
                    "proxies": ["🐱 miaona", "💠 nvenix", "DIRECT"],
                    "rules": ["DST-PORT,3333"],
                },
            ],
        }

        with mock.patch.object(build_module, "fetch_subscription_nodes", side_effect=lambda s, timeout=30: fake_subs.get(s["url"])):
            ctx = build_module.prepare_runtime_context(profile, prev_order=["nvenix", "miaona"], fetch_subs=True, inline_subs=True)
            # miaona(80G) - nvenix(40G) = 40G >= 15G -> miaona 跃升至 nvenix 之前
            self.assertEqual(ctx["effective_order"], ["miaona", "nvenix", "amy"])

            # 1. Clash 端：保留 provider，协议分层自动组 use 按 miaona -> nvenix 排序，组名带 (已用/总流量/比例%) 且 Game 引用自动同步
            clash = build_clash_stash(self.clash_tpl, profile, "clash", runtime_ctx=ctx)
            c_groups = {g["name"]: g for g in clash["proxy-groups"]}
            self.assertIn("🐱 miaona (20/100G/20%)", c_groups)
            self.assertIn("💠 nvenix (160/200G/80%)", c_groups)
            self.assertEqual(c_groups["⚡ 自动择优"]["use"], ["miaona_1", "nvenix_2"])
            self.assertEqual(c_groups["⚡ 中转 TCP 择优"]["use"], ["miaona_1", "nvenix_2"])
            self.assertEqual(c_groups["⚡ 中转 Hy2 择优"]["use"], ["miaona_1", "nvenix_2"])
            self.assertEqual(c_groups["🛟 Fallback"]["proxies"], ["⚡ 中转 TCP 择优", "⚡ 中转 Hy2 择优"])
            self.assertEqual(c_groups["🕹️ Game"]["proxies"][:2], ["🐱 miaona (20/100G/20%)", "💠 nvenix (160/200G/80%)"])

            # 2. Stash 端：订阅节点直接内联到 proxies 并带 [机场名] 前缀，无公告假节点、无残留 proxy-providers
            stash = build_clash_stash(self.stash_tpl, profile, "stash", runtime_ctx=ctx)
            s_proxy_names = [p["name"] for p in stash["proxies"]]
            self.assertIn("[miaona] 🇯🇵 日本01", s_proxy_names)
            self.assertIn("[nvenix] 🇭🇰 香港01", s_proxy_names)
            self.assertFalse(any("剩余流量" in n or "工单" in n for n in s_proxy_names))
            self.assertEqual(stash["proxy-providers"], {})
            s_groups = {g["name"]: g for g in stash["proxy-groups"]}
            self.assertEqual(s_groups["⚡ 中转 TCP 择优"]["proxies"], ["[miaona] 🇯🇵 日本01", "[nvenix] 🇭🇰 香港01"])
            self.assertNotIn("⚡ 中转 Hy2 择优", s_groups)
            self.assertEqual(s_groups["🛟 Fallback"]["proxies"], ["⚡ 中转 TCP 择优"])
            self.assertEqual(s_groups["🐱 miaona (20/100G/20%)"]["proxies"], ["[miaona] 🇯🇵 日本01"])
            self.assertEqual(s_groups["💠 nvenix (160/200G/80%)"]["proxies"], ["[nvenix] 🇭🇰 香港01"])
            self.assertIn("[nvenix] 🇭🇰 香港01", s_groups["🇭🇰 香港节点"]["proxies"])
            self.assertIn("[miaona] 🇯🇵 日本01", s_groups["🇯🇵 日本节点"]["proxies"])

            # 3. Loon 端：订阅节点内联到 [Proxy] 并带 [机场名] 前缀，生成分机场组与流量括号，Fallback 按 miaona -> nvenix
            loon = build_ini_based_client(self.loon_tpl, profile, "loon", runtime_ctx=ctx)
            self.assertNotIn("[Remote Proxy]", loon)
            self.assertIn('[miaona] 🇯🇵 日本01 = Shadowsocks,mn.example.com,10931,aes-128-gcm,"pw2",udp=true', loon)
            self.assertIn("[nvenix] 🇭🇰 香港01 = anytls,nv.example.com,15433,pw1,udp=true,sni=www.sony.com,skip-cert-verify=true", loon)
            self.assertNotIn("剩余流量", loon)
            self.assertNotIn("发工单", loon)
            self.assertIn("🐱 miaona (20/100G/20%) = select,[miaona] 🇯🇵 日本01", loon)
            self.assertIn("💠 nvenix (160/200G/80%) = select,[nvenix] 🇭🇰 香港01", loon)
            self.assertIn("🛟 Fallback = fallback,[miaona] 🇯🇵 日本01,[nvenix] 🇭🇰 香港01,url=", loon)
            self.assertIn("🕹️ Game = select, 🐱 miaona (20/100G/20%), 💠 nvenix (160/200G/80%), DIRECT", loon)

    def test_cloudflare_api_exact_overseas_without_leaking_suffix(self):
        """仅精确匹配 api.cloudflare.com 走 🌐 海外服务且位于 cloudflare.com 后缀前；严禁放宽后缀或 Cloudflare IP 段直连。"""
        for client in ("clash", "clash-mobile", "stash", "surge", "loon", "shadowrocket", "qx"):
            with self.subTest(client=client):
                if client in ("clash", "clash-mobile", "stash"):
                    tpl = TEMPLATES_DIR / ("clash.yaml" if client == "clash-mobile" else f"{client}.yaml")
                    rules = build_clash_stash(tpl, {}, client)["rules"]
                else:
                    output = build_ini_based_client(TEMPLATES_DIR / f"{client}.conf", {}, client)
                    section = "[filter_local]" if client == "qx" else "[Rule]"
                    rules = output.split(section, 1)[1].splitlines()

                if client == "qx":
                    api_rule = "host, api.cloudflare.com, 🌐 海外服务"
                    cf_rule = "host-suffix, cloudflare.com, 🇺🇸 海外出口"
                    forbidden = ("host, api.cloudflare.com, direct", "host-suffix, cloudflare.com, direct")
                else:
                    api_rule = "DOMAIN,api.cloudflare.com,🌐 海外服务"
                    cf_rule = "DOMAIN-SUFFIX,cloudflare.com,🇺🇸 海外出口"
                    forbidden = ("DOMAIN,api.cloudflare.com,DIRECT", "DOMAIN-SUFFIX,cloudflare.com,DIRECT")

                self.assertEqual(rules.count(api_rule), 1, f"{client} 缺少或重复规则: {api_rule}")
                self.assertEqual(rules.count(cf_rule), 1, f"{client} 缺少或重复规则: {cf_rule}")
                self.assertLess(rules.index(api_rule), rules.index(cf_rule), f"{client} 精确规则必须排在后缀规则之前")
                for bad in forbidden:
                    self.assertNotIn(bad, rules, f"{client} 不应包含直连规则: {bad}")
                for cidr in ("104.16.0.0/12", "172.64.0.0/13"):
                    self.assertFalse(
                        any(cidr in r for r in rules),
                        f"{client} 严禁将 Cloudflare IP 段 {cidr} 写入直连规则",
                    )

    def test_subscription_fallback_domains_enc_rejection_and_query_preservation(self):
        """fallback_domains 顺次探活：跳过超时、非 200、ENC 密文与空 proxies，保留查询参数与 clash.meta UA。"""
        import urllib.error
        from unittest import mock
        import build as build_module

        class _FakeResp:
            def __init__(self, body, status=200, headers=None):
                self._body = body.encode("utf-8") if isinstance(body, str) else body
                self.status = status
                self.headers = headers or {}

            def read(self):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        seen_requests = []

        def fake_urlopen(req, timeout=30):
            url = req.full_url
            ua = req.get_header("User-agent")
            seen_requests.append((url, ua))
            if "dead-timeout.example.com" in url:
                raise TimeoutError("timed out")
            if "http502.example.com" in url:
                raise urllib.error.HTTPError(url, 502, "Bad Gateway", {}, None)
            if "enc-body.example.com" in url:
                return _FakeResp("ENC:abcdef1234567890", status=200)
            if "empty-proxies.example.com" in url:
                return _FakeResp("proxies: []\n", status=200)
            if "good-mirror.example.com" in url:
                good_yaml = yaml.safe_dump({
                    "proxies": [
                        {"name": "剩余流量：200 GB", "type": "ss", "server": "127.0.0.1", "port": 1, "cipher": "aes-128-gcm", "password": "x"},
                        {"name": "🇭🇰 香港 Hysteria2 01", "type": "hysteria2", "server": "hk.demo.invalid", "port": 443, "password": "p1", "sni": "demo.invalid", "udp": True},
                        {"name": "🇯🇵 日本 AnyTLS 01", "type": "anytls", "server": "jp.demo.invalid", "port": 8443, "password": "p2", "sni": "demo.invalid", "udp": True},
                    ]
                }, allow_unicode=True, sort_keys=False)
                return _FakeResp(
                    good_yaml,
                    status=200,
                    headers={"subscription-userinfo": f"upload=0; download={50 * (1024 ** 3)}; total={250 * (1024 ** 3)}; expire=1893456000"},
                )
            raise AssertionError(f"意外访问 URL: {url}")

        sub = {
            "name": "demo_multi",
            "url": "https://dead-timeout.example.com/cdn/aliyun/client/subscribe?token=demo_tok&flag=meta",
            "user_agent": "clash.meta",
            "fallback_domains": [
                "http502.example.com",
                "enc-body.example.com",
                "empty-proxies.example.com",
                "good-mirror.example.com",
            ],
        }
        build_module._SUBSCRIPTION_NODE_CACHE.clear()
        build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()
        try:
            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen), \
                 mock.patch("time.sleep", return_value=None):
                nodes = build_module.fetch_subscription_nodes(sub, timeout=10)
                traffic = build_module.get_subscription_traffic(sub)
        finally:
            build_module._SUBSCRIPTION_NODE_CACHE.clear()
            build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()

        self.assertIsNotNone(nodes)
        self.assertEqual(len(nodes), 3)
        self.assertIsNotNone(traffic)
        self.assertAlmostEqual(traffic["remaining_gb"], 200.0, places=1)

        # 验证所有候选请求均完整保留路径、query 参数与 User-Agent
        good_reqs = [(u, ua) for u, ua in seen_requests if "good-mirror.example.com" in u]
        self.assertEqual(len(good_reqs), 1)
        self.assertEqual(
            good_reqs[0][0],
            "https://good-mirror.example.com/cdn/aliyun/client/subscribe?token=demo_tok&flag=meta",
        )
        self.assertEqual(good_reqs[0][1], "clash.meta")
        # ENC 密文与空 proxies 域名不得重复重试
        self.assertEqual(sum(1 for u, _ in seen_requests if "enc-body.example.com" in u), 1)
        self.assertEqual(sum(1 for u, _ in seen_requests if "empty-proxies.example.com" in u), 1)

    def test_mirror_to_gist_publishes_clean_provider_and_rewrites_clash_urls(self):
        """mirror_to_gist 生成干净明文 provider YAML，并动态把 clash / clash-mobile 的 provider URL 指向 Secret Gist raw URL。"""
        import build as build_module
        raw_nodes = [
            {"name": "剩余流量：240 GB", "type": "ss", "server": "127.0.0.1", "port": 1, "cipher": "aes-128-gcm", "password": "x"},
            {"name": "套餐到期：2027-12-20", "type": "ss", "server": "127.0.0.1", "port": 1, "cipher": "aes-128-gcm", "password": "x"},
            {"name": "官网：demo.invalid", "type": "ss", "server": "127.0.0.1", "port": 1, "cipher": "aes-128-gcm", "password": "x"},
            {"name": "🇭🇰 香港 Hysteria2 01", "type": "hysteria2", "server": "hk.demo.invalid", "port": 443, "password": "p1", "sni": "demo.invalid", "udp": True},
            {"name": "🇯🇵 日本 AnyTLS 01", "type": "anytls", "server": "jp.demo.invalid", "port": 8443, "password": "p2", "sni": "demo.invalid", "udp": True},
        ]
        profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "chain_all_relay_nodes": True,
                "custom_proxies": [
                    {"name": "🇺🇸 专属出口", "type": "socks5", "server": "198.51.100.10", "port": 1080}
                ],
            },
            "relays": {
                "subscriptions": [
                    {
                        "name": "vpn07",
                        "emoji": "⚡",
                        "id": "relay_vpn07_3",
                        "url": "https://primary.demo.invalid/cdn/aliyun/client/subscribe?token=tok&flag=meta",
                        "user_agent": "clash.meta",
                        "mirror_to_gist": True,
                    }
                ]
            },
        }
        cache_key = build_module._sub_cache_key(profile["relays"]["subscriptions"][0])
        build_module._SUBSCRIPTION_NODE_CACHE.clear()
        build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()
        build_module._SUBSCRIPTION_NODE_CACHE[cache_key] = raw_nodes
        try:
            ctx = build_module.prepare_runtime_context(
                profile,
                fetch_subs=True,
                inline_subs=True,
                gist_id="abc123gist",
                gist_meta={"owner": "DemoOwner", "files": {}},
            )
            self.assertIn("provider-relay_vpn07_3.yaml", ctx["mirrored_files"])
            mirrored = yaml.safe_load(ctx["mirrored_files"]["provider-relay_vpn07_3.yaml"])
            names = [p["name"] for p in mirrored["proxies"]]
            self.assertEqual(names, ["🇭🇰 香港 Hysteria2 01", "🇯🇵 日本 AnyTLS 01"])

            expected_raw_url = "https://gist.githubusercontent.com/DemoOwner/abc123gist/raw/provider-relay_vpn07_3.yaml"
            for client in ("clash", "clash-mobile"):
                cfg = build_clash_stash(self.clash_tpl, profile, client, runtime_ctx=ctx)
                prov = cfg["proxy-providers"]["relay_vpn07_3"]
                self.assertEqual(prov["url"], expected_raw_url)
                self.assertNotIn("header", prov)
                self.assertNotIn("headers", prov)
                # 离线 mihomo -t 全量校验（含 hysteria2 / anytls 链式组合）
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
                    yaml.dump(cfg, tmp, allow_unicode=True, sort_keys=False)
                    tmp_path = Path(tmp.name)
                try:
                    self.assertTrue(validate_with_mihomo(tmp_path), f"{client} mihomo -t 校验失败")
                finally:
                    tmp_path.unlink(missing_ok=True)
        finally:
            build_module._SUBSCRIPTION_NODE_CACHE.clear()
            build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()

    def test_mirror_to_gist_circuit_breaker_reuses_previous_gist_provider_when_all_domains_fail(self):
        """全部候选域名不可达时，自动回退沿用 Secret Gist 上次已发布的 provider 文件，绝不清空节点或崩溃。"""
        from unittest import mock
        import build as build_module
        cached_provider_yaml = yaml.safe_dump({
            "proxies": [
                {"name": "🇸🇬 新加坡 Hysteria2 01", "type": "hysteria2", "server": "sg.demo.invalid", "port": 443, "password": "p1", "sni": "demo.invalid", "udp": True},
                {"name": "🇺🇸 美国 AnyTLS 01", "type": "anytls", "server": "us.demo.invalid", "port": 8443, "password": "p2", "sni": "demo.invalid", "udp": True},
            ]
        }, allow_unicode=True, sort_keys=False)
        profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "chain_all_relay_nodes": True,
                "custom_proxies": [
                    {"name": "🇺🇸 专属出口", "type": "socks5", "server": "198.51.100.10", "port": 1080}
                ],
            },
            "relays": {
                "subscriptions": [
                    {
                        "name": "vpn07",
                        "emoji": "⚡",
                        "id": "relay_vpn07_3",
                        "url": "https://dead1.demo.invalid/sub?token=tok&flag=meta",
                        "fallback_domains": ["dead2.demo.invalid"],
                        "mirror_to_gist": True,
                    }
                ]
            },
        }
        gist_meta = {
            "owner": "DemoOwner",
            "files": {
                "provider-relay_vpn07_3.yaml": {
                    "truncated": False,
                    "content": cached_provider_yaml,
                }
            },
        }
        build_module._SUBSCRIPTION_NODE_CACHE.clear()
        build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()
        try:
            with mock.patch("urllib.request.urlopen", side_effect=TimeoutError("all dead")), \
                 mock.patch("time.sleep", return_value=None):
                ctx = build_module.prepare_runtime_context(
                    profile,
                    fetch_subs=True,
                    inline_subs=True,
                    gist_id="abc123gist",
                    gist_meta=gist_meta,
                )
                # 不应上传空文件覆盖 Gist；必须记录 reused 并保持 raw URL 指向 Gist
                self.assertEqual(ctx["mirrored_files"], {})
                self.assertEqual(ctx["mirrored_reused"].get("relay_vpn07_3"), "provider-relay_vpn07_3.yaml")
                expected_url = "https://gist.githubusercontent.com/DemoOwner/abc123gist/raw/provider-relay_vpn07_3.yaml"
                self.assertEqual(ctx["mirrored_provider_urls"].get("relay_vpn07_3"), expected_url)

                # Clash / Stash / Loon 均能无损继承回退节点
                clash = build_clash_stash(self.clash_tpl, profile, "clash", runtime_ctx=ctx)
                self.assertEqual(clash["proxy-providers"]["relay_vpn07_3"]["url"], expected_url)
                hidden_names = [p["name"] for p in clash["proxies"] if p["name"].startswith("🔗 ")]
                self.assertIn("🔗 [vpn07] 🇸🇬 新加坡 Hysteria2 01", hidden_names)

                stash = build_clash_stash(self.stash_tpl, profile, "stash", runtime_ctx=ctx)
                self.assertIn("[vpn07] 🇸🇬 新加坡 Hysteria2 01", [p["name"] for p in stash["proxies"]])

                loon = build_ini_based_client(self.loon_tpl, profile, "loon", runtime_ctx=ctx)
                self.assertIn("[vpn07] 🇸🇬 新加坡 Hysteria2 01 = Hysteria2,", loon)
                self.assertIn("[vpn07] 🇺🇸 美国 AnyTLS 01 = anytls,", loon)
        finally:
            build_module._SUBSCRIPTION_NODE_CACHE.clear()
            build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()

    def test_clash_and_mobile_align_official_quic_performance_params(self):
        """clash 与 clash-mobile 必须显式包含 QUIC/Hysteria2 速率与防 ECN 断流内核参数，且通过 mihomo -t。"""
        for client in ("clash", "clash-mobile"):
            with self.subTest(client=client):
                cfg = build_clash_stash(self.clash_tpl, {}, client)
                self.assertIs(cfg.get("unified-delay"), True)
                self.assertIs(cfg.get("tcp-concurrent"), True)
                self.assertEqual(cfg.get("keep-alive-interval"), 30)
                self.assertIs((cfg.get("experimental") or {}).get("quic-go-disable-ecn"), True)
                self.assertEqual((cfg.get("tun") or {}).get("stack"), "mixed")
                self.assertIs(cfg.get("ipv6"), False)
                ps_ns = (cfg.get("dns") or {}).get("proxy-server-nameserver") or []
                self.assertIn("https://223.5.5.5/dns-query", ps_ns)
                self.assertIn("https://1.12.12.12/dns-query", ps_ns)

                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
                    yaml.dump(cfg, tmp, allow_unicode=True, sort_keys=False)
                    tmp_path = Path(tmp.name)
                try:
                    self.assertTrue(validate_with_mihomo(tmp_path), f"{client} mihomo -t 校验失败")
                finally:
                    tmp_path.unlink(missing_ok=True)

    def test_cgnat_and_tun_exclude_cross_client_compatibility(self):
        """100.64.0.0/10 全 7 端默认直连且不抢占移动端 Tailscale；TUN 排除列表去重保序并正确隔离桌面与移动端。"""
        profile = {
            "network": {
                "tun_exclude_address": [
                    "198.51.100.10/32",
                    "203.0.113.20/32",
                    "198.51.100.10/32",
                    "10.144.144.0/24",
                    "10.155.155.0/24",
                    "100.64.0.0/10",
                ],
                "mobile_tun_exclude_remove": [
                    "10.144.144.0/24",
                    "100.64.0.0/10",
                ],
            },
            "custom_rules": {
                "direct": {
                    "rules": [
                        "IP-CIDR,198.51.100.10/32,no-resolve",
                        "IP-CIDR,203.0.113.20/32,no-resolve",
                    ]
                }
            },
            "diy_groups": [
                {
                    "name": "🕸️ Tailscale",
                    "type": "select",
                    "clients": ["clash-mobile", "stash", "loon"],
                    "proxies": [
                        {"name": "Tailscale", "type": "tailscale", "hostname": "m-clash", "clients": ["clash-mobile"]},
                        {"name": "Tailscale", "type": "tailscale", "hostname": "m-stash", "clients": ["stash"]},
                        {"name": "Tailscale", "type": "tailscale", "hostname": "m-loon", "clients": ["loon"]},
                    ],
                    "rules": ["IP-CIDR,100.64.0.0/10,no-resolve"],
                }
            ],
        }

        # 1. 桌面 Clash：去重保序，保留固定中继 + EasyTier + Tailscale CGNAT，且 ipv6 保持关闭
        clash = build_clash_stash(self.clash_tpl, profile, "clash")
        self.assertEqual(
            clash["tun"]["route-exclude-address"],
            [
                "198.51.100.10/32",
                "203.0.113.20/32",
                "10.144.144.0/24",
                "10.155.155.0/24",
                "100.64.0.0/10",
            ],
        )
        self.assertIs(clash["ipv6"], False)
        self.assertIn("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve", clash["rules"])
        self.assertIn("IP-CIDR,203.0.113.20/32,DIRECT,no-resolve", clash["rules"])

        # 2. 移动端 clash-mobile / stash：移除 10.144.144.0/24 与 100.64.0.0/10 排除，保留固定中继 IP
        for client, tpl in (("clash-mobile", self.clash_tpl), ("stash", self.stash_tpl)):
            cfg = build_clash_stash(tpl, profile, client)
            self.assertEqual(
                cfg["tun"]["route-exclude-address"],
                ["198.51.100.10/32", "203.0.113.20/32", "10.155.155.0/24"],
                f"{client} 未正确隔离移动端 TUN 排除网段",
            )
            self.assertIs(cfg["ipv6"], False)
            ts_rule = "IP-CIDR,100.64.0.0/10,🕸️ Tailscale,no-resolve"
            direct_rule = "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"
            self.assertLess(cfg["rules"].index(ts_rule), cfg["rules"].index(direct_rule))

            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
                yaml.dump(cfg, tmp, allow_unicode=True, sort_keys=False)
                tmp_path = Path(tmp.name)
            try:
                self.assertTrue(validate_with_mihomo(tmp_path), f"{client} mihomo -t 校验失败")
            finally:
                tmp_path.unlink(missing_ok=True)

        # 3. INI 四端：全部具备 100.64.0.0/10 默认直连规则，且 Loon 的置顶 Tailscale 规则优先命中
        for client, tpl in (
            ("surge", self.surge_tpl),
            ("loon", self.loon_tpl),
            ("shadowrocket", self.shadowrocket_tpl),
            ("qx", self.qx_tpl),
        ):
            out = build_ini_based_client(tpl, profile, client)
            section = "[filter_local]" if client == "qx" else "[Rule]"
            rules = out.split(section, 1)[1].splitlines()
            expected_cgnat = (
                "ip-cidr, 100.64.0.0/10, direct"
                if client == "qx"
                else "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"
            )
            expected_relay_direct = (
                "ip-cidr, 203.0.113.20/32, direct"
                if client == "qx"
                else "IP-CIDR,203.0.113.20/32,DIRECT,no-resolve"
            )
            self.assertIn(expected_cgnat, rules, f"{client} 缺少 100.64.0.0/10 直连规则")
            self.assertIn(expected_relay_direct, rules, f"{client} 缺少固定中继直连规则")
            if client == "loon":
                ts_rule = "IP-CIDR,100.64.0.0/10,🕸️ Tailscale,no-resolve"
                self.assertLess(rules.index(ts_rule), rules.index(expected_cgnat))

    def test_server_prefix_applies_to_domains_and_skips_ips(self):
        """server_prefix 仅给非 IP 域名 server 补齐前缀（如 app.），跳过 IP 与已有前缀，且镜像与内联端一致。"""
        import build as build_module

        raw_nodes = [
            {"name": "🇭🇰 香港 Hysteria2 01", "type": "hysteria2", "server": "hk.demo.invalid", "port": 443, "password": "p1", "sni": "demo.invalid", "udp": True},
            {"name": "🇯🇵 日本 已带前缀", "type": "hysteria2", "server": "app.jp.demo.invalid", "port": 443, "password": "p2", "sni": "demo.invalid", "udp": True},
            {"name": "🇺🇸 美国 IPv4 AnyTLS", "type": "anytls", "server": "198.51.100.8", "port": 8443, "password": "p3", "sni": "demo.invalid", "udp": True},
            {"name": "🇸🇬 新加坡 IPv6 AnyTLS", "type": "anytls", "server": "2001:db8::1", "port": 8443, "password": "p4", "sni": "demo.invalid", "udp": True},
        ]
        profile = {
            "relays": {
                "subscriptions": [
                    {
                        "name": "vpn07",
                        "emoji": "🛰️",
                        "id": "relay_vpn07_3",
                        "url": "https://primary.demo.invalid/cdn/aliyun/client/subscribe?token=tok&flag=meta",
                        "server_prefix": "app.",
                        "mirror_to_gist": True,
                    }
                ]
            }
        }
        cache_key = build_module._sub_cache_key(profile["relays"]["subscriptions"][0])
        build_module._SUBSCRIPTION_NODE_CACHE.clear()
        build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()
        build_module._SUBSCRIPTION_NODE_CACHE[cache_key] = raw_nodes
        try:
            ctx = build_module.prepare_runtime_context(
                profile,
                fetch_subs=True,
                inline_subs=True,
                gist_id="abc123gist",
                gist_meta={"owner": "DemoOwner", "files": {}},
            )
            mirrored = yaml.safe_load(ctx["mirrored_files"]["provider-relay_vpn07_3.yaml"])
            by_name = {p["name"]: p["server"] for p in mirrored["proxies"]}
            self.assertEqual(by_name["🇭🇰 香港 Hysteria2 01"], "app.hk.demo.invalid")
            self.assertEqual(by_name["🇯🇵 日本 已带前缀"], "app.jp.demo.invalid")
            self.assertEqual(by_name["🇺🇸 美国 IPv4 AnyTLS"], "198.51.100.8")
            self.assertEqual(by_name["🇸🇬 新加坡 IPv6 AnyTLS"], "2001:db8::1")

            stash = build_clash_stash(self.stash_tpl, profile, "stash", runtime_ctx=ctx)
            s_by_name = {p["name"]: p["server"] for p in stash["proxies"]}
            self.assertEqual(s_by_name["[vpn07] 🇭🇰 香港 Hysteria2 01"], "app.hk.demo.invalid")
            self.assertEqual(s_by_name["[vpn07] 🇯🇵 日本 已带前缀"], "app.jp.demo.invalid")
            self.assertEqual(s_by_name["[vpn07] 🇺🇸 美国 IPv4 AnyTLS"], "198.51.100.8")

            loon = build_ini_based_client(self.loon_tpl, profile, "loon", runtime_ctx=ctx)
            self.assertIn("[vpn07] 🇭🇰 香港 Hysteria2 01 = Hysteria2,app.hk.demo.invalid,443", loon)
            self.assertIn("[vpn07] 🇺🇸 美国 IPv4 AnyTLS = anytls,198.51.100.8,8443", loon)
        finally:
            build_module._SUBSCRIPTION_NODE_CACHE.clear()
            build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()

    def test_subscribe_api_dynamic_url_discovery_and_fallback(self):
        """subscribe_api 按 /health -> getSubscribe 实时发现新订阅域名并补齐 flag=meta；认证失败时平滑回退。"""
        import urllib.error
        from unittest import mock
        import build as build_module

        class _FakeResp:
            def __init__(self, body, status=200, headers=None):
                self._body = body.encode("utf-8") if isinstance(body, str) else body
                self.status = status
                self.headers = headers or {}

            def read(self):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        seen_urls = []
        seen_auth = []

        def fake_urlopen_ok(req, timeout=30):
            url = req.full_url
            seen_urls.append(url)
            auth = req.get_header("Authorization")
            if auth:
                seen_auth.append((url, auth))
            if url == "https://dead-api.example.com/health":
                raise TimeoutError("dead")
            if url == "https://alive-api.example.com/health":
                return _FakeResp("ok", status=200)
            if url == "https://alive-api.example.com/cdn/aliyun/user/getSubscribe":
                return _FakeResp(
                    '{"data": {"subscribe_url": "https://rotated-sub.example.com/v2/sub?token=fresh_tok"}}',
                    status=200,
                )
            if url == "https://rotated-sub.example.com/v2/sub?token=fresh_tok&flag=meta":
                good_yaml = yaml.safe_dump({
                    "proxies": [
                        {"name": "🇯🇵 新域名节点 01", "type": "hysteria2", "server": "jp.demo.invalid", "port": 443, "password": "p1", "sni": "demo.invalid", "udp": True}
                    ]
                }, allow_unicode=True, sort_keys=False)
                return _FakeResp(good_yaml, status=200)
            raise AssertionError(f"意外访问 URL: {url}")

        sub = {
            "name": "vpn07",
            "url": "https://dead-api.example.com/cdn/aliyun/client/subscribe?token=old_tok&flag=meta",
            "user_agent": "clash.meta",
            "fallback_domains": ["alive-api.example.com"],
            "subscribe_api": {
                "path": "/cdn/aliyun/user/getSubscribe",
                "health_path": "/health",
                "auth_header": "Bearer demo-token-xyz",
            },
        }
        build_module._SUBSCRIPTION_NODE_CACHE.clear()
        build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()
        try:
            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen_ok), \
                 mock.patch("time.sleep", return_value=None):
                nodes = build_module.fetch_subscription_nodes(sub, timeout=10)
            self.assertEqual([n["name"] for n in nodes], ["🇯🇵 新域名节点 01"])
            self.assertIn("https://rotated-sub.example.com/v2/sub?token=fresh_tok&flag=meta", seen_urls)
            self.assertEqual(
                seen_auth,
                [("https://alive-api.example.com/cdn/aliyun/user/getSubscribe", "Bearer demo-token-xyz")],
            )
        finally:
            build_module._SUBSCRIPTION_NODE_CACHE.clear()
            build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()

        # 动态接口 401 时必须平滑回退到 fallback_urls / fallback_domains
        def fake_urlopen_fallback(req, timeout=30):
            url = req.full_url
            if url.endswith("/health"):
                return _FakeResp("ok", status=200)
            if url.endswith("/getSubscribe"):
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)
            if "dead-api.example.com" in url:
                raise TimeoutError("primary dead")
            if "alive-api.example.com" in url:
                good_yaml = yaml.safe_dump({
                    "proxies": [
                        {"name": "🇭🇰 回退节点 01", "type": "hysteria2", "server": "hk.demo.invalid", "port": 443, "password": "p1", "sni": "demo.invalid", "udp": True}
                    ]
                }, allow_unicode=True, sort_keys=False)
                return _FakeResp(good_yaml, status=200)
            raise AssertionError(f"意外访问 URL: {url}")

        build_module._SUBSCRIPTION_NODE_CACHE.clear()
        build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()
        try:
            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen_fallback), \
                 mock.patch("time.sleep", return_value=None):
                nodes_fb = build_module.fetch_subscription_nodes(sub, timeout=10)
            self.assertEqual([n["name"] for n in nodes_fb], ["🇭🇰 回退节点 01"])
        finally:
            build_module._SUBSCRIPTION_NODE_CACHE.clear()
            build_module._SUBSCRIPTION_TRAFFIC_CACHE.clear()

    def test_provider_interval_defaults_and_override(self):
        """mirror_to_gist 默认 1800s 刷新间隔，支持 provider_interval 覆盖，普通订阅保持 86400s。"""
        import build as build_module

        profile = {
            "relays": {
                "subscriptions": [
                    {"name": "normal", "url": "https://normal.demo.invalid/sub"},
                    {"name": "mirrored_default", "id": "m_def", "url": "https://m1.demo.invalid/sub", "mirror_to_gist": True},
                    {"name": "mirrored_custom", "id": "m_cus", "url": "https://m2.demo.invalid/sub", "mirror_to_gist": True, "provider_interval": 900},
                ]
            }
        }
        ctx = {
            "mirrored_provider_urls": {
                "m_def": "https://gist.githubusercontent.com/Demo/abc/raw/provider-m_def.yaml",
                "m_cus": "https://gist.githubusercontent.com/Demo/abc/raw/provider-m_cus.yaml",
            }
        }
        cfg = build_clash_stash(self.clash_tpl, profile, "clash", runtime_ctx=ctx)
        provs = cfg["proxy-providers"]
        self.assertEqual(provs["normal_1"]["interval"], 86400)
        self.assertEqual(provs["m_def"]["interval"], 1800)
        self.assertEqual(provs["m_cus"]["interval"], 900)

    def test_quic_udp_443_blocking_and_whitelist_order(self):
        """全 7 端必须封堵 HTTP/3 (QUIC / UDP 443) 强制回落 TCP h2，且不破坏私网/国内/Steam/Tailscale/Reddit/Cloudflare 规则。"""
        profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "custom_proxies": [
                    {
                        "name": "🇺🇸 模拟住宅 SOCKS5",
                        "type": "socks5",
                        "server": "198.51.100.1",
                        "port": 1080,
                        "udp": False,
                    },
                    {
                        "name": "🇺🇸 模拟住宅 HTTP",
                        "type": "http",
                        "server": "198.51.100.2",
                        "port": 8080,
                    },
                ],
            },
            "relays": {
                "subscriptions": [
                    {"name": "测试机场", "emoji": "✈️", "url": "https://sub.example.invalid/sub"}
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
                },
            },
            "custom_rules": {
                "direct": {"rules": ["DOMAIN-SUFFIX,corp-cn.example"]},
            },
            "diy_groups": [
                {
                    "name": "🕸️ Tailscale",
                    "type": "select",
                    "clients": ["clash-mobile", "stash", "loon"],
                    "proxies": [
                        {"name": "Tailscale", "type": "tailscale", "hostname": "m-clash", "clients": ["clash-mobile"]},
                        {"name": "Tailscale", "type": "tailscale", "hostname": "m-stash", "clients": ["stash"]},
                        {"name": "Tailscale", "type": "tailscale", "hostname": "m-loon", "clients": ["loon"]},
                    ],
                    "rules": ["IP-CIDR,100.64.0.0/10,no-resolve"],
                }
            ],
        }

        # 1. Clash / Clash-Mobile / Stash：AND,((NETWORK,UDP),(DST-PORT,443)),REJECT 且全部通过 mihomo -t
        clash_quic_rule = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
        for client, tpl in (
            ("clash", self.clash_tpl),
            ("clash-mobile", self.clash_tpl),
            ("stash", self.stash_tpl),
        ):
            with self.subTest(client=client):
                cfg = build_clash_stash(tpl, profile, client)
                rules = cfg["rules"]
                self.assertEqual(rules.count(clash_quic_rule), 1, f"{client} 缺少或重复 QUIC 封堵规则")
                q_idx = rules.index(clash_quic_rule)

                # 白名单/私网/Tailscale CGNAT/Steam 回环/国内直连必须在 QUIC 封堵之前
                before_quic = [
                    "DOMAIN-SUFFIX,corp-cn.example,DIRECT",
                    "DOMAIN-SUFFIX,local,DIRECT",
                    "DOMAIN,steamloopback.host,DIRECT",
                    "DOMAIN,localhost,DIRECT",
                    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
                    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
                    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
                    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
                    "DOMAIN-SUFFIX,baimaodm.com,DIRECT",
                    "DOMAIN-SUFFIX,sorani.net,DIRECT",
                ]
                if client in ("clash-mobile", "stash"):
                    before_quic.insert(0, "IP-CIDR,100.64.0.0/10,🕸️ Tailscale,no-resolve")
                for rule in before_quic:
                    self.assertIn(rule, rules, f"{client} 缺少直连/白名单规则: {rule}")
                    self.assertLess(rules.index(rule), q_idx, f"{client} {rule} 必须位于 QUIC 封堵之前")

                # 海外出口、Cloudflare、Reddit、Tailscale 控制面、Steam 规则集与 MATCH 均位于 QUIC 封堵之后
                after_quic = [
                    "DOMAIN-SUFFIX,tailscale.com,🌐 海外服务",
                    "DOMAIN-SUFFIX,tailscale.io,🌐 海外服务",
                    "DOMAIN-SUFFIX,claude.ai,🇺🇸 海外出口",
                    "DOMAIN,api.cloudflare.com,🌐 海外服务",
                    "DOMAIN-SUFFIX,cloudflare.com,🇺🇸 海外出口",
                    "DOMAIN-SUFFIX,reddit.com,🇺🇸 海外出口",
                    "DOMAIN-SUFFIX,redditstatic.com,🇺🇸 海外出口",
                    "RULE-SET,claude-citadel-steam,🎮 Steam",
                    "RULE-SET,claude-citadel-gfw,🌐 海外服务",
                    "MATCH,🇺🇸 海外出口",
                ]
                for rule in after_quic:
                    self.assertIn(rule, rules, f"{client} 缺少规则: {rule}")
                    self.assertGreater(rules.index(rule), q_idx, f"{client} {rule} 必须位于 QUIC 封堵之后")
                self.assertLess(
                    rules.index("DOMAIN,api.cloudflare.com,🌐 海外服务"),
                    rules.index("DOMAIN-SUFFIX,cloudflare.com,🇺🇸 海外出口"),
                )

                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
                    yaml.dump(cfg, tmp, allow_unicode=True, sort_keys=False)
                    tmp_path = Path(tmp.name)
                try:
                    self.assertTrue(validate_with_mihomo(tmp_path), f"{client} mihomo -t 校验失败")
                finally:
                    tmp_path.unlink(missing_ok=True)

        # 2. Surge / Shadowrocket / Loon：AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT
        ini_quic_rule = "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT"
        for client, tpl in (
            ("surge", self.surge_tpl),
            ("shadowrocket", self.shadowrocket_tpl),
            ("loon", self.loon_tpl),
        ):
            with self.subTest(client=client):
                out = build_ini_based_client(tpl, profile, client)
                rules = [
                    line.strip()
                    for line in out.split("[Rule]", 1)[1].splitlines()
                    if line.strip() and not line.strip().startswith("#")
                ]
                self.assertEqual(rules.count(ini_quic_rule), 1, f"{client} 缺少或重复 QUIC 封堵规则")
                q_idx = rules.index(ini_quic_rule)

                before_quic = [
                    "DOMAIN-SUFFIX,corp-cn.example,DIRECT",
                    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
                    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
                    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
                    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
                    "DOMAIN-SUFFIX,baimaodm.com,DIRECT",
                    "DOMAIN-SUFFIX,sorani.net,DIRECT",
                ]
                if client == "loon":
                    before_quic.insert(0, "IP-CIDR,100.64.0.0/10,🕸️ Tailscale,no-resolve")
                for rule in before_quic:
                    self.assertIn(rule, rules, f"{client} 缺少直连/白名单规则: {rule}")
                    self.assertLess(rules.index(rule), q_idx, f"{client} {rule} 必须位于 QUIC 封堵之前")

                after_quic = [
                    "DOMAIN-SUFFIX,tailscale.com,🌐 海外服务",
                    "DOMAIN,api.cloudflare.com,🌐 海外服务",
                    "DOMAIN-SUFFIX,cloudflare.com,🇺🇸 海外出口",
                    "DOMAIN-SUFFIX,reddit.com,🇺🇸 海外出口",
                    "DOMAIN-SUFFIX,redditstatic.com,🇺🇸 海外出口",
                ]
                for rule in after_quic:
                    self.assertIn(rule, rules, f"{client} 缺少规则: {rule}")
                    self.assertGreater(rules.index(rule), q_idx, f"{client} {rule} 必须位于 QUIC 封堵之后")
                self.assertLess(
                    rules.index("DOMAIN,api.cloudflare.com,🌐 海外服务"),
                    rules.index("DOMAIN-SUFFIX,cloudflare.com,🇺🇸 海外出口"),
                )

        # 3. Quantumult X：[general] udp_drop_list 同时包含 STUN、QUIC 与 443
        qx_out = build_ini_based_client(self.qx_tpl, profile, "qx")
        general_block = qx_out.split("[general]", 1)[1].split("[server_local]", 1)[0]
        self.assertIn("fallback_udp_policy = reject", general_block)
        self.assertIn("udp_drop_list = STUN, QUIC, 443", general_block)
        self.assertIn("host, api.cloudflare.com, 🌐 海外服务", qx_out)
        self.assertIn("host-suffix, cloudflare.com, 🇺🇸 海外出口", qx_out)
        self.assertIn("host-suffix, reddit.com, 🇺🇸 海外出口", qx_out)
        self.assertIn("host-suffix, redditstatic.com, 🇺🇸 海外出口", qx_out)

    def test_include_relay_exits_and_relay_custom_clients_filtering(self):
        """relays.custom_proxies 遵守 clients 过滤，include_relay_exits 轻量引用不重复定义且不触发假链式展开。"""
        from unittest import mock
        import build as build_module

        vless_name = "🇺🇸 自建美西直连"
        clash_only_name = "🇯🇵 仅Clash直连"
        profile = {
            "claude_exits": {
                "use_relay_chain": True,
                "chain_all_relay_nodes": True,
                "custom_proxies": [
                    {
                        "name": "波特兰 SOCKS5",
                        "type": "socks5",
                        "server": "198.51.100.1",
                        "port": 1080,
                    }
                ],
                "include_relay_exits": [vless_name, clash_only_name, "不存在的节点"],
            },
            "relays": {
                "exclude_from_auto": ["Amy"],
                "subscriptions": [
                    {"name": "猫咪云", "emoji": "🐱", "url": "https://sub.example.invalid/miaona"},
                ],
                "custom_proxies": [
                    {
                        "name": vless_name,
                        "type": "vless",
                        "server": "203.0.113.10",
                        "port": 443,
                        "uuid": "00000000-0000-4000-8000-000000000001",
                        "network": "tcp",
                        "tls": True,
                        "udp": True,
                        "flow": "xtls-rprx-vision",
                        "servername": "www.example.com",
                        "client-fingerprint": "chrome",
                        "reality-opts": {
                            "public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "short-id": "01234567",
                        },
                        "clients": ["clash", "clash-mobile", "stash", "loon"],
                    },
                    {
                        "name": "[Amy] 🇭🇰 香港 01",
                        "type": "ss",
                        "server": "198.51.100.2",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "test-password",
                    },
                    {
                        "name": clash_only_name,
                        "type": "ss",
                        "server": "198.51.100.5",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "test-password",
                        "clients": ["clash"],
                    },
                ],
            },
            "diy_groups": [
                {
                    "name": "🕹️ Game",
                    "type": "select",
                    "include_relay_nodes": True,
                    "proxies": ["🐱 猫咪云", "🔀 中转节点", "🇺🇸 海外出口", "DIRECT"],
                    "rules": ["DST-PORT,3333"],
                }
            ],
        }
        fake_nodes = [
            {"name": "香港-01", "type": "ss", "server": "198.51.100.3", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
            {"name": "日本-01", "type": "ss", "server": "198.51.100.4", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
        ]

        # 1. Clash / Clash-Mobile / Stash：单一源定义、零假链式展开、全 6 组入组并通过 mihomo -t
        with mock.patch.object(build_module, "fetch_subscription_nodes", return_value=fake_nodes):
            for client, tpl in (
                ("clash", self.clash_tpl),
                ("clash-mobile", self.clash_tpl),
                ("stash", self.stash_tpl),
            ):
                with self.subTest(client=client):
                    cfg = build_clash_stash(tpl, profile, client)
                    vless_defs = [p for p in cfg["proxies"] if p.get("name") == vless_name]
                    self.assertEqual(len(vless_defs), 1, f"{client} 必须且仅能写入一条 VLESS 定义")
                    self.assertNotIn("clients", vless_defs[0])
                    self.assertNotIn("dialer-proxy", vless_defs[0])

                    all_proxy_names = [p["name"] for p in cfg["proxies"]]
                    self.assertEqual(
                        [n for n in all_proxy_names if n.endswith(f"→ {vless_name}")],
                        [],
                        f"{client} 不得对 include_relay_exits 展开假链式组合",
                    )

                    groups = {g["name"]: g for g in cfg["proxy-groups"]}
                    for forbidden_grp in (
                        f"⚡ {vless_name} 自动择优",
                        f"🛟 {vless_name} Fallback",
                        f"📍 {vless_name} 链路",
                    ):
                        self.assertNotIn(forbidden_grp, groups)

                    # 现有 claude_exits.custom_proxies 链路组合保持完整，末尾附加轻量引用节点
                    expected_exit = [
                        "波特兰 SOCKS5",
                        "⚡ 波特兰 SOCKS5 自动择优",
                        "🛟 波特兰 SOCKS5 Fallback",
                        "📍 波特兰 SOCKS5 链路",
                        vless_name,
                    ]
                    if client == "clash":
                        expected_exit.append(clash_only_name)
                    self.assertEqual(groups["🇺🇸 海外出口"]["proxies"], expected_exit)
                    self.assertNotIn("不存在的节点", groups["🇺🇸 海外出口"]["proxies"])
                    self.assertIn(f"[猫咪云] 香港-01 → 波特兰 SOCKS5", groups["📍 波特兰 SOCKS5 链路"]["proxies"])

                    # 6 大目标策略组均包含单一源 VLESS 节点
                    for target_group in (
                        "🇺🇸 海外出口",
                        "🔀 中转节点",
                        "🇺🇸 美国节点",
                        "⚡ 自动择优",
                        "🛟 Fallback",
                        "🕹️ Game",
                    ):
                        self.assertIn(
                            vless_name,
                            groups[target_group].get("proxies") or [],
                            f"{client} 的 {target_group} 缺少 {vless_name}",
                        )

                    # clients 过滤：clash-only 节点仅出现在 clash，不得泄漏或留悬空引用到 clash-mobile / stash
                    if client == "clash":
                        self.assertIn(clash_only_name, all_proxy_names)
                        self.assertIn(clash_only_name, groups["🕹️ Game"]["proxies"])
                    else:
                        self.assertNotIn(clash_only_name, all_proxy_names)
                        self.assertNotIn(clash_only_name, groups["🇺🇸 海外出口"]["proxies"])
                        self.assertNotIn(clash_only_name, groups["🔀 中转节点"]["proxies"])
                        self.assertNotIn(clash_only_name, groups["🕹️ Game"]["proxies"])
                        self.assertNotIn(f"{clash_only_name} → 波特兰 SOCKS5", all_proxy_names)

                    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
                        yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
                        tmp_path = Path(f.name)
                    try:
                        self.assertTrue(validate_with_mihomo(tmp_path), f"{client} 未通过 mihomo -t 校验")
                    finally:
                        tmp_path.unlink(missing_ok=True)

        # 2. Loon：渲染单条 VLESS Reality 行并同时纳入 🇺🇸 海外出口 与 🇺🇸 美国节点，不写入 [Proxy Chain]
        loon_out = build_ini_based_client(self.loon_tpl, profile, "loon")
        proxy_section = loon_out.split("[Proxy]\n", 1)[1].split("\n[", 1)[0]
        vless_lines = [line for line in proxy_section.splitlines() if line.startswith(f"{vless_name} = ")]
        self.assertEqual(len(vless_lines), 1)
        self.assertIn("VLESS,203.0.113.10,443,", vless_lines[0])
        self.assertIn("public-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", vless_lines[0])
        self.assertIn("short-id=01234567", vless_lines[0])
        self.assertIn(f"🇺🇸 海外出口 = select,波特兰 SOCKS5, {vless_name}", loon_out)
        self.assertIn(f"🇺🇸 美国节点 = select,{vless_name}", loon_out)
        chain_section = loon_out.split("[Proxy Chain]\n", 1)[1].split("\n[", 1)[0]
        self.assertIn("波特兰 SOCKS5 = 🔀 中转节点", chain_section)
        self.assertNotIn(vless_name, chain_section)
        self.assertNotIn(clash_only_name, loon_out)
        self.assertNotIn("不存在的节点", loon_out)

        # 3. Surge / Shadowrocket / Quantumult X：遵守 clients 过滤，不渲染无效 vless 行也不留悬空引用
        for client, tpl in (
            ("surge", self.surge_tpl),
            ("shadowrocket", self.shadowrocket_tpl),
            ("qx", self.qx_tpl),
        ):
            with self.subTest(client=client):
                out = build_ini_based_client(tpl, profile, client)
                self.assertNotIn(vless_name, out, f"{client} 不应渲染或引用 {vless_name}")
                self.assertNotIn("vless", out.lower(), f"{client} 不应渲染无效 vless 行")
                self.assertNotIn(clash_only_name, out, f"{client} 不应包含 clash-only 节点")
                self.assertNotIn("不存在的节点", out)
                self.assertIn("波特兰 SOCKS5", out)

    def test_include_relay_exits_without_claude_custom_proxies(self):
        """未配置 claude_exits.custom_proxies 时，仅靠 include_relay_exits 也能独立撑起 🇺🇸 海外出口且不留悬空引用。"""
        vless_name = "🇺🇸 自建美西直连"
        profile = {
            "claude_exits": {
                "chain_all_relay_nodes": True,
                "custom_proxies": [],
                "include_relay_exits": [vless_name],
            },
            "relays": {
                "custom_proxies": [
                    {
                        "name": vless_name,
                        "type": "vless",
                        "server": "203.0.113.10",
                        "port": 443,
                        "uuid": "00000000-0000-4000-8000-000000000001",
                        "network": "tcp",
                        "tls": True,
                        "udp": True,
                        "flow": "xtls-rprx-vision",
                        "servername": "www.example.com",
                        "client-fingerprint": "chrome",
                        "reality-opts": {
                            "public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "short-id": "01234567",
                        },
                        "clients": ["clash", "clash-mobile", "stash", "loon"],
                    }
                ]
            },
        }

        for client, tpl in (
            ("clash", self.clash_tpl),
            ("clash-mobile", self.clash_tpl),
            ("stash", self.stash_tpl),
        ):
            with self.subTest(client=client):
                cfg = build_clash_stash(tpl, profile, client)
                groups = {g["name"]: g for g in cfg["proxy-groups"]}
                self.assertEqual(groups["🇺🇸 海外出口"]["proxies"], [vless_name])
                self.assertEqual(len([p for p in cfg["proxies"] if p["name"] == vless_name]), 1)
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
                    yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
                    tmp_path = Path(f.name)
                try:
                    self.assertTrue(validate_with_mihomo(tmp_path))
                finally:
                    tmp_path.unlink(missing_ok=True)

        loon_out = build_ini_based_client(self.loon_tpl, profile, "loon")
        self.assertIn(f"🇺🇸 海外出口 = select,{vless_name}", loon_out)

        for client, tpl, expected_exit_line in (
            ("surge", self.surge_tpl, "🇺🇸 海外出口 = select, DIRECT"),
            ("shadowrocket", self.shadowrocket_tpl, "🇺🇸 海外出口 = select,DIRECT"),
            ("qx", self.qx_tpl, "static=🇺🇸 海外出口, direct"),
        ):
            with self.subTest(client=client):
                out = build_ini_based_client(tpl, profile, client)
                self.assertNotIn(vless_name, out)
                self.assertIn(expected_exit_line, out)

    def test_diy_group_string_ref_filters_unrendered_relay_custom_and_keeps_normal_refs(self):
        """diy_groups 字符串引用 relays.custom_proxies 时过滤未渲染悬空名、保留普通组引用，且与 use+filter 共存。"""
        from unittest import mock
        import build as build_module

        vless_raw = "[DediOne] 🇺🇸 美国洛杉矶,直连"
        vless_loon = build_module.sanitize_loon_name(vless_raw)
        clash_only_name = "[ClashOnly] 🇯🇵 专属直连"
        profile = {
            "claude_exits": {
                "chain_all_relay_nodes": True,
                "custom_proxies": [
                    {"name": "波特兰 SOCKS5", "type": "socks5", "server": "198.51.100.1", "port": 1080}
                ],
                "include_relay_exits": [vless_raw],
            },
            "relays": {
                "inline_subscription_nodes": True,
                "subscriptions": [
                    {"name": "miaona", "emoji": "🐱", "url": "https://sub.example.invalid/miaona"},
                ],
                "custom_proxies": [
                    {
                        "name": vless_raw,
                        "type": "vless",
                        "server": "203.0.113.10",
                        "port": 443,
                        "uuid": "00000000-0000-4000-8000-000000000001",
                        "network": "tcp",
                        "tls": True,
                        "udp": True,
                        "flow": "xtls-rprx-vision",
                        "servername": "www.example.com",
                        "client-fingerprint": "chrome",
                        "reality-opts": {
                            "public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "short-id": "01234567",
                        },
                        "clients": ["clash", "clash-mobile", "stash", "loon"],
                    },
                    {
                        "name": clash_only_name,
                        "type": "ss",
                        "server": "198.51.100.5",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "test-password",
                        "clients": ["clash"],
                    },
                ],
            },
            "diy_groups": [
                {
                    "name": "🕹️ Game",
                    "type": "select",
                    "include_relay_nodes": True,
                    "proxies": [vless_raw, "🔀 中转节点", "🇺🇸 海外出口", "DIRECT"],
                    "rules": ["DST-PORT,3333"],
                },
                {
                    "name": "✅ E7 可用",
                    "type": "select",
                    "mount_to": "🕹️ Game",
                    "use": ["miaona"],
                    "filter": "香港|日本",
                    "proxies": [vless_raw, clash_only_name],
                },
            ],
        }
        fake_nodes = [
            {"name": "🇭🇰 香港 01", "type": "ss", "server": "198.51.100.11", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
            {"name": "🇸🇬 新加坡 01", "type": "ss", "server": "198.51.100.12", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
        ]

        with mock.patch.object(build_module, "fetch_subscription_nodes", return_value=fake_nodes):
            # 1. Clash / Clash-Mobile / Stash：VLESS 位于 ✅ E7 可用 proxies 首位且与 use 过滤共存，未渲染节点不留悬空引用
            for client, tpl in (
                ("clash", self.clash_tpl),
                ("clash-mobile", self.clash_tpl),
                ("stash", self.stash_tpl),
            ):
                with self.subTest(client=client):
                    cfg = build_clash_stash(tpl, profile, client)
                    groups = {g["name"]: g for g in cfg["proxy-groups"]}
                    e7 = groups["✅ E7 可用"]
                    game = groups["🕹️ Game"]
                    self.assertEqual(game["proxies"][0], "✅ E7 可用")
                    self.assertEqual(e7["proxies"][0], vless_raw)

                    if client == "clash":
                        self.assertEqual(e7["proxies"], [vless_raw, clash_only_name])
                        self.assertEqual(e7["use"], ["miaona_1"])
                        self.assertEqual(e7["filter"], "香港|日本")
                    elif client == "clash-mobile":
                        self.assertEqual(e7["proxies"], [vless_raw])
                        self.assertNotIn(clash_only_name, e7["proxies"])
                        self.assertEqual(e7["use"], ["miaona_1"])
                        self.assertEqual(e7["filter"], "香港|日本")
                    else:
                        # Stash 内联订阅节点：VLESS 居首，后面共存过滤命中的 [miaona] 🇭🇰 香港 01，排除未命中的新加坡与未渲染 clash-only
                        self.assertEqual(e7["proxies"], [vless_raw, "[miaona] 🇭🇰 香港 01"])
                        self.assertNotIn("[miaona] 🇸🇬 新加坡 01", e7["proxies"])
                        self.assertNotIn(clash_only_name, e7["proxies"])

                    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".yaml", delete=False) as f:
                        yaml.dump(cfg, f, allow_unicode=True, sort_keys=False)
                        tmp_path = Path(f.name)
                    try:
                        self.assertTrue(validate_with_mihomo(tmp_path), f"{client} 未通过 mihomo -t 校验")
                    finally:
                        tmp_path.unlink(missing_ok=True)

            # 2. Loon：使用 sanitize 后的名称排在 ✅ E7 可用 首位，且共存于内联订阅过滤结果，跳过 clash-only
            loon_out = build_ini_based_client(self.loon_tpl, profile, "loon")
            self.assertIn(f"✅ E7 可用 = select, {vless_loon}, [miaona] 🇭🇰 香港 01", loon_out)
            self.assertIn(f"🕹️ Game = select, ✅ E7 可用, {vless_loon}, 🔀 中转节点, 🇺🇸 海外出口, DIRECT", loon_out)
            self.assertNotIn(clash_only_name, loon_out)
            self.assertNotIn("[miaona] 🇸🇬 新加坡 01", loon_out.split("✅ E7 可用 =", 1)[1].splitlines()[0])

            # 3. Surge / Shadowrocket / Quantumult X：不留悬空引用，且普通策略组引用（🔀 中转节点 / 🇺🇸 海外出口 / DIRECT）保持完整
            for client, tpl in (
                ("surge", self.surge_tpl),
                ("shadowrocket", self.shadowrocket_tpl),
                ("qx", self.qx_tpl),
            ):
                with self.subTest(client=client):
                    out = build_ini_based_client(tpl, profile, client)
                    self.assertNotIn(vless_raw, out)
                    self.assertNotIn(vless_loon, out)
                    self.assertNotIn(clash_only_name, out)
                    self.assertNotIn("✅ E7 可用", out)
                    if client == "qx":
                        self.assertIn("static=🕹️ Game, 🔀 中转节点, 🇺🇸 海外出口, direct", out)
                    else:
                        self.assertIn("🕹️ Game = select, 🔀 中转节点, 🇺🇸 海外出口, DIRECT", out)

    def test_plan_b_failover_protocol_tiers_dead_sub_exclusion_and_mirror_update_group(self):
        """方案 B：耗尽/过期订阅踢出自动池、镜像订阅走 🔄 订阅更新、协议分层自动组与 Fallback 固定顺序且零 Amy。"""
        from unittest import mock
        import build as build_module

        direct_node_name = "[DirectVPS] 🇺🇸 美国直连"
        profile = {
            "relays": {
                "order": ["vpn07", "miaona", "expired_air", "Amy"],
                "exclude_from_auto": ["Amy"],
                "subscriptions": [
                    {
                        "name": "vpn07",
                        "emoji": "🛰️",
                        "id": "relay_vpn07_3",
                        "url": "https://primary.demo.invalid/sub?token=tok",
                        "mirror_to_gist": True,
                    },
                    {
                        "name": "miaona",
                        "emoji": "🐱",
                        "url": "https://miaona.demo.invalid/sub?token=tok2",
                    },
                    {
                        "name": "expired_air",
                        "emoji": "⏰",
                        "url": "https://expired.demo.invalid/sub?token=tok3",
                    },
                ],
                "custom_proxies": [
                    {
                        "name": "[Amy] 🇭🇰 香港 01",
                        "type": "anytls",
                        "server": "amy.demo.invalid",
                        "port": 443,
                        "password": "pw",
                    },
                    {
                        "name": direct_node_name,
                        "type": "ss",
                        "server": "198.51.100.77",
                        "port": 8388,
                        "cipher": "aes-256-gcm",
                        "password": "pw",
                        "clients": ["clash", "clash-mobile", "stash", "loon"],
                    },
                ],
            }
        }
        ctx = {
            "effective_order": ["vpn07", "miaona", "expired_air", "amy"],
            "traffic_map": {
                "vpn07": {"used_gb": 10.0, "remaining_gb": 190.0, "total_gb": 200.0, "exhausted": False, "expired": False},
                "miaona": {"used_gb": 100.0, "remaining_gb": 0.0, "total_gb": 100.0, "exhausted": True, "expired": False},
                "expired_air": {"used_gb": 20.0, "remaining_gb": 80.0, "total_gb": 100.0, "exhausted": False, "expired": True},
            },
            "mirrored_provider_urls": {
                "relay_vpn07_3": "https://gist.githubusercontent.com/DemoOwner/abc123/raw/provider-relay_vpn07_3.yaml",
            },
            "inline_subs": False,
        }

        for client in ("clash", "clash-mobile"):
            with self.subTest(client=client):
                cfg = build_clash_stash(self.clash_tpl, profile, client, runtime_ctx=ctx)
                provs = cfg["proxy-providers"]
                groups = {g["name"]: g for g in cfg["proxy-groups"]}

                # 1. 镜像订阅走 🔄 订阅更新，非镜像保持 DIRECT
                self.assertEqual(provs["relay_vpn07_3"]["proxy"], "🔄 订阅更新")
                self.assertEqual(provs["miaona_2"]["proxy"], "DIRECT")
                self.assertEqual(provs["expired_air_3"]["proxy"], "DIRECT")

                # 2. 🔄 订阅更新 仅含 DIRECT + 静态直连，无 use、无 Amy、hidden: true、max-failed-times: 2
                upd = groups["🔄 订阅更新"]
                self.assertEqual(upd["type"], "fallback")
                self.assertIs(upd["hidden"], True)
                self.assertNotIn("use", upd)
                self.assertEqual(upd["proxies"], ["DIRECT", direct_node_name])
                self.assertEqual(upd["url"], "https://www.gstatic.com/generate_204")
                self.assertEqual(upd["expected-status"], "204")
                self.assertEqual(upd["interval"], 60)
                self.assertEqual(upd["timeout"], 3000)
                self.assertEqual(upd["max-failed-times"], 2)

                # 3. 耗尽 miaona_2 与过期 expired_air_3 不入自动池，但保留在手动中转组与地区组
                self.assertEqual(groups["🔀 中转节点"]["use"], ["relay_vpn07_3", "miaona_2", "expired_air_3"])
                self.assertEqual(groups["⚡ 自动择优"]["use"], ["relay_vpn07_3"])
                self.assertEqual(groups["⚡ 中转 TCP 择优"]["use"], ["relay_vpn07_3"])
                self.assertEqual(groups["⚡ 中转 Hy2 择优"]["use"], ["relay_vpn07_3"])

                # 4. 协议分层自动组精确参数
                tcp_grp = groups["⚡ 中转 TCP 择优"]
                self.assertEqual(tcp_grp["type"], "url-test")
                self.assertEqual(tcp_grp["exclude-type"], "hysteria2")
                self.assertEqual(tcp_grp["interval"], 60)
                self.assertEqual(tcp_grp["timeout"], 3000)
                self.assertEqual(tcp_grp["tolerance"], 80)
                self.assertEqual(tcp_grp["max-failed-times"], 2)

                hy2_grp = groups["⚡ 中转 Hy2 择优"]
                self.assertEqual(hy2_grp["type"], "url-test")
                self.assertEqual(hy2_grp["exclude-type"], "anytls|vless|ss|vmess|trojan")
                self.assertIs(hy2_grp["lazy"], True)
                self.assertEqual(hy2_grp["interval"], 120)
                self.assertEqual(hy2_grp["timeout"], 3000)
                self.assertEqual(hy2_grp["tolerance"], 100)
                self.assertEqual(hy2_grp["max-failed-times"], 2)

                # 5. Fallback 固定三层顺序，无 use，无 Amy，且不新增额外业务组
                fb = groups["🛟 Fallback"]
                self.assertEqual(fb["type"], "fallback")
                self.assertNotIn("use", fb)
                self.assertEqual(fb["proxies"], ["⚡ 中转 TCP 择优", "⚡ 中转 Hy2 择优", direct_node_name])
                self.assertEqual(fb["interval"], 60)
                self.assertEqual(fb["timeout"], 3000)
                self.assertEqual(fb["max-failed-times"], 2)

                for forbidden_group in ("🛠️ Dev/GitHub", "🛟 Dev Fallback"):
                    self.assertNotIn(forbidden_group, groups)
                for auto_name in ("⚡ 自动择优", "⚡ 中转 TCP 择优", "⚡ 中转 Hy2 择优", "🛟 Fallback", "🔄 订阅更新"):
                    g = groups[auto_name]
                    self.assertFalse(
                        any("amy" in str(x).lower() for x in (g.get("proxies") or []) + (g.get("use") or [])),
                        f"{auto_name} 严禁包含 Amy",
                    )

                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
                    yaml.dump(cfg, tmp, allow_unicode=True, sort_keys=False)
                    tmp_path = Path(tmp.name)
                try:
                    self.assertTrue(validate_with_mihomo(tmp_path), f"{client} mihomo -t 校验失败")
                finally:
                    tmp_path.unlink(missing_ok=True)

        # 6. Stash 内联模式：按协议拆分 TCP 与 Hy2，跳过耗尽/过期订阅，且不写 max-failed-times
        fake_nodes = {
            "https://primary.demo.invalid/sub?token=tok": [
                {"name": "香港 AnyTLS 01", "type": "anytls", "server": "hk1.demo.invalid", "port": 443, "password": "pw"},
                {"name": "日本 Hy2 01", "type": "hysteria2", "server": "jp1.demo.invalid", "port": 443, "password": "pw", "sni": "demo.invalid"},
            ],
            "https://miaona.demo.invalid/sub?token=tok2": [
                {"name": "香港耗尽 01", "type": "ss", "server": "mn1.demo.invalid", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
            ],
            "https://expired.demo.invalid/sub?token=tok3": [
                {"name": "美国过期 01", "type": "ss", "server": "ex1.demo.invalid", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
            ],
        }
        stash_ctx = dict(ctx, inline_subs=True)
        with mock.patch.object(build_module, "fetch_subscription_nodes", side_effect=lambda s, timeout=30: fake_nodes.get(s["url"])):
            stash_cfg = build_clash_stash(self.stash_tpl, profile, "stash", runtime_ctx=stash_ctx)
        s_groups = {g["name"]: g for g in stash_cfg["proxy-groups"]}
        self.assertEqual(s_groups["⚡ 中转 TCP 择优"]["proxies"], ["[vpn07] 香港 AnyTLS 01"])
        self.assertEqual(s_groups["⚡ 中转 Hy2 择优"]["proxies"], ["[vpn07] 日本 Hy2 01"])
        self.assertEqual(s_groups["🛟 Fallback"]["proxies"], ["⚡ 中转 TCP 择优", "⚡ 中转 Hy2 择优", direct_node_name])
        for g in stash_cfg["proxy-groups"]:
            self.assertNotIn("max-failed-times", g)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
            yaml.dump(stash_cfg, tmp, allow_unicode=True, sort_keys=False)
            tmp_path = Path(tmp.name)
        try:
            self.assertTrue(validate_with_mihomo(tmp_path), "stash mihomo -t 校验失败")
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_plan_b_empty_auto_pool_and_all_exhausted_boundaries(self):
        """所有订阅均耗尽/过期或无订阅时，不生成空池协议组，Fallback 平滑退化并通过 mihomo -t。"""
        base_subs = [
            {"name": "miaona", "emoji": "🐱", "url": "https://miaona.demo.invalid/sub"},
        ]
        dead_ctx = {
            "traffic_map": {
                "miaona": {"used_gb": 100.0, "remaining_gb": 0.0, "total_gb": 100.0, "exhausted": True, "expired": False},
            },
        }

        # 场景 1：全部订阅耗尽，但有非排除静态直连节点 -> Fallback 直落静态直连（不混入空组/DIRECT 截胡）
        p_with_static = {
            "relays": {
                "exclude_from_auto": ["Amy"],
                "subscriptions": base_subs,
                "custom_proxies": [
                    {"name": "[Amy] 🇭🇰 香港 01", "type": "ss", "server": "198.51.100.2", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
                    {"name": "[DirectVPS] 🇺🇸 直连", "type": "ss", "server": "198.51.100.3", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
                ],
            }
        }
        cfg1 = build_clash_stash(self.clash_tpl, p_with_static, "clash", runtime_ctx=dead_ctx)
        g1 = {g["name"]: g for g in cfg1["proxy-groups"]}
        self.assertNotIn("⚡ 中转 TCP 择优", g1)
        self.assertNotIn("⚡ 中转 Hy2 择优", g1)
        self.assertEqual(g1["🛟 Fallback"]["proxies"], ["[DirectVPS] 🇺🇸 直连"])
        self.assertEqual(g1["⚡ 自动择优"]["proxies"], ["[DirectVPS] 🇺🇸 直连"])
        self.assertNotIn("use", g1["⚡ 自动择优"])
        self.assertEqual(g1["🔀 中转节点"]["use"], ["miaona_1"])

        # 场景 2：全部订阅耗尽且无任何非排除静态节点 -> 兜底 DIRECT，无空列表
        p_empty_auto = {
            "relays": {
                "exclude_from_auto": ["Amy"],
                "subscriptions": base_subs,
                "custom_proxies": [
                    {"name": "[Amy] 🇭🇰 香港 01", "type": "ss", "server": "198.51.100.2", "port": 8388, "cipher": "aes-256-gcm", "password": "pw"},
                ],
            }
        }
        cfg2 = build_clash_stash(self.clash_tpl, p_empty_auto, "clash", runtime_ctx=dead_ctx)
        g2 = {g["name"]: g for g in cfg2["proxy-groups"]}
        self.assertNotIn("⚡ 中转 TCP 择优", g2)
        self.assertNotIn("⚡ 中转 Hy2 择优", g2)
        self.assertEqual(g2["🛟 Fallback"]["proxies"], ["DIRECT"])
        self.assertEqual(g2["⚡ 自动择优"]["proxies"], ["DIRECT"])

        for label, cfg in (("with_static", cfg1), ("empty_auto", cfg2)):
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
                yaml.dump(cfg, tmp, allow_unicode=True, sort_keys=False)
                tmp_path = Path(tmp.name)
            try:
                self.assertTrue(validate_with_mihomo(tmp_path), f"{label} mihomo -t 校验失败")
            finally:
                tmp_path.unlink(missing_ok=True)

    def test_server_prefix_supports_rfc1123_digit_leading_domains(self):
        """_DOMAIN_SERVER_RE 兼容 RFC 1123 数字开头域名，apply_server_prefix 正确覆盖并跳过 IP/非法主机。"""
        import build as build_module

        cases = [
            ("01.hk.demo.invalid", "app.01.hk.demo.invalid"),
            ("7node.demo.invalid", "app.7node.demo.invalid"),
            ("1.co", "app.1.co"),
            ("app.01.hk.demo.invalid", "app.01.hk.demo.invalid"),
            ("198.51.100.8", "198.51.100.8"),
            ("2001:db8::1", "2001:db8::1"),
            ("-bad.demo.invalid", "-bad.demo.invalid"),
            ("localhost", "localhost"),
        ]
        for raw_server, expected in cases:
            with self.subTest(server=raw_server):
                node = {"name": "test", "type": "hysteria2", "server": raw_server}
                build_module.apply_server_prefix(node, "app.")
                self.assertEqual(node["server"], expected)


if __name__ == "__main__":
    unittest.main()
