#!/usr/bin/env python3
"""Bettbox 桌面端白名单补丁派生与跨平台幂等同步脚本单元测试。"""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from build import (
    BETTBOX_DEFAULT_DESKTOP_BYPASS_PRIVATE_ROUTES,
    build_bettbox_desktop_patch,
)
import sync_bettbox_desktop as sync_mod


class TestBettboxDesktopPatchAndSync(unittest.TestCase):

    def test_build_bettbox_desktop_patch_merges_defaults_dedups_and_stays_secret_free(self):
        """派生 JSON 合并内置 8 条私网 CIDRs 与 profile 排除地址、保序去重，且绝不含敏感/本机专属键。"""
        profile = {
            "claude_exits": {
                "custom_proxies": [
                    {
                        "name": "Exit",
                        "type": "socks5",
                        "server": "198.51.100.1",
                        "port": 1080,
                        "username": "u",
                        "password": "secret-password",
                    }
                ]
            },
            "relays": {
                "subscriptions": [
                    {"name": "sub", "url": "https://sub.example.invalid/?token=topsecret"}
                ]
            },
            "network": {
                "tun_exclude_address": [
                    "10.0.0.0/8",  # 与默认 8 条重复，应去重
                    "198.51.100.10/32",
                    "203.0.113.20/32",
                    "198.51.100.10/32",  # 内部重复，应去重
                    "100.64.0.0/10",
                ]
            },
        }

        patch = build_bettbox_desktop_patch(profile)
        # 严格校验能直接通过同步脚本白名单校验
        normalized = sync_mod.validate_patch_payload(patch)

        self.assertEqual(patch["schemaVersion"], 1)
        self.assertEqual(patch["target"], "bettbox-desktop")
        self.assertIs(patch["overrideDns"], False)
        self.assertIs(patch["overrideSniffer"], False)
        self.assertIs(patch["overrideExperimental"], False)
        self.assertIs(patch["networkProps"]["bypassPrivateRoute"], True)
        self.assertIs(patch["patchClashConfig"]["ipv6"], False)
        self.assertIs(patch["patchClashConfig"]["tun"]["endpoint-independent-nat"], True)

        expected_addrs = list(BETTBOX_DEFAULT_DESKTOP_BYPASS_PRIVATE_ROUTES) + [
            "198.51.100.10/32",
            "203.0.113.20/32",
            "100.64.0.0/10",
        ]
        self.assertEqual(patch["networkProps"]["bypassPrivateRouteAddress"], expected_addrs)
        self.assertEqual(normalized["networkProps"]["bypassPrivateRouteAddress"], expected_addrs)

        dumped = json.dumps(patch, ensure_ascii=False)
        for forbidden in ("secret", "token", "password", "profiles", "selectedMap", "interface-name", "windowProps"):
            self.assertNotIn(forbidden, dumped)

    def test_build_bettbox_desktop_patch_prefers_by_client_clash(self):
        """配置 tun_exclude_address_by_client.clash 时优先按桌面端列表派生。"""
        profile = {
            "network": {
                "tun_exclude_address": ["203.0.113.99/32"],
                "tun_exclude_address_by_client": {
                    "clash": ["198.51.100.7/32", "100.64.0.0/10"],
                    "clash-mobile": ["198.51.100.7/32"],
                },
            }
        }
        patch = build_bettbox_desktop_patch(profile)
        addrs = patch["networkProps"]["bypassPrivateRouteAddress"]
        self.assertIn("198.51.100.7/32", addrs)
        self.assertIn("100.64.0.0/10", addrs)
        self.assertNotIn("203.0.113.99/32", addrs)

    def test_validate_patch_payload_rejects_unknown_secret_and_ipv6_enable(self):
        """白名单校验必须拒绝未知键、敏感键、非桌面 target、开启 IPv6 与非法 CIDR。"""
        base = build_bettbox_desktop_patch({"network": {"tun_exclude_address": ["100.64.0.0/10"]}})

        bad_cases = [
            {**base, "profiles": []},
            {**base, "target": "bettbox-android"},
            {**base, "patchClashConfig": {**base["patchClashConfig"], "secret": "leak"}},
            {**base, "patchClashConfig": {**base["patchClashConfig"], "interface-name": "en0"}},
            {**base, "patchClashConfig": {**base["patchClashConfig"], "ipv6": True}},
            {**base, "patchClashConfig": {"tun": {"route-exclude-address": ["10.0.0.0/8"]}}},
            {**base, "networkProps": {"bypassPrivateRoute": True, "bypassPrivateRouteAddress": []}},
            {**base, "networkProps": {"bypassPrivateRoute": True, "bypassPrivateRouteAddress": ["not-a-cidr"]}},
            {**base, "networkProps": {"bypassPrivateRoute": True, "bypassDomain": ["localhost"]}},
        ]
        for idx, bad in enumerate(bad_cases):
            with self.subTest(case=idx):
                with self.assertRaises(ValueError):
                    sync_mod.validate_patch_payload(bad)

    def test_sync_dry_run_and_apply_preserve_machine_specific_fields(self):
        """--dry-run 不改磁盘；正式写入生成备份、精确更新白名单键并 100% 保留本机专属字段。"""
        initial_cfg = {
            "currentProfileId": "1793806305958",
            "profiles": [
                {"id": "1793806305958", "label": "MySub", "selectedMap": {"🇺🇸 海外出口": "NodeA"}}
            ],
            "windowProps": {"width": 1200, "height": 800},
            "hotKeyActions": [{"action": "start"}],
            "dav": {"uri": "https://dav.example.invalid", "user": "u"},
            "overrideSniffer": True,
            "overrideExperimental": True,
            "overrideTunnel": False,
            "networkProps": {
                "systemProxy": False,
                "bypassDomain": ["localhost", "*.local"],
                "bypassPrivateRoute": True,
                "bypassPrivateRouteAddress": [],
                "profileSwitchMode": "hotReload",
            },
            "patchClashConfig": {
                "mixed-port": 7897,
                "ipv6": False,
                "interface-name": "en0",
                "external-controller": "127.0.0.1:9090",
                "secret": "local-only-secret",
                "tun": {
                    "enable": True,
                    "device": "Bettbox",
                    "mtu": 4064,
                    "endpoint-independent-nat": False,
                    "strict-route": False,
                },
            },
        }
        patch = build_bettbox_desktop_patch({
            "network": {
                "tun_exclude_address": ["198.51.100.10/32", "100.64.0.0/10"],
            }
        })

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg_path = tmp / "config.json"
            patch_path = tmp / "bettbox-desktop-patch.json"
            original_text = json.dumps(initial_cfg, indent=2, ensure_ascii=False) + "\n"
            cfg_path.write_text(original_text, encoding="utf-8")
            patch_path.write_text(json.dumps(patch, indent=2, ensure_ascii=False), encoding="utf-8")

            # 1. --dry-run 不修改磁盘也不生成备份
            rc_dry = sync_mod.main([
                "--patch-file", str(patch_path),
                "--config-path", str(cfg_path),
                "--dry-run",
            ])
            self.assertEqual(rc_dry, 0)
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), original_text)
            self.assertEqual(list(tmp.glob("config.json.bak-sync-*")), [])

            # 2. 正式写入（--no-restart + mock 停机）
            with mock.patch.object(sync_mod, "stop_bettbox_gracefully", return_value=None) as stop_mock:
                rc_apply = sync_mod.main([
                    "--patch-file", str(patch_path),
                    "--config-path", str(cfg_path),
                    "--no-restart",
                ])
            self.assertEqual(rc_apply, 0)
            stop_mock.assert_called_once()

            backups = list(tmp.glob("config.json.bak-sync-*"))
            self.assertEqual(len(backups), 1, "应生成 1 份时间戳备份文件")
            self.assertEqual(backups[0].read_text(encoding="utf-8"), original_text)

            after = json.loads(cfg_path.read_text(encoding="utf-8"))
            # 白名单键已生效
            self.assertIs(after["overrideDns"], False)
            self.assertIs(after["overrideSniffer"], False)
            self.assertIs(after["overrideExperimental"], False)
            self.assertIs(after["networkProps"]["bypassPrivateRoute"], True)
            self.assertIn("198.51.100.10/32", after["networkProps"]["bypassPrivateRouteAddress"])
            self.assertIn("100.64.0.0/10", after["networkProps"]["bypassPrivateRouteAddress"])
            self.assertIn("10.0.0.0/8", after["networkProps"]["bypassPrivateRouteAddress"])
            self.assertIs(after["patchClashConfig"]["ipv6"], False)
            self.assertIs(after["patchClashConfig"]["tun"]["endpoint-independent-nat"], True)

            # 本机专属字段完整保留
            self.assertEqual(after["currentProfileId"], initial_cfg["currentProfileId"])
            self.assertEqual(after["profiles"], initial_cfg["profiles"])
            self.assertEqual(after["windowProps"], initial_cfg["windowProps"])
            self.assertEqual(after["hotKeyActions"], initial_cfg["hotKeyActions"])
            self.assertEqual(after["dav"], initial_cfg["dav"])
            self.assertIs(after["overrideTunnel"], False)
            self.assertEqual(after["networkProps"]["bypassDomain"], initial_cfg["networkProps"]["bypassDomain"])
            self.assertEqual(after["patchClashConfig"]["interface-name"], "en0")
            self.assertEqual(after["patchClashConfig"]["secret"], "local-only-secret")
            self.assertEqual(after["patchClashConfig"]["tun"]["mtu"], 4064)
            self.assertIs(after["patchClashConfig"]["tun"]["enable"], True)

            # 3. 二次执行幂等：不再产生 diff，也不再生成新备份
            diffs_second = sync_mod.compute_key_diff(after, sync_mod.validate_patch_payload(patch))
            self.assertEqual(diffs_second, [])

    def test_detect_config_path_macos_and_windows(self):
        """自动探测 macOS 与 Windows 的默认 Bettbox config.json 路径。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            mac_cfg = tmp / "Library" / "Application Support" / "com.appshub.bettbox" / "config.json"
            mac_cfg.parent.mkdir(parents=True)
            mac_cfg.write_text("{}", encoding="utf-8")
            self.assertEqual(sync_mod.detect_config_path(system_name="Darwin", home=tmp), mac_cfg)

            win_appdata = tmp / "AppData" / "Roaming"
            win_cfg = win_appdata / "com.appshub.bettbox" / "config.json"
            win_cfg.parent.mkdir(parents=True)
            win_cfg.write_text("{}", encoding="utf-8")
            self.assertEqual(
                sync_mod.detect_config_path(system_name="Windows", env={"APPDATA": str(win_appdata)}, home=tmp),
                win_cfg,
            )


if __name__ == "__main__":
    unittest.main()
