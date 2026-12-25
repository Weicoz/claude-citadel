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
        self.assertNotIn("overrideDns", patch)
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
            self.assertNotIn("overrideDns", after)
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
        """自动探测 macOS 与 Windows 的默认 Bettbox config.json / shared_preferences.json 路径。"""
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

    def test_detect_config_path_windows_com_appshub_priority_and_localappdata(self):
        """Windows 探测支持 com.appshub\\Bettbox\\{config.json,shared_preferences.json} 且同目录优先 config.json。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            roaming = tmp / "Roaming"
            local = tmp / "Local"
            env = {"APPDATA": str(roaming), "LOCALAPPDATA": str(local)}

            # 1. 仅存在 LOCALAPPDATA shared_preferences.json
            local_dir = local / "com.appshub" / "Bettbox"
            local_dir.mkdir(parents=True)
            local_sp = local_dir / "shared_preferences.json"
            local_sp.write_text("{}", encoding="utf-8")
            self.assertEqual(sync_mod.detect_config_path(system_name="Windows", env=env, home=tmp), local_sp)

            # 2. 同目录新增 LOCALAPPDATA config.json -> 优先 config.json
            local_cfg = local_dir / "config.json"
            local_cfg.write_text("{}", encoding="utf-8")
            self.assertEqual(sync_mod.detect_config_path(system_name="Windows", env=env, home=tmp), local_cfg)

            # 3. APPDATA 仅存在 shared_preferences.json -> 优先于 LOCALAPPDATA
            roaming_dir = roaming / "com.appshub" / "Bettbox"
            roaming_dir.mkdir(parents=True)
            roaming_sp = roaming_dir / "shared_preferences.json"
            roaming_sp.write_text("{}", encoding="utf-8")
            self.assertEqual(sync_mod.detect_config_path(system_name="Windows", env=env, home=tmp), roaming_sp)

            # 4. APPDATA 同目录同时存在 config.json 与 shared_preferences.json -> 优先 config.json
            roaming_cfg = roaming_dir / "config.json"
            roaming_cfg.write_text("{}", encoding="utf-8")
            self.assertEqual(sync_mod.detect_config_path(system_name="Windows", env=env, home=tmp), roaming_cfg)

    def test_shared_preferences_sync_preserves_outer_keys_and_creates_missing_bypass_address(self):
        """透明读写 shared_preferences.json 的 flutter.config 紧凑 JSON 字符串，保留外层键并补建缺失字段。"""
        inner_cfg = {
            "currentProfileId": "1793806305958",
            "profiles": [{"id": "1793806305958", "label": "WinSub"}],
            "overrideSniffer": True,
            "overrideExperimental": True,
            "overrideTunnel": False,
            "networkProps": {
                "systemProxy": False,
                "bypassPrivateRoute": True,
                # 故意缺失 bypassPrivateRouteAddress
            },
            "patchClashConfig": {
                "mixed-port": 7897,
                "ipv6": False,
                "interface-name": "Ethernet",
                "secret": "win-local-secret",
                "tun": {
                    "enable": True,
                    "endpoint-independent-nat": False,
                },
            },
        }
        outer_prefs = {
            "flutter.themeMode": "dark",
            "flutter.config": json.dumps(inner_cfg, separators=(",", ":"), ensure_ascii=False),
            "flutter.customFlag": True,
            "other.number": 42,
        }
        patch = build_bettbox_desktop_patch({
            "network": {
                "tun_exclude_address": ["203.0.113.0/24", "198.51.100.1/32"],
            }
        })

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            sp_path = tmp / "shared_preferences.json"
            patch_path = tmp / "bettbox-desktop-patch.json"
            original_text = json.dumps(outer_prefs, indent=2, ensure_ascii=False) + "\n"
            sp_path.write_text(original_text, encoding="utf-8")
            patch_path.write_text(json.dumps(patch, indent=2, ensure_ascii=False), encoding="utf-8")

            # 1. --dry-run 不改磁盘、不生成备份
            rc_dry = sync_mod.main([
                "--patch-file", str(patch_path),
                "--config-path", str(sp_path),
                "--dry-run",
            ])
            self.assertEqual(rc_dry, 0)
            self.assertEqual(sp_path.read_text(encoding="utf-8"), original_text)
            self.assertEqual(list(tmp.glob("shared_preferences.json.bak-sync-*")), [])

            # 2. 正式写入（--no-restart + mock 停机）
            with mock.patch.object(sync_mod, "stop_bettbox_gracefully", return_value=None) as stop_mock:
                rc_apply = sync_mod.main([
                    "--patch-file", str(patch_path),
                    "--config-path", str(sp_path),
                    "--no-restart",
                ])
            self.assertEqual(rc_apply, 0)
            stop_mock.assert_called_once()

            backups = list(tmp.glob("shared_preferences.json.bak-sync-*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), original_text)

            after_outer = json.loads(sp_path.read_text(encoding="utf-8"))
            # 外层其余键原样保留
            self.assertEqual(after_outer["flutter.themeMode"], "dark")
            self.assertIs(after_outer["flutter.customFlag"], True)
            self.assertEqual(after_outer["other.number"], 42)
            # flutter.config 写回为紧凑 JSON 字符串
            raw_inner_str = after_outer["flutter.config"]
            self.assertIsInstance(raw_inner_str, str)
            self.assertNotIn("\n", raw_inner_str)
            self.assertNotIn(": ", raw_inner_str)

            after_inner = json.loads(raw_inner_str)
            self.assertIn("203.0.113.0/24", after_inner["networkProps"]["bypassPrivateRouteAddress"])
            self.assertIn("198.51.100.1/32", after_inner["networkProps"]["bypassPrivateRouteAddress"])
            self.assertIs(after_inner["patchClashConfig"]["tun"]["endpoint-independent-nat"], True)
            self.assertEqual(after_inner["patchClashConfig"]["secret"], "win-local-secret")
            self.assertEqual(after_inner["patchClashConfig"]["interface-name"], "Ethernet")
            self.assertIs(after_inner["overrideTunnel"], False)

            # 3. 二次读取幂等无 diff
            reloaded_inner, reloaded_meta = sync_mod.load_bettbox_config_storage(sp_path)
            self.assertEqual(reloaded_meta["mode"], "shared_preferences")
            self.assertEqual(
                sync_mod.compute_key_diff(reloaded_inner, sync_mod.validate_patch_payload(patch)),
                [],
            )

    def test_shared_preferences_corrupt_json_rejected_without_write(self):
        """外层 JSON 损坏、缺少 flutter.config、或 flutter.config 非法/非字符串均直接报错拒写。"""
        cases = [
            ("corrupt_outer", "{broken json"),
            ("missing_key", json.dumps({"flutter.other": 1})),
            ("corrupt_inner", json.dumps({"flutter.config": "{not valid json"})),
            ("non_string_inner", json.dumps({"flutter.config": {"networkProps": {}}})),
            ("non_object_inner", json.dumps({"flutter.config": "[]"})),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for name, content in cases:
                with self.subTest(case=name):
                    sp_path = tmp / f"shared_preferences.json"
                    sp_path.write_text(content, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        sync_mod.load_bettbox_config_storage(sp_path)

    def test_extra_exclude_cli_and_file_merge_dedup_and_validation(self):
        """--extra-exclude 与 --extra-exclude-file 忽略空行与 # 注释、校验 CIDR 并保序去重合并。"""
        base_patch = build_bettbox_desktop_patch({
            "network": {"tun_exclude_address": ["198.51.100.1/32"]}
        })
        initial_cfg = {
            "overrideSniffer": False,
            "overrideExperimental": False,
            "networkProps": {"bypassPrivateRoute": True, "bypassPrivateRouteAddress": []},
            "patchClashConfig": {
                "ipv6": False,
                "tun": {"endpoint-independent-nat": True},
            },
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg_path = tmp / "config.json"
            patch_path = tmp / "bettbox-desktop-patch.json"
            extra_file = tmp / "extra-excludes.txt"

            cfg_path.write_text(json.dumps(initial_cfg, indent=2), encoding="utf-8")
            patch_path.write_text(json.dumps(base_patch, indent=2), encoding="utf-8")
            extra_file.write_text(
                "\n"
                "# 全行注释\n"
                "  # 带前导空格注释\n"
                "203.0.113.0/24  # 行内注释\n"
                "198.51.100.1/32\n"  # 与 base_patch 重复
                "192.0.2.5/24\n"  # strict=False 归一化为 192.0.2.0/24
                "192.0.2.0/24\n"  # 与前一行重复
                "198.51.100.2\n",  # 裸 IP 归一化为 198.51.100.2/32
                encoding="utf-8",
            )

            with mock.patch.object(sync_mod, "stop_bettbox_gracefully", return_value=None):
                rc = sync_mod.main([
                    "--patch-file", str(patch_path),
                    "--config-path", str(cfg_path),
                    "--extra-exclude", "203.0.113.10/32",
                    "--extra-exclude", "198.51.100.1",  # 与 base_patch 198.51.100.1/32 重复
                    "--extra-exclude-file", str(extra_file),
                    "--no-restart",
                ])
            self.assertEqual(rc, 0)
            after = json.loads(cfg_path.read_text(encoding="utf-8"))
            addrs = after["networkProps"]["bypassPrivateRouteAddress"]
            # 检查保序与去重结果
            tail = addrs[len(BETTBOX_DEFAULT_DESKTOP_BYPASS_PRIVATE_ROUTES):]
            self.assertEqual(
                tail,
                [
                    "198.51.100.1/32",
                    "203.0.113.10/32",
                    "203.0.113.0/24",
                    "192.0.2.0/24",
                    "198.51.100.2/32",
                ],
            )

            # 非法 CIDR 必须直接报错
            bad_file = tmp / "bad-excludes.txt"
            bad_file.write_text("203.0.113.0/24\nnot-a-valid-cidr\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                sync_mod.load_extra_excludes(extra_excludes=["bad-ip"])
            with self.assertRaises(ValueError):
                sync_mod.load_extra_excludes(extra_exclude_files=[bad_file])


if __name__ == "__main__":
    unittest.main()
