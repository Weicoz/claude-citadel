#!/usr/bin/env python3
"""scripts/e7_route_check.py 离线纯标准库单元测试。"""

from __future__ import annotations

import io
import json
import re
import socket
import sys
import tempfile
import threading
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import e7_route_check as mod


class _FakeController:
    """内存模拟 Mihomo / Bettbox 控制器，完全离线。"""

    def __init__(self, initial_now: str = "init-node", *, fail_select_for=None, readback_override=None):
        self.current = initial_now
        self.select_calls: list[tuple[str, str]] = []
        self.fail_select_for = set(fail_select_for or [])
        self.readback_override = readback_override
        self.get_group_calls: list[str] = []

    def select(self, group: str, node: str) -> None:
        self.select_calls.append((group, node))
        if node in self.fail_select_for:
            raise mod.ControllerError(f"mock select failed for {node}")
        self.current = node

    def get_group(self, group: str) -> dict[str, object]:
        self.get_group_calls.append(group)
        now = self.readback_override if self.readback_override is not None else self.current
        return {"name": group, "now": now, "all": []}


class TestE7RouteCheck(unittest.TestCase):

    def test_parse_status_line_and_is_pass(self):
        """状态行解析与 PASS/FAIL 判定：非 502 HTTP 为 PASS，502/空/残缺/超时为 FAIL。"""
        self.assertEqual(
            mod.parse_status_line(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
            ("HTTP/1.1 404 Not Found", 404),
        )
        self.assertEqual(
            mod.parse_status_line(b"HTTP/1.0 200 OK\r\n\r\n"),
            ("HTTP/1.0 200 OK", 200),
        )
        self.assertEqual(
            mod.parse_status_line(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"),
            ("HTTP/1.1 502 Bad Gateway", 502),
        )
        self.assertIsNone(mod.parse_status_line(b""))
        self.assertIsNone(mod.parse_status_line(b"HTTP/1.1 404 Not Found"))
        self.assertIsNone(mod.parse_status_line(b"NOT_HTTP\r\n"))

        self.assertTrue(mod.is_pass({"kind": "http", "status_code": 404}))
        self.assertTrue(mod.is_pass({"kind": "http", "status_code": 200}))
        self.assertTrue(mod.is_pass({"kind": "http", "status_code": 302}))
        self.assertFalse(mod.is_pass({"kind": "http", "status_code": 502}))
        self.assertFalse(mod.is_pass({"kind": "timeout", "status_code": None}))
        self.assertFalse(mod.is_pass({"kind": "empty", "status_code": None}))
        self.assertFalse(mod.is_pass({"kind": "error", "status_code": None}))
        self.assertFalse(mod.is_pass({"kind": "invalid", "status_code": None}))
        self.assertFalse(mod.is_pass(None))

    def test_probe_once_raw_socket_loopback(self):
        """probe_once 经指定 proxy_host:proxy_port 发送原始域名 GET 请求并正确分类 404/502/空响应。"""
        cases = [
            (b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nok", "http", 404, True),
            (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n", "http", 502, False),
            (b"", "empty", None, False),
        ]
        for response_bytes, expected_kind, expected_code, expected_pass in cases:
            with self.subTest(kind=expected_kind, code=expected_code):
                received: list[bytes] = []
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                port = srv.getsockname()[1]

                def _serve(sock_obj=srv, payload=response_bytes):
                    try:
                        conn, _ = sock_obj.accept()
                        with conn:
                            conn.settimeout(2.0)
                            received.append(conn.recv(4096))
                            if payload:
                                conn.sendall(payload)
                    finally:
                        sock_obj.close()

                t = threading.Thread(target=_serve, daemon=True)
                t.start()
                res = mod.probe_once(port, 2.0, proxy_host="127.0.0.1")
                t.join(timeout=2.0)

                self.assertEqual(res["kind"], expected_kind)
                self.assertEqual(res["status_code"], expected_code)
                self.assertEqual(mod.is_pass(res), expected_pass)
                req_text = b"".join(received).decode("ascii")
                self.assertIn("GET http://mgs-t.playstove.com/ HTTP/1.1\r\n", req_text)
                self.assertIn("Host: mgs-t.playstove.com\r\n", req_text)
                self.assertIn("Connection: close\r\n", req_text)

    def test_build_and_filter_candidates_excludes_non_leaf(self):
        """候选构建排除非叶子策略组/内置项/未知类型，并支持 friendly_provider 与正则过滤。"""
        self.assertEqual(mod.friendly_provider("relay_provider_3"), "provider")
        self.assertEqual(mod.friendly_provider("provider_a_1"), "provider_a")

        proxies = {
            mod.DEFAULT_GROUP: {
                "type": "Selector",
                "now": "[provider-a] JP-01",
                "all": [
                    "DIRECT",
                    "REJECT",
                    "⚡ 自动择优",
                    "[provider-a] JP-01",
                    "[provider-a] JP-01",  # 重复应去重
                    "[provider-b] SG-01",
                    "[static-src] US-01",
                    "unknown-hidden-item",
                ],
            },
            "DIRECT": {"type": "Direct"},
            "REJECT": {"type": "Reject"},
            "⚡ 自动择优": {"type": "URLTest"},
            "[provider-a] JP-01": {"type": "Shadowsocks"},
            "[provider-b] SG-01": {"type": "Trojan"},
            "[static-src] US-01": {"type": "Vless"},
        }
        providers = {
            "provider_a_1": {
                "proxies": [
                    {"name": "[provider-a] JP-01", "type": "Shadowsocks", "provider-name": "provider_a_1"}
                ]
            },
            "relay_provider_b_2": {
                "proxies": [
                    {"name": "[provider-b] SG-01", "type": "Trojan", "provider-name": "relay_provider_b_2"}
                ]
            },
            "default": {
                "proxies": [
                    {"name": "[static-src] US-01", "type": "Vless", "provider-name": ""}
                ]
            },
        }

        cands = mod.build_candidates(proxies, providers, mod.DEFAULT_GROUP)
        self.assertEqual(
            [c["name"] for c in cands],
            ["[provider-a] JP-01", "[provider-b] SG-01", "[static-src] US-01"],
        )
        self.assertEqual(cands[0]["provider"], "provider_a")
        self.assertEqual(cands[0]["provider_raw"], "provider_a_1")
        self.assertEqual(cands[1]["provider"], "provider_b")
        self.assertEqual(cands[2]["provider"], "static-src")
        self.assertEqual(cands[2]["provider_raw"], "")

        by_prov = mod.filter_candidates(cands, providers=["relay_provider_b_2", "static-src"])
        self.assertEqual([c["name"] for c in by_prov], ["[provider-b] SG-01", "[static-src] US-01"])

        by_regex = mod.filter_candidates(cands, node_regex=re.compile(r"JP-01|US-01"))
        self.assertEqual([c["name"] for c in by_regex], ["[provider-a] JP-01", "[static-src] US-01"])

    def test_check_node_retries_and_proxy_host_passthrough(self):
        """失败按 retries 复测，中途成功即提前结束，并透传 proxy_host。"""
        ctrl = _FakeController()
        cand = {"name": "[provider-a] JP-01", "provider": "provider_a", "provider_raw": "provider_a_1", "type": "SS"}

        seen_hosts: list[str] = []
        seq = iter(
            [
                {"kind": "http", "status_code": 502, "status_line": "HTTP/1.1 502 Bad Gateway", "bytes": 0, "elapsed": 0.1, "error": None},
                {"kind": "empty", "status_code": None, "status_line": "", "bytes": 0, "elapsed": 0.1, "error": "empty"},
                {"kind": "http", "status_code": 404, "status_line": "HTTP/1.1 404 Not Found", "bytes": 586, "elapsed": 0.2, "error": None},
            ]
        )

        def _probe(port: int, timeout: float, *, proxy_host: str = "127.0.0.1"):
            seen_hosts.append(f"{proxy_host}:{port}")
            return next(seq)

        rec = mod.check_node(
            cand,
            group=mod.DEFAULT_GROUP,
            controller=ctrl,
            proxy_host="127.0.0.2",
            proxy_port=7897,
            timeout=5.0,
            retries=2,
            settle=0.0,
            sleep_fn=lambda _: None,
            probe_fn=_probe,
        )
        self.assertEqual(rec["status"], "PASS")
        self.assertEqual(rec["attempts"], 3)
        self.assertEqual(len(rec["history"]), 3)
        self.assertEqual(seen_hosts, ["127.0.0.2:7897"] * 3)

        # 全失败则尝试 1 + retries 次
        fail_rec = mod.check_node(
            cand,
            group=mod.DEFAULT_GROUP,
            controller=ctrl,
            proxy_port=7897,
            timeout=5.0,
            retries=2,
            settle=0.0,
            sleep_fn=lambda _: None,
            probe_fn=lambda port, timeout: {"kind": "timeout", "status_code": None, "status_line": "", "bytes": 0, "elapsed": 5.0, "error": "timeout"},
        )
        self.assertEqual(fail_rec["status"], "FAIL")
        self.assertEqual(fail_rec["attempts"], 3)

    def test_execute_checks_restore_set_best_and_exception_recovery(self):
        """默认恢复原选择并回读核验；--set-best 切首个 PASS；异常中断仍触发 finally 恢复。"""
        cands = [
            {"name": "node-fail", "provider": "p1", "provider_raw": "p1_1", "type": "SS"},
            {"name": "node-pass-1", "provider": "p1", "provider_raw": "p1_1", "type": "SS"},
            {"name": "node-pass-2", "provider": "p1", "provider_raw": "p1_1", "type": "SS"},
        ]

        # 1. 默认模式恢复原选择
        ctrl1 = _FakeController(initial_now="orig-node")

        def _probe_by_node(ctrl_obj):
            def _fn(port, timeout):
                if ctrl_obj.current.startswith("node-pass"):
                    return {"kind": "http", "status_code": 404, "status_line": "HTTP/1.1 404 Not Found", "bytes": 10, "elapsed": 0.1, "error": None}
                return {"kind": "http", "status_code": 502, "status_line": "HTTP/1.1 502 Bad Gateway", "bytes": 0, "elapsed": 0.1, "error": None}
            return _fn

        recs1, restore1 = mod.execute_checks(
            cands,
            group=mod.DEFAULT_GROUP,
            controller=ctrl1,
            proxy_port=7897,
            timeout=2.0,
            retries=0,
            set_best=False,
            original_selection="orig-node",
            settle=0.0,
            sleep_fn=lambda _: None,
            probe_fn=_probe_by_node(ctrl1),
        )
        self.assertEqual([r["status"] for r in recs1], ["FAIL", "PASS", "PASS"])
        self.assertEqual(ctrl1.current, "orig-node")
        self.assertTrue(restore1["ok"])
        self.assertTrue(restore1["verified"])
        self.assertEqual(restore1["actual"], "orig-node")

        # 2. --set-best 切到首个 PASS
        ctrl2 = _FakeController(initial_now="orig-node")
        _, restore2 = mod.execute_checks(
            cands,
            group=mod.DEFAULT_GROUP,
            controller=ctrl2,
            proxy_port=7897,
            timeout=2.0,
            retries=0,
            set_best=True,
            original_selection="orig-node",
            settle=0.0,
            sleep_fn=lambda _: None,
            probe_fn=_probe_by_node(ctrl2),
        )
        self.assertEqual(ctrl2.current, "node-pass-1")
        self.assertEqual(restore2["target"], "node-pass-1")
        self.assertTrue(restore2["ok"])
        self.assertTrue(restore2["verified"])

        # 3. 异常中断（如 KeyboardInterrupt）必须在 finally 恢复原选择
        ctrl3 = _FakeController(initial_now="orig-node")

        def _boom_probe(port, timeout):
            raise KeyboardInterrupt("user cancelled")

        with self.assertRaises(KeyboardInterrupt):
            mod.execute_checks(
                cands,
                group=mod.DEFAULT_GROUP,
                controller=ctrl3,
                proxy_port=7897,
                timeout=2.0,
                retries=0,
                set_best=False,
                original_selection="orig-node",
                settle=0.0,
                sleep_fn=lambda _: None,
                probe_fn=_boom_probe,
            )
        self.assertEqual(ctrl3.current, "orig-node")
        self.assertEqual(ctrl3.select_calls[-1], (mod.DEFAULT_GROUP, "orig-node"))

        # 4. 回读不一致时标记 restore.ok = False
        ctrl4 = _FakeController(initial_now="orig-node", readback_override="stuck-node")
        _, restore4 = mod.execute_checks(
            cands[:1],
            group=mod.DEFAULT_GROUP,
            controller=ctrl4,
            proxy_port=7897,
            timeout=2.0,
            retries=0,
            set_best=False,
            original_selection="orig-node",
            settle=0.0,
            sleep_fn=lambda _: None,
            probe_fn=_probe_by_node(ctrl4),
        )
        self.assertIs(restore4["ok"], False)
        self.assertIn("stuck-node", restore4["error"])

    def test_re2_escape_build_and_validation(self):
        """Go RE2 转义仅转义 14 个元字符（不产生非法空白转义），并拦截零宽断言与反向引用。"""
        sample = "[provider-a] 🇭🇰 HK-01 (1.5x) + VIP$"
        escaped = mod.escape_re2(sample)
        self.assertNotIn(r"\ ", escaped)
        self.assertNotIn(r"\-", escaped)
        self.assertIn(r"\[provider-a\]", escaped)
        self.assertIn(r"\(1\.5x\)", escaped)
        self.assertIn(r"\+", escaped)
        self.assertIn(r"\$", escaped)

        pat_one = mod.build_exact_re2_regex([sample])
        self.assertIsNotNone(re.compile(pat_one).search(sample))
        self.assertIsNone(re.compile(pat_one).search(sample + " extra"))

        pat_many = mod.build_exact_re2_regex([sample, "[provider-a] JP-02"])
        self.assertIsNotNone(re.compile(pat_many).search("[provider-a] JP-02"))
        self.assertIsNone(re.compile(pat_many).search("[provider-a] JP-03"))

        for invalid_pat in (
            "",
            r"(?!foo)bar",
            r"(?=foo)bar",
            r"(?<=foo)bar",
            r"(?<!foo)bar",
            r"(?>foo)",
            r"(foo)\1",
            r"(?P<x>a)\k<x>",
            r"(?P<x>a)(?P=x)",
            r"foo\ bar",
            r"foo\\",
            r"[unclosed",
        ):
            # 末尾双反斜杠合法，测单反斜杠悬空
            if invalid_pat == r"foo\\":
                invalid_pat = "foo\\"
            with self.subTest(pattern=invalid_pat):
                with self.assertRaises(mod.MarksSanitizationError):
                    mod.validate_re2_regex(invalid_pat)

    def test_marks_thresholds_and_sensitive_interception(self):
        """marks 正则阈值逻辑与写盘前敏感信息硬拦截（拒绝 IP/URL/Token/Gist/显式 secret）。"""
        def _rec(prov: str, name: str, status: str) -> dict[str, str]:
            return {"name": name, "provider": prov, "provider_raw": prov, "type": "SS", "status": status}

        records = [
            # p_all_fail: 0/2 -> 两者都省略
            _rec("p_all_fail", "[p_all_fail] F1", "FAIL"),
            _rec("p_all_fail", "[p_all_fail] F2", "FAIL"),
            # p_all_pass: 5/5 -> 全 PASS 仅输出 include
            *[_rec("p_all_pass", f"[p_all_pass] P{i}", "PASS") for i in range(1, 6)],
            # p_low_pass: 3/4 (pass <= 3) -> 仅输出 include
            *[_rec("p_low_pass", f"[p_low_pass] P{i}", "PASS") for i in range(1, 4)],
            _rec("p_low_pass", "[p_low_pass] F1", "FAIL"),
            # p_half_pass: 4/8 (pass * 2 <= total) -> 仅输出 include
            *[_rec("p_half_pass", f"[p_half_pass] P{i}", "PASS") for i in range(1, 5)],
            *[_rec("p_half_pass", f"[p_half_pass] F{i}", "FAIL") for i in range(1, 5)],
            # p_mostly_pass: 4/5 (pass > 3 and pass * 2 > total and fail > 0) -> 仅输出 exclude
            *[_rec("p_mostly_pass", f"[p_mostly_pass] P{i}", "PASS") for i in range(1, 5)],
            _rec("p_mostly_pass", "[p_mostly_pass] F1", "FAIL"),
        ]

        payload = mod.build_marks_payload(records)
        # _now_iso 含本地时区偏移
        parsed_dt = datetime.fromisoformat(payload["checked_at"])
        self.assertIsNotNone(parsed_dt.tzinfo)

        by_p = {e["provider"]: e for e in payload["providers"]}
        self.assertNotIn("suggested_include_regex", by_p["p_all_fail"])
        self.assertNotIn("suggested_exclude_regex", by_p["p_all_fail"])

        self.assertIn("suggested_include_regex", by_p["p_all_pass"])
        self.assertNotIn("suggested_exclude_regex", by_p["p_all_pass"])

        self.assertIn("suggested_include_regex", by_p["p_low_pass"])
        self.assertNotIn("suggested_exclude_regex", by_p["p_low_pass"])

        self.assertIn("suggested_include_regex", by_p["p_half_pass"])
        self.assertNotIn("suggested_exclude_regex", by_p["p_half_pass"])

        self.assertNotIn("suggested_include_regex", by_p["p_mostly_pass"])
        self.assertIn("suggested_exclude_regex", by_p["p_mostly_pass"])

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "sub" / "marks.json"
            mod.write_marks_json(out_path, payload, extra_secrets=("my-local-secret",))
            raw_bytes = out_path.read_bytes()
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), "不得包含 UTF-8 BOM")
            loaded = json.loads(raw_bytes.decode("utf-8"))
            self.assertEqual(len(loaded["providers"]), 5)

            # 敏感信息硬拦截：任何违禁样本都必须拒绝写盘
            bad_names = [
                "node 203.0.113.10",
                "node 2001:db8::1",
                "node https://sub.example.invalid/a",
                "node ?token=abcd1234",
                "node Bearer abcdef123456",
                "node secret=topsecret",
                "node ghp_1234567890abcdef1234",
                "node localhost:7897",
                "node gist.githubusercontent.com",
                "node 0123456789abcdef0123456789abcdef",
                "node my-local-secret",
            ]
            for idx, bad_name in enumerate(bad_names):
                with self.subTest(bad_name=bad_name):
                    bad_payload = mod.build_marks_payload([_rec("prov_x", bad_name, "PASS")])
                    bad_target = Path(tmpdir) / f"blocked_{idx}.json"
                    with self.assertRaises(mod.MarksSanitizationError):
                        mod.write_marks_json(bad_target, bad_payload, extra_secrets=("my-local-secret",))
                    self.assertFalse(bad_target.exists())

    def test_connection_discovery_priority_and_cross_platform_configs(self):
        """连接参数发现严格遵守 CLI > 环境变量 > Bettbox 配置（兼容 Windows/macOS 结构）。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # 1. Windows shared_preferences.json (flutter.config 字符串嵌套)
            win_appdata = tmp / "AppData" / "Roaming"
            win_prefs = win_appdata / "com.appshub" / "Bettbox" / "shared_preferences.json"
            win_prefs.parent.mkdir(parents=True)
            win_prefs.write_text(
                json.dumps(
                    {
                        "flutter.config": json.dumps(
                            {
                                "patchClashConfig": {
                                    "external-controller": "127.0.0.1:9090",
                                    "secret": "win-bettbox-secret",
                                    "mixed-port": 7899,
                                }
                            }
                        )
                    }
                ),
                encoding="utf-8",
            )
            conn_win = mod.resolve_connection_settings(
                env={"APPDATA": str(win_appdata)}, system_name="Windows", home=tmp
            )
            self.assertEqual(conn_win["api"], "http://127.0.0.1:9090")
            self.assertEqual(conn_win["secret"], "win-bettbox-secret")
            self.assertEqual(conn_win["proxy_host"], "127.0.0.1")
            self.assertEqual(conn_win["proxy_port"], 7899)

            # 2. macOS config.json (顶层 patchClashConfig)
            mac_cfg = tmp / "Library" / "Application Support" / "com.appshub.bettbox" / "config.json"
            mac_cfg.parent.mkdir(parents=True)
            mac_cfg.write_text(
                json.dumps(
                    {
                        "patchClashConfig": {
                            "external-controller": "127.0.0.1:9091",
                            "secret": "mac-bettbox-secret",
                            "mixed-port": 7898,
                        }
                    }
                ),
                encoding="utf-8",
            )
            conn_mac = mod.resolve_connection_settings(env={}, system_name="Darwin", home=tmp)
            self.assertEqual(conn_mac["api"], "http://127.0.0.1:9091")
            self.assertEqual(conn_mac["secret"], "mac-bettbox-secret")
            self.assertEqual(conn_mac["proxy_port"], 7898)

            # 3. 环境变量覆盖 Bettbox 配置
            env_vars = {
                "MIHOMO_API": "127.0.0.1:9191",
                "MIHOMO_SECRET": "env-secret-value",
                "MIHOMO_PROXY_HOST": "127.0.0.2",
                "MIHOMO_PROXY_PORT": "7900",
            }
            conn_env = mod.resolve_connection_settings(env=env_vars, system_name="Darwin", home=tmp)
            self.assertEqual(conn_env["api"], "http://127.0.0.1:9191")
            self.assertEqual(conn_env["secret"], "env-secret-value")
            self.assertEqual(conn_env["proxy_host"], "127.0.0.2")
            self.assertEqual(conn_env["proxy_port"], 7900)

            # 4. 命令行参数覆盖环境变量与 Bettbox 配置
            conn_cli = mod.resolve_connection_settings(
                cli_api="http://127.0.0.1:9292/",
                cli_secret="cli-secret-value",
                cli_proxy_host="127.0.0.3",
                cli_proxy_port=7901,
                env=env_vars,
                system_name="Darwin",
                home=tmp,
            )
            self.assertEqual(conn_cli["api"], "http://127.0.0.1:9292")
            self.assertEqual(conn_cli["secret"], "cli-secret-value")
            self.assertEqual(conn_cli["proxy_host"], "127.0.0.3")
            self.assertEqual(conn_cli["proxy_port"], 7901)

            # 5. 非法 MIHOMO_PROXY_PORT 报错
            with self.assertRaises(mod.ControllerError):
                mod.resolve_connection_settings(
                    env={"MIHOMO_API": "127.0.0.1:9090", "MIHOMO_PROXY_PORT": "not-a-port"},
                    system_name="Linux",
                    home=tmp,
                )

            # 6. 无 CLI、无环境变量且无配置文件时给出清晰引导
            empty_home = tmp / "empty_home"
            empty_home.mkdir()
            with self.assertRaises(mod.ControllerError) as ctx:
                mod.resolve_connection_settings(env={}, system_name="Linux", home=empty_home)
            self.assertIn("--api", str(ctx.exception))
            self.assertIn("MIHOMO_API", str(ctx.exception))

    def test_main_cli_never_leaks_secret_in_output_or_reports(self):
        """CLI 错误与正常报告均绝不泄露 secret。"""
        secret_val = "ultra-sensitive-api-secret-999"
        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = Path(tmpdir) / "report.json"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()

            with mock.patch.object(mod, "Controller") as mock_ctrl_cls, \
                 mock.patch.object(sys, "stdout", stdout_buf), \
                 mock.patch.object(sys, "stderr", stderr_buf):
                mock_ctrl_cls.return_value.get_proxies.side_effect = mod.ControllerError(
                    f"boom with {secret_val}"
                )
                rc = mod.main(
                    [
                        "--api", "http://127.0.0.1:9090",
                        "--secret", secret_val,
                        "--proxy-host", "127.0.0.1",
                        "--proxy-port", "7897",
                        "--json-out", str(json_out),
                    ]
                )

            self.assertEqual(rc, mod.EXIT_FAILURE)
            self.assertNotIn(secret_val, stdout_buf.getvalue())
            self.assertNotIn(secret_val, stderr_buf.getvalue())
            self.assertNotIn(secret_val, json_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
