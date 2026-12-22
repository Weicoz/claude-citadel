#!/usr/bin/env python3
"""E7 国际服线路/节点可用性检测（e7_route_check.py，纯 Python 3 标准库）。

背景：Mihomo / Bettbox `🕹️ Game` 分组选到部分节点时，《第七史诗》国际服启动报 302。
实测判别探针：把 `🕹️ Game` 临时切到候选节点后，经本地 mixed 端口（默认 127.0.0.1:7897）
用原始 socket 绕过系统代理按域名直连发送：

    GET http://mgs-t.playstove.com/ HTTP/1.1
    Host: mgs-t.playstove.com
    Connection: close

健康节点返回非 502 的 HTTP 响应（实测 `HTTP/1.1 404`、586 字节）；失败节点
返回 `502 Bad Gateway`、空响应、连接被关闭或超时。严禁使用系统环境代理、
mihomo URLTest delay API 或 443 网页域名（它们按 IP 拨号或与登录成败无关）。
失败节点会按 `--retries` 复测（默认额外重测 2 次，即最多 3 次尝试）。

控制器配置发现优先级：
  命令行参数（--api / --secret / --proxy-host / --proxy-port）
  > 环境变量（MIHOMO_API / MIHOMO_SECRET / MIHOMO_PROXY_HOST / MIHOMO_PROXY_PORT）
  > Bettbox 本机配置（Windows shared_preferences.json / config.json，macOS config.json，或 --bettbox-prefs）

安全边界：仅临时切换目标选择器并在结束（含异常）时恢复原值并回读核验；
`--set-best` 时改为切到第一个 PASS 节点。不修改控制器其它配置，绝不在日志或报告中输出 secret。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

REPORT_SCHEMA = "e7_route_check/v1"
DEFAULT_GROUP = "🕹️ Game"
DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 7897
DEFAULT_API_TIMEOUT = 10.0
DEFAULT_TIMEOUT = 8.0
DEFAULT_RETRIES = 2
SWITCH_SETTLE_SEC = 0.4  # 每次切换后等待 ≥0.35s 再探测
PROBE_HOST = "mgs-t.playstove.com"
PROBE_URL = f"http://{PROBE_HOST}/"
PROBE_PATH = f"GET {PROBE_URL} HTTP/1.1"
MAX_RESPONSE_BYTES = 256 * 1024

INCLUDE_ONLY_MAX_PASS = 3
RE2_META_CHARS = frozenset(r"\.+*?()|[]{}^$")
_RE2_ESCAPE_RE = re.compile(r"([\\.+*?()|\[\]{}^$])")
_RE2_ALLOWED_ESCAPES = RE2_META_CHARS | frozenset("aftnrvdDsSwWbBAzQExpP")

MARKS_TARGET = (
    "经代理本地 mixed 端口按域名直连探测 mgs-t.playstove.com（HTTP GET /）；"
    "PASS = 收到非 502 的 HTTP 响应（健康实测 HTTP 404），"
    "FAIL = 502 Bad Gateway / 空响应 / 连接关闭 / 超时（失败默认复测）"
)
MARKS_NOTES: tuple[str, ...] = (
    "严禁使用 mihomo URLTest/delay API 或 443 网页（如 epic7.onstove.com）判别 E7 可用性：前者本地解析域名后按 IP 拨号会误报全通，后者与登录成败无关。",
    "必须绕过系统环境代理，经本地 mixed 端口原始 socket 按域名拨号探测 mgs-t.playstove.com。",
    "失败节点必须复测（默认 --retries 2，即最多 3 次尝试，单次超时建议 8s）后再判 FAIL，避免瞬时抖动误杀可用节点。",
    "真机核验 E7 节点时必须完整重启游戏，不可只点游戏内重试按钮。",
    "探测结束（含异常中止）必须恢复原 🕹️ Game 节点选择并回读核验（除非显式传入 --set-best）。",
    "不能以机场/供应商名一刀切屏蔽或放行：同供应商下不同协议与单节点可用性可能差异显著，须按节点级实测结果维护正则过滤。",
    (
        "suggested_include_regex 与 suggested_exclude_regex 均严格兼容 Go RE2（Mihomo），不含零宽断言、反向引用或非法转义："
        "pass_count == 0 时省略两者；fail_count == 0（全 PASS）或 pass_count <= 3 或 pass_count * 2 <= total 时仅输出正向 suggested_include_regex；"
        "fail_count > 0 且 pass_count > 3 且 pass_count * 2 > total 时仅输出反向 suggested_exclude_regex。"
    ),
)

_URL_SCHEME_RE = re.compile(
    r"(?i)\b(?:https?|socks5h?|ss|ssr|vmess|vless|trojan|hysteria2?|tuic|anytls)://"
)
_QUERY_CRED_RE = re.compile(
    r"(?i)[?&](?:token|key|secret|password|passwd|auth|access_token|api_key|sub)="
)
_AUTH_HEADER_RE = re.compile(r"(?i)\b(?:bearer\s+[A-Za-z0-9._\-]{6,}|authorization\s*[:=])")
_CRED_KV_RE = re.compile(
    r"(?i)\b(?:secret|token|password|passwd|api[_-]?key|access[_-]?key)\s*[:=]\s*\S+"
)
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{16,})\b"
)
_LOCALHOST_PORT_RE = re.compile(r"(?i)\blocalhost:\d{1,5}\b")
_GIST_HOST_RE = re.compile(r"(?i)\bgist\.github(?:usercontent)?\.com\b")
_HEX_ID_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{20,40}(?![0-9a-fA-F])")
_IPV4_CANDIDATE_RE = re.compile(r"(?<!\d)\d{1,3}(?:\.\d{1,3}){3}(?!\d)")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])"
)

EXIT_OK = 0
EXIT_FAILURE = 2

# 非叶子代理类型与内置策略名：不纳入候选，避免把策略组或 DIRECT/REJECT 当节点拨测
NON_LEAF_TYPES = frozenset(
    {
        "Selector",
        "URLTest",
        "Fallback",
        "LoadBalance",
        "Smart",
        "Direct",
        "Reject",
        "Compatible",
        "Pass",
        "RejectDrop",
        "Dns",
    }
)
NON_LEAF_NAMES = frozenset({"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"})

_BRACKET_PREFIX_RE = re.compile(r"^\[([^\]]+)\]")
_STATUS_LINE_RE = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})")
_PROVIDER_SUFFIX_RE = re.compile(r"_\d+$")


class ControllerError(RuntimeError):
    """Mihomo / Bettbox 控制器或代理列表读取/操作失败。"""


class MarksSanitizationError(ValueError):
    """脱敏 PASS 节点清单校验失败（含违禁敏感信息或非法 Go RE2 正则）。"""


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------


def configure_stdio() -> None:
    """Windows / PowerShell 控制台统一 UTF-8 输出，避免中文与 emoji 编码报错。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _redact_secret(text: str, secret: str = "") -> str:
    if not text or not secret:
        return text
    return text.replace(secret, "***")


def default_bettbox_config_candidates(
    *,
    system_name: str | None = None,
    env: Mapping[str, str] | None = None,
    home: str | os.PathLike[str] | None = None,
) -> list[Path]:
    """返回当前平台 Bettbox 配置文件的候选探测路径（按优先级排序）。"""
    sys_name = (system_name or platform.system()).lower()
    env_map = os.environ if env is None else env
    home_dir = Path(home) if home is not None else Path.home()

    candidates: list[Path] = []
    if sys_name == "windows":
        appdata = (env_map.get("APPDATA") or "").strip()
        local_appdata = (env_map.get("LOCALAPPDATA") or "").strip()
        base_roaming = Path(appdata) if appdata else home_dir / "AppData" / "Roaming"
        candidates.append(base_roaming / "com.appshub" / "Bettbox" / "shared_preferences.json")
        candidates.append(base_roaming / "com.appshub.bettbox" / "config.json")
        candidates.append(base_roaming / "Bettbox" / "config.json")
        if local_appdata:
            candidates.append(Path(local_appdata) / "com.appshub.bettbox" / "config.json")
    elif sys_name == "darwin":
        # macOS Bettbox 桌面端在 Application Support/com.appshub.bettbox/config.json 存放同构 patchClashConfig
        candidates.append(
            home_dir / "Library" / "Application Support" / "com.appshub.bettbox" / "config.json"
        )
    else:
        candidates.append(home_dir / ".config" / "com.appshub.bettbox" / "config.json")
        candidates.append(home_dir / ".config" / "bettbox" / "config.json")
    return candidates


def default_bettbox_prefs_path(
    *,
    system_name: str | None = None,
    env: Mapping[str, str] | None = None,
    home: str | os.PathLike[str] | None = None,
) -> Path:
    """自动选择首个存在的 Bettbox 配置文件，均不存在时返回当前平台默认主路径。"""
    candidates = default_bettbox_config_candidates(
        system_name=system_name, env=env, home=home
    )
    for path in candidates:
        if path.is_file():
            return path
    return candidates[0]


def load_bettbox_config(
    prefs_path: str | os.PathLike[str] | None = None,
    *,
    system_name: str | None = None,
    env: Mapping[str, str] | None = None,
    home: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """读取 Bettbox shared_preferences.json 或 config.json 中的外部控制、secret 与 mixed-port。

    支持两种同构结构：
    - Windows Flutter `shared_preferences.json`（含 `flutter.config` -> `patchClashConfig`）
    - macOS / 桌面端 `config.json`（顶层含 `patchClashConfig` 或 `clashConfig`）

    只读取 `external-controller` / `secret` / `mixed-port`，不返回其它配置；
    secret 仅保存在内存中，绝不打印或写入报告。
    """
    path = (
        Path(prefs_path).expanduser()
        if prefs_path
        else default_bettbox_prefs_path(system_name=system_name, env=env, home=home)
    )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ControllerError(f"无法读取 Bettbox 配置文件 {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ControllerError(f"Bettbox 配置文件 JSON 解析失败 {path}: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise ControllerError(f"Bettbox 配置文件结构不符合预期: {path}")

    if "flutter.config" in raw:
        flutter_cfg = raw.get("flutter.config")
        if isinstance(flutter_cfg, str):
            try:
                cfg: Mapping[str, Any] = json.loads(flutter_cfg)
            except json.JSONDecodeError as exc:
                raise ControllerError(f"flutter.config JSON 解析失败: {exc}") from exc
        elif isinstance(flutter_cfg, Mapping):
            cfg = dict(flutter_cfg)
        else:
            raise ControllerError("Bettbox 配置中的 flutter.config 结构无效")
    elif isinstance(raw.get("patchClashConfig"), Mapping) or isinstance(raw.get("clashConfig"), Mapping):
        cfg = raw
    else:
        raise ControllerError("Bettbox 配置缺少 flutter.config 或 patchClashConfig")

    patch = cfg.get("patchClashConfig")
    if not isinstance(patch, Mapping):
        patch = cfg.get("clashConfig") if isinstance(cfg.get("clashConfig"), Mapping) else {}
    controller = str(patch.get("external-controller") or "").strip()
    if not controller:
        raise ControllerError("Bettbox 配置缺少 patchClashConfig.external-controller（外部控制未开启？）")
    secret = patch.get("secret")
    secret_str = "" if secret is None else str(secret)
    mixed_port = patch.get("mixed-port")
    proxy_port: int | None = None
    if mixed_port is not None:
        try:
            port_int = int(mixed_port)
        except (TypeError, ValueError):
            port_int = None
        if port_int is not None and 0 < port_int < 65536:
            proxy_port = port_int
    return {
        "api": normalize_api(controller),
        "secret": secret_str,
        "proxy_port": proxy_port,
        "source": str(path),
    }


def resolve_connection_settings(
    *,
    cli_api: str | None = None,
    cli_secret: str | None = None,
    cli_proxy_host: str | None = None,
    cli_proxy_port: int | None = None,
    bettbox_prefs: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    system_name: str | None = None,
    home: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """按 命令行参数 > 环境变量 > Bettbox 配置 解析控制器连接与本地代理参数。"""
    env_map = os.environ if env is None else env
    env_api = (env_map.get("MIHOMO_API") or "").strip() or None
    has_env_secret = "MIHOMO_SECRET" in env_map
    env_secret = str(env_map.get("MIHOMO_SECRET") or "") if has_env_secret else None
    env_proxy_host = (env_map.get("MIHOMO_PROXY_HOST") or "").strip() or None
    env_proxy_port_raw = (env_map.get("MIHOMO_PROXY_PORT") or "").strip()
    env_proxy_port: int | None = None
    if env_proxy_port_raw:
        try:
            parsed_port = int(env_proxy_port_raw)
        except ValueError as exc:
            raise ControllerError("环境变量 MIHOMO_PROXY_PORT 必须为 1-65535 的整数端口号") from exc
        if not (0 < parsed_port < 65536):
            raise ControllerError("环境变量 MIHOMO_PROXY_PORT 必须为 1-65535 的整数端口号")
        env_proxy_port = parsed_port

    cfg: dict[str, Any] = {}
    cfg_error: Exception | None = None
    need_bettbox = (
        bettbox_prefs is not None
        or (cli_api is None and env_api is None)
        or (cli_secret is None and not has_env_secret)
        or (cli_proxy_port is None and env_proxy_port is None)
    )
    if need_bettbox:
        try:
            cfg = load_bettbox_config(
                bettbox_prefs, system_name=system_name, env=env_map, home=home
            )
        except Exception as exc:
            cfg_error = exc

    raw_api = (cli_api or "").strip() or env_api or cfg.get("api")
    if not raw_api:
        raise ControllerError(
            "控制器地址不可用：请传入 --api 或设置环境变量 MIHOMO_API，"
            f"或通过 --bettbox-prefs 指定 Bettbox 配置文件（自动探测失败：{cfg_error}）"
        )
    api = normalize_api(str(raw_api))

    if cli_secret is not None:
        secret = str(cli_secret)
    elif has_env_secret:
        secret = env_secret or ""
    else:
        secret = str(cfg.get("secret") or "")

    proxy_host = (cli_proxy_host or "").strip() or env_proxy_host or DEFAULT_PROXY_HOST

    if cli_proxy_port is not None:
        proxy_port = int(cli_proxy_port)
    elif env_proxy_port is not None:
        proxy_port = int(env_proxy_port)
    elif cfg.get("proxy_port") is not None:
        proxy_port = int(cfg["proxy_port"])
    else:
        proxy_port = DEFAULT_PROXY_PORT

    return {
        "api": api,
        "secret": secret,
        "proxy_host": proxy_host,
        "proxy_port": proxy_port,
        "config_source": cfg.get("source"),
    }


def normalize_api(api: str) -> str:
    value = str(api or "").strip()
    if not value:
        raise ControllerError("控制器地址为空")
    if "://" not in value:
        value = "http://" + value
    return value.rstrip("/")


def friendly_provider(raw_provider: str) -> str:
    """把 provider 名映射为友好前缀：relay_provider_3→provider、provider_a_1→provider_a。"""
    raw = str(raw_provider or "").strip()
    if not raw:
        return ""
    name = _PROVIDER_SUFFIX_RE.sub("", raw)
    if name.startswith("relay_"):
        name = name[len("relay_") :]
    return name or raw


def bracket_provider(node_name: str) -> str:
    match = _BRACKET_PREFIX_RE.match(node_name)
    if not match:
        return ""
    return match.group(1).strip()


# ---------------------------------------------------------------------------
# 控制器 API（绕过系统 HTTP_PROXY）
# ---------------------------------------------------------------------------


class Controller:
    """Bettbox / mihomo 外部控制器只读查询与选择器切换。"""

    def __init__(
        self,
        api: str,
        secret: str = "",
        *,
        timeout: float = DEFAULT_API_TIMEOUT,
        opener: Any | None = None,
    ) -> None:
        self.api = normalize_api(api)
        self.secret = secret or ""
        self.timeout = float(timeout)
        # 显式禁用所有环境代理，避免控制器请求被系统 HTTP_PROXY 劫持
        self._opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
        ok_statuses: Sequence[int] = (200,),
    ) -> Any:
        url = self.api + path
        headers = {"Accept": "application/json"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
                body = resp.read()
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = _redact_secret(exc.read().decode("utf-8", "replace")[:200], self.secret)
            except Exception:
                detail = ""
            raise ControllerError(f"{method} {path} 返回 HTTP {exc.code} {detail}".strip()) from exc
        except Exception as exc:
            err_msg = _redact_secret(f"{type(exc).__name__}: {exc}", self.secret)
            raise ControllerError(f"{method} {path} 请求失败: {err_msg}") from exc
        if status not in ok_statuses:
            raise ControllerError(f"{method} {path} 返回非预期状态码 HTTP {status}")
        if not body:
            return None
        try:
            return json.loads(body.decode("utf-8"))
        except Exception as exc:
            raise ControllerError(f"{method} {path} 返回非 JSON 响应: {exc}") from exc

    def get_proxies(self) -> dict[str, Any]:
        payload = self._request("GET", "/proxies")
        proxies = payload.get("proxies") if isinstance(payload, Mapping) else None
        if not isinstance(proxies, dict):
            raise ControllerError("GET /proxies 响应缺少 proxies 对象")
        return proxies

    def get_providers(self) -> dict[str, Any]:
        payload = self._request("GET", "/providers/proxies")
        providers = payload.get("providers") if isinstance(payload, Mapping) else None
        if not isinstance(providers, dict):
            raise ControllerError("GET /providers/proxies 响应缺少 providers 对象")
        return providers

    def get_group(self, group: str) -> dict[str, Any]:
        proxies = self.get_proxies()
        node = proxies.get(group)
        if not isinstance(node, dict):
            raise ControllerError(f"找不到代理组 {group!r}")
        return node

    def select(self, group: str, node: str) -> None:
        quoted = urllib.parse.quote(group, safe="")
        self._request(
            "PUT",
            f"/proxies/{quoted}",
            payload={"name": node},
            ok_statuses=(200, 204),
        )


# ---------------------------------------------------------------------------
# 候选节点构建与过滤
# ---------------------------------------------------------------------------


def get_group_node(proxies: Mapping[str, Any], group: str) -> dict[str, Any]:
    node = proxies.get(group)
    if not isinstance(node, dict):
        raise ControllerError(f"代理组 {group!r} 不存在")
    if not isinstance(node.get("all"), list):
        raise ControllerError(f"代理组 {group!r} 缺少 all 成员列表（非 Selector 组？）")
    return dict(node)


def build_candidates(
    proxies: Mapping[str, Any],
    providers: Mapping[str, Any],
    group: str,
) -> list[dict[str, str]]:
    """从 `group.all` 提取叶子代理候选，并从 providers 反查类型与 provider。"""
    group_node = get_group_node(proxies, group)
    provider_types: dict[str, str] = {}
    provider_raw: dict[str, str] = {}
    for _prov_key, rec in (providers or {}).items():
        if not isinstance(rec, Mapping):
            continue
        items = rec.get("proxies")
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, Mapping):
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name:
                continue
            item_type = item.get("type")
            if isinstance(item_type, str) and item_type and name not in provider_types:
                provider_types[name] = item_type
            # 显式 HTTP/File provider 的节点记录带非空 provider-name；
            # Compatible 组（default / 策略组）的 provider-name 为空串，不做归属来源
            raw_name = item.get("provider-name")
            if isinstance(raw_name, str) and raw_name and name not in provider_raw:
                provider_raw[name] = raw_name
    candidates: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw_node in group_node["all"]:
        if not isinstance(raw_node, str) or not raw_node or raw_node in seen:
            continue
        seen.add(raw_node)
        info = proxies.get(raw_node)
        info_dict = info if isinstance(info, Mapping) else {}
        node_type = str(info_dict.get("type") or provider_types.get(raw_node) or "")
        if not node_type:
            continue  # 类型未知，避免误将隐藏策略项当叶子节点
        if node_type in NON_LEAF_TYPES or raw_node in NON_LEAF_NAMES:
            continue
        raw_prov = provider_raw.get(raw_node, "")
        friendly = friendly_provider(raw_prov) if raw_prov else bracket_provider(raw_node)
        candidates.append(
            {
                "name": raw_node,
                "type": node_type,
                "provider": friendly,
                "provider_raw": raw_prov,
            }
        )
    return candidates


def _provider_matches(candidate: Mapping[str, str], filters: Sequence[str]) -> bool:
    if not filters:
        return True
    provider = str(candidate.get("provider") or "").lower()
    raw_provider = str(candidate.get("provider_raw") or "").lower()
    node_name = str(candidate.get("name") or "").lower()
    bracket = bracket_provider(str(candidate.get("name") or "")).lower()
    for raw_filter in filters:
        value = str(raw_filter or "").strip().strip("[]").lower()
        if not value:
            continue
        if value in (provider, raw_provider, bracket):
            return True
        if node_name.startswith("[" + value):
            return True
    return False


def filter_candidates(
    candidates: Sequence[Mapping[str, str]],
    providers: Sequence[str] | None = None,
    node_regex: re.Pattern[str] | None = None,
) -> list[dict[str, str]]:
    filters = [p for p in (providers or []) if str(p or "").strip()]
    result: list[dict[str, str]] = []
    for cand in candidates:
        if not _provider_matches(cand, filters):
            continue
        if node_regex is not None and not node_regex.search(str(cand.get("name") or "")):
            continue
        result.append(dict(cand))
    return result


# ---------------------------------------------------------------------------
# 原始 socket 探针
# ---------------------------------------------------------------------------


def parse_status_line(data: bytes) -> tuple[str, int] | None:
    """从原始响应字节流解析完整 HTTP 状态行；未收到完整首行时返回 None。"""
    if not data:
        return None
    idx = data.find(b"\r\n")
    if idx == -1:
        return None
    line_bytes = data[:idx].strip()
    if not line_bytes:
        return None
    match = _STATUS_LINE_RE.match(line_bytes)
    if not match:
        return None
    text = line_bytes.decode("latin-1", "replace").strip()
    return text, int(match.group(1))


def is_pass(result: Mapping[str, Any] | None) -> bool:
    """PASS = 收到 HTTP 响应且状态码不是 502；其余一律 FAIL。"""
    if not isinstance(result, Mapping):
        return False
    if result.get("kind") != "http":
        return False
    code = result.get("status_code")
    return isinstance(code, int) and code != 502


def probe_once(
    proxy_port: int,
    timeout: float,
    *,
    proxy_host: str = DEFAULT_PROXY_HOST,
    host: str = PROBE_HOST,
) -> dict[str, Any]:
    """经本地 mixed 端口原始 socket 探测游戏网关域名，绝不走系统环境代理。"""
    timeout = max(0.05, float(timeout))
    start = time.monotonic()
    deadline = start + timeout
    chunks: list[bytes] = []
    total = 0
    timed_out = False
    error: str | None = None
    parsed: tuple[str, int] | None = None
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection(
            (str(proxy_host), int(proxy_port)), timeout=min(timeout, 5.0)
        )
        request = (
            f"GET http://{host}/ HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(request)
        while total < MAX_RESPONSE_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            # 已收到状态行后只需短暂收尾读取正文；否则必须等满 timeout
            sock.settimeout(min(remaining, 0.5) if parsed is not None else remaining)
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                if parsed is not None:
                    break
                timed_out = True
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if parsed is None:
                parsed = parse_status_line(b"".join(chunks))
    except socket.timeout:
        timed_out = True
    except OSError as exc:
        error = f"{type(exc).__name__}: {exc}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    elapsed = round(time.monotonic() - start, 3)
    data = b"".join(chunks)
    if parsed is None:
        parsed = parse_status_line(data)
    if parsed is not None:
        status_line, status_code = parsed
        return {
            "kind": "http",
            "status_code": status_code,
            "status_line": status_line,
            "bytes": len(data),
            "elapsed": elapsed,
            "error": None,
        }
    if data:
        return {
            "kind": "invalid",
            "status_code": None,
            "status_line": "",
            "bytes": len(data),
            "elapsed": elapsed,
            "error": error or "响应缺少有效 HTTP 状态行",
        }
    if timed_out:
        return {
            "kind": "timeout",
            "status_code": None,
            "status_line": "",
            "bytes": 0,
            "elapsed": elapsed,
            "error": "等待响应超时",
        }
    if error:
        return {
            "kind": "error",
            "status_code": None,
            "status_line": "",
            "bytes": 0,
            "elapsed": elapsed,
            "error": error,
        }
    return {
        "kind": "empty",
        "status_code": None,
        "status_line": "",
        "bytes": 0,
        "elapsed": elapsed,
        "error": "空响应/连接被关闭",
    }


def format_result(result: Mapping[str, Any] | None) -> str:
    if not isinstance(result, Mapping):
        return "无结果"
    kind = str(result.get("kind") or "unknown")
    if kind == "http":
        return f"{result.get('status_line') or 'HTTP'} ({result.get('bytes', 0)}B)"
    if kind == "timeout":
        return "timeout（无回包）"
    if kind == "empty":
        return "empty（空响应/连接被关闭）"
    if kind == "switch_failed":
        return f"switch_failed: {result.get('error') or '切换节点失败'}"
    if kind == "error":
        return f"error: {result.get('error') or '连接错误'}"
    if kind == "invalid":
        return f"invalid: {result.get('error') or '非 HTTP 响应'}"
    return f"{kind}: {result.get('error') or ''}".strip()


# ---------------------------------------------------------------------------
# 逐节点探测与恢复
# ---------------------------------------------------------------------------


def _invoke_probe(
    probe_fn: Callable[..., dict[str, Any]],
    proxy_port: int,
    timeout: float,
    proxy_host: str,
) -> dict[str, Any]:
    if probe_fn is probe_once:
        return dict(probe_fn(proxy_port, timeout, proxy_host=proxy_host))
    try:
        return dict(probe_fn(proxy_port, timeout, proxy_host=proxy_host))
    except TypeError:
        return dict(probe_fn(proxy_port, timeout))


def check_node(
    candidate: Mapping[str, str],
    *,
    group: str,
    controller: Controller,
    proxy_port: int,
    timeout: float,
    retries: int,
    proxy_host: str = DEFAULT_PROXY_HOST,
    settle: float = SWITCH_SETTLE_SEC,
    sleep_fn: Callable[[float], None] = time.sleep,
    probe_fn: Callable[..., dict[str, Any]] = probe_once,
    now_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """切换候选节点并探测；失败时复测 retries 次（最多 1+retries 次尝试）。"""
    started = now_fn()
    history: list[dict[str, Any]] = []
    last: dict[str, Any] | None = None
    attempts = 0
    max_attempts = max(1, 1 + max(0, int(retries)))
    for _ in range(max_attempts):
        attempts += 1
        switch_error: str | None = None
        try:
            controller.select(group, candidate["name"])
        except Exception as exc:
            switch_error = f"{type(exc).__name__}: {exc}"
        if switch_error is not None:
            result: dict[str, Any] = {
                "kind": "switch_failed",
                "status_code": None,
                "status_line": "",
                "bytes": 0,
                "elapsed": 0.0,
                "error": switch_error,
            }
        else:
            sleep_fn(settle)
            try:
                result = _invoke_probe(probe_fn, proxy_port, timeout, proxy_host)
            except Exception as exc:
                result = {
                    "kind": "error",
                    "status_code": None,
                    "status_line": "",
                    "bytes": 0,
                    "elapsed": 0.0,
                    "error": f"{type(exc).__name__}: {exc}",
                }
        history.append(result)
        last = result
        if is_pass(result):
            break
    elapsed = round(now_fn() - started, 3)
    return {
        "name": candidate["name"],
        "provider": candidate.get("provider", ""),
        "provider_raw": candidate.get("provider_raw", ""),
        "type": candidate.get("type", ""),
        "status": "PASS" if is_pass(last) else "FAIL",
        "attempts": attempts,
        "elapsed": elapsed,
        "last_result": last,
        "history": history,
    }


def execute_checks(
    candidates: Sequence[Mapping[str, str]],
    *,
    group: str,
    controller: Controller,
    proxy_port: int,
    timeout: float,
    retries: int,
    set_best: bool,
    original_selection: str,
    proxy_host: str = DEFAULT_PROXY_HOST,
    settle: float = SWITCH_SETTLE_SEC,
    sleep_fn: Callable[[float], None] = time.sleep,
    probe_fn: Callable[..., dict[str, Any]] = probe_once,
    now_fn: Callable[[], float] = time.monotonic,
    progress_stream: Any | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """依次探测候选节点，并在 finally 中恢复选择器（或 --set-best 切到首个 PASS）。

    返回 (records, restore_info)。任何异常（含 KeyboardInterrupt）都会先恢复再抛出。
    """
    records: list[dict[str, Any]] = []
    restore_info: dict[str, Any] = {
        "target": original_selection,
        "actual": None,
        "ok": None,
        "verified": False,
        "error": None,
    }
    total = len(candidates)
    try:
        for idx, cand in enumerate(candidates, start=1):
            record = check_node(
                cand,
                group=group,
                controller=controller,
                proxy_port=proxy_port,
                proxy_host=proxy_host,
                timeout=timeout,
                retries=retries,
                settle=settle,
                sleep_fn=sleep_fn,
                probe_fn=probe_fn,
                now_fn=now_fn,
            )
            records.append(record)
            if progress_stream is not None:
                try:
                    print(
                        f"[{idx}/{total}] {record['status']} {record['name']} "
                        f"(attempts={record['attempts']}, elapsed={record['elapsed']}s, "
                        f"{format_result(record['last_result'])})",
                        file=progress_stream,
                        flush=True,
                    )
                except Exception:
                    pass
    finally:
        target = original_selection
        if set_best:
            passes = [r for r in records if r.get("status") == "PASS"]
            if passes:
                target = str(passes[0]["name"])
        restore_info["target"] = target
        if not target:
            restore_info["ok"] = True
            restore_info["error"] = "原始选择为空，无法恢复"
            try:
                print(f"[WARN] 原始 {group!r} 选择为空，无法恢复选择器", file=sys.stderr, flush=True)
            except Exception:
                pass
        else:
            try:
                controller.select(group, target)
                sleep_fn(settle)
                verify_error: str | None = None
                group_now: str | None = None
                try:
                    group_node = controller.get_group(group)
                    now_value = group_node.get("now")
                    if isinstance(now_value, str):
                        group_now = now_value
                except Exception as exc:
                    verify_error = f"{type(exc).__name__}: {exc}"
                if group_now is not None and group_now != target:
                    raise ControllerError(f"回读选择器仍为 {group_now!r}")
                restore_info["actual"] = group_now if group_now is not None else target
                restore_info["ok"] = True
                restore_info["verified"] = group_now == target
                if verify_error is not None:
                    restore_info["verified"] = False
                    restore_info["verify_error"] = verify_error
                    try:
                        print(
                            f"[WARN] 恢复后无法回读核验 {group!r} 选择: {verify_error}",
                            file=sys.stderr,
                            flush=True,
                        )
                    except Exception:
                        pass
            except Exception as exc:
                restore_info["ok"] = False
                restore_info["error"] = str(exc)
                restore_info["actual"] = None
                try:
                    print(
                        f"[WARN] 恢复 {group!r} 选择到 {target!r} 失败: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
                except Exception:
                    pass
    return records, restore_info


def summarize(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_provider: dict[str, dict[str, Any]] = {}
    for record in records:
        key = str(record.get("provider") or "(default)")
        bucket = by_provider.setdefault(
            key, {"provider": key, "total": 0, "pass": 0, "fail": 0}
        )
        bucket["total"] += 1
        if record.get("status") == "PASS":
            bucket["pass"] += 1
        else:
            bucket["fail"] += 1
    ordered = {key: by_provider[key] for key in sorted(by_provider)}
    total = len(records)
    passed = sum(1 for r in records if r.get("status") == "PASS")
    return {
        "total": total,
        "pass": passed,
        "fail": total - passed,
        "by_provider": ordered,
    }


def print_report(report: Mapping[str, Any], out: Any | None = None) -> None:
    out = out or sys.stdout
    summary = report.get("summary") or {}
    restore = report.get("restore") or {}
    nodes = report.get("nodes") or []
    print(f"选区组: {report.get('group')}", file=out)
    print(f"原始选择: {report.get('original_selection')}", file=out)
    if restore.get("ok") is False:
        restore_state = "恢复失败"
    elif restore.get("target") != report.get("original_selection"):
        restore_state = "已切到首个 PASS"
    else:
        restore_state = "已恢复原选择"
    verified_txt = "，已回读核验" if restore.get("verified") else ""
    print(f"最终选择: {report.get('final_selection')}（{restore_state}{verified_txt}）", file=out)
    print(
        f"候选节点: {summary.get('total', 0)}  PASS: {summary.get('pass', 0)}  FAIL: {summary.get('fail', 0)}",
        file=out,
    )
    print("", file=out)
    print("按 provider 汇总:", file=out)
    by_provider = summary.get("by_provider") or {}
    if by_provider:
        for key in sorted(by_provider):
            bucket = by_provider[key]
            print(
                f"  {key}  PASS {bucket.get('pass', 0)}  FAIL {bucket.get('fail', 0)}  共 {bucket.get('total', 0)}",
                file=out,
            )
    else:
        print("  (无)", file=out)
    pass_nodes = [n for n in nodes if n.get("status") == "PASS"]
    fail_nodes = [n for n in nodes if n.get("status") != "PASS"]
    print("", file=out)
    print(f"PASS 节点 ({len(pass_nodes)}):", file=out)
    for node in pass_nodes:
        print(
            f"  PASS  {node.get('name')}  (provider={node.get('provider')}, type={node.get('type')}, "
            f"attempts={node.get('attempts')}, elapsed={node.get('elapsed')}s, "
            f"last_result={format_result(node.get('last_result'))})",
            file=out,
        )
    print("", file=out)
    print(f"FAIL 节点 ({len(fail_nodes)}):", file=out)
    for node in fail_nodes:
        print(
            f"  FAIL  {node.get('name')}  (provider={node.get('provider')}, type={node.get('type')}, "
            f"attempts={node.get('attempts')}, elapsed={node.get('elapsed')}s, "
            f"last_result={format_result(node.get('last_result'))})",
            file=out,
        )
    if restore.get("ok") is False and restore.get("error"):
        print(f"[WARN] {restore.get('error')}", file=out)
    if hasattr(out, "flush"):
        out.flush()


# ---------------------------------------------------------------------------
# 脱敏 PASS 节点清单（--marks-out）与 Go RE2 正则生成/校验
# ---------------------------------------------------------------------------


def escape_re2(text: str) -> str:
    """按 Go regexp.QuoteMeta 语义仅转义 14 个 RE2 元字符，避免 Python re.escape 产生 \\ 等非法转义。"""
    return _RE2_ESCAPE_RE.sub(r"\\\1", text)


def build_exact_re2_regex(names: Sequence[str]) -> str:
    """将节点名集合构造成严格锚定且兼容 Go RE2 的精确匹配正则。"""
    cleaned = [str(name) for name in names if str(name)]
    if not cleaned:
        raise ValueError("无法为空节点列表构建正则表达式")
    escaped = [escape_re2(name) for name in cleaned]
    if len(escaped) == 1:
        pattern = f"^{escaped[0]}$"
    else:
        pattern = "^(?:" + "|".join(escaped) + ")$"
    validate_re2_regex(pattern)
    return pattern


def validate_re2_regex(pattern: str) -> None:
    """校验正则兼容 Go RE2（禁零宽断言、反向引用与无效转义）且能被 Python re 编译。"""
    if not isinstance(pattern, str) or not pattern:
        raise MarksSanitizationError("正则表达式不能为空")
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                raise MarksSanitizationError("正则表达式末尾存在悬空反斜杠")
            nxt = pattern[i + 1]
            if nxt.isspace():
                raise MarksSanitizationError(f"正则表达式包含 Go RE2 不允许的空白转义: \\{nxt!r}")
            if not in_class:
                if nxt in "123456789":
                    raise MarksSanitizationError(f"正则表达式包含 Go RE2 不支持的反向引用: \\{nxt}")
                if nxt in ("k", "g") and i + 2 < n and pattern[i + 2] == "<":
                    raise MarksSanitizationError(f"正则表达式包含 Go RE2 不支持的命名反向引用: \\{nxt}<")
                if nxt not in _RE2_ALLOWED_ESCAPES:
                    raise MarksSanitizationError(f"正则表达式包含非标准 Go RE2 转义: \\{nxt}")
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            # 字符类开头的 ] 或 ^] 为字面字符
            if i + 1 < n and pattern[i + 1] == "^":
                i += 2
            else:
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            continue
        if ch == "(" and i + 1 < n and pattern[i + 1] == "?":
            tail = pattern[i + 2 :]
            if tail.startswith(("=", "!", "<=", "<!", ">", "(")):
                raise MarksSanitizationError(
                    f"正则表达式包含 Go RE2 不支持的零宽断言或扩展分组: (?{tail[:2]}"
                )
            if tail.startswith("P="):
                raise MarksSanitizationError("正则表达式包含 Go RE2 不支持的命名反向引用: (?P=")
        i += 1
    try:
        re.compile(pattern)
    except re.error as exc:
        raise MarksSanitizationError(f"正则表达式编译失败: {exc}") from exc


def resolve_marks_provider(record: Mapping[str, Any]) -> str:
    """优先使用控制器元数据中的真实 provider 名，否则回退为稳定非敏感分组名并注明来源。"""
    raw = str(record.get("provider_raw") or "").strip()
    if raw:
        return raw
    name = str(record.get("name") or "")
    prov = str(record.get("provider") or "").strip()
    bracket = bracket_provider(name)
    if prov:
        if bracket and prov.lower() == bracket.lower():
            return f"{prov} (fallback:node-prefix)"
        return f"{prov} (fallback:group)"
    if bracket:
        return f"{bracket} (fallback:node-prefix)"
    return "unclassified (fallback:no-provider-metadata)"


def _find_sensitive_match(text: str, extra_secrets: Sequence[str] = ()) -> str | None:
    if not text:
        return None
    for secret in extra_secrets:
        sec = str(secret or "")
        if len(sec) >= 4 and sec in text:
            return "包含显式敏感凭据/secret"
    if _URL_SCHEME_RE.search(text):
        return "包含 URL 链接（疑似订阅或代理地址）"
    if _QUERY_CRED_RE.search(text):
        return "包含带敏感查询参数的链接"
    if _AUTH_HEADER_RE.search(text):
        return "包含 Authorization/Bearer 凭据"
    if _CRED_KV_RE.search(text):
        return "包含明文 secret/token/password 键值"
    if _KNOWN_TOKEN_RE.search(text):
        return "包含疑似 API/GitHub Token"
    if _LOCALHOST_PORT_RE.search(text):
        return "包含本地端口地址（localhost:port）"
    if _GIST_HOST_RE.search(text):
        return "包含 Gist 地址"
    for match in _HEX_ID_RE.finditer(text):
        tok = match.group(0)
        if len(tok) >= 32 or (any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)):
            return "包含 20-40 位十六进制 ID（疑似 Gist ID 或哈希密钥）"
    for match in _IPV4_CANDIDATE_RE.finditer(text):
        try:
            ipaddress.IPv4Address(match.group(0))
            return "包含 IPv4 地址"
        except ValueError:
            pass
    for match in _IPV6_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        try:
            ipaddress.IPv6Address(candidate)
            return "包含 IPv6 地址"
        except ValueError:
            pass
    return None


def _iter_strings(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            found.extend(_iter_strings(k))
            found.extend(_iter_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            found.extend(_iter_strings(item))
    return found


def assert_marks_sanitized(
    payload: Mapping[str, Any],
    *,
    extra_secrets: Sequence[str] = (),
) -> None:
    """写出 --marks-out 前的硬断言：零敏感信息 + 所有建议正则符合 Go RE2 且精确匹配。"""
    if not isinstance(payload, Mapping):
        raise MarksSanitizationError("marks 载荷必须为对象")
    for required in ("checked_at", "target", "notes", "providers"):
        if required not in payload:
            raise MarksSanitizationError(f"marks 载荷缺少必需字段: {required}")
    checked_at = payload.get("checked_at")
    if not isinstance(checked_at, str) or not checked_at:
        raise MarksSanitizationError("checked_at 必须为非空 ISO-8601 字符串")
    try:
        parsed_dt = datetime.fromisoformat(checked_at)
    except ValueError as exc:
        raise MarksSanitizationError(f"checked_at 不是有效 ISO-8601 时间戳: {exc}") from exc
    if parsed_dt.tzinfo is None:
        raise MarksSanitizationError("checked_at 必须带时区偏移")

    for text in _iter_strings(payload):
        reason = _find_sensitive_match(text, extra_secrets=extra_secrets)
        if reason:
            raise MarksSanitizationError(reason)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    reason = _find_sensitive_match(serialized, extra_secrets=extra_secrets)
    if reason:
        raise MarksSanitizationError(reason)

    providers = payload.get("providers")
    if not isinstance(providers, list):
        raise MarksSanitizationError("providers 必须为数组")
    for entry in providers:
        if not isinstance(entry, Mapping):
            raise MarksSanitizationError("providers 元素必须为对象")
        pass_names = list(entry.get("pass_names") or [])
        fail_names = list(entry.get("fail_names") or [])
        inc = entry.get("suggested_include_regex")
        exc_re = entry.get("suggested_exclude_regex")
        if inc is not None:
            validate_re2_regex(inc)
            compiled = re.compile(inc)
            if not all(compiled.search(name) for name in pass_names):
                raise MarksSanitizationError("suggested_include_regex 未完整覆盖 pass_names")
            if any(compiled.search(name) for name in fail_names):
                raise MarksSanitizationError("suggested_include_regex 误命中了 fail_names")
        if exc_re is not None:
            validate_re2_regex(exc_re)
            compiled = re.compile(exc_re)
            if not all(compiled.search(name) for name in fail_names):
                raise MarksSanitizationError("suggested_exclude_regex 未完整覆盖 fail_names")
            if any(compiled.search(name) for name in pass_names):
                raise MarksSanitizationError("suggested_exclude_regex 误命中了 pass_names")


def build_marks_payload(
    records: Sequence[Mapping[str, Any]],
    *,
    checked_at: str | None = None,
) -> dict[str, Any]:
    """根据探测记录生成脱敏 PASS 节点清单与 Go RE2 建议正则。

    正则策略阈值（按单个 provider 统计）：
    - pass_count == 0（全 FAIL）：省略 suggested_include_regex 与 suggested_exclude_regex；
    - fail_count == 0（全 PASS）：仅输出精确正向 suggested_include_regex，省略 suggested_exclude_regex；
    - pass_count > 0 且 fail_count > 0 且 (pass_count <= 3 或 pass_count * 2 <= total)：
      仅输出精确正向 suggested_include_regex，省略 suggested_exclude_regex；
    - fail_count > 0 且 pass_count > 3 且 pass_count * 2 > total（绝大多数 PASS、仅少数 FAIL）：
      仅输出精确反向 suggested_exclude_regex，省略 suggested_include_regex。
    """
    grouped: dict[str, dict[str, dict[str, str]]] = {}
    for rec in records:
        name = str(rec.get("name") or "")
        if not name:
            continue
        prov_key = resolve_marks_provider(rec)
        node_type = str(rec.get("type") or "").strip() or "Unknown"
        status = "PASS" if rec.get("status") == "PASS" else "FAIL"
        grouped.setdefault(prov_key, {})[name] = {"type": node_type, "status": status}

    provider_entries: list[dict[str, Any]] = []
    for prov_key in sorted(grouped):
        nodes_map = grouped[prov_key]
        type_counts: dict[str, int] = {}
        pass_names: list[str] = []
        fail_names: list[str] = []
        for node_name in sorted(nodes_map):
            meta = nodes_map[node_name]
            node_type = meta["type"]
            type_counts[node_type] = type_counts.get(node_type, 0) + 1
            if meta["status"] == "PASS":
                pass_names.append(node_name)
            else:
                fail_names.append(node_name)
        pass_count = len(pass_names)
        fail_count = len(fail_names)
        total = pass_count + fail_count
        entry: dict[str, Any] = {
            "provider": prov_key,
            "types": {k: type_counts[k] for k in sorted(type_counts)},
            "total": total,
            "pass_count": pass_count,
            "fail_count": fail_count,
            "pass_names": pass_names,
            "fail_names": fail_names,
        }
        if pass_count > 0:
            if fail_count == 0 or pass_count <= INCLUDE_ONLY_MAX_PASS or pass_count * 2 <= total:
                entry["suggested_include_regex"] = build_exact_re2_regex(pass_names)
            else:
                entry["suggested_exclude_regex"] = build_exact_re2_regex(fail_names)
        provider_entries.append(entry)

    return {
        "checked_at": checked_at or _now_iso(),
        "target": MARKS_TARGET,
        "notes": list(MARKS_NOTES),
        "providers": provider_entries,
    }


def write_marks_json(
    path: str | os.PathLike[str],
    payload: Mapping[str, Any],
    *,
    extra_secrets: Sequence[str] = (),
) -> Path:
    """执行脱敏与 Go RE2 硬校验后，将 PASS 节点清单以 UTF-8（无 BOM）写出到指定路径。"""
    assert_marks_sanitized(payload, extra_secrets=extra_secrets)
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    return target


# ---------------------------------------------------------------------------
# 报告与入口
# ---------------------------------------------------------------------------


def _write_json_report(path: str | os.PathLike[str] | None, report: Mapping[str, Any], err: Any) -> bool:
    if not path:
        return True
    try:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return True
    except Exception as exc:
        print(f"[WARN] 写入 JSON 报告失败 {path}: {exc}", file=err, flush=True)
        return False


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="e7_route_check.py",
        description=(
            "《第七史诗》国际服 Mihomo / Bettbox 线路与节点可用性检测："
            "逐个切换目标代理组节点，经本地 mixed 端口原始 socket 探测 mgs-t.playstove.com，"
            "按非 502 HTTP 响应判定 PASS，失败自动复测，结束时恢复原选择并回读核验。"
        ),
    )
    parser.add_argument(
        "--api",
        default=None,
        help="控制器地址（优先级：--api > 环境变量 MIHOMO_API > Bettbox 本机配置）",
    )
    parser.add_argument(
        "--secret",
        default=None,
        help="控制器 API secret（优先级：--secret > 环境变量 MIHOMO_SECRET > Bettbox 本机配置；绝不打印）",
    )
    parser.add_argument(
        "--proxy-host",
        default=None,
        help=f"本地 mixed 代理主机地址（优先级：--proxy-host > 环境变量 MIHOMO_PROXY_HOST > 默认 {DEFAULT_PROXY_HOST}）",
    )
    parser.add_argument(
        "--proxy-port",
        type=int,
        default=None,
        help=f"本地 mixed 代理端口（优先级：--proxy-port > 环境变量 MIHOMO_PROXY_PORT > Bettbox 配置 > 默认 {DEFAULT_PROXY_PORT}）",
    )
    parser.add_argument("--group", default=DEFAULT_GROUP, help=f"要检测的代理选择器组名（默认 {DEFAULT_GROUP}）")
    parser.add_argument(
        "--provider",
        action="append",
        default=None,
        help="按 provider 名或节点名前缀过滤，可多次传入（如 provider-a / relay_provider_3）",
    )
    parser.add_argument("--node-regex", default=None, help="仅检测节点全名匹配该正则表达式的节点")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"单次探测超时秒数（默认 {DEFAULT_TIMEOUT}）")
    parser.add_argument(
        "--retries",
        type=int,
        default=DEFAULT_RETRIES,
        help=f"失败后的额外复测次数（默认 {DEFAULT_RETRIES}，即最多 3 次尝试）",
    )
    parser.add_argument("--json-out", default=None, help="写入完整 JSON 报告的路径")
    parser.add_argument(
        "--marks-out",
        default=None,
        help="探测完成后写入脱敏 PASS 节点清单 JSON 的路径（自动建父目录，UTF-8 无 BOM，写出前强制脱敏与 Go RE2 校验）",
    )
    parser.add_argument("--set-best", action="store_true", help="结束时把代理组切到第一个 PASS 节点（默认恢复原选择）")
    parser.add_argument("--list", action="store_true", help="只列候选节点，不切换也不探测")
    parser.add_argument(
        "--bettbox-prefs",
        default=None,
        help="可选：显式指定 Bettbox shared_preferences.json 或 config.json 路径",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    configure_stdio()
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout 必须大于 0")
    if args.retries < 0:
        parser.error("--retries 不得为负数")
    if args.proxy_port is not None and not (0 < args.proxy_port < 65536):
        parser.error("--proxy-port 必须为 1-65535 的端口号")
    node_regex: re.Pattern[str] | None = None
    if args.node_regex:
        try:
            node_regex = re.compile(args.node_regex)
        except re.error as exc:
            parser.error(f"--node-regex 非法: {exc}")

    out, err = sys.stdout, sys.stderr

    try:
        conn = resolve_connection_settings(
            cli_api=args.api,
            cli_secret=args.secret,
            cli_proxy_host=args.proxy_host,
            cli_proxy_port=args.proxy_port,
            bettbox_prefs=args.bettbox_prefs,
        )
    except Exception as exc:
        msg = _redact_secret(str(exc), str(args.secret or ""))
        print(f"[ERROR] {msg}", file=err, flush=True)
        report = {
            "schema": REPORT_SCHEMA,
            "generated_at": _now_iso(),
            "group": args.group,
            "error": msg,
            "nodes": [],
        }
        _write_json_report(args.json_out, report, err)
        return EXIT_FAILURE

    api = str(conn["api"])
    secret = str(conn["secret"])
    proxy_host = str(conn["proxy_host"])
    proxy_port = int(conn["proxy_port"])

    controller = Controller(api, secret=secret)
    try:
        proxies = controller.get_proxies()
        providers = controller.get_providers()
        group_node = get_group_node(proxies, args.group)
        original_selection = str(group_node.get("now") or "")
        all_candidates = build_candidates(proxies, providers, args.group)
    except Exception as exc:
        msg = _redact_secret(f"控制器不可用或读取代理列表失败: {exc}", secret)
        print(f"[ERROR] {msg}", file=err, flush=True)
        report = {
            "schema": REPORT_SCHEMA,
            "generated_at": _now_iso(),
            "group": args.group,
            "api": api,
            "proxy_host": proxy_host,
            "proxy_port": proxy_port,
            "probe_target": PROBE_URL,
            "timeout": float(args.timeout),
            "retries": int(args.retries),
            "set_best": bool(args.set_best),
            "error": msg,
            "nodes": [],
        }
        _write_json_report(args.json_out, report, err)
        return EXIT_FAILURE

    candidates = filter_candidates(all_candidates, args.provider, node_regex)

    if args.list:
        print(f"选区组: {args.group}", file=out)
        print(f"原始选择: {original_selection}", file=out)
        print(f"候选节点: {len(candidates)}", file=out)
        for cand in candidates:
            print(f"  {cand['provider'] or '(default)'}\t{cand['type']}\t{cand['name']}", file=out)
        out.flush()
        report = {
            "schema": REPORT_SCHEMA,
            "generated_at": _now_iso(),
            "mode": "list",
            "group": args.group,
            "api": api,
            "proxy_host": proxy_host,
            "proxy_port": proxy_port,
            "probe_target": PROBE_URL,
            "timeout": float(args.timeout),
            "retries": int(args.retries),
            "set_best": bool(args.set_best),
            "original_selection": original_selection,
            "final_selection": original_selection,
            "restore": {"target": original_selection, "actual": original_selection, "ok": True, "verified": True, "error": None},
            "summary": summarize(
                [{"provider": c["provider"], "status": "NOT_TESTED"} for c in candidates]
            ),
            "nodes": [
                {
                    "name": c["name"],
                    "provider": c["provider"],
                    "provider_raw": c.get("provider_raw", ""),
                    "type": c["type"],
                    "status": "NOT_TESTED",
                    "attempts": 0,
                    "elapsed": 0.0,
                    "last_result": None,
                }
                for c in candidates
            ],
        }
        _write_json_report(args.json_out, report, err)
        if args.marks_out:
            print("[WARN] --list 模式未执行探测，跳过写出 --marks-out", file=err, flush=True)
        return EXIT_OK if candidates else EXIT_FAILURE

    if not candidates:
        msg = f"代理组 {args.group!r} 没有符合过滤条件的叶子节点候选"
        print(f"[ERROR] {msg}", file=err, flush=True)
        report = {
            "schema": REPORT_SCHEMA,
            "generated_at": _now_iso(),
            "mode": "check",
            "group": args.group,
            "api": api,
            "proxy_host": proxy_host,
            "proxy_port": proxy_port,
            "probe_target": PROBE_URL,
            "timeout": float(args.timeout),
            "retries": int(args.retries),
            "set_best": bool(args.set_best),
            "original_selection": original_selection,
            "final_selection": original_selection,
            "restore": {"target": original_selection, "actual": original_selection, "ok": True, "verified": True, "error": None},
            "summary": summarize([]),
            "nodes": [],
            "error": msg,
        }
        _write_json_report(args.json_out, report, err)
        return EXIT_FAILURE

    try:
        records, restore_info = execute_checks(
            candidates,
            group=args.group,
            controller=controller,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            timeout=float(args.timeout),
            retries=int(args.retries),
            set_best=bool(args.set_best),
            original_selection=original_selection,
            progress_stream=err,
        )
    except BaseException as exc:
        # execute_checks 的 finally 已恢复选择器；这里记录异常并返回非零
        msg = _redact_secret(f"探测流程异常中止（已尝试恢复选择器）: {type(exc).__name__}: {exc}", secret)
        print(f"[ERROR] {msg}", file=err, flush=True)
        if isinstance(exc, KeyboardInterrupt):
            return 130
        return EXIT_FAILURE

    summary = summarize(records)
    final_selection = restore_info.get("actual") or restore_info.get("target") or original_selection
    report = {
        "schema": REPORT_SCHEMA,
        "generated_at": _now_iso(),
        "mode": "set_best" if args.set_best else "check",
        "group": args.group,
        "api": api,
        "proxy_host": proxy_host,
        "proxy_port": proxy_port,
        "probe_target": PROBE_URL,
        "timeout": float(args.timeout),
        "retries": int(args.retries),
        "set_best": bool(args.set_best),
        "original_selection": original_selection,
        "final_selection": final_selection,
        "restore": restore_info,
        "summary": summary,
        "nodes": records,
    }
    print_report(report, out)
    _write_json_report(args.json_out, report, err)
    if args.marks_out:
        try:
            marks_payload = build_marks_payload(records, checked_at=report["generated_at"])
            write_marks_json(
                args.marks_out,
                marks_payload,
                extra_secrets=[secret] if secret else (),
            )
        except Exception as exc:
            msg = _redact_secret(f"写出 --marks-out 失败（已拒绝落盘）: {exc}", secret)
            print(f"[ERROR] {msg}", file=err, flush=True)
            return EXIT_FAILURE
    return EXIT_OK if summary["pass"] > 0 else EXIT_FAILURE


if __name__ == "__main__":
    raise SystemExit(main())
