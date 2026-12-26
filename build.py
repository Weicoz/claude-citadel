#!/usr/bin/env python3
"""Claude Citadel - 全平台多机场与分层规则构建引擎。

支持客户端：
1. Clash / Mihomo (clash.yaml)
2. Stash (stash.yaml)
3. Surge (surge.conf)
4. Loon (loon.conf)
5. Shadowrocket (shadowrocket.conf)
6. Quantumult X (qx.conf)

核心能力：
1. Claude 独立出口物理隔离，支持代理链开关（直连拨号 vs 中转链式代理）。
2. 多机场（1~4+ 家）+ 手动节点自动聚合防重名。
3. 分层规则扩展：直连、中转、海外出口均支持远端规则集 URL 与本地自定义单条规则。
4. 离线校验与熔断保护：出问题时中断退出，绝不发布脏配置。
"""

import argparse
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import yaml

ROOT = Path(__file__).resolve().parent
TEMPLATES_DIR = ROOT / "templates"
OUTPUT_DIR = ROOT / "output"

DEFAULT_EXCLUDE_FILTER = "(?i)剩余流量|套餐到期|重置|官网|过期|公告|通知|距离下次|traffic|expire|reset|节点不通|节点频繁故障|发工单|工单|TG频道|频道|群组|客服|故障"
DEFAULT_PROBE_URL = "https://www.gstatic.com/generate_204"
DEFAULT_EXPECTED_STATUS = "204"
DEFAULT_TIMEOUT = 3000
DEFAULT_TOLERANCE = 80
DEFAULT_PRIMARY_INTERVAL = 60
DEFAULT_STANDBY_INTERVAL = 300
DEFAULT_MAX_FAILED_TIMES = 2
AUTO_TCP_GROUP_NAME = "⚡ 中转 TCP 择优"
AUTO_HY2_GROUP_NAME = "⚡ 中转 Hy2 择优"
SUB_UPDATE_GROUP_NAME = "🔄 订阅更新"
AUTO_TCP_EXCLUDE_TYPE = "hysteria2"
AUTO_HY2_EXCLUDE_TYPE = "anytls|vless|ss|vmess|trojan"
AUTO_HY2_INTERVAL = 120
AUTO_HY2_TOLERANCE = 100
_HY2_EXCLUDED_TYPES_SET = frozenset(AUTO_HY2_EXCLUDE_TYPE.split("|")) | frozenset({"shadowsocks"})
# 订阅拉取、节点过滤与内联标记的共用约定：provider 与链路组合必须用同一套规则，
# 否则组合条目的 dialer-proxy 会指向不存在的节点名，整个配置直接加载失败。
DEFAULT_EXCLUDE_TYPES = "direct|reject|compatible|pass"
DEFAULT_SUB_USER_AGENT = "clash.meta"
HIDDEN_NODE_PREFIX = "🔗 "
BETTBOX_DESKTOP_PATCH_FILENAME = "bettbox-desktop-patch.json"
# 与 Bettbox 源码 lib/models/clash_config.dart:defaultDesktopBypassPrivateRouteAddress 保持一致
BETTBOX_DEFAULT_DESKTOP_BYPASS_PRIVATE_ROUTES = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fd00::/8",
    "fe80::/10",
)


def _dedup_cidrs(items):
    """清理空白并按原顺序去重 CIDR 列表。"""
    seen = set()
    result = []
    for item in items or []:
        cidr = str(item or "").strip()
        if cidr and cidr not in seen:
            seen.add(cidr)
            result.append(cidr)
    return result


def build_bettbox_desktop_patch(profile_data):
    """从私有 profile.yaml 派生 PC 桌面端 Bettbox 声明式白名单补丁。

    仅输出需要持久化到 Bettbox config.json 的安全白名单键，绝不含 token、secret、
    订阅列表、网卡名、窗口位置或节点选中状态。
    """
    net_cfg = (profile_data or {}).get("network", {}) or {}
    by_client = net_cfg.get("tun_exclude_address_by_client")
    if isinstance(by_client, dict) and "clash" in by_client:
        custom_excludes = _dedup_cidrs(by_client.get("clash"))
    else:
        custom_excludes = _dedup_cidrs(net_cfg.get("tun_exclude_address"))

    bypass_list = _dedup_cidrs(list(BETTBOX_DEFAULT_DESKTOP_BYPASS_PRIVATE_ROUTES) + custom_excludes)
    # 注：Bettbox v1.20.0 Config 顶层仅持久化 overrideNtp/overrideSniffer/overrideTunnel/overrideExperimental（无 overrideDns）
    return {
        "schemaVersion": 1,
        "target": "bettbox-desktop",
        "overrideSniffer": False,
        "overrideExperimental": False,
        "networkProps": {
            "bypassPrivateRoute": True,
            "bypassPrivateRouteAddress": bypass_list,
        },
        "patchClashConfig": {
            "ipv6": False,
            "tun": {
                "endpoint-independent-nat": True,
            },
        },
    }


def build_subscription_prefix(name):
    """订阅节点在运行期统一带的前缀，provider 与链路组合共用。"""
    return f"[{name}] "


def log(msg, level="INFO"):
    prefix = {
        "INFO": "[INFO]",
        "WARN": "[WARN] ⚠️",
        "ERROR": "[ERROR] ❌",
        "SUCCESS": "[OK] ✅"
    }.get(level, "[LOG]")
    print(f"{prefix} {msg}")


def fetch_gist_metadata(gist_id, gh_token=None):
    """通过 gh CLI 或 GitHub REST API 获取 Gist 元数据（owner 与 files）。"""
    if not gist_id:
        return {}
    try:
        res = subprocess.run(
            ["gh", "api", f"/gists/{gist_id}"],
            capture_output=True, text=True, timeout=20,
        )
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout)
            if isinstance(data, dict):
                owner = (data.get("owner") or {}).get("login")
                files = data.get("files") if isinstance(data.get("files"), dict) else {}
                return {"owner": owner, "files": files}
    except Exception:
        pass

    token = gh_token or os.environ.get("GH_TOKEN") or os.environ.get("GIST_PAT")
    headers = {"User-Agent": "Claude-Citadel-Builder", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"token {token}"
    try:
        req = urllib.request.Request(f"https://api.github.com/gists/{gist_id}", headers=headers)
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict):
                owner = (data.get("owner") or {}).get("login")
                files = data.get("files") if isinstance(data.get("files"), dict) else {}
                return {"owner": owner, "files": files}
    except Exception as e:
        log(f"获取 Gist 元数据失败: {type(e).__name__}", "WARN")
    return {}


def fetch_gist_file(gist_id, filename, gh_token=None, gist_meta=None):
    """读取 Secret Gist 中指定文件内容；支持复用 gist_meta 与 truncated raw_url 回退。"""
    if not gist_id or not filename:
        return None
    files = (gist_meta or {}).get("files") if isinstance(gist_meta, dict) else None
    if isinstance(files, dict) and filename in files:
        fobj = files[filename] or {}
        if not fobj.get("truncated") and isinstance(fobj.get("content"), str):
            return fobj["content"]
        raw_url = fobj.get("raw_url")
        if raw_url:
            try:
                req = urllib.request.Request(raw_url, headers={"User-Agent": "Claude-Citadel-Builder"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    return resp.read().decode("utf-8", errors="ignore")
            except Exception:
                pass

    try:
        res = subprocess.run(
            ["gh", "gist", "view", gist_id, "-f", filename],
            capture_output=True, text=True, timeout=20,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout
    except Exception:
        pass

    meta = fetch_gist_metadata(gist_id, gh_token=gh_token)
    fobj = (meta.get("files") or {}).get(filename)
    if isinstance(fobj, dict):
        if not fobj.get("truncated") and isinstance(fobj.get("content"), str):
            return fobj["content"]
        raw_url = fobj.get("raw_url")
        if raw_url:
            try:
                req = urllib.request.Request(raw_url, headers={"User-Agent": "Claude-Citadel-Builder"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    return resp.read().decode("utf-8", errors="ignore")
            except Exception:
                pass
    return None


def build_gist_raw_url(gist_owner, gist_id, filename):
    """拼装 Secret Gist 固定 raw URL（不包含 commit sha，客户端自动拉取最新版本）。"""
    return f"https://gist.githubusercontent.com/{gist_owner}/{gist_id}/raw/{filename}"


def load_profile(profile_path=None, gist_id=None, gh_token=None, gist_meta=None):
    """加载配置源：优先从 Gist 读取，否则读取本地 profile.yaml。"""
    raw_content = None

    if gist_id:
        log(f"正在从 GitHub Gist ({gist_id}) 获取 profile.yaml ...")
        raw_content = fetch_gist_file(gist_id, "profile.yaml", gh_token=gh_token, gist_meta=gist_meta)
        if not raw_content:
            raw_content = fetch_gist_file(gist_id, "profile.yml", gh_token=gh_token, gist_meta=gist_meta)

        if not raw_content:
            log(f"未能从 Gist ({gist_id}) 提取到有效 profile.yaml 内容！", "ERROR")
            sys.exit(1)

    else:
        path = Path(profile_path) if profile_path else (ROOT / "profile.yaml")
        if not path.is_file():
            fallback_example = ROOT / "profile.example.yaml"
            if fallback_example.is_file():
                log(f"未找到 {path}，使用示例配置 {fallback_example}", "WARN")
                path = fallback_example
            else:
                log(f"未找到输入配置文件: {path}", "ERROR")
                sys.exit(1)
        raw_content = path.read_text(encoding="utf-8")

    try:
        data = yaml.safe_load(raw_content)
        if not isinstance(data, dict):
            raise ValueError("配置内容根层级必须是字典结构。")
        return data
    except yaml.YAMLError as e:
        log(f"profile.yaml 语法解析错误:\n{e}", "ERROR")
        sys.exit(1)
    except Exception as e:
        log(f"配置文件读取异常: {e}", "ERROR")
        sys.exit(1)


def sanitize_id(name):
    cleaned = re.sub(r'[^a-zA-Z0-9_-]', '_', name).strip('_')
    return cleaned or "sub"



def format_clash_stash_rule(raw_rule, default_target):
    raw = str(raw_rule).strip()
    if not raw:
        return None
    parts = [p.strip() for p in raw.split(",")]
    flags = []
    while parts and parts[-1].lower() in ["no-resolve"]:
        flags.append(parts.pop().lower())

    if len(parts) >= 3:
        res = ",".join(parts)
    elif len(parts) == 2:
        res = f"{parts[0]},{parts[1]},{default_target}"
    elif len(parts) == 1:
        res = f"{parts[0]},{default_target}"
    else:
        res = raw

    if flags:
        res += "," + ",".join(flags)
    return res


def format_ini_rule(raw_rule, default_target):
    raw = str(raw_rule).strip()
    if not raw:
        return None
    parts = [p.strip() for p in raw.split(",")]
    flags = []
    while parts and parts[-1].lower() in ["no-resolve"]:
        flags.append(parts.pop().lower())

    if len(parts) >= 3:
        res = ",".join(parts)
    elif len(parts) == 2:
        res = f"{parts[0]},{parts[1]},{default_target}"
    elif len(parts) == 1:
        res = f"{parts[0]},{default_target}"
    else:
        res = raw
    if flags:
        res += "," + ",".join(flags)
    return res


def format_qx_rule(raw_rule, default_target):
    raw = str(raw_rule).strip()
    if not raw:
        return None
    parts = [p.strip() for p in raw.split(",")]
    while parts and parts[-1].lower() in ["no-resolve"]:
        parts.pop()

    if len(parts) == 2:
        rtype, pattern = parts[0].lower(), parts[1]
        target = default_target
    elif len(parts) >= 3:
        rtype, pattern, target = parts[0].lower(), parts[1], parts[2]
    else:
        return raw

    type_map = {
        "domain-suffix": "host-suffix",
        "domain": "host",
        "domain-keyword": "host-keyword",
        "ip-cidr": "ip-cidr",
        "ip-cidr6": "ip6-cidr",
        "ip6-cidr": "ip6-cidr",
        "geoip": "geoip",
        "user-agent": "user-agent",
    }
    qx_type = type_map.get(rtype, rtype)
    if target.upper() == "DIRECT":
        target = "direct"
    elif target.upper() == "REJECT":
        target = "reject"
    return f"{qx_type}, {pattern}, {target}"


def resolve_node_dialer_proxy(proxy_dict, default_chain=False):
    """
    解析单个节点的代理链前置中转 (支持 dialer-proxy / relay / underlying-proxy / chain / via)。
    支持:
    - 具体的节点名或策略组名 (字符串): 如 "⚡ Amy 自动择优", "🔀 中转节点", "[Amy] 🇭🇰 香港 01", "🇯🇵 日本节点" 等
    - 布尔值 True: 启用中转，默认走 "🔀 中转节点"
    - 布尔值 False / None / "" / "DIRECT": 显式直连拨号，不走代理链
    - 未配置时: 遵循传入的 default_chain (True 则走 "🔀 中转节点"，否则直连)
    """
    if not isinstance(proxy_dict, dict):
        return None

    # 支持的字段名优先级: dialer-proxy > relay > underlying-proxy > underlying_proxy > chain > via
    val = None
    for key in ["dialer-proxy", "relay", "underlying-proxy", "underlying_proxy", "chain", "via"]:
        if key in proxy_dict:
            val = proxy_dict[key]
            break

    if val is not None:
        if isinstance(val, bool):
            return "🔀 中转节点" if val else None
        if isinstance(val, str):
            val_clean = val.strip()
            if not val_clean or val_clean.upper() in ["DIRECT", "FALSE", "NONE", "NO", "OFF"]:
                return None
            if val_clean.upper() in ["TRUE", "YES", "ON"]:
                return "🔀 中转节点"
            return val_clean

    return "🔀 中转节点" if default_chain else None


def proxy_matches_client(proxy_item, client_type):
    """检查节点是否限定特定客户端（未配置 clients 则全端生效）。"""
    if not isinstance(proxy_item, dict):
        return True
    allowed = proxy_item.get("clients")
    if not allowed:
        return True
    return client_type in allowed


def iter_client_rules(raw_rules, client_type):
    """按客户端筛选规则条目：支持纯字符串（全端生效）或 {rule, clients} 字典。"""
    for item in raw_rules or []:
        if isinstance(item, dict):
            allowed = item.get("clients")
            if allowed and client_type not in allowed:
                continue
            rule_text = item.get("rule")
            if rule_text:
                yield str(rule_text)
        elif item:
            yield str(item)


MOBILE_NO_PROCESS_CLIENTS = frozenset({"clash-mobile", "stash", "loon", "shadowrocket", "qx"})
STASH_ONLY_BENCHMARK_KEYS = ("benchmark-url", "benchmark-timeout", "benchmark-disabled")
_PROCESS_RULE_PREFIXES = (
    "PROCESS-NAME,",
    "PROCESS-NAME-REGEX,",
    "PROCESS-PATH,",
    "PROCESS-PATH-REGEX,",
)


def is_process_rule(raw_rule):
    """判断规则是否为桌面端进程匹配规则（移动端/iOS NE 无法使用）。"""
    return str(raw_rule or "").strip().upper().startswith(_PROCESS_RULE_PREFIXES)


def _normalize_str_list(raw):
    """将字符串或列表归一化为保序去重的非空字符串列表。"""
    if raw is None:
        return []
    items = [raw] if isinstance(raw, str) else list(raw) if isinstance(raw, (list, tuple)) else []
    result = []
    seen = set()
    for item in items:
        text = str(item or "").strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def validate_re2_regex(pattern, field_name="filter", group_name=""):
    """校验策略组正则语法合法且不包含 Go RE2 禁用的零宽断言、原子组或反向引用。"""
    if pattern is None:
        return ""
    text = str(pattern).strip()
    if not text:
        return ""
    label = f"策略组 {group_name} 的 {field_name}" if group_name else field_name
    try:
        re.compile(text)
    except re.error as exc:
        raise ValueError(f"{label} 正则表达式语法无效: {exc}") from exc

    in_char_class = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if not in_char_class and i + 1 < n and text[i + 1] in "123456789":
                raise ValueError(f"{label} 包含 Go RE2 不支持的反向引用语法: \\{text[i + 1]}")
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            if i < n and text[i] == "^":
                i += 1
            if i < n and text[i] == "]":
                i += 1
            continue
        if ch == "(" and i + 1 < n and text[i + 1] == "?":
            rest = text[i:]
            for forbidden in ("(?=", "(?!", "(?<=", "(?<!", "(?>"):
                if rest.startswith(forbidden):
                    raise ValueError(f"{label} 包含 Go RE2 不支持的语法（零宽断言/原子组）: {forbidden}")
        i += 1
    return text


def _resolve_diy_providers(raw_refs, relay_sub_entries):
    """解析 DIY 组的 use/providers 引用：支持精确 provider ID 或订阅名（抗流量重排），并区分内联与远端 provider。"""
    by_pid = {}
    by_name = {}
    for entry in relay_sub_entries:
        _idx, sub, pid, _inlined = entry
        by_pid[pid] = entry
        sub_name = str(sub.get("name") or "").strip()
        if sub_name:
            by_name.setdefault(sub_name.lower(), entry)
            by_name.setdefault(sanitize_id(sub_name).lower(), entry)

    resolved_use = []
    seen_use = set()
    inlined_candidates = []
    seen_inlined = set()

    for ref in raw_refs:
        entry = by_pid.get(ref) or by_name.get(ref.lower())
        if entry is not None:
            _idx, _sub, pid, inlined_names = entry
            if inlined_names is not None:
                for node_name in inlined_names:
                    if node_name not in seen_inlined:
                        seen_inlined.add(node_name)
                        inlined_candidates.append(node_name)
            elif pid not in seen_use:
                seen_use.add(pid)
                resolved_use.append(pid)
        elif ref not in seen_use:
            seen_use.add(ref)
            resolved_use.append(ref)

    return resolved_use, inlined_candidates


def extract_diy_groups(profile_data):
    """提取用户自定义 DIY 策略组、独立节点与专属规则。"""
    diy_groups = profile_data.get("diy_groups", []) or []
    # 兼容回退：若旧字段 mesh_proxies 或 custom_rules.mesh 存在，自动转为 DIY 组
    if not diy_groups and (profile_data.get("mesh_proxies") or (profile_data.get("custom_rules", {}) or {}).get("mesh")):
        mesh_nodes = profile_data.get("mesh_proxies", []) or []
        mesh_rules_cfg = (profile_data.get("custom_rules", {}) or {}).get("mesh", {}) or {}
        diy_groups.append({
            "name": "🕸️ 组网访问",
            "type": "select",
            "proxies": mesh_nodes,
            "rules": mesh_rules_cfg.get("rules", []),
            "remote_rulesets": mesh_rules_cfg.get("remote_rulesets", [])
        })
    return diy_groups


def apply_custom_rules_clash(config, custom_rules, diy_groups=None, client_type="clash"):
    """注入用户自定义分流规则到 Clash / Stash。"""
    if not custom_rules and not diy_groups:
        return config

    rules = config.get("rules", [])
    rule_providers = config.get("rule-providers", {})
    injected_rules = []

    # 1. 注入 Claude 专属自定义规则
    claude_cfg = custom_rules.get("claude_exit", {}) or {}
    for idx, r_url in enumerate(claude_cfg.get("remote_rulesets", []) or []):
        tag = f"claude-citadel-custom-claude-{idx+1}"
        rp = {
            "type": "http",
            "behavior": "classical",
            "format": "yaml" if r_url.endswith((".yaml", ".yml")) else "text",
            "path": f"./ruleset/{tag}.yaml",
            "url": r_url,
            "interval": 86400,
        }
        if client_type in ("clash", "clash-mobile"):
            rp["proxy"] = "🔀 中转节点"
        rule_providers[tag] = rp
        injected_rules.append(f"RULE-SET,{tag},🇺🇸 海外出口")
    for r in claude_cfg.get("rules", []) or []:
        if client_type in MOBILE_NO_PROCESS_CLIENTS and is_process_rule(r):
            continue
        formatted = format_clash_stash_rule(r, "🇺🇸 海外出口")
        if formatted:
            injected_rules.append(formatted)

    # 2. 注入直连自定义规则
    direct_cfg = custom_rules.get("direct", {}) or {}
    for idx, r_url in enumerate(direct_cfg.get("remote_rulesets", []) or []):
        tag = f"claude-citadel-custom-direct-{idx+1}"
        rp = {
            "type": "http",
            "behavior": "classical",
            "format": "yaml" if r_url.endswith((".yaml", ".yml")) else "text",
            "path": f"./ruleset/{tag}.yaml",
            "url": r_url,
            "interval": 86400,
        }
        if client_type in ("clash", "clash-mobile"):
            rp["proxy"] = "🔀 中转节点"
        rule_providers[tag] = rp
        injected_rules.append(f"RULE-SET,{tag},DIRECT")
    for r in direct_cfg.get("rules", []) or []:
        if client_type in MOBILE_NO_PROCESS_CLIENTS and is_process_rule(r):
            continue
        formatted = format_clash_stash_rule(r, "DIRECT")
        if formatted:
            injected_rules.append(formatted)

    # 3. 注入中转自定义规则
    relay_cfg = custom_rules.get("relay", {}) or {}
    for idx, r_url in enumerate(relay_cfg.get("remote_rulesets", []) or []):
        tag = f"claude-citadel-custom-relay-{idx+1}"
        rp = {
            "type": "http",
            "behavior": "classical",
            "format": "yaml" if r_url.endswith((".yaml", ".yml")) else "text",
            "path": f"./ruleset/{tag}.yaml",
            "url": r_url,
            "interval": 86400,
        }
        if client_type in ("clash", "clash-mobile"):
            rp["proxy"] = "🔀 中转节点"
        rule_providers[tag] = rp
        injected_rules.append(f"RULE-SET,{tag},🔀 中转节点")
    for r in relay_cfg.get("rules", []) or []:
        if client_type in MOBILE_NO_PROCESS_CLIENTS and is_process_rule(r):
            continue
        formatted = format_clash_stash_rule(r, "🔀 中转节点")
        if formatted:
            injected_rules.append(formatted)

    # 4. 注入 DIY 自定义策略组分流规则
    for g_idx, g_def in enumerate(diy_groups or []):
        if not proxy_matches_client(g_def, client_type):
            continue
        g_name = g_def.get("name")
        if not g_name:
            continue
        tag_prefix = sanitize_id(g_name) or f"diy_{g_idx+1}"
        for idx, r_url in enumerate(g_def.get("remote_rulesets", []) or []):
            tag = f"claude-citadel-diy-{tag_prefix}-{idx+1}"
            rp = {
                "type": "http",
                "behavior": "classical",
                "format": "yaml" if r_url.endswith((".yaml", ".yml")) else "text",
                "path": f"./ruleset/{tag}.yaml",
                "url": r_url,
                "interval": 86400,
            }
            if client_type in ("clash", "clash-mobile"):
                rp["proxy"] = "🔀 中转节点"
            rule_providers[tag] = rp
            injected_rules.append(f"RULE-SET,{tag},{g_name}")
        for r in iter_client_rules(g_def.get("rules"), client_type):
            if client_type in MOBILE_NO_PROCESS_CLIENTS and is_process_rule(r):
                continue
            formatted = format_clash_stash_rule(r, g_name)
            if formatted:
                injected_rules.append(formatted)

    # 去重：只删除与模板或彼此「完全一致」的行，避免同一规则重复两遍。
    # 不按大小写或尾部标志归一化：PROCESS-NAME / PROCESS-NAME-REGEX / 策略组名大小写敏感，
    # 尾部标志（no-resolve 等）不同代表不同语义；注入版保持置顶，用户可用它覆盖模板版。
    existing = set(rules)
    seen = set()
    deduped = []
    for r in injected_rules:
        if r in existing or r in seen:
            continue
        seen.add(r)
        deduped.append(r)

    merged = deduped + rules
    final_rules = []
    for r in (custom_rules.get("final", {}) or {}).get("rules", []) or []:
        if client_type != "clash" and str(r).strip().upper().startswith("PROCESS-NAME"):
            continue
        formatted = format_clash_stash_rule(r, "DIRECT")
        if formatted and formatted not in merged and formatted not in final_rules:
            final_rules.append(formatted)
    if final_rules:
        match_at = next(
            (i for i, r in enumerate(merged) if str(r).strip().upper().startswith("MATCH")),
            len(merged),
        )
        merged[match_at:match_at] = final_rules

    config["rules"] = merged
    config["rule-providers"] = rule_providers
    return config


# ---------------------------------------------------------------------------
# 海外出口链路组合：把「每个前置节点 × 每个出口」展开成可直接点选的固定条目
# ---------------------------------------------------------------------------
# dialer-proxy 只在配置解析阶段按名字查静态节点，proxy-providers 注入的节点此时还不存在，
# 所以订阅节点必须内联成隐藏静态节点（🔗 前缀），否则 mihomo 会报 dialer-proxy not found。
_SUBSCRIPTION_NODE_CACHE = {}
_SUBSCRIPTION_TRAFFIC_CACHE = {}
# 订阅拉取重试次数与首次退避秒数（按次数线性递增）
SUB_FETCH_ATTEMPTS = 4
SUB_FETCH_BACKOFF = 1.5
_EXCLUDE_PROXY_TYPES = set(DEFAULT_EXCLUDE_TYPES.split("|"))
_EXCLUDE_NAME_RE = re.compile(DEFAULT_EXCLUDE_FILTER)
_DOMAIN_SERVER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$")
_REMAINING_TRAFFIC_RE = re.compile(
    r"剩余流量\s*[:：]?\s*([0-9]+(?:\.[0-9]+)?)\s*(TiB|GiB|MiB|TB|GB|MB|T|G|M)\b",
    re.IGNORECASE,
)
TRAFFIC_STATE_FILENAME = "claude-citadel-state.json"
LOCAL_TRAFFIC_STATE_PATH = Path.home() / ".config" / "claude-citadel" / "traffic-order-state.json"
DEFAULT_TRAFFIC_MIN_DIFF_GB = 15.0
BYTES_PER_GIB = 1024 ** 3


def parse_subscription_userinfo(header_value, now=None):
    """解析机场 HTTP 响应头 subscription-userinfo 为统一流量字典。"""
    if not header_value:
        return None
    kv = {}
    for part in str(header_value).split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if not k or not v:
            continue
        try:
            kv[k] = int(float(v))
        except ValueError:
            continue
    if "total" not in kv and "upload" not in kv and "download" not in kv:
        return None

    upload = max(0, kv.get("upload", 0))
    download = max(0, kv.get("download", 0))
    total = max(0, kv.get("total", 0))
    used = upload + download
    expire = kv.get("expire")
    now_ts = int(time.time()) if now is None else int(now)
    expired = bool(expire is not None and expire > 0 and expire <= now_ts)

    if total > 0:
        remaining = max(0, total - used)
        remaining_gb = remaining / BYTES_PER_GIB
        total_gb = total / BYTES_PER_GIB
        exhausted = (total - used) <= 0
    else:
        remaining = None
        remaining_gb = None
        total_gb = None
        exhausted = False

    return {
        "upload": upload,
        "download": download,
        "used": used,
        "total": total,
        "remaining": remaining,
        "used_gb": used / BYTES_PER_GIB,
        "remaining_gb": remaining_gb,
        "total_gb": total_gb,
        "expire": expire,
        "expired": expired,
        "exhausted": exhausted,
        "source": "header",
    }


def parse_traffic_from_nodes(proxies):
    """无 subscription-userinfo 头时，尝试从信息节点（如 剩余流量：78.4 GB）提取剩余流量。"""
    if not isinstance(proxies, list):
        return None
    for node in proxies:
        if not isinstance(node, dict):
            continue
        name = str(node.get("name") or "")
        m = _REMAINING_TRAFFIC_RE.search(name)
        if not m:
            continue
        val = float(m.group(1))
        unit = m.group(2).upper()
        if unit.startswith("T"):
            rem_gb = val * 1024.0
        elif unit.startswith("M"):
            rem_gb = val / 1024.0
        else:
            rem_gb = val
        return {
            "upload": None,
            "download": None,
            "used": None,
            "total": None,
            "remaining": int(rem_gb * BYTES_PER_GIB),
            "used_gb": None,
            "remaining_gb": rem_gb,
            "total_gb": None,
            "expire": None,
            "expired": False,
            "exhausted": rem_gb <= 0,
            "source": "node",
        }
    return None


def _fmt_gb_number(gb):
    val = max(0.0, float(gb))
    if val >= 1024.0:
        text = f"{val / 1024.0:.1f}"
        if text.endswith(".0"):
            text = text[:-2]
        return f"{text}T"
    return str(int(round(val)))


def format_traffic_badge(traffic):
    """生成紧凑流量后缀：优先 `(已用/总流量/比例%)`，如 `(122/200G/61%)`、`(100/100G/100%)`。"""
    if not isinstance(traffic, dict):
        return ""
    used_gb = traffic.get("used_gb")
    rem_gb = traffic.get("remaining_gb")
    total_gb = traffic.get("total_gb")
    expired = bool(traffic.get("expired"))

    if total_gb is None and used_gb is not None and rem_gb is not None:
        total_gb = float(used_gb) + float(rem_gb)

    if used_gb is not None and total_gb is not None and float(total_gb) > 0:
        used_val = max(0.0, float(used_gb))
        total_val = float(total_gb)
        pct = int(round((used_val / total_val) * 100.0))
        if used_val < 1024.0 and total_val < 1024.0:
            badge = f"({_fmt_gb_number(used_val)}/{_fmt_gb_number(total_val)}G/{pct}%)"
        else:
            u_str = _fmt_gb_number(used_val) + ("G" if used_val < 1024.0 else "")
            t_str = _fmt_gb_number(total_val) + ("G" if total_val < 1024.0 else "")
            badge = f"({u_str}/{t_str}/{pct}%)"
        has_remaining = (rem_gb > 0) if rem_gb is not None else (total_val > used_val)
        if expired and has_remaining:
            badge = badge[:-1] + "过期)"
        return badge

    if rem_gb is not None:
        r_str = _fmt_gb_number(rem_gb) + ("G" if rem_gb < 1024.0 else "")
        return f"(剩{r_str}{'过期' if expired and rem_gb > 0 else ''})"
    return ""


def _sub_cache_key(sub):
    """构造订阅内存缓存键（含 url、user_agent、fallback_domains、fallback_urls 与 server_prefix）。"""
    fallbacks = tuple(
        str(d).strip().lower()
        for d in (sub.get("fallback_domains") or [])
        if str(d).strip()
    )
    fallback_urls = tuple(
        str(u).strip()
        for u in (sub.get("fallback_urls") or [])
        if str(u).strip()
    )
    api_cfg = sub.get("subscribe_api") if isinstance(sub.get("subscribe_api"), dict) else {}
    api_key = (api_cfg.get("path"), api_cfg.get("health_path"), bool(api_cfg.get("auth_header") or api_cfg.get("auth_env")))
    return (sub.get("url"), sub.get("user_agent"), fallbacks, fallback_urls, sub.get("server_prefix"), api_key)


def _sanitize_fetch_error(exc):
    """提炼安全错误摘要，避免公开日志泄露订阅 URL、token 或私有域名。"""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    return type(exc).__name__


def apply_server_prefix(node, server_prefix):
    """对齐官方客户端 _addAppPrefixToYaml 规则：仅对非 IP 域名 server 补齐指定前缀（如 app.）。"""
    prefix = str(server_prefix or "").strip()
    if not prefix or not isinstance(node, dict):
        return node
    server = str(node.get("server") or "").strip()
    if not server or not _DOMAIN_SERVER_RE.match(server):
        return node
    if server.lower().startswith(prefix.lower()):
        return node
    node["server"] = f"{prefix}{server}"
    return node


def _extract_candidate_domains(sub):
    """提取去重后的候选域名列表（主 URL 域名优先 + fallback_domains）。"""
    url = str(sub.get("url") or "").strip()
    parsed = urllib.parse.urlparse(url) if url else None
    domains = []
    seen = set()
    if parsed and parsed.netloc:
        seen.add(parsed.netloc.lower())
        domains.append(parsed.netloc)
    for item in (sub.get("fallback_domains") or []):
        raw = str(item or "").strip()
        if not raw:
            continue
        domain = urllib.parse.urlparse(raw).netloc.strip() if "://" in raw else raw.split("/", 1)[0].strip()
        if domain and domain.lower() not in seen:
            seen.add(domain.lower())
            domains.append(domain)
    return domains


def _ensure_flag_query(target_url, base_url=None):
    """若主订阅 URL 携带 flag 参数而动态发现 URL 缺失，则自动补齐（默认保持原参数）。"""
    tp = urllib.parse.urlparse(str(target_url or "").strip())
    if not tp.scheme or not tp.netloc:
        return None
    q_pairs = urllib.parse.parse_qsl(tp.query, keep_blank_values=True)
    if base_url and not any(k == "flag" for k, _ in q_pairs):
        bp = urllib.parse.urlparse(str(base_url))
        for k, v in urllib.parse.parse_qsl(bp.query, keep_blank_values=True):
            if k == "flag" and v:
                q_pairs.append(("flag", v))
                break
    return urllib.parse.urlunparse((tp.scheme, tp.netloc, tp.path, tp.params, urllib.parse.urlencode(q_pairs), tp.fragment))


def discover_dynamic_subscribe_url(sub, timeout=10):
    """对齐官方客户端 DomainTester(/health) + getSubscribe 机制，实时发现最新 subscribe_url。"""
    api_cfg = sub.get("subscribe_api")
    if not isinstance(api_cfg, dict):
        return None
    api_path = str(api_cfg.get("path") or "").strip()
    if not api_path:
        return None
    if not api_path.startswith("/"):
        api_path = "/" + api_path

    auth = str(api_cfg.get("auth_header") or "").strip()
    if not auth and api_cfg.get("auth_env"):
        auth = os.environ.get(str(api_cfg["auth_env"]).strip(), "").strip()
    if not auth:
        return None

    health_path = str(api_cfg.get("health_path") or "").strip()
    if health_path and not health_path.startswith("/"):
        health_path = "/" + health_path

    label = sub.get("name", "未命名订阅")
    ua = sub.get("user_agent") or DEFAULT_SUB_USER_AGENT
    domains = _extract_candidate_domains(sub)
    if not domains:
        return None

    for idx, domain in enumerate(domains):
        try:
            if health_path:
                h_req = urllib.request.Request(f"https://{domain}{health_path}", headers={"User-Agent": ua})
                with urllib.request.urlopen(h_req, timeout=min(timeout, 5)) as h_resp:
                    h_status = getattr(h_resp, "status", 200)
                    if h_status != 200:
                        continue
            req = urllib.request.Request(
                f"https://{domain}{api_path}",
                headers={"Authorization": auth, "User-Agent": ua},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    continue
                payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
            data = payload.get("data") if isinstance(payload, dict) else None
            raw_sub_url = data.get("subscribe_url") if isinstance(data, dict) else None
            if raw_sub_url:
                normalized = _ensure_flag_query(raw_sub_url, base_url=sub.get("url"))
                if normalized:
                    log(f"订阅 {label} 通过动态接口（候选源 #{idx + 1}）获取到最新实时订阅地址")
                    return normalized
        except Exception:
            continue
    return None


def build_subscription_candidate_urls(sub, dynamic_url=None):
    """按「动态发现地址 -> 主 URL 域名 -> fallback_urls -> fallback_domains」构造候选订阅 URL 列表，保留查询参数。"""
    url = str(sub.get("url") or "").strip()
    if not url and not dynamic_url:
        return []
    candidates = []
    seen_urls = set()

    def _add(domain_label, cand_url):
        cu = str(cand_url or "").strip()
        if cu and cu not in seen_urls:
            seen_urls.add(cu)
            candidates.append((domain_label, cu))

    if dynamic_url:
        dp = urllib.parse.urlparse(dynamic_url)
        _add(dp.netloc, dynamic_url)

    if url:
        parsed = urllib.parse.urlparse(url)
        _add(parsed.netloc, url)

        for extra_u in (sub.get("fallback_urls") or []):
            eu = str(extra_u or "").strip()
            if eu:
                ep = urllib.parse.urlparse(eu)
                _add(ep.netloc, eu)

        raw_fallbacks = sub.get("fallback_domains") or []
        if raw_fallbacks:
            seen_domains = {parsed.netloc.lower()} if parsed.netloc else set()
            scheme = parsed.scheme or "https"
            for item in raw_fallbacks:
                raw = str(item or "").strip()
                if not raw:
                    continue
                if "://" in raw:
                    domain = urllib.parse.urlparse(raw).netloc.strip()
                else:
                    domain = raw.split("/", 1)[0].strip()
                if not domain or domain.lower() in seen_domains:
                    continue
                seen_domains.add(domain.lower())
                cand_url = urllib.parse.urlunparse((
                    scheme, domain, parsed.path, parsed.params, parsed.query, parsed.fragment
                ))
                _add(domain, cand_url)
    return candidates


def filter_provider_nodes(raw_nodes, keep_traffic_node=False, server_prefix=None):
    """过滤订阅信息/公告节点并去重，保留原始节点名（不加前缀），可选按官方规则补齐非 IP 域名 server 前缀。"""
    if not isinstance(raw_nodes, list):
        return []
    result = []
    seen = set()
    for node in raw_nodes:
        if not isinstance(node, dict) or not node.get("name"):
            continue
        raw_name = str(node["name"]).strip()
        if not raw_name:
            continue
        if str(node.get("type", "")).lower() in _EXCLUDE_PROXY_TYPES:
            continue
        server = str(node.get("server", "")).strip().lower()
        is_info = bool(_EXCLUDE_NAME_RE.search(raw_name)) or server in ("127.0.0.1", "0.0.0.0", "localhost")
        if is_info:
            if not (keep_traffic_node and _REMAINING_TRAFFIC_RE.search(raw_name)):
                continue
        if raw_name in seen:
            continue
        seen.add(raw_name)
        node_copy = copy.deepcopy(node)
        node_copy["name"] = raw_name
        apply_server_prefix(node_copy, server_prefix)
        result.append(node_copy)
    return result


def resolve_subscription_pid(sub, idx):
    """计算订阅的 provider ID（与 build_clash_stash 保持一致）。"""
    return sub.get("id") or f"{sanitize_id(sub.get('name', f'sub_{idx}'))}_{idx}"


def resolve_subscription_gist_filename(sub, pid):
    """计算 mirror_to_gist 的目标文件名（默认 provider-<pid>.yaml）。"""
    custom = str(sub.get("gist_filename") or "").strip()
    return custom or f"provider-{pid}.yaml"


def load_mirrored_provider_fallback(sub, gist_id, filename_candidates, gh_token=None, gist_meta=None):
    """全部候选域名不可达时，从 Secret Gist 回读上次已发布的 provider YAML 作为熔断兜底。"""
    if not gist_id:
        return None, None
    tried = set()
    candidates = list(filename_candidates or [])
    if isinstance(gist_meta, dict):
        name_slug = sanitize_id(sub.get("name", "sub"))
        prefix = f"provider-{name_slug}_"
        for fname in (gist_meta.get("files") or {}):
            if fname.startswith(prefix) and fname.endswith(".yaml") and fname not in candidates:
                candidates.append(fname)

    for fname in candidates:
        if not fname or fname in tried:
            continue
        tried.add(fname)
        raw = fetch_gist_file(gist_id, fname, gh_token=gh_token, gist_meta=gist_meta)
        if not raw or "ENC:" in raw:
            continue
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError:
            continue
        proxies = data.get("proxies") if isinstance(data, dict) else None
        if isinstance(proxies, list) and len(proxies) > 0:
            return fname, proxies
    return None, None


def fetch_subscription_nodes(sub, timeout=30):
    """拉取订阅并返回 Clash 格式节点列表；支持 fallback_domains 顺次探活、ENC 密文拒绝与流量头缓存。"""
    url = sub.get("url")
    if not url:
        return None
    cache_key = _sub_cache_key(sub)
    if cache_key in _SUBSCRIPTION_NODE_CACHE:
        return _SUBSCRIPTION_NODE_CACHE[cache_key]

    label = sub.get("name", "未命名订阅")
    headers = {"User-Agent": sub.get("user_agent") or DEFAULT_SUB_USER_AGENT}
    dynamic_url = discover_dynamic_subscribe_url(sub, timeout=min(timeout, 10))
    candidates = build_subscription_candidate_urls(sub, dynamic_url=dynamic_url)
    has_fallbacks = len(candidates) > 1
    primary_timeout = min(timeout, int(sub.get("timeout", 15))) if has_fallbacks else timeout
    fallback_timeout = min(timeout, int(sub.get("fallback_timeout", 10)))

    last_err = "未知错误"
    for cand_idx, (_domain, cand_url) in enumerate(candidates):
        if has_fallbacks:
            attempts = min(2, SUB_FETCH_ATTEMPTS) if cand_idx == 0 else 1
            cand_timeout = primary_timeout if cand_idx == 0 else fallback_timeout
        else:
            attempts = SUB_FETCH_ATTEMPTS
            cand_timeout = timeout

        for attempt in range(1, attempts + 1):
            try:
                req = urllib.request.Request(cand_url, headers=headers)
                with urllib.request.urlopen(req, timeout=cand_timeout) as resp:
                    status = getattr(resp, "status", None)
                    if status is None and hasattr(resp, "getcode"):
                        status = resp.getcode()
                    if status is not None and status != 200:
                        last_err = f"HTTP {status}"
                        break
                    raw_bytes = resp.read()
                    body_text = (
                        raw_bytes.decode("utf-8", errors="ignore")
                        if isinstance(raw_bytes, (bytes, bytearray))
                        else str(raw_bytes)
                    )
                    if "ENC:" in body_text:
                        last_err = "响应含 ENC: 密文"
                        break
                    try:
                        data = yaml.safe_load(body_text)
                    except yaml.YAMLError:
                        last_err = "YAML 解析失败"
                        break
                    proxies = data.get("proxies") if isinstance(data, dict) else None
                    if not isinstance(proxies, list) or len(proxies) == 0:
                        last_err = "proxies 为空或非 Clash YAML"
                        break

                    resp_headers = getattr(resp, "headers", None)
                    userinfo_header = resp_headers.get("subscription-userinfo") if resp_headers else None
                    traffic = parse_subscription_userinfo(userinfo_header)
                    if traffic is None:
                        traffic = parse_traffic_from_nodes(proxies)
                    _SUBSCRIPTION_TRAFFIC_CACHE[cache_key] = traffic
                    _SUBSCRIPTION_NODE_CACHE[cache_key] = proxies
                    if has_fallbacks and cand_idx > 0:
                        log(f"订阅 {label} 主源不可用，已自动回退至候选源 #{cand_idx + 1}（{len(proxies)} 个节点）")
                    return proxies
            except urllib.error.HTTPError as e:
                last_err = _sanitize_fetch_error(e)
                if 400 <= e.code < 500:
                    break
                if attempt < attempts:
                    log(f"订阅 {label} 候选源 #{cand_idx + 1} 第 {attempt} 次拉取失败（{last_err}），重试中...", "WARN")
                    time.sleep(SUB_FETCH_BACKOFF * attempt)
            except Exception as e:
                last_err = _sanitize_fetch_error(e)
                if attempt < attempts:
                    log(f"订阅 {label} 候选源 #{cand_idx + 1} 第 {attempt} 次拉取失败（{last_err}），重试中...", "WARN")
                    time.sleep(SUB_FETCH_BACKOFF * attempt)

    log(f"订阅 {label} 全部 {len(candidates)} 个候选源拉取失败，跳过在线结果：{last_err}", "WARN")
    _SUBSCRIPTION_NODE_CACHE[cache_key] = None
    _SUBSCRIPTION_TRAFFIC_CACHE[cache_key] = None
    return None


def get_subscription_traffic(sub, fetch_if_missing=False):
    """获取订阅的流量字典：支持测试注入 `_traffic`，否则读取缓存或按需拉取。"""
    if not isinstance(sub, dict):
        return None
    injected = sub.get("_traffic")
    if isinstance(injected, dict):
        return injected
    url = sub.get("url")
    if not url:
        return None
    cache_key = _sub_cache_key(sub)
    if cache_key not in _SUBSCRIPTION_TRAFFIC_CACHE and fetch_if_missing:
        fetch_subscription_nodes(sub)
    traffic = _SUBSCRIPTION_TRAFFIC_CACHE.get(cache_key)
    if traffic is None and cache_key in _SUBSCRIPTION_NODE_CACHE:
        traffic = parse_traffic_from_nodes(_SUBSCRIPTION_NODE_CACHE.get(cache_key))
        if traffic is not None:
            _SUBSCRIPTION_TRAFFIC_CACHE[cache_key] = traffic
    return traffic


def resolve_traffic_balance_options(relays_cfg):
    """解析 relays.traffic_balance 配置。"""
    raw = (relays_cfg or {}).get("traffic_balance")
    cfg = raw if isinstance(raw, dict) else {}
    enable = bool(cfg.get("enable", False))
    try:
        min_diff_gb = float(cfg.get("min_diff_gb", DEFAULT_TRAFFIC_MIN_DIFF_GB))
    except (TypeError, ValueError):
        min_diff_gb = DEFAULT_TRAFFIC_MIN_DIFF_GB
    if min_diff_gb < 0:
        min_diff_gb = 0.0
    show_in_group = cfg.get("show_traffic_in_group")
    if show_in_group is None:
        show_in_group = enable
    else:
        show_in_group = bool(show_in_group)
    return {
        "enable": enable,
        "min_diff_gb": min_diff_gb,
        "show_traffic_in_group": show_in_group,
    }


def compute_traffic_balanced_order(base_order, prev_order, sub_names, traffic_map, min_diff_gb=DEFAULT_TRAFFIC_MIN_DIFF_GB, excluded=None):
    """按剩余流量 + 滞回阈值计算动态机场顺序，并合并回完整 provider_order。

    规则：
    1. 仅对未命中 excluded 的订阅机场做流量重排；独立静态节点/被排除项保留原位。
    2. 初始比较序列优先继承 prev_order（防止滞回弹回静态配置），缺失的新订阅按 base_order/原序补齐。
    3. 已耗尽（剩余 <= 0）或已过期的订阅直接沉底；未知流量保持相对位置不动。
    4. 活跃且已知流量的订阅：仅当后排比前排多出 >= min_diff_gb 时前移，差距小于阈值保持原序。
    """
    excluded_set = {str(x).strip().lower() for x in (excluded or set()) if str(x).strip()}
    norm_base = [str(x).strip().lower() for x in (base_order or []) if str(x).strip()]
    norm_prev = [str(x).strip().lower() for x in (prev_order or []) if str(x).strip()]

    eligible = []
    seen_el = set()
    for s in sub_names or []:
        k = str(s or "").strip().lower()
        if k and k not in excluded_set and k not in seen_el:
            eligible.append(k)
            seen_el.add(k)

    if len(eligible) <= 1:
        return list(norm_base), list(eligible)

    # 1. 构建滞回起始序：优先 prev_order，其次 base_order，最后原序
    start_seq = []
    for k in norm_prev:
        if k in seen_el and k not in start_seq:
            start_seq.append(k)
    for k in norm_base:
        if k in seen_el and k not in start_seq:
            start_seq.append(k)
    for k in eligible:
        if k not in start_seq:
            start_seq.append(k)

    def _info(k):
        return (traffic_map or {}).get(k)

    def _is_dead(k):
        t = _info(k)
        if not isinstance(t, dict):
            return False
        return bool(t.get("exhausted") or t.get("expired"))

    def _rem(k):
        t = _info(k)
        if not isinstance(t, dict):
            return None
        return t.get("remaining_gb")

    non_dead = [k for k in start_seq if not _is_dead(k)]
    dead = [k for k in start_seq if _is_dead(k)]

    # 2. 对活跃且已知流量的订阅做多机场滞回提升（保持未知流量项原位不动）
    known_slots = [idx for idx, k in enumerate(non_dead) if _rem(k) is not None]
    active = [non_dead[idx] for idx in known_slots]

    changed = True
    while changed:
        changed = False
        for i in range(len(active)):
            ri = _rem(active[i])
            best_j = None
            best_r = ri
            for j in range(i + 1, len(active)):
                rj = _rem(active[j])
                if rj - ri >= min_diff_gb and rj > best_r:
                    best_r = rj
                    best_j = j
            if best_j is not None:
                promoted = active.pop(best_j)
                active.insert(i, promoted)
                changed = True
                break

    for slot, k in zip(known_slots, active):
        non_dead[slot] = k

    balanced_subs = non_dead + dead

    # 3. 合并回完整 provider_order（保留非参与项如 amy 在原位）
    balanced_set = set(balanced_subs)
    merged = []
    sub_iter = iter(balanced_subs)
    for k in norm_base:
        if k in balanced_set:
            try:
                merged.append(next(sub_iter))
            except StopIteration:
                pass
        else:
            merged.append(k)
    for rest in sub_iter:
        if rest not in merged:
            merged.append(rest)
    return merged, balanced_subs


def load_traffic_state(gist_id=None, gh_token=None, local_path=LOCAL_TRAFFIC_STATE_PATH, gist_meta=None):
    """读取上次生效的机场排序状态（优先 Gist，其次本地缓存）。"""
    if gist_id:
        raw = fetch_gist_file(gist_id, TRAFFIC_STATE_FILENAME, gh_token=gh_token, gist_meta=gist_meta)
        if raw:
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {}

    path = Path(local_path) if local_path else None
    if path and path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def save_traffic_state(state, path=LOCAL_TRAFFIC_STATE_PATH):
    """保存机场排序状态到本地缓存（0o600）。"""
    if not path:
        return
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def prepare_runtime_context(
    profile_data,
    prev_order=None,
    fetch_subs=False,
    inline_subs=False,
    gist_id=None,
    gist_owner=None,
    gist_meta=None,
):
    """统一拉取订阅节点与流量信息，计算动态机场排序、分组流量标签与 Gist provider 镜像。"""
    relays_cfg = (profile_data or {}).get("relays", {}) or {}
    tb_opts = resolve_traffic_balance_options(relays_cfg)
    base_order = resolve_provider_order(relays_cfg)
    auto_exclude = resolve_auto_exclude(relays_cfg)
    subs = [s for s in (relays_cfg.get("subscriptions") or []) if isinstance(s, dict) and s.get("url")]
    has_mirror = any(bool(s.get("mirror_to_gist")) for s in subs)

    if gist_id and has_mirror and not gist_owner:
        if gist_meta is None:
            gist_meta = fetch_gist_metadata(gist_id)
        if isinstance(gist_meta, dict):
            gist_owner = gist_meta.get("owner")

    need_fetch = bool(
        fetch_subs
        or tb_opts["enable"]
        or tb_opts["show_traffic_in_group"]
        or inline_subs
        or (has_mirror and (fetch_subs or gist_id))
    )
    traffic_map = {}
    sub_names = []
    fallback_reused = {}

    for idx, s in enumerate(subs, 1):
        name = str(s.get("name") or f"sub_{idx}")
        key = name.strip().lower()
        sub_names.append(key)
        traffic = get_subscription_traffic(s, fetch_if_missing=need_fetch)
        cache_key = _sub_cache_key(s)
        raw_nodes = _SUBSCRIPTION_NODE_CACHE.get(cache_key)

        if s.get("mirror_to_gist") and gist_id:
            keep_traffic = bool(s.get("keep_traffic_node", False))
            clean_live = filter_provider_nodes(
                raw_nodes, keep_traffic_node=keep_traffic, server_prefix=s.get("server_prefix")
            ) if raw_nodes else []
            if not clean_live:
                orig_pid = resolve_subscription_pid(s, idx)
                fname_candidates = [resolve_subscription_gist_filename(s, orig_pid)]
                matched_fname, prev_proxies = load_mirrored_provider_fallback(
                    s, gist_id, fname_candidates, gist_meta=gist_meta
                )
                if prev_proxies:
                    _SUBSCRIPTION_NODE_CACHE[cache_key] = prev_proxies
                    if traffic is None:
                        traffic = parse_traffic_from_nodes(prev_proxies)
                        _SUBSCRIPTION_TRAFFIC_CACHE[cache_key] = traffic
                    fallback_reused[key] = matched_fname
                    log(
                        f"订阅 {name} 在线拉取不可用，已触发熔断兜底：沿用 Gist 镜像 {matched_fname}（{len(prev_proxies)} 个节点）",
                        "WARN",
                    )

        traffic_map[key] = traffic

    if tb_opts["enable"]:
        effective_order, balanced_subs = compute_traffic_balanced_order(
            base_order=base_order,
            prev_order=prev_order,
            sub_names=sub_names,
            traffic_map=traffic_map,
            min_diff_gb=tb_opts["min_diff_gb"],
            excluded=auto_exclude,
        )
        summary_parts = []
        for k in balanced_subs:
            b = format_traffic_badge(traffic_map.get(k))
            summary_parts.append(f"{k}{b}" if b else k)
        if summary_parts:
            log(f"流量均衡排序（阈值 {tb_opts['min_diff_gb']:g}G）：{' → '.join(summary_parts)}")
    else:
        effective_order = base_order
        balanced_subs = [k for k in sub_names if k not in auto_exclude]

    # 生成 Gist provider 镜像文件与固定 raw URL 映射（顺序与 build_clash_stash 严格对齐）
    ordered_subs = order_by_provider(
        subs, effective_order, lambda item: item.get("name", "") if isinstance(item, dict) else ""
    )
    mirrored_files = {}
    mirrored_provider_urls = {}
    mirrored_reused = {}
    for idx, s in enumerate(ordered_subs, 1):
        if not s.get("mirror_to_gist"):
            continue
        name = str(s.get("name") or f"sub_{idx}")
        key = name.strip().lower()
        pid = resolve_subscription_pid(s, idx)
        gist_filename = resolve_subscription_gist_filename(s, pid)

        if key in fallback_reused:
            reused_fname = fallback_reused[key]
            mirrored_reused[pid] = reused_fname
            if gist_id and gist_owner:
                mirrored_provider_urls[pid] = build_gist_raw_url(gist_owner, gist_id, reused_fname)
            continue

        raw_nodes = _SUBSCRIPTION_NODE_CACHE.get(_sub_cache_key(s))
        keep_traffic = bool(s.get("keep_traffic_node", False))
        clean_nodes = filter_provider_nodes(
            raw_nodes, keep_traffic_node=keep_traffic, server_prefix=s.get("server_prefix")
        ) if raw_nodes else []
        if clean_nodes:
            mirrored_files[gist_filename] = yaml.safe_dump(
                {"proxies": clean_nodes}, allow_unicode=True, sort_keys=False
            )
            if gist_id and gist_owner:
                mirrored_provider_urls[pid] = build_gist_raw_url(gist_owner, gist_id, gist_filename)
            log(f"已生成 Gist 镜像提供者 {gist_filename}（{len(clean_nodes)} 个干净节点）")

    group_rename_map = {}
    sub_badges = {}
    if tb_opts["show_traffic_in_group"]:
        for idx, s in enumerate(subs, 1):
            name = str(s.get("name") or f"sub_{idx}")
            emoji = s.get("emoji", "✈️")
            key = name.strip().lower()
            badge = format_traffic_badge(traffic_map.get(key))
            if badge:
                sub_badges[key] = badge
                group_rename_map[f"{emoji} {name}"] = f"{emoji} {name} {badge}"

    state_payload = {
        "order": balanced_subs,
        "min_diff_gb": tb_opts["min_diff_gb"],
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "traffic": {
            k: {
                "used_gb": round(t["used_gb"], 2) if isinstance(t, dict) and t.get("used_gb") is not None else None,
                "remaining_gb": round(t["remaining_gb"], 2) if isinstance(t, dict) and t.get("remaining_gb") is not None else None,
                "total_gb": round(t["total_gb"], 2) if isinstance(t, dict) and t.get("total_gb") is not None else None,
                "expired": bool(t.get("expired")) if isinstance(t, dict) else False,
            }
            for k, t in traffic_map.items()
            if isinstance(t, dict)
        },
    }

    return {
        "effective_order": effective_order,
        "balanced_subs": balanced_subs,
        "traffic_map": traffic_map,
        "sub_badges": sub_badges,
        "group_rename_map": group_rename_map,
        "traffic_balance": tb_opts,
        "inline_subs": bool(inline_subs or relays_cfg.get("inline_subscription_nodes")),
        "state_payload": state_payload,
        "mirrored_files": mirrored_files,
        "mirrored_provider_urls": mirrored_provider_urls,
        "mirrored_reused": mirrored_reused,
    }


_PROVIDER_PREFIX_RE = re.compile(r"^\[([^\]]+)\]\s*")


def resolve_provider_order(relays_cfg):
    """profile.relays.order：机场/节点来源的优先级顺序（订阅名或节点名里的 [前缀]）。

    缺省返回空列表，此时保持原有顺序（先进 custom_proxies、后进 subscriptions）。
    """
    raw = (relays_cfg or {}).get("order") or []
    return [str(item).strip().lower() for item in raw if str(item).strip()]


def provider_key(name):
    """取节点所属来源：`[Amy] 🇭🇰 香港 01` → amy；无前缀时退回整名。"""
    match = _PROVIDER_PREFIX_RE.match(str(name or ""))
    return (match.group(1) if match else str(name or "")).strip().lower()


def resolve_auto_exclude(relays_cfg):
    """profile.relays.exclude_from_auto：不加入自动择优与 Fallback 的来源名。

    与 relays.order 共用来源匹配规则（订阅 name、节点名里的 [前缀] 或完整节点名，大小写不敏感）；
    缺省返回空集合，保持全部中转节点都参与自动择优与 Fallback。
    """
    raw = (relays_cfg or {}).get("exclude_from_auto") or []
    if isinstance(raw, str):
        raw = [raw]
    return {str(item).strip().lower() for item in raw if str(item).strip()}


def is_excluded_from_auto(name, excluded):
    """判断订阅或节点是否命中 exclude_from_auto。"""
    if not excluded:
        return False
    raw = str(name or "").strip().lower()
    return raw in excluded or provider_key(name) in excluded


def _is_subscription_dead(sub, pid, traffic_map):
    """依据 runtime_ctx.traffic_map 判断订阅是否已耗尽或已过期。"""
    if not isinstance(traffic_map, dict) or not traffic_map:
        return False
    sub_name = str(sub.get("name") or "").strip().lower() if isinstance(sub, dict) else ""
    pid_raw = str(pid or "").strip()
    for key in (sub_name, pid_raw.lower(), pid_raw):
        if not key:
            continue
        info = traffic_map.get(key)
        if isinstance(info, dict) and (info.get("exhausted") or info.get("expired")):
            return True
    return False


def order_by_provider(items, order, name_of=None):
    """按 relays.order 稳定排序；未列出的来源排在已列出的之后，保持原序。"""
    if not order:
        return list(items)
    pick = name_of or (lambda item: item)
    rank = {name: index for index, name in enumerate(order)}
    return sorted(items, key=lambda item: rank.get(provider_key(pick(item)), len(order)))


def sort_groups_by_provider(entries, order):
    """按 relays.order 给策略组/清单项排序：组名里出现来源名的即归该来源。"""
    if not order:
        return list(entries)

    def rank(entry):
        text = str(entry.get("name", "") if isinstance(entry, dict) else entry).lower()
        for index, name in enumerate(order):
            if name and name in text:
                return index
        return len(order)

    return sorted(entries, key=rank)


def filter_and_prefix_subscription_nodes(sub, raw_nodes):
    """按统一过滤规则清理订阅信息/公告节点、补齐 `[机场名] ` 前缀，并按需应用 server_prefix。"""
    if not isinstance(raw_nodes, list):
        return []
    prefix = build_subscription_prefix(sub.get("name", "sub"))
    server_prefix = sub.get("server_prefix")
    result = []
    seen = set()
    for node in raw_nodes:
        if not isinstance(node, dict) or not node.get("name"):
            continue
        raw_name = str(node["name"])
        if str(node.get("type", "")).lower() in _EXCLUDE_PROXY_TYPES:
            continue
        if _EXCLUDE_NAME_RE.search(raw_name):
            continue
        display = raw_name if raw_name.startswith(prefix) else prefix + raw_name
        if display in seen:
            continue
        seen.add(display)
        node_copy = copy.deepcopy(node)
        node_copy["name"] = display
        apply_server_prefix(node_copy, server_prefix)
        result.append((display, node_copy))
    return result


def _resolve_runtime_ctx(profile_data, runtime_ctx=None):
    """获取或按需构造运行期上下文；纯离线单测未开启流量均衡时不触发网络请求。"""
    if isinstance(runtime_ctx, dict):
        return runtime_ctx
    relays_cfg = (profile_data or {}).get("relays", {}) or {}
    tb_opts = resolve_traffic_balance_options(relays_cfg)
    if tb_opts["enable"] or tb_opts["show_traffic_in_group"] or relays_cfg.get("inline_subscription_nodes"):
        return prepare_runtime_context(profile_data)
    return {
        "effective_order": resolve_provider_order(relays_cfg),
        "balanced_subs": [],
        "traffic_map": {},
        "sub_badges": {},
        "group_rename_map": {},
        "traffic_balance": tb_opts,
        "inline_subs": False,
        "state_payload": {},
        "mirrored_files": {},
        "mirrored_provider_urls": {},
        "mirrored_reused": {},
    }


def build_chain_pool(relays_cfg, provider_order=None, client_type=None):
    """前置节点池：具名节点直接用原名，订阅节点内联为隐藏静态节点。

    返回 [(展示名, 节点字典, 是否订阅节点)]，展示名与运行时节点名保持一致（订阅前缀 + 原始节点名）。
    """
    pool, seen = [], set()

    for p in relays_cfg.get("custom_proxies") or []:
        if not (isinstance(p, dict) and p.get("name")):
            continue
        if client_type and not proxy_matches_client(p, client_type):
            continue
        if p["name"] not in seen:
            seen.add(p["name"])
            pool.append((p["name"], p, False))

    for sub in relays_cfg.get("subscriptions") or []:
        if not isinstance(sub, dict) or not sub.get("url"):
            continue
        nodes = fetch_subscription_nodes(sub)
        if not nodes:
            continue
        for display, node_copy in filter_and_prefix_subscription_nodes(sub, nodes):
            if display in seen:
                continue
            seen.add(display)
            node_copy["name"] = HIDDEN_NODE_PREFIX + display
            pool.append((display, node_copy, True))

    order = provider_order if provider_order is not None else resolve_provider_order(relays_cfg)
    if order:
        pool = order_by_provider(pool, order, lambda item: item[0])

    return pool


def resolve_chain_group_options(chain_cfg, include_max_failed_times=False):
    """解析 claude_exits.chain_groups 的可选配置，缺省值等于仓库默认行为。"""
    cfg = chain_cfg if isinstance(chain_cfg, dict) else {}
    probe_cfg = cfg.get("probe") if isinstance(cfg.get("probe"), dict) else {}
    names_cfg = cfg.get("names") if isinstance(cfg.get("names"), dict) else {}

    def pick(value, default):
        return default if value is None or value == "" else value

    probe_dict = {
        "url": pick(probe_cfg.get("url"), DEFAULT_PROBE_URL),
        "expected-status": str(pick(probe_cfg.get("expected_status"), DEFAULT_EXPECTED_STATUS)),
        "interval": int(pick(probe_cfg.get("interval"), DEFAULT_STANDBY_INTERVAL)),
        "timeout": int(pick(probe_cfg.get("timeout"), DEFAULT_TIMEOUT)),
    }
    if include_max_failed_times:
        probe_dict["max-failed-times"] = int(
            pick(probe_cfg.get("max_failed_times"), DEFAULT_MAX_FAILED_TIMES)
        )

    return {
        "auto_select": bool(pick(cfg.get("auto_select"), True)),
        "fallback": bool(pick(cfg.get("fallback"), True)),
        "picker": bool(pick(cfg.get("picker"), True)),
        "lazy": bool(pick(cfg.get("lazy"), True)),
        "tolerance": int(pick(probe_cfg.get("tolerance"), DEFAULT_TOLERANCE)),
        "probe": probe_dict,
        "names": {
            "auto_select": pick(names_cfg.get("auto_select"), "⚡ {exit} 自动择优"),
            "fallback": pick(names_cfg.get("fallback"), "🛟 {exit} Fallback"),
            "picker": pick(names_cfg.get("picker"), "📍 {exit} 链路"),
            "combo": pick(names_cfg.get("combo"), "{node} → {exit}"),
        },
    }


def expand_chain_exits(
    claude_custom, pool, chain_cfg=None, auto_exclude=None, include_max_failed_times=False
):
    """按出口分块展开：原出口 → 自动择优 / Fallback → 链路清单或全部固定链路。

    auto_exclude 命中的前置节点只保留在手动链路清单，不进入自动择优与 Fallback。
    返回 (条目列表, 隐藏节点列表, 新增策略组, 出口组内的条目顺序)。
    """
    opts = resolve_chain_group_options(
        chain_cfg, include_max_failed_times=include_max_failed_times
    )
    excluded = auto_exclude or set()
    expanded, hidden, aux_groups, group_order = [], [], [], []
    hidden_seen = set()

    for p in claude_custom:
        if not (isinstance(p, dict) and p.get("name")):
            continue
        exit_name = p["name"]
        expanded.append(p)
        group_order.append(exit_name)

        combo_names = []
        auto_combo_names = []
        for display, node, is_inline in pool:
            combo = copy.deepcopy(p)
            # 组合条目由策略组统一测速，出口自带的单点测速字段没有意义，裁掉可省约 10% 体积
            for key in ["dialer-proxy", "relay", "underlying-proxy", "underlying_proxy", "chain", "via",
                        "benchmark-url", "benchmark-timeout", "clients"]:
                combo.pop(key, None)
            combo["name"] = opts["names"]["combo"].format(node=display, exit=exit_name)
            combo["dialer-proxy"] = node["name"]
            expanded.append(combo)
            combo_names.append(combo["name"])
            if not is_excluded_from_auto(display, excluded):
                auto_combo_names.append(combo["name"])
            if is_inline and node["name"] not in hidden_seen:
                hidden_seen.add(node["name"])
                hidden.append(node)

        # 出口自身也是一条链路：「🔀 中转节点 → 出口」。漏掉它，择优/回退/链路
        # 清单里就只剩「机场节点 → 出口」，无法选中默认中转这条路径。
        combo_names.insert(0, exit_name)
        auto_combo_names.insert(0, exit_name)

        if not combo_names:
            continue

        if opts["auto_select"]:
            auto_name = opts["names"]["auto_select"].format(exit=exit_name)
            aux_groups.append(dict(
                {"name": auto_name, "type": "url-test", "lazy": opts["lazy"],
                 "tolerance": opts["tolerance"], "proxies": list(auto_combo_names)}, **opts["probe"]))
            group_order.append(auto_name)

        if opts["fallback"]:
            fallback_name = opts["names"]["fallback"].format(exit=exit_name)
            aux_groups.append(dict(
                {"name": fallback_name, "type": "fallback", "lazy": opts["lazy"],
                 "proxies": list(auto_combo_names)}, **opts["probe"]))
            group_order.append(fallback_name)

        if opts["picker"]:
            # 链路清单收进子组，避免几百条条目把主列表撑爆
            pick_name = opts["names"]["picker"].format(exit=exit_name)
            aux_groups.append({"name": pick_name, "type": "select", "proxies": list(combo_names)})
            group_order.append(pick_name)
        else:
            # 扁平模式：原出口已在主组首条，去重避免重复项
            group_order.extend([name for name in combo_names if name != exit_name])

    return expanded, hidden, aux_groups, group_order


def build_clash_stash(template_path, profile_data, client_type="clash", runtime_ctx=None):
    """渲染 Clash / Stash 配置。"""
    with open(template_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    claude_cfg = profile_data.get("claude_exits", {}) or {}
    relays_cfg = profile_data.get("relays", {}) or {}
    custom_rules = profile_data.get("custom_rules", {}) or {}
    ctx = _resolve_runtime_ctx(profile_data, runtime_ctx)
    provider_order = ctx.get("effective_order") or resolve_provider_order(relays_cfg)
    group_rename_map = ctx.get("group_rename_map") or {}
    should_inline_stash = (
        client_type == "stash"
        and (bool(ctx.get("inline_subs")) or bool(claude_cfg.get("chain_all_relay_nodes")))
    )
    # 网络层覆盖：TUN 排除地址与 fake-ip 白名单由 profile 提供，避免把私有地址写进仓库
    net_cfg = profile_data.get("network", {}) or {}
    base_excludes = _dedup_cidrs(net_cfg.get("tun_exclude_address"))
    by_client = net_cfg.get("tun_exclude_address_by_client")
    if isinstance(by_client, dict) and client_type in by_client:
        config.setdefault("tun", {})["route-exclude-address"] = _dedup_cidrs(by_client[client_type])
    elif base_excludes:
        if client_type in ("stash", "clash-mobile") and net_cfg.get("mobile_tun_exclude_remove"):
            remove_set = {
                str(cidr or "").strip()
                for cidr in (net_cfg.get("mobile_tun_exclude_remove") or [])
                if str(cidr or "").strip()
            }
            excludes = [cidr for cidr in base_excludes if cidr not in remove_set]
        else:
            excludes = base_excludes
        config.setdefault("tun", {})["route-exclude-address"] = excludes
    if client_type in ("clash", "clash-mobile"):
        # 对齐 Hysteria2 / QUIC 链路速率与防 ECN 断流内核参数
        config.setdefault("unified-delay", True)
        config.setdefault("tcp-concurrent", True)
        config.setdefault("keep-alive-interval", 30)
        exp_cfg = config.get("experimental")
        if not isinstance(exp_cfg, dict):
            exp_cfg = {}
            config["experimental"] = exp_cfg
        exp_cfg.setdefault("quic-go-disable-ecn", True)
    if client_type == "clash-mobile":
        # Android 非 Root 无法稳定读取进程信息，关闭严格进程探测避免无效开销；放通 ICMP 便于排障
        config["find-process-mode"] = "off"
        config.setdefault("tun", {})["disable-icmp-forwarding"] = False
    extra_ns_policy = net_cfg.get("nameserver_policy_extra") or {}
    if isinstance(extra_ns_policy, dict) and extra_ns_policy:
        policy = dict((config.setdefault("dns", {}) or {}).get("nameserver-policy") or {})
        for domain, servers in extra_ns_policy.items():
            if isinstance(domain, str) and isinstance(servers, list) and servers:
                policy[domain] = [str(x) for x in servers]
        config["dns"]["nameserver-policy"] = policy
    extra_fake_ip = net_cfg.get("fake_ip_filter_extra") or []
    if extra_fake_ip:
        dns_cfg = config.setdefault("dns", {})
        filters = list(dns_cfg.get("fake-ip-filter") or [])
        for item in extra_fake_ip:
            if item not in filters:
                filters.append(item)
        dns_cfg["fake-ip-filter"] = filters
    sniffer_cfg = net_cfg.get("sniffer")
    if isinstance(sniffer_cfg, dict) and sniffer_cfg and client_type in ("clash", "clash-mobile"):
        sniffer_merged = dict(sniffer_cfg)
        skip_domains = list(sniffer_merged.get("skip-domain") or [])
        for domain in ("steamloopback.host", "localhost"):
            if domain not in skip_domains:
                skip_domains.append(domain)
        sniffer_merged["skip-domain"] = skip_domains
        config["sniffer"] = sniffer_merged

    use_relay_chain = claude_cfg.get("use_relay_chain", False)
    claude_custom = [
        p for p in (claude_cfg.get("custom_proxies", []) or [])
        if not isinstance(p, dict) or proxy_matches_client(p, client_type)
    ]
    claude_subs = claude_cfg.get("subscriptions", []) or []

    auto_exclude = resolve_auto_exclude(relays_cfg)

    # 链路组合：每个前置节点 × 每个出口展开成固定条目，选中即完整链路
    supports_max_failed_times = (client_type != "stash")
    chain_hidden, chain_groups, chain_order = [], [], []
    if claude_cfg.get("chain_all_relay_nodes"):
        chain_pool = build_chain_pool(relays_cfg, provider_order=provider_order, client_type=client_type)
        exit_count = len([p for p in claude_custom if isinstance(p, dict) and p.get("name")])
        claude_custom, chain_hidden, chain_groups, chain_order = expand_chain_exits(
            claude_custom,
            chain_pool,
            claude_cfg.get("chain_groups"),
            auto_exclude=auto_exclude,
            include_max_failed_times=supports_max_failed_times,
        )
        combo_count = len(claude_custom) - exit_count
        log(f"海外出口链路组合：前置节点 {len(chain_pool)} 个 × 出口 {exit_count} 个 = {combo_count} 条组合"
            f"（另含 {exit_count} 条原出口、{len(chain_groups)} 个组合策略组）")

    relay_subs = order_by_provider(
        relays_cfg.get("subscriptions", []) or [], provider_order,
        lambda item: item.get("name", "") if isinstance(item, dict) else "")
    relay_custom = order_by_provider(
        relays_cfg.get("custom_proxies", []) or [], provider_order,
        lambda item: item.get("name", "") if isinstance(item, dict) else "")

    all_proxies = []
    claude_custom_names = []
    relay_custom_names = []

    # 处理 Claude 节点代理链 (支持节点级独立代理链与自定义前置中转)
    for p in claude_custom:
        if isinstance(p, dict) and "name" in p:
            if not proxy_matches_client(p, client_type):
                continue
            p_copy = p.copy()
            hop = resolve_node_dialer_proxy(p_copy, default_chain=use_relay_chain)
            for k in ["relay", "underlying-proxy", "underlying_proxy", "chain", "via", "clients"]:
                p_copy.pop(k, None)
            if hop:
                p_copy["dialer-proxy"] = hop
            else:
                p_copy.pop("dialer-proxy", None)
            if client_type != "stash":
                for key in STASH_ONLY_BENCHMARK_KEYS:
                    p_copy.pop(key, None)
            all_proxies.append(p_copy)
            claude_custom_names.append(p_copy["name"])

    for p in relay_custom:
        if isinstance(p, dict) and "name" in p:
            if not proxy_matches_client(p, client_type):
                continue
            p_copy = p.copy()
            hop = resolve_node_dialer_proxy(p_copy, default_chain=False)
            for k in ["relay", "underlying-proxy", "underlying_proxy", "chain", "via", "clients"]:
                p_copy.pop(k, None)
            if hop:
                p_copy["dialer-proxy"] = hop
            else:
                p_copy.pop("dialer-proxy", None)
            if client_type != "stash":
                for key in STASH_ONLY_BENCHMARK_KEYS:
                    p_copy.pop(key, None)
            all_proxies.append(p_copy)
            relay_custom_names.append(p_copy["name"])

    # 处理 DIY 自定义策略组中的独立专属节点 (不参与日常中转测速，同名节点自动去重)
    diy_groups = extract_diy_groups(profile_data)
    seen_proxy_names = {p["name"] for p in all_proxies if isinstance(p, dict) and "name" in p}
    for g_def in diy_groups:
        if not proxy_matches_client(g_def, client_type):
            continue
        for p in g_def.get("proxies", []) or []:
            if not isinstance(p, dict) or not proxy_matches_client(p, client_type):
                continue
            if "name" in p and p["name"] not in seen_proxy_names:
                p_copy = p.copy()
                hop = resolve_node_dialer_proxy(p_copy, default_chain=False)
                for k in ["relay", "underlying-proxy", "underlying_proxy", "chain", "via", "clients"]:
                    p_copy.pop(k, None)
                if hop:
                    p_copy["dialer-proxy"] = hop
                else:
                    p_copy.pop("dialer-proxy", None)
                if client_type == "stash" and str(p_copy.get("type", "")).lower() == "wireguard":
                    # stash.wiki WireGuard 节点不接收 allowed-ips / udp 字段
                    p_copy.pop("allowed-ips", None)
                    p_copy.pop("udp", None)
                if client_type != "stash":
                    # benchmark-* 只给 Stash 用：Mihomo 内核不认这些字段
                    for key in STASH_ONLY_BENCHMARK_KEYS:
                        p_copy.pop(key, None)
                all_proxies.append(p_copy)
                seen_proxy_names.add(p_copy["name"])

    # 内联的前置节点只供链路组合引用，不进入任何策略组，避免污染中转池与测速列表
    for hidden_proxy in chain_hidden:
        if hidden_proxy["name"] not in seen_proxy_names:
            all_proxies.append(hidden_proxy)
            seen_proxy_names.add(hidden_proxy["name"])

    providers = {}
    relay_provider_ids = []
    auto_provider_ids = []
    claude_provider_ids = []
    relay_sub_entries = []
    stash_all_inlined_nodes = []
    stash_auto_inlined_nodes = []
    stash_auto_tcp_nodes = []
    stash_auto_hy2_nodes = []
    has_mirrored_provider = False

    mirrored_urls = ctx.get("mirrored_provider_urls") or {}
    traffic_map = ctx.get("traffic_map") or {}
    for idx, s in enumerate(relay_subs, 1):
        if not isinstance(s, dict) or not s.get("url"):
            continue
        pid = resolve_subscription_pid(s, idx)
        sub_name = s.get("name", pid)
        dead_sub = _is_subscription_dead(s, pid, traffic_map)
        excluded = is_excluded_from_auto(sub_name, auto_exclude) or dead_sub
        prefix = build_subscription_prefix(sub_name)

        # Stash 会忽略 Mihomo 专有的 proxy-providers.override.additional-prefix 与 exclude-filter，
        # 因此在拉取成功时直接将过滤并加好 [机场名] 前缀的节点内联到 proxies，避免丢失前缀或混入公告假节点。
        inlined_names = None
        if should_inline_stash:
            raw_nodes = fetch_subscription_nodes(s)
            filtered = filter_and_prefix_subscription_nodes(s, raw_nodes) if raw_nodes else []
            if filtered:
                inlined_names = []
                for display_name, node_copy in filtered:
                    if display_name not in seen_proxy_names:
                        all_proxies.append(node_copy)
                        seen_proxy_names.add(display_name)
                    if display_name not in inlined_names:
                        inlined_names.append(display_name)
                    if display_name not in stash_all_inlined_nodes:
                        stash_all_inlined_nodes.append(display_name)
                    if not excluded:
                        if display_name not in stash_auto_inlined_nodes:
                            stash_auto_inlined_nodes.append(display_name)
                        node_type = str(node_copy.get("type", "")).lower()
                        if node_type != AUTO_TCP_EXCLUDE_TYPE and display_name not in stash_auto_tcp_nodes:
                            stash_auto_tcp_nodes.append(display_name)
                        if node_type not in _HY2_EXCLUDED_TYPES_SET and display_name not in stash_auto_hy2_nodes:
                            stash_auto_hy2_nodes.append(display_name)

        relay_sub_entries.append((idx, s, pid, inlined_names))
        if inlined_names is not None:
            continue

        relay_provider_ids.append(pid)
        if not excluded:
            auto_provider_ids.append(pid)

        is_primary = (idx == 1)
        is_mirrored = pid in mirrored_urls
        if is_mirrored:
            has_mirrored_provider = True
        provider_url = mirrored_urls[pid] if is_mirrored else s["url"]
        provider_interval = int(s.get("provider_interval") or (1800 if is_mirrored else 86400))
        prov = {
            "type": "http",
            "url": provider_url,
            "path": f"./proxy-providers/{pid}.yaml",
            "interval": provider_interval,
            "proxy": SUB_UPDATE_GROUP_NAME if is_mirrored else "DIRECT",
            "health-check": {
                "enable": True,
                "url": DEFAULT_PROBE_URL,
                "expected-status": DEFAULT_EXPECTED_STATUS,
                "interval": DEFAULT_PRIMARY_INTERVAL if is_primary else DEFAULT_STANDBY_INTERVAL,
                "timeout": DEFAULT_TIMEOUT,
                "lazy": False
            },
            "exclude-type": DEFAULT_EXCLUDE_TYPES,
            "exclude-filter": DEFAULT_EXCLUDE_FILTER,
            "override": {
                "additional-prefix": prefix,
                "dialer-proxy": ""
            }
        }
        if s.get("user_agent") and not is_mirrored:
            prov["header"] = {"User-Agent": [s["user_agent"]]}
            prov["headers"] = {"User-Agent": [s["user_agent"]]}
        providers[pid] = prov

    config["proxies"] = all_proxies

    for idx, s in enumerate(claude_subs, 1):
        if not isinstance(s, dict) or not s.get("url"):
            continue
        pid = s.get("id") or f"claude_{sanitize_id(s.get('name', f'sub_{idx}'))}_{idx}"
        claude_provider_ids.append(pid)
        prefix = f"[Claude-{s.get('name', pid)}] "

        prov = {
            "type": "http",
            "url": s["url"],
            "path": f"./proxy-providers/{pid}.yaml",
            "interval": 86400,
            "proxy": "DIRECT",
            "health-check": {
                "enable": True,
                "url": DEFAULT_PROBE_URL,
                "expected-status": DEFAULT_EXPECTED_STATUS,
                "interval": DEFAULT_PRIMARY_INTERVAL,
                "timeout": DEFAULT_TIMEOUT,
                "lazy": False
            },
            "exclude-type": DEFAULT_EXCLUDE_TYPES,
            "override": {
                "additional-prefix": prefix
            }
        }
        if use_relay_chain:
            prov["override"]["dialer-proxy"] = "🔀 中转节点"
        providers[pid] = prov

    config["proxy-providers"] = providers

    airport_auto_groups = []
    airport_select_groups = []

    for idx, s, pid, inlined_names in relay_sub_entries:
        name = s.get("name", pid)
        emoji = s.get("emoji", "✈️")
        opt_name = f"⚡ {name} 自动择优"
        base_select = f"{emoji} {name}"
        select_name = group_rename_map.get(base_select, base_select)

        is_primary = (idx == 1)
        auto_grp = {
            "name": opt_name,
            "type": "url-test",
            "url": DEFAULT_PROBE_URL,
            "expected-status": DEFAULT_EXPECTED_STATUS,
            "interval": DEFAULT_PRIMARY_INTERVAL if is_primary else DEFAULT_STANDBY_INTERVAL,
            "timeout": DEFAULT_TIMEOUT,
            "tolerance": DEFAULT_TOLERANCE,
        }
        if supports_max_failed_times:
            auto_grp["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
        select_grp = {
            "name": select_name,
            "type": "select",
        }
        if inlined_names is not None:
            auto_grp["proxies"] = list(inlined_names)
            select_grp["proxies"] = list(inlined_names)
        else:
            auto_grp["use"] = [pid]
            select_grp["use"] = [pid]
        airport_auto_groups.append(auto_grp)
        airport_select_groups.append(select_grp)

    # 供 diy_groups / 自定义组过滤悬空字符串引用：仅过滤属于 relays.custom_proxies 但未在当前客户端渲染的节点名
    all_relay_custom_names = {
        p["name"] for p in relay_custom if isinstance(p, dict) and p.get("name")
    }
    rendered_relay_custom_names = set(relay_custom_names)

    # 非链路的普通静态中转节点（排除 dialer-proxy 链式节点与 🔗 隐藏节点），供 include_relay_nodes 复用
    plain_relay_custom_names = []
    for p in relay_custom:
        if isinstance(p, dict) and "name" in p:
            if not proxy_matches_client(p, client_type):
                continue
            name = p["name"]
            if (
                not resolve_node_dialer_proxy(p, default_chain=False)
                and not str(name).startswith(HIDDEN_NODE_PREFIX)
                and name not in plain_relay_custom_names
            ):
                plain_relay_custom_names.append(name)

    # 从 diy_groups 提取自定义机场/测速组、专网分流组与挂载式子组
    custom_auto_groups = []
    custom_select_groups = []
    custom_routing_groups = []
    mounted_sub_groups = []
    custom_fallback_def = None
    custom_relay_def = None

    for g_def in diy_groups:
        if not proxy_matches_client(g_def, client_type):
            continue
        g_name = g_def.get("name")
        if not g_name:
            continue
        if g_name in ["🛟 Fallback", "Fallback"]:
            custom_fallback_def = g_def
            continue
        if g_name in ["🔀 中转节点"]:
            custom_relay_def = g_def
            continue

        g_type = g_def.get("type", "select")
        has_rules = any(iter_client_rules(g_def.get("rules"), client_type)) or bool(g_def.get("remote_rulesets"))
        filter_pat = validate_re2_regex(g_def.get("filter"), "filter", g_name)
        exclude_filter_pat = validate_re2_regex(
            g_def.get("exclude-filter") if "exclude-filter" in g_def else g_def.get("exclude_filter"),
            "exclude-filter",
            g_name,
        )
        raw_provider_refs = _normalize_str_list(g_def.get("use"))
        for pref in _normalize_str_list(g_def.get("providers")):
            if pref not in raw_provider_refs:
                raw_provider_refs.append(pref)
        mount_targets = _normalize_str_list(
            g_def.get("mount_to") or g_def.get("parent_group") or g_def.get("parent_groups")
        )

        g_nodes = []
        for p in g_def.get("proxies", []) or []:
            if not proxy_matches_client(p, client_type):
                continue
            if isinstance(p, dict) and "name" in p:
                g_nodes.append(p["name"])
            elif isinstance(p, str):
                if p in all_relay_custom_names and p not in rendered_relay_custom_names:
                    continue
                g_nodes.append(group_rename_map.get(p, p))

        resolved_use = []
        if raw_provider_refs:
            resolved_use, inlined_candidates = _resolve_diy_providers(raw_provider_refs, relay_sub_entries)
            for p_name in inlined_candidates:
                if filter_pat and not re.search(filter_pat, p_name):
                    continue
                if exclude_filter_pat and re.search(exclude_filter_pat, p_name):
                    continue
                if p_name not in g_nodes:
                    g_nodes.append(p_name)
        elif filter_pat or exclude_filter_pat:
            for p_name in relay_custom_names:
                if filter_pat and not re.search(filter_pat, p_name):
                    continue
                if exclude_filter_pat and re.search(exclude_filter_pat, p_name):
                    continue
                if p_name not in g_nodes:
                    g_nodes.append(p_name)

        grp_dict = {
            "name": g_name,
            "type": g_type
        }
        if g_type in ["url-test", "fallback"]:
            grp_dict["url"] = g_def.get("url", DEFAULT_PROBE_URL)
            grp_dict["expected-status"] = str(g_def.get("expected-status", DEFAULT_EXPECTED_STATUS))
            grp_dict["interval"] = g_def.get("interval", DEFAULT_PRIMARY_INTERVAL)
            grp_dict["timeout"] = g_def.get("timeout", DEFAULT_TIMEOUT)
            grp_dict["tolerance"] = g_def.get("tolerance", DEFAULT_TOLERANCE)
            if supports_max_failed_times:
                grp_dict["max-failed-times"] = int(
                    g_def.get("max-failed-times", DEFAULT_MAX_FAILED_TIMES)
                )
            if "lazy" in g_def:
                grp_dict["lazy"] = bool(g_def["lazy"])
            if g_nodes:
                grp_dict["proxies"] = g_nodes
            elif not resolved_use:
                grp_dict["proxies"] = ["DIRECT"]
            if resolved_use:
                grp_dict["use"] = resolved_use
            if filter_pat and (resolved_use or not raw_provider_refs):
                grp_dict["filter"] = filter_pat
            if exclude_filter_pat and resolved_use:
                grp_dict["exclude-filter"] = exclude_filter_pat
            if mount_targets:
                mounted_sub_groups.append((grp_dict, mount_targets))
            else:
                custom_auto_groups.append(grp_dict)
        elif not has_rules:
            if g_def.get("url"):
                grp_dict["url"] = str(g_def["url"])
            if g_def.get("expected-status") is not None and str(g_def["expected-status"]).strip():
                grp_dict["expected-status"] = str(g_def["expected-status"]).strip()
            if g_nodes:
                grp_dict["proxies"] = g_nodes
            elif not resolved_use:
                grp_dict["proxies"] = ["DIRECT"]
            if resolved_use:
                grp_dict["use"] = resolved_use
            if filter_pat and (resolved_use or not raw_provider_refs):
                grp_dict["filter"] = filter_pat
            if exclude_filter_pat and resolved_use:
                grp_dict["exclude-filter"] = exclude_filter_pat
            if mount_targets:
                mounted_sub_groups.append((grp_dict, mount_targets))
            else:
                custom_select_groups.append(grp_dict)
        else:
            if g_def.get("url"):
                grp_dict["url"] = str(g_def["url"])
            if g_def.get("expected-status") is not None and str(g_def["expected-status"]).strip():
                grp_dict["expected-status"] = str(g_def["expected-status"]).strip()
            # DIRECT 只作为兜底放在末尾：放首位会变成默认项，带规则的自定义组会静默走直连
            base_nodes = [n for n in g_nodes if n != "DIRECT"]
            include_relays = bool(g_def.get("include_relay_nodes"))
            if include_relays:
                relay_nodes = [
                    n for n in (stash_all_inlined_nodes + plain_relay_custom_names)
                    if n not in base_nodes
                ]
                if base_nodes:
                    proxies_list = base_nodes + ["DIRECT"] + relay_nodes
                elif relay_nodes:
                    proxies_list = relay_nodes + ["DIRECT"]
                else:
                    proxies_list = ["DIRECT"]
            else:
                proxies_list = base_nodes + ["DIRECT"] if base_nodes else ["DIRECT"]
            grp_dict["proxies"] = proxies_list

            use_providers = list(resolved_use)
            if include_relays:
                for pid in relay_provider_ids:
                    if pid not in use_providers:
                        use_providers.append(pid)
            if use_providers:
                grp_dict["use"] = use_providers
                if filter_pat:
                    grp_dict["filter"] = filter_pat
                if exclude_filter_pat:
                    grp_dict["exclude-filter"] = exclude_filter_pat

            if not include_relays:
                for key in ("include-all", "include-all-proxies", "include-all-providers"):
                    if key in g_def:
                        grp_dict[key] = g_def[key]
            if mount_targets:
                mounted_sub_groups.append((grp_dict, mount_targets))
            else:
                custom_routing_groups.append(grp_dict)

    relay_proxies_summary = ["⚡ 自动择优", "🛟 Fallback"]
    provider_entries = []
    for ag, sg in zip(airport_auto_groups, airport_select_groups):
        provider_entries.extend([ag["name"], sg["name"]])
    provider_entries.extend([g["name"] for g in custom_auto_groups])
    provider_entries.extend([g["name"] for g in custom_select_groups])
    relay_proxies_summary.extend(sort_groups_by_provider(provider_entries, provider_order))
    for n in stash_all_inlined_nodes:
        if n not in relay_proxies_summary:
            relay_proxies_summary.append(n)
    relay_proxies_summary.extend(relay_custom_names)

    direct_auto_custom_names = [
        name for name in plain_relay_custom_names
        if not is_excluded_from_auto(name, auto_exclude)
    ]
    auto_custom_names = list(stash_auto_inlined_nodes) + [
        name for name in relay_custom_names
        if not is_excluded_from_auto(name, auto_exclude)
    ]

    # 协议分层自动组（严禁含 auto_exclude 与耗尽/过期订阅；空池时不生成空组避免回落 DIRECT）
    tiered_auto_groups = []
    tiered_auto_names = []
    custom_fb_refs = set()
    if custom_fallback_def:
        for p in custom_fallback_def.get("proxies") or []:
            if isinstance(p, str):
                custom_fb_refs.add(p)
    need_tiered_groups = (not custom_fallback_def) or bool(
        custom_fb_refs & {AUTO_TCP_GROUP_NAME, AUTO_HY2_GROUP_NAME}
    )
    if need_tiered_groups:
        if auto_provider_ids:
            tcp_grp = {
                "name": AUTO_TCP_GROUP_NAME,
                "type": "url-test",
                "use": list(auto_provider_ids),
                "exclude-type": AUTO_TCP_EXCLUDE_TYPE,
                "url": DEFAULT_PROBE_URL,
                "expected-status": DEFAULT_EXPECTED_STATUS,
                "interval": DEFAULT_PRIMARY_INTERVAL,
                "timeout": DEFAULT_TIMEOUT,
                "tolerance": DEFAULT_TOLERANCE,
            }
            hy2_grp = {
                "name": AUTO_HY2_GROUP_NAME,
                "type": "url-test",
                "use": list(auto_provider_ids),
                "exclude-type": AUTO_HY2_EXCLUDE_TYPE,
                "lazy": True,
                "url": DEFAULT_PROBE_URL,
                "expected-status": DEFAULT_EXPECTED_STATUS,
                "interval": AUTO_HY2_INTERVAL,
                "timeout": DEFAULT_TIMEOUT,
                "tolerance": AUTO_HY2_TOLERANCE,
            }
            if supports_max_failed_times:
                tcp_grp["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
                hy2_grp["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
            tiered_auto_groups.extend([tcp_grp, hy2_grp])
            tiered_auto_names.extend([AUTO_TCP_GROUP_NAME, AUTO_HY2_GROUP_NAME])
        else:
            if stash_auto_tcp_nodes:
                tcp_grp = {
                    "name": AUTO_TCP_GROUP_NAME,
                    "type": "url-test",
                    "proxies": list(stash_auto_tcp_nodes),
                    "url": DEFAULT_PROBE_URL,
                    "expected-status": DEFAULT_EXPECTED_STATUS,
                    "interval": DEFAULT_PRIMARY_INTERVAL,
                    "timeout": DEFAULT_TIMEOUT,
                    "tolerance": DEFAULT_TOLERANCE,
                }
                if supports_max_failed_times:
                    tcp_grp["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
                tiered_auto_groups.append(tcp_grp)
                tiered_auto_names.append(AUTO_TCP_GROUP_NAME)
            if stash_auto_hy2_nodes:
                hy2_grp = {
                    "name": AUTO_HY2_GROUP_NAME,
                    "type": "url-test",
                    "proxies": list(stash_auto_hy2_nodes),
                    "lazy": True,
                    "url": DEFAULT_PROBE_URL,
                    "expected-status": DEFAULT_EXPECTED_STATUS,
                    "interval": AUTO_HY2_INTERVAL,
                    "timeout": DEFAULT_TIMEOUT,
                    "tolerance": AUTO_HY2_TOLERANCE,
                }
                if supports_max_failed_times:
                    hy2_grp["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
                tiered_auto_groups.append(hy2_grp)
                tiered_auto_names.append(AUTO_HY2_GROUP_NAME)

    groups = config.get("proxy-groups", [])
    new_groups = []

    region_regexes = {
        "🇭🇰 香港节点": r"(?i)港|hk|hongkong|hong kong",
        "🇯🇵 日本节点": r"(?i)日|jp|japan",
        "🇺🇸 美国节点": r"(?i)美|us|united states",
        "🇸🇬 新加坡节点": r"(?i)新|sg|singapore",
        "🇹🇼 台湾节点": r"(?i)台|tw|taiwan",
    }

    # 轻量引用 relays.custom_proxies 中当前客户端已渲染的节点至 🇺🇸 海外出口（不重复定义、不走链路展开）
    relay_custom_name_set = set(relay_custom_names)
    include_relay_exits = [
        name for name in _normalize_str_list(claude_cfg.get("include_relay_exits"))
        if name in relay_custom_name_set
    ]

    for g in groups:
        g_name = g.get("name", "")

        if g_name == "🇺🇸 海外出口":
            claude_pool = claude_custom_names.copy()
            if claude_provider_ids:
                g["use"] = claude_provider_ids
            if chain_order:
                exit_proxies = list(chain_order)
            elif claude_pool:
                exit_proxies = list(claude_pool)
            elif include_relay_exits:
                exit_proxies = []
            elif claude_provider_ids:
                exit_proxies = ["⚡ 自动择优"]
            else:
                exit_proxies = ["🇺🇸 美国节点", "🔀 中转节点", "DIRECT"]
            if chain_order or claude_pool or include_relay_exits or claude_provider_ids:
                for name in include_relay_exits:
                    if name not in exit_proxies:
                        exit_proxies.append(name)
            g["proxies"] = exit_proxies
            new_groups.append(g)
            new_groups.extend(copy.deepcopy(chain_groups))

        elif g_name == "🔀 中转节点":
            if custom_relay_def:
                if "proxies" in custom_relay_def:
                    r_proxies = []
                    for p in custom_relay_def["proxies"]:
                        if isinstance(p, dict) and "name" in p:
                            r_proxies.append(p["name"])
                        elif isinstance(p, str):
                            if p in all_relay_custom_names and p not in rendered_relay_custom_names:
                                continue
                            r_proxies.append(group_rename_map.get(p, p))
                    g["proxies"] = r_proxies
                else:
                    g["proxies"] = relay_proxies_summary
                if "use" in custom_relay_def:
                    g["use"] = custom_relay_def["use"]
                elif "use" in g and not custom_relay_def.get("use") and not relay_provider_ids:
                    del g["use"]
            else:
                if relay_provider_ids:
                    g["use"] = relay_provider_ids
                g["proxies"] = relay_proxies_summary
            new_groups.append(g)

        elif g_name == "⚡ 自动择优":
            if auto_provider_ids:
                g["use"] = auto_provider_ids
            if auto_custom_names:
                g["proxies"] = auto_custom_names.copy()
            elif auto_provider_ids:
                g.pop("proxies", None)
            else:
                g["proxies"] = []
            g["url"] = DEFAULT_PROBE_URL
            g["expected-status"] = DEFAULT_EXPECTED_STATUS
            g["interval"] = DEFAULT_PRIMARY_INTERVAL
            g["timeout"] = DEFAULT_TIMEOUT
            g["tolerance"] = DEFAULT_TOLERANCE
            if supports_max_failed_times:
                g["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
            else:
                g.pop("max-failed-times", None)
            new_groups.append(g)
            new_groups.extend(sort_groups_by_provider(
                airport_auto_groups + custom_auto_groups, provider_order))

        elif g_name == "🛟 Fallback":
            if custom_fallback_def:
                if "proxies" in custom_fallback_def:
                    fb_proxies = []
                    for p in custom_fallback_def["proxies"]:
                        if isinstance(p, dict) and "name" in p:
                            fb_proxies.append(p["name"])
                        elif isinstance(p, str):
                            if p in all_relay_custom_names and p not in rendered_relay_custom_names:
                                continue
                            fb_proxies.append(group_rename_map.get(p, p))
                    g["proxies"] = fb_proxies
                elif auto_custom_names:
                    g["proxies"] = auto_custom_names.copy()
                elif auto_provider_ids or custom_fallback_def.get("use"):
                    g.pop("proxies", None)
                else:
                    g["proxies"] = []

                if "use" in custom_fallback_def:
                    g["use"] = custom_fallback_def["use"]
                elif not custom_fallback_def.get("proxies") and auto_provider_ids:
                    g["use"] = auto_provider_ids
                elif "use" in g and not custom_fallback_def.get("use"):
                    del g["use"]

                for k in ["url", "interval", "timeout", "tolerance", "expected-status", "filter", "max-failed-times"]:
                    if k in custom_fallback_def:
                        g[k] = custom_fallback_def[k]
                if "url" not in g:
                    g["url"] = DEFAULT_PROBE_URL
                if "expected-status" not in g:
                    g["expected-status"] = DEFAULT_EXPECTED_STATUS
                if "interval" not in g:
                    g["interval"] = DEFAULT_PRIMARY_INTERVAL
                if "timeout" not in g:
                    g["timeout"] = DEFAULT_TIMEOUT
                if supports_max_failed_times:
                    if "max-failed-times" not in g:
                        g["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
                else:
                    g.pop("max-failed-times", None)
                new_groups.append(g)
                if tiered_auto_groups:
                    new_groups.extend(tiered_auto_groups)
            else:
                g.pop("use", None)
                fallback_members = list(tiered_auto_names) + list(direct_auto_custom_names)
                g["proxies"] = fallback_members
                g["url"] = DEFAULT_PROBE_URL
                g["expected-status"] = DEFAULT_EXPECTED_STATUS
                g["interval"] = DEFAULT_PRIMARY_INTERVAL
                g["timeout"] = DEFAULT_TIMEOUT
                if supports_max_failed_times:
                    g["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
                else:
                    g.pop("max-failed-times", None)
                new_groups.append(g)
                if tiered_auto_groups:
                    new_groups.extend(tiered_auto_groups)

        elif g_name == "🎮 Steam":
            new_groups.append(g)
            new_groups.extend(sort_groups_by_provider(
                airport_select_groups + custom_select_groups, provider_order))

        elif g_name in region_regexes:
            if relay_provider_ids:
                g["use"] = relay_provider_ids
            pattern = region_regexes[g_name]
            matched_custom = [
                p for p in (stash_all_inlined_nodes + relay_custom_names)
                if re.search(pattern, p)
            ]
            g["proxies"] = matched_custom
            new_groups.append(g)

        else:
            new_groups.append(g)

    # 动态插入 DIY 自定义专网策略组 (带专属分流规则)
    if custom_routing_groups:
        insert_idx = len(new_groups)
        for idx, g in enumerate(new_groups):
            if g.get("name") == "🔗 直连改道":
                insert_idx = idx + 1
                break
        for grp in custom_routing_groups:
            new_groups.insert(insert_idx, grp)
            insert_idx += 1

    # 业务组统一补齐：全局自动择优、Fallback、各机场自动择优与机场自选组
    business_group_names = (
        "🌐 海外服务", "🤖 OpenAI", "🚀 Google AI", "📧 邮件收件",
        "✈️ Telegram", "🍎 Apple", "🎮 Steam", "🔗 直连改道",
    )
    extra_members = ["⚡ 自动择优", "🛟 Fallback"]
    for ag, sg in zip(airport_auto_groups, airport_select_groups):
        extra_members.append(ag["name"])
        extra_members.append(sg["name"])
    extra_members.extend(ag["name"] for ag in custom_auto_groups)
    extra_members.extend(sg["name"] for sg in custom_select_groups)

    for g in new_groups:
        if g.get("name") in business_group_names and g.get("type") == "select":
            members = list(g.get("proxies") or [])
            for m in extra_members:
                if m not in members:
                    members.append(m)
            # DIRECT 统一放到末尾，作为兜底选项而非默认项；
            # 🔗 直连改道 例外，保持 DIRECT 为默认项
            if "DIRECT" in members and g.get("name") != "🔗 直连改道":
                members.remove("DIRECT")
                members.append("DIRECT")
            g["proxies"] = members

    # 将声明了 mount_to / parent_group 的子组自动前置挂载到目标父组 proxies 前列，并紧随首个父组落位
    if mounted_sub_groups:
        parent_prepends = {}
        parent_attachments = {}
        orphan_mounted = []
        existing_group_names = {g.get("name") for g in new_groups}

        for sub_grp, targets in mounted_sub_groups:
            sub_name = sub_grp["name"]
            first_parent = None
            for raw_parent in targets:
                p_name = group_rename_map.get(raw_parent, raw_parent)
                if p_name in existing_group_names:
                    parent_prepends.setdefault(p_name, [])
                    if sub_name not in parent_prepends[p_name]:
                        parent_prepends[p_name].append(sub_name)
                    if first_parent is None:
                        first_parent = p_name
            if first_parent is not None:
                parent_attachments.setdefault(first_parent, []).append(sub_grp)
            else:
                orphan_mounted.append(sub_grp)

        rebuilt_groups = []
        for g in new_groups:
            g_name = g.get("name")
            if g_name in parent_prepends:
                prepends = parent_prepends[g_name]
                existing_proxies = [p for p in (g.get("proxies") or []) if p not in prepends]
                g["proxies"] = list(prepends) + existing_proxies
            rebuilt_groups.append(g)
            if g_name in parent_attachments:
                rebuilt_groups.extend(parent_attachments[g_name])
        rebuilt_groups.extend(orphan_mounted)
        new_groups = rebuilt_groups

    # 为镜像 Gist 订阅生成内部更新回退组（绝对不含 auto_exclude 与 proxy-providers，防止循环依赖）
    if has_mirrored_provider:
        sub_update_group = {
            "name": SUB_UPDATE_GROUP_NAME,
            "type": "fallback",
            "hidden": True,
            "url": DEFAULT_PROBE_URL,
            "expected-status": DEFAULT_EXPECTED_STATUS,
            "interval": DEFAULT_PRIMARY_INTERVAL,
            "timeout": DEFAULT_TIMEOUT,
            "proxies": ["DIRECT"] + list(direct_auto_custom_names),
        }
        if supports_max_failed_times:
            sub_update_group["max-failed-times"] = DEFAULT_MAX_FAILED_TIMES
        new_groups.append(sub_update_group)

    # 保证每个策略组都合法，无空 use 或空 proxies 导致内核崩溃
    for g in new_groups:
        has_use = bool(g.get("use"))
        has_proxies = bool(g.get("proxies"))
        if not has_use and not has_proxies:
            g["proxies"] = ["DIRECT"]
        elif g.get("type") in ["url-test", "fallback"] and not has_use and len(g.get("proxies", [])) == 0:
            g["proxies"] = ["DIRECT"]

    config["proxy-groups"] = new_groups
    return apply_custom_rules_clash(config, custom_rules, diy_groups, client_type=client_type)


def format_loon_wireguard_line(name, p):
    """将 WireGuard 节点字典序列化为 Loon 配置行。"""
    ip_addr = str(p.get("ip", "")).split("/")[0]
    priv_key = p.get("private-key", "")
    pub_key = p.get("public-key", "")
    endpoint = f'{p.get("server", "")}:{p.get("port", "")}'
    allowed_raw = p.get("allowed-ips", ["0.0.0.0/0"])
    if isinstance(allowed_raw, (list, tuple)):
        allowed_str = ", ".join(str(x) for x in allowed_raw)
    else:
        allowed_str = str(allowed_raw)

    parts = [f"interface-ip={ip_addr}", f'private-key="{priv_key}"']
    if p.get("mtu"):
        parts.append(f"mtu={p['mtu']}")
    if p.get("keepalive"):
        parts.append(f"keepalive={p['keepalive']}")

    peer_fields = [
        f'public-key="{pub_key}"',
        f'allowed-ips="{allowed_str}"',
        f"endpoint={endpoint}",
    ]
    psk = p.get("pre-shared-key") or p.get("preshared-key")
    if psk:
        peer_fields.append(f'preshared-key="{psk}"')
    parts.append("peers=[{" + ", ".join(peer_fields) + "}]")
    return f"{name} = wireguard, " + ", ".join(parts)


def format_loon_tailscale_line(name, p):
    """将 Tailscale 节点字典序列化为 Loon (>= 3.5.4) 原生配置行。"""
    quoted_keys = ("control-url", "auth-key", "server-dns")
    plain_keys = ("hostname", "exit-node", "path-mode", "mtu", "idle-session-timeout", "ip-mode")
    bool_keys = (
        "accept-routes",
        "accept-dns",
        "magic-dns",
        "allow-inbound",
        "advertise-exit-node",
        "exit-fake-ip",
        "udp",
        "block-quic",
    )
    parts = []
    for key in quoted_keys:
        val = p.get(key)
        if val is not None and val != "":
            parts.append(f'{key}="{val}"')
    for key in plain_keys:
        val = p.get(key)
        if val is not None and val != "":
            parts.append(f"{key}={val}")
    for key in bool_keys:
        val = p.get(key)
        if val is not None and val != "":
            parts.append(f"{key}={'true' if val else 'false'}")
    if parts:
        return f"{name} = tailscale, " + ", ".join(parts)
    return f"{name} = tailscale"


def _quote_loon_field(val, always_quote=False):
    text = str(val)
    if always_quote or any(ch in text for ch in (",", " ", '"')):
        return '"' + text.replace('"', '\\"') + '"'
    return text


def sanitize_loon_name(name):
    """清理 Loon 节点/组名中会破坏 INI 解析的逗号与等号。"""
    return str(name or "").replace(",", "，").replace("=", "-").strip()


def format_loon_proxy_line(name, p):
    """将常见 Clash 代理节点字典渲染为 Loon 原生 [Proxy] 行；不支持协议返回 None。"""
    p_type = str(p.get("type", "")).lower()
    safe_name = sanitize_loon_name(name)
    server = p.get("server")
    port = p.get("port")
    if p_type == "wireguard":
        return format_loon_wireguard_line(safe_name, p)
    if p_type == "tailscale":
        return format_loon_tailscale_line(safe_name, p)
    if not server or port in (None, ""):
        return None

    username = p.get("username")
    password = p.get("password")
    has_auth = (username not in (None, "")) or (password not in (None, ""))
    udp_flag = p.get("udp")
    tfo_flag = p.get("tfo")

    if p_type in ("socks5", "http", "https"):
        if has_auth:
            user_s = _quote_loon_field(username or "")
            pwd_s = _quote_loon_field(password or "", always_quote=True)
            parts = [p_type, str(server), str(port), user_s, pwd_s]
        else:
            parts = [p_type.capitalize(), str(server), str(port)]
        if p_type == "socks5" and udp_flag is True:
            parts.append("udp=true")
        return f"{safe_name} = " + ",".join(parts)

    if p_type == "anytls":
        parts = ["anytls", str(server), str(port), _quote_loon_field(password or "")]
        if udp_flag is True:
            parts.append("udp=true")
        if p.get("sni"):
            parts.append(f"sni={p['sni']}")
        if p.get("skip-cert-verify") is True:
            parts.append("skip-cert-verify=true")
        if tfo_flag is True:
            parts.append("fast-open=true")
        return f"{safe_name} = " + ",".join(parts)

    if p_type in ("ss", "shadowsocks"):
        cipher = p.get("cipher")
        if not cipher:
            return None
        parts = [
            "Shadowsocks",
            str(server),
            str(port),
            str(cipher),
            _quote_loon_field(password or "", always_quote=True),
        ]
        plugin = str(p.get("plugin") or "").lower()
        plugin_opts = p.get("plugin-opts") if isinstance(p.get("plugin-opts"), dict) else {}
        if plugin == "obfs":
            if plugin_opts.get("mode"):
                parts.append(f"obfs-name={plugin_opts['mode']}")
            if plugin_opts.get("host"):
                parts.append(f"obfs-host={plugin_opts['host']}")
            if plugin_opts.get("path"):
                parts.append(f"obfs-uri={plugin_opts['path']}")
        if udp_flag is True:
            parts.append("udp=true")
        if tfo_flag is True:
            parts.append("fast-open=true")
        return f"{safe_name} = " + ",".join(parts)

    if p_type == "trojan":
        parts = ["Trojan", str(server), str(port), _quote_loon_field(password or "", always_quote=True)]
        if p.get("sni"):
            parts.append(f"sni={p['sni']}")
        if p.get("skip-cert-verify") is True:
            parts.append("skip-cert-verify=true")
        if str(p.get("network") or "").lower() == "ws":
            ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
            parts.append("transport=ws")
            if ws_opts.get("path"):
                parts.append(f"path={ws_opts['path']}")
            headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
            if headers.get("Host"):
                parts.append(f"host={headers['Host']}")
        if udp_flag is True:
            parts.append("udp=true")
        if tfo_flag is True:
            parts.append("fast-open=true")
        return f"{safe_name} = " + ",".join(parts)

    if p_type == "hysteria2":
        parts = ["Hysteria2", str(server), str(port), _quote_loon_field(password or "", always_quote=True)]
        if p.get("sni"):
            parts.append(f"sni={p['sni']}")
        if p.get("skip-cert-verify") is True:
            parts.append("skip-cert-verify=true")
        if udp_flag is not False:
            parts.append("udp=true")
        return f"{safe_name} = " + ",".join(parts)

    if p_type == "vmess":
        uuid = p.get("uuid")
        if not uuid:
            return None
        cipher = p.get("cipher", "auto")
        parts = ["vmess", str(server), str(port), str(cipher), _quote_loon_field(uuid, always_quote=True)]
        if p.get("tls") is True:
            parts.append("over-tls=true")
        sni = p.get("servername") or p.get("sni")
        if sni:
            parts.append(f"sni={sni}")
        if p.get("skip-cert-verify") is True:
            parts.append("skip-cert-verify=true")
        if str(p.get("network") or "").lower() == "ws":
            ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
            parts.append("transport=ws")
            if ws_opts.get("path"):
                parts.append(f"path={ws_opts['path']}")
            headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
            if headers.get("Host"):
                parts.append(f"host={headers['Host']}")
        if udp_flag is True:
            parts.append("udp=true")
        return f"{safe_name} = " + ",".join(parts)

    if p_type == "vless":
        uuid = p.get("uuid")
        if not uuid:
            return None
        parts = ["VLESS", str(server), str(port), _quote_loon_field(uuid, always_quote=True)]
        if p.get("flow"):
            parts.append(f"flow={p['flow']}")
        if p.get("tls") is True:
            parts.append("over-tls=true")
        sni = p.get("servername") or p.get("sni")
        if sni:
            parts.append(f"sni={sni}")
        if p.get("skip-cert-verify") is True:
            parts.append("skip-cert-verify=true")
        ropts = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}
        if ropts.get("public-key"):
            parts.append(f"public-key={ropts['public-key']}")
        if ropts.get("short-id"):
            parts.append(f"short-id={ropts['short-id']}")
        if str(p.get("network") or "").lower() == "ws":
            ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
            parts.append("transport=ws")
            if ws_opts.get("path"):
                parts.append(f"path={ws_opts['path']}")
            headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
            if headers.get("Host"):
                parts.append(f"host={headers['Host']}")
        if udp_flag is True:
            parts.append("udp=true")
        return f"{safe_name} = " + ",".join(parts)

    return None


def format_ini_proxy_line(client_type, name, p, hop=None):
    """将代理节点字典渲染为 Surge / Shadowrocket / Loon / QX 的节点行，保留鉴权参数。"""
    p_type = str(p.get("type", "socks5")).lower()
    server = p.get("server", "127.0.0.1")
    port = p.get("port", 1080)
    username = p.get("username")
    password = p.get("password")
    has_auth = (username not in (None, "")) or (password not in (None, ""))
    udp_flag = p.get("udp")

    if client_type == "surge":
        fields = [p_type, str(server), str(port)]
        if has_auth and p_type in ("socks5", "http", "https"):
            fields.append(str(username or ""))
            fields.append(str(password or ""))
        if p_type == "socks5" and udp_flag is True:
            fields.append("udp-relay=true")
        if hop:
            fields.append(f'underlying-proxy="{hop}"')
        return f"{name} = " + ", ".join(fields)

    if client_type == "shadowrocket":
        fields = [p_type, str(server), str(port)]
        if has_auth and p_type in ("socks5", "http", "https"):
            fields.append(str(username or ""))
            fields.append(str(password or ""))
        if p_type == "socks5" and udp_flag is True:
            fields.append("udp-relay=true")
        if hop:
            fields.append(f'chain="{hop}"')
        return f"{name} = " + ", ".join(fields)

    if client_type == "loon":
        line = format_loon_proxy_line(name, p)
        if line is not None:
            return line
        return f"{sanitize_loon_name(name)} = {p_type.capitalize()},{server},{port}"

    if client_type == "qx":
        parts = [f"{p_type}={server}:{port}"]
        if has_auth and p_type in ("socks5", "http", "https"):
            if username not in (None, ""):
                parts.append(f"username={username}")
            if password not in (None, ""):
                parts.append(f"password={password}")
        if p_type == "socks5" and udp_flag is True:
            parts.append("udp-relay=true")
        parts.append(f"tag={name}")
        return ", ".join(parts)

    return f"{name} = {p_type}, {server}, {port}"


def build_ini_based_client(template_path, profile_data, client_type="surge", runtime_ctx=None):
    """渲染 Surge / Loon / Shadowrocket / Quantumult X 配置。"""
    content = template_path.read_text(encoding="utf-8")
    claude_cfg = profile_data.get("claude_exits", {}) or {}
    relays_cfg = profile_data.get("relays", {}) or {}
    custom_rules = profile_data.get("custom_rules", {}) or {}

    ctx = _resolve_runtime_ctx(profile_data, runtime_ctx)
    use_relay_chain = claude_cfg.get("use_relay_chain", False)
    claude_custom = claude_cfg.get("custom_proxies", []) or []
    provider_order = ctx.get("effective_order") or resolve_provider_order(relays_cfg)
    group_rename_map = ctx.get("group_rename_map") or {}
    sub_badges = ctx.get("sub_badges") or {}
    should_inline_loon = client_type == "loon" and bool(ctx.get("inline_subs"))
    auto_exclude = resolve_auto_exclude(relays_cfg)
    relay_subs = order_by_provider(
        relays_cfg.get("subscriptions", []) or [], provider_order,
        lambda item: item.get("name", "") if isinstance(item, dict) else "")
    relay_custom = order_by_provider(
        relays_cfg.get("custom_proxies", []) or [], provider_order,
        lambda item: item.get("name", "") if isinstance(item, dict) else "")

    # 1. 生成自定义节点行
    proxy_lines = []
    claude_names = []
    relay_names = []
    seen_proxy_names = set()
    claude_chained_map = {}

    for p in claude_custom:
        if not isinstance(p, dict) or not proxy_matches_client(p, client_type):
            continue
        name = p.get("name", "Claude_Proxy")
        claude_names.append(name)
        seen_proxy_names.add(name)

        hop = resolve_node_dialer_proxy(p, default_chain=use_relay_chain)
        if hop:
            claude_chained_map[name] = hop

        proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))

    all_relay_custom_names = set()
    for p in relay_custom:
        if isinstance(p, dict) and p.get("name"):
            all_relay_custom_names.add(p["name"])
            if client_type == "loon":
                all_relay_custom_names.add(sanitize_loon_name(p["name"]))

    relay_rendered_by_raw = {}
    for p in relay_custom:
        if not isinstance(p, dict) or not proxy_matches_client(p, client_type):
            continue
        name = p.get("name", "Relay_Proxy")
        p_type = p.get("type", "ss").lower()

        hop = resolve_node_dialer_proxy(p, default_chain=False)

        # 协议兼容性过滤：Loon 原生支持 AnyTLS/VLESS；其余 INI 客户端跳过不支持的专有协议
        if client_type == "surge":
            if p_type in ["ss", "socks5", "http", "vmess", "trojan", "snell", "wireguard", "hysteria2"]:
                relay_names.append(name)
                seen_proxy_names.add(name)
                relay_rendered_by_raw[name] = name
                proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))
        elif client_type == "shadowrocket":
            if p_type in ["ss", "socks5", "http", "vmess", "trojan", "snell", "wireguard", "hysteria2"]:
                relay_names.append(name)
                seen_proxy_names.add(name)
                relay_rendered_by_raw[name] = name
                proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))
        elif client_type == "loon":
            if p_type in ["ss", "shadowsocks", "socks5", "http", "vmess", "vless", "trojan", "wireguard", "hysteria2", "anytls"]:
                safe_name = sanitize_loon_name(name)
                line = format_loon_proxy_line(safe_name, p)
                if line is not None and safe_name not in seen_proxy_names:
                    relay_names.append(safe_name)
                    seen_proxy_names.add(safe_name)
                    relay_rendered_by_raw[name] = safe_name
                    relay_rendered_by_raw[safe_name] = safe_name
                    proxy_lines.append(line)
        elif client_type == "qx":
            if p_type in ["ss", "socks5", "http", "vmess", "trojan"]:
                relay_names.append(name)
                seen_proxy_names.add(name)
                relay_rendered_by_raw[name] = name
                proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))

    diy_groups = extract_diy_groups(profile_data)
    seen_diy_names = set()
    for g_def in diy_groups:
        if not proxy_matches_client(g_def, client_type):
            continue
        for p in g_def.get("proxies", []) or []:
            if not isinstance(p, dict) or not proxy_matches_client(p, client_type):
                continue
            name = p.get("name", "DIY_Proxy")
            if name in seen_diy_names:
                continue
            p_type = p.get("type", "socks5").lower()
            if client_type == "qx" and p_type == "wireguard":
                continue
            if p_type == "tailscale" and client_type != "loon":
                continue
            seen_diy_names.add(name)
            seen_proxy_names.add(name)
            hop = resolve_node_dialer_proxy(p, default_chain=False)
            proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))

    # 2. Loon 订阅节点内联（补齐 [机场名] 前缀、过滤公告假节点、支持分机场与流量标签）
    loon_remote_lines = []
    loon_relay_refs = []
    loon_auto_refs = []
    loon_airport_group_lines = []
    loon_inlined_all_nodes = []
    loon_sub_nodes_map = {}
    if client_type == "loon":
        traffic_map = ctx.get("traffic_map") or {}
        for i, s in enumerate(relay_subs, 1):
            if not isinstance(s, dict) or not s.get("url"):
                continue
            s_name = str(s.get("name") or f"sub_{i}")
            pid = resolve_subscription_pid(s, i)
            emoji = s.get("emoji", "✈️")
            excluded = is_excluded_from_auto(s_name, auto_exclude) or _is_subscription_dead(
                s, pid, traffic_map
            )
            inlined_nodes = []
            if should_inline_loon:
                raw_nodes = fetch_subscription_nodes(s)
                filtered = filter_and_prefix_subscription_nodes(s, raw_nodes) if raw_nodes else []
                for display_name, node_copy in filtered:
                    safe_name = sanitize_loon_name(display_name)
                    line = format_loon_proxy_line(safe_name, node_copy)
                    if line is None:
                        continue
                    if safe_name not in seen_proxy_names:
                        seen_proxy_names.add(safe_name)
                        proxy_lines.append(line)
                    if safe_name not in inlined_nodes:
                        inlined_nodes.append(safe_name)
                    if safe_name not in loon_inlined_all_nodes:
                        loon_inlined_all_nodes.append(safe_name)

            if inlined_nodes:
                loon_sub_nodes_map[pid] = list(inlined_nodes)
                loon_sub_nodes_map[s_name.lower()] = list(inlined_nodes)
                loon_sub_nodes_map[sanitize_id(s_name).lower()] = list(inlined_nodes)
                opt_name = f"⚡ {s_name} 自动择优"
                base_select = f"{emoji} {s_name}"
                select_name = group_rename_map.get(base_select, base_select)
                interval = DEFAULT_PRIMARY_INTERVAL if i == 1 else DEFAULT_STANDBY_INTERVAL
                node_csv = ",".join(inlined_nodes)
                loon_airport_group_lines.append(
                    f"{opt_name} = url-test,{node_csv},url={DEFAULT_PROBE_URL},interval={interval},tolerance={DEFAULT_TOLERANCE}"
                )
                loon_airport_group_lines.append(f"{select_name} = select,{node_csv}")
                loon_relay_refs.extend([opt_name, select_name])
                if not excluded:
                    loon_auto_refs.extend(inlined_nodes)
            else:
                loon_remote_lines.append(f"{s_name} = {s['url']}")
                loon_relay_refs.append(s_name)
                if not excluded:
                    loon_auto_refs.append(s_name)

    # 3. 插入节点
    if client_type in ["surge", "shadowrocket", "loon"]:
        content = content.replace("[Proxy]\n", "[Proxy]\n" + "\n".join(proxy_lines) + "\n" if proxy_lines else "[Proxy]\n")
    elif client_type == "qx":
        content = content.replace("[server_local]\n", "[server_local]\n" + "\n".join(proxy_lines) + "\n" if proxy_lines else "[server_local]\n")

    # 4. 插入远程订阅与机场分组
    if client_type == "loon":
        if loon_remote_lines:
            content = content.replace("[Remote Proxy]\n", "[Remote Proxy]\n" + "\n".join(loon_remote_lines) + "\n")
        else:
            content = content.replace("[Remote Proxy]\n\n", "")
        if loon_relay_refs:
            sub_csv = ",".join(loon_relay_refs)
            content = content.replace(
                "🔀 中转节点 = select,⚡ 自动择优,🛟 Fallback",
                f"🔀 中转节点 = select,{sub_csv},⚡ 自动择优,🛟 Fallback",
            )
        if loon_auto_refs:
            auto_csv = ",".join(loon_auto_refs)
            content = content.replace(
                "⚡ 自动择优 = url-test,url=",
                f"⚡ 自动择优 = url-test,{auto_csv},url=",
            )
            has_custom_fallback = any(
                g.get("name") in ["🛟 Fallback", "Fallback"] and g.get("proxies")
                for g in diy_groups
            )
            if not has_custom_fallback:
                content = content.replace(
                    "🛟 Fallback = fallback,url=",
                    f"🛟 Fallback = fallback,{auto_csv},url=",
                )
        if loon_airport_group_lines:
            content = content.replace(
                "🌐 海外服务 = ",
                "\n".join(loon_airport_group_lines) + "\n🌐 海外服务 = ",
            )
        if loon_inlined_all_nodes or relay_names:
            loon_region_pool = loon_inlined_all_nodes + [n for n in relay_names if n not in loon_inlined_all_nodes]
            region_regexes = {
                "🇭🇰 香港节点": r"(?i)港|hk|hongkong|hong kong",
                "🇯🇵 日本节点": r"(?i)日|jp|japan",
                "🇺🇸 美国节点": r"(?i)美|us|united states",
                "🇸🇬 新加坡节点": r"(?i)新|sg|singapore",
                "🇹🇼 台湾节点": r"(?i)台|tw|taiwan",
            }
            for r_name, r_pat in region_regexes.items():
                matched = [n for n in loon_region_pool if re.search(r_pat, n)]
                if matched:
                    content = content.replace(
                        f"{r_name} = select,🔀 中转节点",
                        f"{r_name} = select,{','.join(matched)}",
                    )
        # 填充 Loon 的 [Proxy Chain]
        chain_lines = []
        for name, hop in claude_chained_map.items():
            chain_lines.append(f"{name} = {hop}")
        chain_block = "[Proxy Chain]\n" + ("\n".join(chain_lines) + "\n" if chain_lines else "")
        content = content.replace("[Proxy Chain]\n", chain_block)

    elif client_type == "qx":
        remote_lines = [f"{s['url']}, tag={s.get('name', f'sub_{i}')}, enabled=true" for i, s in enumerate(relay_subs, 1) if s.get("url")]
        content = content.replace("[server_remote]\n", "[server_remote]\n" + "\n".join(remote_lines) + "\n")

    elif client_type == "surge":
        sub_group_lines = []
        sub_names = []
        for i, s in enumerate(relay_subs, 1):
            if s.get("url"):
                s_name = str(s.get("name", f"Sub_{i}"))
                badge = sub_badges.get(s_name.strip().lower(), "")
                disp_name = f"{s_name} {badge}" if badge else s_name
                sub_names.append(disp_name)
                sub_group_lines.append(f"{disp_name} = select, policy-path=\"{s['url']}\"")
        if sub_group_lines:
            content = content.replace("[Proxy Group]\n", "[Proxy Group]\n" + "\n".join(sub_group_lines) + "\n")
            if sub_names:
                content = content.replace("🔀 中转节点 = select, ⚡ 自动择优, 🛟 Fallback", f"🔀 中转节点 = select, {', '.join(sub_names)}, ⚡ 自动择优, 🛟 Fallback")

    elif client_type == "shadowrocket":
        sub_group_lines = []
        sub_names = []
        for i, s in enumerate(relay_subs, 1):
            if s.get("url"):
                s_name = str(s.get("name", f"Sub_{i}"))
                badge = sub_badges.get(s_name.strip().lower(), "")
                disp_name = f"{s_name} {badge}" if badge else s_name
                sub_names.append(disp_name)
                sub_group_lines.append(f"{disp_name} = select, policy-path=\"{s['url']}\"")
        if sub_group_lines:
            content = content.replace("[Proxy Group]\n", "[Proxy Group]\n" + "\n".join(sub_group_lines) + "\n")
            if sub_names:
                content = content.replace("🔀 中转节点 = select,⚡ 自动择优,🛟 Fallback", f"🔀 中转节点 = select,{','.join(sub_names)},⚡ 自动择优,🛟 Fallback")

    # 4. 插入 Claude 出口指定节点（含 include_relay_exits 轻量引用，仅纳入当前客户端实际渲染的中转节点）
    exit_names = list(claude_names)
    for ref_name in _normalize_str_list(claude_cfg.get("include_relay_exits")):
        resolved = relay_rendered_by_raw.get(ref_name)
        if resolved and resolved not in exit_names:
            exit_names.append(resolved)
    if exit_names:
        target_line = ", ".join(exit_names)
        content = content.replace("🇺🇸 海外出口 = select, DIRECT", f"🇺🇸 海外出口 = select, {target_line}")
        content = content.replace("🇺🇸 海外出口 = select,DIRECT", f"🇺🇸 海外出口 = select,{target_line}")
        content = content.replace("static=🇺🇸 海外出口, direct", f"static=🇺🇸 海外出口, {target_line}")

    # 动态插入 DIY 自定义策略组：完全由用户自主定义组名、独立节点与专属规则
    if diy_groups:
        custom_fallback_def = None
        for g_def in diy_groups:
            if g_def.get("name") in ["🛟 Fallback", "Fallback"]:
                custom_fallback_def = g_def
                break

        if custom_fallback_def:
            fb_nodes = []
            for p in custom_fallback_def.get("proxies", []) or []:
                if isinstance(p, dict) and "name" in p:
                    fb_nodes.append(p["name"])
                elif isinstance(p, str):
                    if p in all_relay_custom_names:
                        resolved = relay_rendered_by_raw.get(p)
                        if not resolved:
                            continue
                        fb_nodes.append(resolved)
                    else:
                        fb_nodes.append(group_rename_map.get(p, p))
            if fb_nodes:
                if client_type == "surge":
                    content = content.replace("🛟 Fallback = fallback, url=", f"🛟 Fallback = fallback, {', '.join(fb_nodes)}, url=")
                elif client_type in ["shadowrocket", "loon"]:
                    content = content.replace("🛟 Fallback = fallback,url=", f"🛟 Fallback = fallback,{','.join(fb_nodes)},url=")
                elif client_type == "qx":
                    content = content.replace("fallback=🛟 Fallback, server-tag-regex=.*,", f"fallback=🛟 Fallback, {', '.join(fb_nodes)},")

        ini_mounted_prepends = {}
        for g_def in diy_groups:
            if not proxy_matches_client(g_def, client_type):
                continue
            g_name = g_def.get("name")
            if not g_name or g_name in ["🛟 Fallback", "Fallback", "🔀 中转节点"]:
                continue
            g_type = g_def.get("type", "select")
            has_rules = any(iter_client_rules(g_def.get("rules"), client_type)) or bool(g_def.get("remote_rulesets"))
            filter_pat = validate_re2_regex(g_def.get("filter"), "filter", g_name)
            exclude_filter_pat = validate_re2_regex(
                g_def.get("exclude-filter") if "exclude-filter" in g_def else g_def.get("exclude_filter"),
                "exclude-filter",
                g_name,
            )
            raw_provider_refs = _normalize_str_list(g_def.get("use"))
            for pref in _normalize_str_list(g_def.get("providers")):
                if pref not in raw_provider_refs:
                    raw_provider_refs.append(pref)
            mount_targets = _normalize_str_list(
                g_def.get("mount_to") or g_def.get("parent_group") or g_def.get("parent_groups")
            )

            g_nodes = []
            for p in g_def.get("proxies", []) or []:
                if not proxy_matches_client(p, client_type):
                    continue
                if isinstance(p, dict) and client_type == "qx" and p.get("type", "").lower() == "wireguard":
                    continue
                if isinstance(p, dict) and p.get("type", "").lower() == "tailscale" and client_type != "loon":
                    continue
                if isinstance(p, dict) and "name" in p:
                    g_nodes.append(p["name"])
                elif isinstance(p, str):
                    if p in all_relay_custom_names:
                        resolved = relay_rendered_by_raw.get(p)
                        if not resolved:
                            continue
                        g_nodes.append(resolved)
                    else:
                        g_nodes.append(group_rename_map.get(p, p))

            if raw_provider_refs:
                if client_type == "loon" and loon_sub_nodes_map:
                    for ref in raw_provider_refs:
                        candidates = loon_sub_nodes_map.get(ref) or loon_sub_nodes_map.get(ref.lower()) or []
                        for p_name in candidates:
                            if filter_pat and not re.search(filter_pat, p_name):
                                continue
                            if exclude_filter_pat and re.search(exclude_filter_pat, p_name):
                                continue
                            if p_name not in g_nodes:
                                g_nodes.append(p_name)
            elif filter_pat or exclude_filter_pat:
                for p_name in relay_names:
                    if filter_pat and not re.search(filter_pat, p_name):
                        continue
                    if exclude_filter_pat and re.search(exclude_filter_pat, p_name):
                        continue
                    if p_name not in g_nodes:
                        g_nodes.append(p_name)

            if (filter_pat or raw_provider_refs) and not g_nodes and not has_rules:
                # 全部过滤命中的节点均为 INI 不支持协议或未内联远端订阅时跳过，避免生成退化为 DIRECT 的空策略组
                continue

            if has_rules and "DIRECT" not in g_nodes:
                # 同上：DIRECT 放末尾，避免自定义路由组的默认项被直连顶掉
                g_nodes = g_nodes + ["DIRECT"] if g_nodes else ["DIRECT"]
            elif not g_nodes:
                g_nodes = ["DIRECT"]

            if client_type in ["surge", "shadowrocket", "loon"]:
                if g_type == "url-test":
                    diy_line = f"{g_name} = url-test, {', '.join(g_nodes)}, url={DEFAULT_PROBE_URL}, interval={DEFAULT_PRIMARY_INTERVAL}, tolerance={DEFAULT_TOLERANCE}"
                else:
                    target_str = ", ".join(g_nodes)
                    diy_line = f"{g_name} = select, {target_str}"
                content = content.replace("🔗 直连改道", f"{diy_line}\n🔗 直连改道")
            elif client_type == "qx":
                qx_nodes = [
                    "direct" if n.upper() == "DIRECT" else ("reject" if n.upper() == "REJECT" else n)
                    for n in g_nodes
                ]
                if g_type == "url-test":
                    diy_line = (
                        f"url-latency-benchmark={g_name}, {', '.join(qx_nodes)}, "
                        f"check-interval={DEFAULT_PRIMARY_INTERVAL}, tolerance={DEFAULT_TOLERANCE}, "
                        f"check-url={DEFAULT_PROBE_URL}, "
                        f"img-url=https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Auto.png"
                    )
                else:
                    target_str = ", ".join(qx_nodes)
                    diy_line = f"static={g_name}, {target_str}, img-url=https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Round_Robin.png"
                content = content.replace("static=🔗 直连改道", f"{diy_line}\nstatic=🔗 直连改道")

            for raw_parent in mount_targets:
                p_name = group_rename_map.get(raw_parent, raw_parent)
                ini_mounted_prepends.setdefault(p_name, [])
                if g_name not in ini_mounted_prepends[p_name]:
                    ini_mounted_prepends[p_name].append(g_name)

        if ini_mounted_prepends:
            for p_name, prepends in ini_mounted_prepends.items():
                if client_type in ["surge", "shadowrocket", "loon"]:
                    pat = re.compile(rf"^({re.escape(p_name)}\s*=\s*(?:select|url-test|fallback)\s*,\s*)(.*)$", re.MULTILINE)
                else:
                    pat = re.compile(rf"^((?:static|url-latency-benchmark|fallback)={re.escape(p_name)}\s*,\s*)(.*)$", re.MULTILINE)

                def _prepend_ini_members(match, _prepends=prepends):
                    head, rest = match.group(1), match.group(2)
                    existing = [seg.strip() for seg in rest.split(",")]
                    to_add = [item for item in _prepends if item not in existing]
                    if not to_add:
                        return match.group(0)
                    return f"{head}{', '.join(to_add)}, {rest}"

                content = pat.sub(_prepend_ini_members, content, count=1)

    # 5. 注入自定义分流规则 (Direct / Relay / Claude Exit)
    injected_rules = []
    loon_remote = []
    qx_remote = []
    if custom_rules or diy_groups:
        def format_rule_for_client(r_text, default_tgt):
            if client_type in MOBILE_NO_PROCESS_CLIENTS and is_process_rule(r_text):
                return None
            if client_type == "qx":
                return format_qx_rule(r_text, default_tgt)
            else:
                return format_ini_rule(r_text, default_tgt)

        # Claude Exit
        for idx, r_url in enumerate((custom_rules.get("claude_exit", {}) or {}).get("remote_rulesets", []) or []):
            tag = f"claude-citadel-custom-claude-{idx+1}"
            if client_type == "loon":
                loon_remote.append(f"{r_url},policy=🇺🇸 海外出口,tag={tag},enabled=true")
            elif client_type in ["surge", "shadowrocket"]:
                injected_rules.append(f"RULE-SET,{r_url},🇺🇸 海外出口")
            elif client_type == "qx":
                qx_remote.append(f"{r_url}, tag={tag}, force-remote-spec=true")
        for r in (custom_rules.get("claude_exit", {}) or {}).get("rules", []) or []:
            fmt = format_rule_for_client(r, "🇺🇸 海外出口")
            if fmt:
                injected_rules.append(fmt)

        # Direct
        for idx, r_url in enumerate((custom_rules.get("direct", {}) or {}).get("remote_rulesets", []) or []):
            tag = f"claude-citadel-custom-direct-{idx+1}"
            if client_type == "loon":
                loon_remote.append(f"{r_url},policy=DIRECT,tag={tag},enabled=true")
            elif client_type in ["surge", "shadowrocket"]:
                injected_rules.append(f"RULE-SET,{r_url},DIRECT")
            elif client_type == "qx":
                qx_remote.append(f"{r_url}, tag={tag}, force-remote-spec=true")
        for r in (custom_rules.get("direct", {}) or {}).get("rules", []) or []:
            fmt = format_rule_for_client(r, "DIRECT")
            if fmt:
                injected_rules.append(fmt)

        # Relay
        for idx, r_url in enumerate((custom_rules.get("relay", {}) or {}).get("remote_rulesets", []) or []):
            tag = f"claude-citadel-custom-relay-{idx+1}"
            if client_type == "loon":
                loon_remote.append(f"{r_url},policy=🔀 中转节点,tag={tag},enabled=true")
            elif client_type in ["surge", "shadowrocket"]:
                injected_rules.append(f"RULE-SET,{r_url},🔀 中转节点")
            elif client_type == "qx":
                qx_remote.append(f"{r_url}, tag={tag}, force-remote-spec=true")
        for r in (custom_rules.get("relay", {}) or {}).get("rules", []) or []:
            fmt = format_rule_for_client(r, "🔀 中转节点")
            if fmt:
                injected_rules.append(fmt)

        # DIY 规则与远端规则集 (支持自定义任何策略组、任意节点与分流)
        for g_idx, g_def in enumerate(diy_groups or []):
            if not proxy_matches_client(g_def, client_type):
                continue
            g_name = g_def.get("name")
            if not g_name:
                continue
            tag_prefix = sanitize_id(g_name) or f"diy_{g_idx+1}"
            for idx, r_url in enumerate(g_def.get("remote_rulesets", []) or []):
                tag = f"claude-citadel-diy-{tag_prefix}-{idx+1}"
                if client_type == "loon":
                    loon_remote.append(f"{r_url},policy={g_name},tag={tag},enabled=true")
                elif client_type in ["surge", "shadowrocket"]:
                    injected_rules.append(f"RULE-SET,{r_url},{g_name}")
                elif client_type == "qx":
                    qx_remote.append(f"{r_url}, tag={tag}, force-remote-spec=true")
            for r in iter_client_rules(g_def.get("rules"), client_type):
                fmt = format_rule_for_client(r, g_name)
                if fmt:
                    injected_rules.append(fmt)

    if loon_remote:
        content = content.replace("[Remote Rule]\n", "[Remote Rule]\n" + "\n".join(loon_remote) + "\n")
    elif client_type == "loon":
        # 无自定义远端规则时移除空段，避免部分客户端对空 section 报错
        content = content.replace("[Remote Rule]\n\n", "")
    if qx_remote:
        content = content.replace("[filter_remote]\n", "[filter_remote]\n" + "\n".join(qx_remote) + "\n")

    if injected_rules:
        rule_block = "\n".join(injected_rules) + "\n"
        if client_type in ["surge", "shadowrocket", "loon"]:
            content = content.replace("[Rule]\n", f"[Rule]\n{rule_block}")
        elif client_type == "qx":
            content = content.replace("[filter_local]\n", f"[filter_local]\n{rule_block}")

    return content

def validate_with_mihomo(config_path):
    """使用内置或系统 mihomo 内核执行离线配置校验。"""
    mihomo_bin = ROOT / "bin" / "mihomo"
    if not mihomo_bin.is_file() or not os.access(mihomo_bin, os.X_OK):
        import shutil
        sys_mihomo = shutil.which("mihomo")
        if sys_mihomo:
            mihomo_bin = sys_mihomo
        else:
            log("未检测到可执行的 mihomo 二进制，跳过内核静态验证。", "WARN")
            return True

    log(f"正在使用 {mihomo_bin} 静态检验 {config_path.name} ...")
    try:
        res = subprocess.run([str(mihomo_bin), "-t", "-f", str(config_path)],
                             capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        log(f"{config_path.name} 内核校验超时（120s），已中断。", "ERROR")
        return False
    if res.returncode == 0:
        log(f"{config_path.name} 内核语法校验通过！", "SUCCESS")
        return True
    # mihomo 的报错可能写在 stdout 也可能在 stderr，两者都要保留，避免互相遮蔽
    detail = "\n".join(x.strip() for x in (res.stdout, res.stderr) if x and x.strip())
    log(f"{config_path.name} 语法校验失败:\n{detail or '(内核未输出错误详情)'}", "ERROR")
    return False


def publish_all_to_gist(gist_id, output_files, gh_token=None):
    """将所有客户端配置同步发布至 Secret Gist。"""
    log(f"正在发布全量 {len(output_files)} 份客户端配置到 Gist ({gist_id}) ...")
    payload = {"files": {}}
    for filename, path in output_files.items():
        payload["files"][filename] = {"content": path.read_text(encoding="utf-8")}

    # 1. 尝试使用本机 gh CLI API
    try:
        res = subprocess.run(
            ["gh", "api", "-X", "PATCH", f"/gists/{gist_id}", "--input", "-"],
            input=json.dumps(payload),
            capture_output=True,
            text=True
        )
        if res.returncode == 0:
            log("通过 gh CLI 成功发布全部客户端配置至 Gist！", "SUCCESS")
            return True
        else:
            log(f"gh API 调用未成功: {res.stderr.strip()}，尝试回退至 REST API...", "WARN")
    except Exception as e:
        log(f"gh CLI 运行异常: {e}，尝试回退至 REST API...", "WARN")

    # 2. 回退使用 Python 原生 urllib REST API
    token = gh_token or os.environ.get("GH_TOKEN") or os.environ.get("GIST_PAT")
    if not token:
        log("缺少 GitHub Token，无法调用 REST API 更新 Gist！", "ERROR")
        return False

    url = f"https://api.github.com/gists/{gist_id}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"token {token}",
            "User-Agent": "Claude-Citadel-Builder",
            "Content-Type": "application/json"
        },
        method="PATCH"
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            if resp.status == 200:
                log("通过 REST API 成功更新全部客户端配置至 Gist！", "SUCCESS")
                return True
            else:
                log(f"API 更新失败，HTTP 状态码: {resp.status}", "ERROR")
                return False
    except Exception as e:
        log(f"API 推送 Gist 发生异常: {e}", "ERROR")
        return False


def main():
    parser = argparse.ArgumentParser(description="全平台 6 大客户端多机场与 Claude 独立节点自动化构建工具")
    parser.add_argument("--profile", help="本地 profile.yaml 文件路径")
    parser.add_argument("--gist-id", help="从指定 GitHub Gist 读取 profile.yaml")
    parser.add_argument("--publish-gist", help="构建成功后将结果发布回指定 Gist")
    parser.add_argument("--skip-validation", action="store_true", help="跳过 mihomo 静态内核校验")
    args = parser.parse_args()

    target_gist_id = args.publish_gist or args.gist_id
    gist_meta = fetch_gist_metadata(target_gist_id) if target_gist_id else {}
    gist_owner = gist_meta.get("owner") if isinstance(gist_meta, dict) else None

    profile_data = load_profile(
        profile_path=args.profile,
        gist_id=args.gist_id,
        gist_meta=gist_meta if args.gist_id == target_gist_id else None,
    )
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # 读取上次生效的机场顺序状态，并一次性拉取订阅节点、流量头与 Gist provider 镜像
    prev_state = load_traffic_state(
        gist_id=args.gist_id,
        gist_meta=gist_meta if args.gist_id == target_gist_id else None,
    )
    prev_order = prev_state.get("order") if isinstance(prev_state, dict) else None
    runtime_ctx = prepare_runtime_context(
        profile_data,
        prev_order=prev_order,
        fetch_subs=True,
        inline_subs=True,
        gist_id=target_gist_id,
        gist_owner=gist_owner,
        gist_meta=gist_meta,
    )

    output_files = {
        "claude-citadel-clash.yaml": OUTPUT_DIR / "claude-citadel-clash.yaml",
        "claude-citadel-clash-mobile.yaml": OUTPUT_DIR / "claude-citadel-clash-mobile.yaml",
        "claude-citadel-stash.yaml": OUTPUT_DIR / "claude-citadel-stash.yaml",
        "claude-citadel-surge.conf": OUTPUT_DIR / "claude-citadel-surge.conf",
        "claude-citadel-loon.conf": OUTPUT_DIR / "claude-citadel-loon.conf",
        "claude-citadel-shadowrocket.conf": OUTPUT_DIR / "claude-citadel-shadowrocket.conf",
        "claude-citadel-qx.conf": OUTPUT_DIR / "claude-citadel-qx.conf",
        BETTBOX_DESKTOP_PATCH_FILENAME: OUTPUT_DIR / BETTBOX_DESKTOP_PATCH_FILENAME,
    }

    for mirror_fname, mirror_yaml in (runtime_ctx.get("mirrored_files") or {}).items():
        mirror_path = OUTPUT_DIR / mirror_fname
        mirror_path.write_text(mirror_yaml, encoding="utf-8")
        output_files[mirror_fname] = mirror_path

    # 1. 渲染 Clash 与 Stash
    log("正在渲染 Clash / Mihomo 配置...")
    clash_cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", profile_data, client_type="clash", runtime_ctx=runtime_ctx)
    with open(output_files["claude-citadel-clash.yaml"], "w", encoding="utf-8") as f:
        yaml.dump(clash_cfg, f, allow_unicode=True, sort_keys=False)

    log("正在渲染移动端 Clash / Mihomo 配置...")
    clash_mobile_cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", profile_data, client_type="clash-mobile", runtime_ctx=runtime_ctx)
    with open(output_files["claude-citadel-clash-mobile.yaml"], "w", encoding="utf-8") as f:
        yaml.dump(clash_mobile_cfg, f, allow_unicode=True, sort_keys=False)

    log("正在渲染 Stash 配置...")
    stash_cfg = build_clash_stash(TEMPLATES_DIR / "stash.yaml", profile_data, client_type="stash", runtime_ctx=runtime_ctx)
    with open(output_files["claude-citadel-stash.yaml"], "w", encoding="utf-8") as f:
        yaml.dump(stash_cfg, f, allow_unicode=True, sort_keys=False)

    # 2. 渲染 Surge, Loon, Shadowrocket, Quantumult X
    log("正在渲染 Surge / Loon / Shadowrocket / Quantumult X 配置...")
    output_files["claude-citadel-surge.conf"].write_text(build_ini_based_client(TEMPLATES_DIR / "surge.conf", profile_data, "surge", runtime_ctx=runtime_ctx), encoding="utf-8")
    output_files["claude-citadel-loon.conf"].write_text(build_ini_based_client(TEMPLATES_DIR / "loon.conf", profile_data, "loon", runtime_ctx=runtime_ctx), encoding="utf-8")
    output_files["claude-citadel-shadowrocket.conf"].write_text(build_ini_based_client(TEMPLATES_DIR / "shadowrocket.conf", profile_data, "shadowrocket", runtime_ctx=runtime_ctx), encoding="utf-8")
    output_files["claude-citadel-qx.conf"].write_text(build_ini_based_client(TEMPLATES_DIR / "qx.conf", profile_data, "qx", runtime_ctx=runtime_ctx), encoding="utf-8")

    # 2.5 派生 PC 桌面端 Bettbox 客户端白名单补丁 JSON（仅落地 output/ 与 Secret Gist）
    log("正在生成 PC 桌面端 Bettbox 客户端白名单补丁 JSON...")
    bettbox_patch = build_bettbox_desktop_patch(profile_data)
    output_files[BETTBOX_DESKTOP_PATCH_FILENAME].write_text(
        json.dumps(bettbox_patch, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # 3. 离线内核校验
    if not args.skip_validation:
        ok_clash = validate_with_mihomo(output_files["claude-citadel-clash.yaml"])
        ok_clash_mobile = validate_with_mihomo(output_files["claude-citadel-clash-mobile.yaml"])
        ok_stash = validate_with_mihomo(output_files["claude-citadel-stash.yaml"])
        if not (ok_clash and ok_clash_mobile and ok_stash):
            log("配置内核检验未通过，紧急熔断终止，未发布到任何远程端！", "ERROR")
            sys.exit(1)

    # 4. 持久化流量排序滞回状态
    if runtime_ctx.get("traffic_balance", {}).get("enable"):
        state_path = OUTPUT_DIR / TRAFFIC_STATE_FILENAME
        state_path.write_text(
            json.dumps(runtime_ctx["state_payload"], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        output_files[TRAFFIC_STATE_FILENAME] = state_path
        if not args.gist_id:
            save_traffic_state(runtime_ctx["state_payload"])

    log("全平台客户端配置全部生成完毕！", "SUCCESS")

    if args.publish_gist:
        success = publish_all_to_gist(args.publish_gist, output_files)
        if not success:
            sys.exit(1)


if __name__ == "__main__":
    main()
