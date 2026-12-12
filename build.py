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
import urllib.request
import yaml

ROOT = Path(__file__).resolve().parent
TEMPLATES_DIR = ROOT / "templates"
OUTPUT_DIR = ROOT / "output"

DEFAULT_EXCLUDE_FILTER = "(?i)剩余流量|套餐到期|重置|官网|过期|公告|通知|距离下次|traffic|expire|reset|节点不通|节点频繁故障|发工单|工单|TG频道|频道|群组|客服|故障"
DEFAULT_PROBE_URL = "http://cp.cloudflare.com/generate_204"
DEFAULT_EXPECTED_STATUS = "204"
DEFAULT_TIMEOUT = 4000
DEFAULT_TOLERANCE = 100
DEFAULT_PRIMARY_INTERVAL = 90
DEFAULT_STANDBY_INTERVAL = 300
# 订阅拉取、节点过滤与内联标记的共用约定：provider 与链路组合必须用同一套规则，
# 否则组合条目的 dialer-proxy 会指向不存在的节点名，整个配置直接加载失败。
DEFAULT_EXCLUDE_TYPES = "direct|reject|compatible|pass"
DEFAULT_SUB_USER_AGENT = "clash.meta"
HIDDEN_NODE_PREFIX = "🔗 "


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


def load_profile(profile_path=None, gist_id=None, gh_token=None):
    """加载配置源：优先从 Gist 读取，否则读取本地 profile.yaml。"""
    raw_content = None

    if gist_id:
        log(f"正在从 GitHub Gist ({gist_id}) 获取 profile.yaml ...")
        res = subprocess.run(["gh", "gist", "view", gist_id, "-f", "profile.yaml"],
                             capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip():
            raw_content = res.stdout
        else:
            token = gh_token or os.environ.get("GH_TOKEN") or os.environ.get("GIST_PAT")
            headers = {"User-Agent": "Claude-Citadel-Builder"}
            if token:
                headers["Authorization"] = f"token {token}"
            url = f"https://api.github.com/gists/{gist_id}"
            req = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    gist_data = json.loads(resp.read().decode("utf-8"))
                    files = gist_data.get("files", {})
                    target_file = files.get("profile.yaml") or files.get("profile.yml")
                    if target_file and "content" in target_file:
                        raw_content = target_file["content"]
            except Exception as e:
                log(f"API 获取 Gist 失败: {e}", "ERROR")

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
# 订阅拉取重试次数与首次退避秒数（按次数线性递增）
SUB_FETCH_ATTEMPTS = 4
SUB_FETCH_BACKOFF = 1.5
_EXCLUDE_PROXY_TYPES = set(DEFAULT_EXCLUDE_TYPES.split("|"))
_EXCLUDE_NAME_RE = re.compile(DEFAULT_EXCLUDE_FILTER)


def fetch_subscription_nodes(sub, timeout=30):
    """拉取订阅并返回 Clash 格式节点列表；非 Clash 格式或拉取失败返回 None。"""
    url = sub.get("url")
    if not url:
        return None
    cache_key = (url, sub.get("user_agent"))
    if cache_key in _SUBSCRIPTION_NODE_CACHE:
        return _SUBSCRIPTION_NODE_CACHE[cache_key]

    label = sub.get("name", "未命名订阅")
    headers = {"User-Agent": sub.get("user_agent") or DEFAULT_SUB_USER_AGENT}
    data = None
    last_err = None
    # 机场前置的 Cloudflare / Caddy 偶发 TLS 断连，单次失败不代表订阅失效，重试后再判定
    for attempt in range(1, SUB_FETCH_ATTEMPTS + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = yaml.safe_load(resp.read())
            break
        except Exception as e:
            last_err = e
            if attempt < SUB_FETCH_ATTEMPTS:
                log(f"订阅 {label} 第 {attempt} 次拉取失败（{e}），{SUB_FETCH_BACKOFF:.1f}s 后重试...", "WARN")
                time.sleep(SUB_FETCH_BACKOFF * attempt)
    if data is None:
        log(f"订阅 {label} 拉取失败，跳过其链路组合：{last_err}", "WARN")
        _SUBSCRIPTION_NODE_CACHE[cache_key] = None
        return None

    proxies = data.get("proxies") if isinstance(data, dict) else None
    if not isinstance(proxies, list):
        log(f"订阅 {label} 不是 Clash 格式，跳过其链路组合。", "WARN")
        _SUBSCRIPTION_NODE_CACHE[cache_key] = None
        return None

    _SUBSCRIPTION_NODE_CACHE[cache_key] = proxies
    return proxies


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


def build_chain_pool(relays_cfg):
    """前置节点池：具名节点直接用原名，订阅节点内联为隐藏静态节点。

    返回 [(展示名, 节点字典)]，展示名与运行时节点名保持一致（订阅前缀 + 原始节点名）。
    """
    pool, seen = [], set()

    for p in relays_cfg.get("custom_proxies") or []:
        if isinstance(p, dict) and p.get("name") and p["name"] not in seen:
            seen.add(p["name"])
            pool.append((p["name"], p, False))

    for sub in relays_cfg.get("subscriptions") or []:
        if not isinstance(sub, dict) or not sub.get("url"):
            continue
        nodes = fetch_subscription_nodes(sub)
        if not nodes:
            continue
        prefix = build_subscription_prefix(sub.get("name", "sub"))
        for node in nodes:
            if not isinstance(node, dict) or not node.get("name"):
                continue
            raw_name = str(node["name"])
            if str(node.get("type", "")).lower() in _EXCLUDE_PROXY_TYPES:
                continue
            if _EXCLUDE_NAME_RE.search(raw_name):
                continue
            # 订阅节点名若已自带同样的前缀，不再重复拼接（如 gist 里已是 "[TNTCloud] 香港-01"）
            display = raw_name if raw_name.startswith(prefix) else prefix + raw_name
            if display in seen:
                continue
            seen.add(display)
            hidden = copy.deepcopy(node)
            hidden["name"] = HIDDEN_NODE_PREFIX + display
            pool.append((display, hidden, True))

    order = resolve_provider_order(relays_cfg)
    if order:
        pool = order_by_provider(pool, order, lambda item: item[0])

    return pool


def resolve_chain_group_options(chain_cfg):
    """解析 claude_exits.chain_groups 的可选配置，缺省值等于仓库默认行为。"""
    cfg = chain_cfg if isinstance(chain_cfg, dict) else {}
    probe_cfg = cfg.get("probe") if isinstance(cfg.get("probe"), dict) else {}
    names_cfg = cfg.get("names") if isinstance(cfg.get("names"), dict) else {}

    def pick(value, default):
        return default if value is None or value == "" else value

    return {
        "auto_select": bool(pick(cfg.get("auto_select"), True)),
        "fallback": bool(pick(cfg.get("fallback"), True)),
        "picker": bool(pick(cfg.get("picker"), True)),
        "lazy": bool(pick(cfg.get("lazy"), True)),
        "tolerance": int(pick(probe_cfg.get("tolerance"), DEFAULT_TOLERANCE)),
        "probe": {
            "url": pick(probe_cfg.get("url"), DEFAULT_PROBE_URL),
            "expected-status": str(pick(probe_cfg.get("expected_status"), DEFAULT_EXPECTED_STATUS)),
            "interval": int(pick(probe_cfg.get("interval"), DEFAULT_STANDBY_INTERVAL)),
            "timeout": int(pick(probe_cfg.get("timeout"), DEFAULT_TIMEOUT)),
        },
        "names": {
            "auto_select": pick(names_cfg.get("auto_select"), "⚡ {exit} 自动择优"),
            "fallback": pick(names_cfg.get("fallback"), "🛟 {exit} Fallback"),
            "picker": pick(names_cfg.get("picker"), "📍 {exit} 链路"),
            "combo": pick(names_cfg.get("combo"), "{node} → {exit}"),
        },
    }


def expand_chain_exits(claude_custom, pool, chain_cfg=None, auto_exclude=None):
    """按出口分块展开：原出口 → 自动择优 / Fallback → 链路清单或全部固定链路。

    auto_exclude 命中的前置节点只保留在手动链路清单，不进入自动择优与 Fallback。
    返回 (条目列表, 隐藏节点列表, 新增策略组, 出口组内的条目顺序)。
    """
    opts = resolve_chain_group_options(chain_cfg)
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
                        "benchmark-url", "benchmark-timeout"]:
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


def build_clash_stash(template_path, profile_data, client_type="clash"):
    """渲染 Clash / Stash 配置。"""
    with open(template_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    claude_cfg = profile_data.get("claude_exits", {}) or {}
    relays_cfg = profile_data.get("relays", {}) or {}
    custom_rules = profile_data.get("custom_rules", {}) or {}
    # 网络层覆盖：TUN 排除地址与 fake-ip 白名单由 profile 提供，避免把私有地址写进仓库
    net_cfg = profile_data.get("network", {}) or {}
    base_excludes = list(net_cfg.get("tun_exclude_address") or [])
    by_client = net_cfg.get("tun_exclude_address_by_client")
    if isinstance(by_client, dict) and client_type in by_client:
        config.setdefault("tun", {})["route-exclude-address"] = list(by_client[client_type] or [])
    elif net_cfg.get("tun_exclude_address"):
        if client_type in ("stash", "clash-mobile") and net_cfg.get("mobile_tun_exclude_remove"):
            remove_set = set(net_cfg.get("mobile_tun_exclude_remove") or [])
            excludes = [cidr for cidr in base_excludes if cidr not in remove_set]
        else:
            excludes = base_excludes
        config.setdefault("tun", {})["route-exclude-address"] = excludes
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
    claude_custom = claude_cfg.get("custom_proxies", []) or []
    claude_subs = claude_cfg.get("subscriptions", []) or []

    auto_exclude = resolve_auto_exclude(relays_cfg)

    # 链路组合：每个前置节点 × 每个出口展开成固定条目，选中即完整链路
    chain_hidden, chain_groups, chain_order = [], [], []
    if claude_cfg.get("chain_all_relay_nodes"):
        chain_pool = build_chain_pool(relays_cfg)
        exit_count = len([p for p in claude_custom if isinstance(p, dict) and p.get("name")])
        claude_custom, chain_hidden, chain_groups, chain_order = expand_chain_exits(
            claude_custom, chain_pool, claude_cfg.get("chain_groups"), auto_exclude=auto_exclude)
        combo_count = len(claude_custom) - exit_count
        log(f"海外出口链路组合：前置节点 {len(chain_pool)} 个 × 出口 {exit_count} 个 = {combo_count} 条组合"
            f"（另含 {exit_count} 条原出口、{len(chain_groups)} 个组合策略组）")

    provider_order = resolve_provider_order(relays_cfg)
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
            p_copy = p.copy()
            hop = resolve_node_dialer_proxy(p_copy, default_chain=use_relay_chain)
            for k in ["relay", "underlying-proxy", "underlying_proxy", "chain", "via"]:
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
            p_copy = p.copy()
            hop = resolve_node_dialer_proxy(p_copy, default_chain=False)
            for k in ["relay", "underlying-proxy", "underlying_proxy", "chain", "via"]:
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

    config["proxies"] = all_proxies

    providers = {}
    relay_provider_ids = []
    auto_provider_ids = []
    claude_provider_ids = []

    for idx, s in enumerate(relay_subs, 1):
        if not isinstance(s, dict) or not s.get("url"):
            continue
        pid = s.get("id") or f"{sanitize_id(s.get('name', f'sub_{idx}'))}_{idx}"
        relay_provider_ids.append(pid)
        if not is_excluded_from_auto(s.get("name", pid), auto_exclude):
            auto_provider_ids.append(pid)
        prefix = build_subscription_prefix(s.get("name", pid))

        is_primary = (idx == 1)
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
        if s.get("user_agent"):
            prov["header"] = {"User-Agent": [s["user_agent"]]}
            prov["headers"] = {"User-Agent": [s["user_agent"]]}
        providers[pid] = prov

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

    for idx, (s, pid) in enumerate(zip(relay_subs, relay_provider_ids), 1):
        name = s.get("name", pid)
        emoji = s.get("emoji", "✈️")
        opt_name = f"⚡ {name} 自动择优"
        select_name = f"{emoji} {name}"

        is_primary = (idx == 1)
        airport_auto_groups.append({
            "name": opt_name,
            "type": "url-test",
            "url": DEFAULT_PROBE_URL,
            "expected-status": DEFAULT_EXPECTED_STATUS,
            "interval": DEFAULT_PRIMARY_INTERVAL if is_primary else DEFAULT_STANDBY_INTERVAL,
            "timeout": DEFAULT_TIMEOUT,
            "tolerance": DEFAULT_TOLERANCE,
            "use": [pid]
        })
        airport_select_groups.append({
            "name": select_name,
            "type": "select",
            "use": [pid]
        })

    # 非链路的普通静态中转节点（排除 dialer-proxy 链式节点与 🔗 隐藏节点），供 include_relay_nodes 复用
    plain_relay_custom_names = []
    for p in relay_custom:
        if isinstance(p, dict) and "name" in p:
            name = p["name"]
            if (
                not resolve_node_dialer_proxy(p, default_chain=False)
                and not str(name).startswith(HIDDEN_NODE_PREFIX)
                and name not in plain_relay_custom_names
            ):
                plain_relay_custom_names.append(name)

    # 从 diy_groups 提取自定义机场/测速组与专网分流组
    custom_auto_groups = []
    custom_select_groups = []
    custom_routing_groups = []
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

        g_nodes = []
        for p in g_def.get("proxies", []) or []:
            if not proxy_matches_client(p, client_type):
                continue
            if isinstance(p, dict) and "name" in p:
                g_nodes.append(p["name"])
            elif isinstance(p, str):
                g_nodes.append(p)
        if g_def.get("filter"):
            pat = g_def["filter"]
            for p_name in relay_custom_names:
                if re.search(pat, p_name) and p_name not in g_nodes:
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
            grp_dict["proxies"] = g_nodes if g_nodes else ["DIRECT"]
            if "filter" in g_def:
                grp_dict["filter"] = g_def["filter"]
            custom_auto_groups.append(grp_dict)
        elif not has_rules:
            if g_def.get("url"):
                grp_dict["url"] = str(g_def["url"])
            if g_def.get("expected-status") is not None and str(g_def["expected-status"]).strip():
                grp_dict["expected-status"] = str(g_def["expected-status"]).strip()
            grp_dict["proxies"] = g_nodes if g_nodes else ["DIRECT"]
            if "filter" in g_def:
                grp_dict["filter"] = g_def["filter"]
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
                relay_nodes = [n for n in plain_relay_custom_names if n not in base_nodes]
                if base_nodes:
                    proxies_list = base_nodes + ["DIRECT"] + relay_nodes
                elif relay_nodes:
                    proxies_list = relay_nodes + ["DIRECT"]
                else:
                    proxies_list = ["DIRECT"]
            else:
                proxies_list = base_nodes + ["DIRECT"] if base_nodes else ["DIRECT"]
            grp_dict["proxies"] = proxies_list

            raw_use = g_def.get("use")
            use_providers = [raw_use] if isinstance(raw_use, str) else list(raw_use or [])
            if include_relays:
                for pid in relay_provider_ids:
                    if pid not in use_providers:
                        use_providers.append(pid)
            if use_providers:
                grp_dict["use"] = use_providers

            if not include_relays:
                for key in ("include-all", "include-all-proxies", "include-all-providers"):
                    if key in g_def:
                        grp_dict[key] = g_def[key]
            custom_routing_groups.append(grp_dict)

    relay_proxies_summary = ["⚡ 自动择优", "🛟 Fallback"]
    provider_entries = []
    for s in relay_subs:
        name = s.get("name", "")
        emoji = s.get("emoji", "✈️")
        provider_entries.extend([f"⚡ {name} 自动择优", f"{emoji} {name}"])
    provider_entries.extend([g["name"] for g in custom_auto_groups])
    provider_entries.extend([g["name"] for g in custom_select_groups])
    relay_proxies_summary.extend(sort_groups_by_provider(provider_entries, provider_order))
    relay_proxies_summary.extend(relay_custom_names)

    auto_custom_names = [
        name for name in relay_custom_names
        if not is_excluded_from_auto(name, auto_exclude)
    ]

    groups = config.get("proxy-groups", [])
    new_groups = []

    region_regexes = {
        "🇭🇰 香港节点": r"(?i)港|hk|hongkong|hong kong",
        "🇯🇵 日本节点": r"(?i)日|jp|japan",
        "🇺🇸 美国节点": r"(?i)美|us|united states",
        "🇸🇬 新加坡节点": r"(?i)新|sg|singapore",
        "🇹🇼 台湾节点": r"(?i)台|tw|taiwan",
    }

    for g in groups:
        g_name = g.get("name", "")

        if g_name == "🇺🇸 海外出口":
            claude_pool = claude_custom_names.copy()
            if claude_provider_ids:
                g["use"] = claude_provider_ids
            if chain_order:
                g["proxies"] = chain_order
            elif claude_pool or claude_provider_ids:
                g["proxies"] = claude_pool if claude_pool else ["⚡ 自动择优"]
            else:
                g["proxies"] = ["🇺🇸 美国节点", "🔀 中转节点", "DIRECT"]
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
                            r_proxies.append(p)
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
                            fb_proxies.append(p)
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

                for k in ["url", "interval", "timeout", "tolerance", "expected-status", "filter"]:
                    if k in custom_fallback_def:
                        g[k] = custom_fallback_def[k]
                if "url" not in g:
                    g["url"] = DEFAULT_PROBE_URL
                if "expected-status" not in g:
                    g["expected-status"] = DEFAULT_EXPECTED_STATUS
                if "interval" not in g:
                    g["interval"] = DEFAULT_PRIMARY_INTERVAL
            else:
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
            new_groups.append(g)

        elif g_name == "🎮 Steam":
            new_groups.append(g)
            new_groups.extend(sort_groups_by_provider(
                airport_select_groups + custom_select_groups, provider_order))

        elif g_name in region_regexes:
            if relay_provider_ids:
                g["use"] = relay_provider_ids
            pattern = region_regexes[g_name]
            matched_custom = [p for p in relay_custom_names if re.search(pattern, p)]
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
        if p_type == "wireguard":
            return format_loon_wireguard_line(name, p)
        if p_type == "tailscale":
            return format_loon_tailscale_line(name, p)
        if p_type in ("socks5", "http", "https"):
            if has_auth:
                user_s = _quote_loon_field(username or "")
                pwd_s = _quote_loon_field(password or "", always_quote=True)
                parts = [p_type, str(server), str(port), user_s, pwd_s]
            else:
                parts = [p_type.capitalize(), str(server), str(port)]
            if p_type == "socks5" and udp_flag is True:
                parts.append("udp=true")
            return f"{name} = " + ",".join(parts)
        return f"{name} = {p_type.capitalize()},{server},{port}"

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


def build_ini_based_client(template_path, profile_data, client_type="surge"):
    """渲染 Surge / Loon / Shadowrocket / Quantumult X 配置。"""
    content = template_path.read_text(encoding="utf-8")
    claude_cfg = profile_data.get("claude_exits", {}) or {}
    relays_cfg = profile_data.get("relays", {}) or {}
    custom_rules = profile_data.get("custom_rules", {}) or {}

    use_relay_chain = claude_cfg.get("use_relay_chain", False)
    claude_custom = claude_cfg.get("custom_proxies", []) or []
    provider_order = resolve_provider_order(relays_cfg)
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
    claude_chained_map = {}

    for p in claude_custom:
        name = p.get("name", "Claude_Proxy")
        claude_names.append(name)

        hop = resolve_node_dialer_proxy(p, default_chain=use_relay_chain)
        if hop:
            claude_chained_map[name] = hop

        proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))

    for p in relay_custom:
        name = p.get("name", "Relay_Proxy")
        p_type = p.get("type", "ss").lower()

        hop = resolve_node_dialer_proxy(p, default_chain=False)

        # 协议兼容性过滤：跳过 INI 类客户端不支持的现代核心专有协议 (如 AnyTLS)
        if client_type == "surge":
            if p_type in ["ss", "socks5", "http", "vmess", "trojan", "snell", "wireguard", "hysteria2"]:
                relay_names.append(name)
                proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))
        elif client_type == "shadowrocket":
            if p_type in ["ss", "socks5", "http", "vmess", "trojan", "snell", "wireguard", "hysteria2"]:
                relay_names.append(name)
                proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))
        elif client_type == "loon":
            if p_type in ["ss", "socks5", "http", "vmess", "trojan", "wireguard", "hysteria2"]:
                relay_names.append(name)
                proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))
        elif client_type == "qx":
            if p_type in ["ss", "socks5", "http", "vmess", "trojan"]:
                relay_names.append(name)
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
            hop = resolve_node_dialer_proxy(p, default_chain=False)
            proxy_lines.append(format_ini_proxy_line(client_type, name, p, hop=hop))

    # 2. 插入节点
    if client_type in ["surge", "shadowrocket", "loon"]:
        content = content.replace("[Proxy]\n", "[Proxy]\n" + "\n".join(proxy_lines) + "\n" if proxy_lines else "[Proxy]\n")
    elif client_type == "qx":
        content = content.replace("[server_local]\n", "[server_local]\n" + "\n".join(proxy_lines) + "\n" if proxy_lines else "[server_local]\n")

    # 3. 插入远程订阅
    if client_type == "loon":
        remote_lines = []
        loon_sub_names = []
        loon_auto_subs = []
        for i, s in enumerate(relay_subs, 1):
            if s.get("url"):
                s_name = s.get("name", f"sub_{i}")
                remote_lines.append(f"{s_name} = {s['url']}")
                loon_sub_names.append(s_name)
                if not is_excluded_from_auto(s_name, auto_exclude):
                    loon_auto_subs.append(s_name)
        content = content.replace("[Remote Proxy]\n", "[Remote Proxy]\n" + "\n".join(remote_lines) + "\n")
        if loon_sub_names:
            sub_csv = ",".join(loon_sub_names)
            content = content.replace(
                "🔀 中转节点 = select,⚡ 自动择优,🛟 Fallback",
                f"🔀 中转节点 = select,{sub_csv},⚡ 自动择优,🛟 Fallback",
            )
        if loon_auto_subs:
            auto_csv = ",".join(loon_auto_subs)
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
                s_name = s.get("name", f"Sub_{i}")
                sub_names.append(s_name)
                sub_group_lines.append(f"{s_name} = select, policy-path=\"{s['url']}\"")
        if sub_group_lines:
            content = content.replace("[Proxy Group]\n", "[Proxy Group]\n" + "\n".join(sub_group_lines) + "\n")
            if sub_names:
                content = content.replace("🔀 中转节点 = select, ⚡ 自动择优, 🛟 Fallback", f"🔀 中转节点 = select, {', '.join(sub_names)}, ⚡ 自动择优, 🛟 Fallback")

    elif client_type == "shadowrocket":
        sub_group_lines = []
        sub_names = []
        for i, s in enumerate(relay_subs, 1):
            if s.get("url"):
                s_name = s.get("name", f"Sub_{i}")
                sub_names.append(s_name)
                sub_group_lines.append(f"{s_name} = select, policy-path=\"{s['url']}\"")
        if sub_group_lines:
            content = content.replace("[Proxy Group]\n", "[Proxy Group]\n" + "\n".join(sub_group_lines) + "\n")
            if sub_names:
                content = content.replace("🔀 中转节点 = select,⚡ 自动择优,🛟 Fallback", f"🔀 中转节点 = select,{','.join(sub_names)},⚡ 自动择优,🛟 Fallback")

    # 4. 插入 Claude 出口指定节点
    if claude_names:
        target_line = ", ".join(claude_names)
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
                    fb_nodes.append(p)
            if fb_nodes:
                if client_type == "surge":
                    content = content.replace("🛟 Fallback = fallback, url=", f"🛟 Fallback = fallback, {', '.join(fb_nodes)}, url=")
                elif client_type in ["shadowrocket", "loon"]:
                    content = content.replace("🛟 Fallback = fallback,url=", f"🛟 Fallback = fallback,{','.join(fb_nodes)},url=")
                elif client_type == "qx":
                    content = content.replace("fallback=🛟 Fallback, server-tag-regex=.*,", f"fallback=🛟 Fallback, {', '.join(fb_nodes)},")

        for g_def in diy_groups:
            if not proxy_matches_client(g_def, client_type):
                continue
            g_name = g_def.get("name")
            if not g_name or g_name in ["🛟 Fallback", "Fallback", "🔀 中转节点"]:
                continue
            g_type = g_def.get("type", "select")
            has_rules = any(iter_client_rules(g_def.get("rules"), client_type)) or bool(g_def.get("remote_rulesets"))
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
                    g_nodes.append(p)
            if g_def.get("filter"):
                pat = g_def["filter"]
                for p_name in relay_names:
                    if re.search(pat, p_name) and p_name not in g_nodes:
                        g_nodes.append(p_name)

            if g_def.get("filter") and not g_nodes and not has_rules:
                # 全部过滤命中的节点均为 INI 不支持协议（如 AnyTLS）时跳过，避免生成退化为 DIRECT 的空策略组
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

    profile_data = load_profile(profile_path=args.profile, gist_id=args.gist_id)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    output_files = {
        "claude-citadel-clash.yaml": OUTPUT_DIR / "claude-citadel-clash.yaml",
        "claude-citadel-clash-mobile.yaml": OUTPUT_DIR / "claude-citadel-clash-mobile.yaml",
        "claude-citadel-stash.yaml": OUTPUT_DIR / "claude-citadel-stash.yaml",
        "claude-citadel-surge.conf": OUTPUT_DIR / "claude-citadel-surge.conf",
        "claude-citadel-loon.conf": OUTPUT_DIR / "claude-citadel-loon.conf",
        "claude-citadel-shadowrocket.conf": OUTPUT_DIR / "claude-citadel-shadowrocket.conf",
        "claude-citadel-qx.conf": OUTPUT_DIR / "claude-citadel-qx.conf"
    }

    # 1. 渲染 Clash 与 Stash
    log("正在渲染 Clash / Mihomo 配置...")
    clash_cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", profile_data, client_type="clash")
    with open(output_files["claude-citadel-clash.yaml"], "w", encoding="utf-8") as f:
        yaml.dump(clash_cfg, f, allow_unicode=True, sort_keys=False)

    log("正在渲染移动端 Clash / Mihomo 配置...")
    clash_mobile_cfg = build_clash_stash(TEMPLATES_DIR / "clash.yaml", profile_data, client_type="clash-mobile")
    with open(output_files["claude-citadel-clash-mobile.yaml"], "w", encoding="utf-8") as f:
        yaml.dump(clash_mobile_cfg, f, allow_unicode=True, sort_keys=False)

    log("正在渲染 Stash 配置...")
    stash_cfg = build_clash_stash(TEMPLATES_DIR / "stash.yaml", profile_data, client_type="stash")
    with open(output_files["claude-citadel-stash.yaml"], "w", encoding="utf-8") as f:
        yaml.dump(stash_cfg, f, allow_unicode=True, sort_keys=False)

    # 2. 渲染 Surge, Loon, Shadowrocket, Quantumult X
    log("正在渲染 Surge / Loon / Shadowrocket / Quantumult X 配置...")
    output_files["claude-citadel-surge.conf"].write_text(build_ini_based_client(TEMPLATES_DIR / "surge.conf", profile_data, "surge"), encoding="utf-8")
    output_files["claude-citadel-loon.conf"].write_text(build_ini_based_client(TEMPLATES_DIR / "loon.conf", profile_data, "loon"), encoding="utf-8")
    output_files["claude-citadel-shadowrocket.conf"].write_text(build_ini_based_client(TEMPLATES_DIR / "shadowrocket.conf", profile_data, "shadowrocket"), encoding="utf-8")
    output_files["claude-citadel-qx.conf"].write_text(build_ini_based_client(TEMPLATES_DIR / "qx.conf", profile_data, "qx"), encoding="utf-8")

    # 3. 离线内核校验
    if not args.skip_validation:
        ok_clash = validate_with_mihomo(output_files["claude-citadel-clash.yaml"])
        ok_clash_mobile = validate_with_mihomo(output_files["claude-citadel-clash-mobile.yaml"])
        ok_stash = validate_with_mihomo(output_files["claude-citadel-stash.yaml"])
        if not (ok_clash and ok_clash_mobile and ok_stash):
            log("配置内核检验未通过，紧急熔断终止，未发布到任何远程端！", "ERROR")
            sys.exit(1)

    log("全平台客户端配置全部生成完毕！", "SUCCESS")

    if args.publish_gist:
        success = publish_all_to_gist(args.publish_gist, output_files)
        if not success:
            sys.exit(1)


if __name__ == "__main__":
    main()
