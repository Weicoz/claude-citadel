#!/usr/bin/env python3
"""跨 macOS / Windows 的 Bettbox 桌面端配置停机幂等同步脚本。

仅依赖 Python 3 标准库，绝不包含任何个人 IP、token 或凭据。
工作流：
1. 读取并严格校验声明式白名单补丁 JSON（拒绝任何未知键、凭据键或启用 IPv6），
   可选合并 --extra-exclude / --extra-exclude-file 附加绕行 CIDR。
2. 自动探测本机 Bettbox config.json 或 Windows shared_preferences.json（透明解析
   flutter.config JSON 字符串），计算键级差异；--dry-run 仅打印 diff 不做改动。
3. 正常模式：优雅退出 Bettbox UI 并等待 BettboxCore 释放 -> 备份原配置 ->
   原子写入白名单键（完整保留本机 profiles/selectedMap/interfaceName/windowProps/secret
   及 shared_preferences 外层其余键）-> 重新拉起 Bettbox -> 轮询运行态 GET /configs 验证
   tun.route-exclude-address 与 endpoint-independent-nat 生效（secret 仅内存读取，绝不回显）。
"""

import argparse
import copy
import datetime
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

ALLOWED_META_KEYS = frozenset({"schemaVersion", "target"})
ALLOWED_TOP_BOOL_KEYS = frozenset({"overrideSniffer", "overrideExperimental"})
ALLOWED_TOP_KEYS = ALLOWED_META_KEYS | ALLOWED_TOP_BOOL_KEYS | frozenset({"networkProps", "patchClashConfig"})
ALLOWED_NETWORK_PROPS_KEYS = frozenset({"bypassPrivateRoute", "bypassPrivateRouteAddress"})
ALLOWED_PATCH_CLASH_KEYS = frozenset({"ipv6", "tun"})
ALLOWED_TUN_KEYS = frozenset({"endpoint-independent-nat", "strict-route"})


def log(msg, level="INFO"):
    print(f"[{level}] {msg}")


def _parse_cidr(item, field_name):
    if not isinstance(item, str):
        raise ValueError(f"{field_name} 必须为字符串")
    text = item.strip()
    if not text or any(ch.isspace() for ch in text):
        raise ValueError(f"{field_name} 包含非法空白: {item!r}")
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ValueError(f"{field_name} 不是合法 CIDR/IP: {text!r}") from exc
    return text, str(net)


def _validate_cidr_list(raw_list, field_name):
    if not isinstance(raw_list, list) or len(raw_list) == 0:
        raise ValueError(f"{field_name} 必须为非空 CIDR 字符串列表")
    cleaned = []
    seen_norm = set()
    for idx, item in enumerate(raw_list):
        text, norm = _parse_cidr(item, f"{field_name}[{idx}]")
        if norm not in seen_norm:
            seen_norm.add(norm)
            cleaned.append(text)
    return cleaned


def load_extra_excludes(extra_excludes=None, extra_exclude_files=None):
    """收集并校验 --extra-exclude 与 --extra-exclude-file 中的附加 CIDR，保序去重返回规范 CIDR 列表。"""
    result = []
    seen_norm = set()

    for idx, raw_item in enumerate(extra_excludes or []):
        _, norm = _parse_cidr(raw_item, f"--extra-exclude[{idx}]")
        if norm not in seen_norm:
            seen_norm.add(norm)
            result.append(norm)

    file_list = extra_exclude_files or []
    if isinstance(file_list, (str, Path)):
        file_list = [file_list]
    for file_arg in file_list:
        if not file_arg:
            continue
        path = Path(file_arg).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"附加排除地址文件不存在: {path}")
        for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            cleaned_line = raw_line.split("#", 1)[0].strip()
            if not cleaned_line:
                continue
            _, norm = _parse_cidr(cleaned_line, f"{path}:{line_no}")
            if norm not in seen_norm:
                seen_norm.add(norm)
                result.append(norm)

    return result


def merge_extra_excludes(normalized_patch, extra_cidrs):
    """将已校验的附加 CIDR 保序去重合并进 networkProps.bypassPrivateRouteAddress。"""
    if not extra_cidrs:
        return normalized_patch
    merged_patch = copy.deepcopy(normalized_patch)
    np = merged_patch.setdefault("networkProps", {})
    base_list = list(np.get("bypassPrivateRouteAddress") or [])

    merged = []
    seen_norm = set()
    for idx, item in enumerate(base_list):
        text, norm = _parse_cidr(item, f"networkProps.bypassPrivateRouteAddress[{idx}]")
        if norm not in seen_norm:
            seen_norm.add(norm)
            merged.append(text)
    for idx, item in enumerate(extra_cidrs):
        _, norm = _parse_cidr(item, f"extra_exclude[{idx}]")
        if norm not in seen_norm:
            seen_norm.add(norm)
            merged.append(norm)

    np["bypassPrivateRouteAddress"] = merged
    return merged_patch


def validate_patch_payload(payload):
    """严格按白名单校验补丁 JSON，拒绝任何未知键、敏感键或开启 IPv6。"""
    if not isinstance(payload, dict):
        raise ValueError("补丁 JSON 根层级必须为对象")

    unknown_top = sorted(set(payload.keys()) - ALLOWED_TOP_KEYS)
    if unknown_top:
        raise ValueError(f"补丁包含未授权的顶层键: {', '.join(unknown_top)}")

    if "schemaVersion" in payload:
        sv = payload["schemaVersion"]
        if isinstance(sv, bool) or not isinstance(sv, int) or sv != 1:
            raise ValueError(f"不支持的 schemaVersion: {sv!r}")

    if "target" in payload and payload["target"] != "bettbox-desktop":
        raise ValueError(f"补丁 target 必须为 'bettbox-desktop'，实际为: {payload['target']!r}")

    normalized = {}
    for key in sorted(ALLOWED_TOP_BOOL_KEYS):
        if key in payload:
            val = payload[key]
            if not isinstance(val, bool):
                raise ValueError(f"{key} 必须为布尔值")
            normalized[key] = val

    if "networkProps" in payload:
        np = payload["networkProps"]
        if not isinstance(np, dict):
            raise ValueError("networkProps 必须为对象")
        unknown_np = sorted(set(np.keys()) - ALLOWED_NETWORK_PROPS_KEYS)
        if unknown_np:
            raise ValueError(f"networkProps 包含未授权键: {', '.join(unknown_np)}")
        norm_np = {}
        if "bypassPrivateRoute" in np:
            if not isinstance(np["bypassPrivateRoute"], bool):
                raise ValueError("networkProps.bypassPrivateRoute 必须为布尔值")
            norm_np["bypassPrivateRoute"] = np["bypassPrivateRoute"]
        if "bypassPrivateRouteAddress" in np:
            norm_np["bypassPrivateRouteAddress"] = _validate_cidr_list(
                np["bypassPrivateRouteAddress"], "networkProps.bypassPrivateRouteAddress"
            )
        if norm_np:
            normalized["networkProps"] = norm_np

    if "patchClashConfig" in payload:
        pcc = payload["patchClashConfig"]
        if not isinstance(pcc, dict):
            raise ValueError("patchClashConfig 必须为对象")
        unknown_pcc = sorted(set(pcc.keys()) - ALLOWED_PATCH_CLASH_KEYS)
        if unknown_pcc:
            raise ValueError(f"patchClashConfig 包含未授权键: {', '.join(unknown_pcc)}")
        norm_pcc = {}
        if "ipv6" in pcc:
            if not isinstance(pcc["ipv6"], bool):
                raise ValueError("patchClashConfig.ipv6 必须为布尔值")
            if pcc["ipv6"] is not False:
                raise ValueError("安全红线：禁止通过补丁启用 IPv6（patchClashConfig.ipv6 必须为 false）")
            norm_pcc["ipv6"] = False
        if "tun" in pcc:
            tun = pcc["tun"]
            if not isinstance(tun, dict):
                raise ValueError("patchClashConfig.tun 必须为对象")
            unknown_tun = sorted(set(tun.keys()) - ALLOWED_TUN_KEYS)
            if unknown_tun:
                raise ValueError(f"patchClashConfig.tun 包含未授权键: {', '.join(unknown_tun)}")
            norm_tun = {}
            for tkey in sorted(ALLOWED_TUN_KEYS):
                if tkey in tun:
                    if not isinstance(tun[tkey], bool):
                        raise ValueError(f"patchClashConfig.tun.{tkey} 必须为布尔值")
                    norm_tun[tkey] = tun[tkey]
            if norm_tun:
                norm_pcc["tun"] = norm_tun
        if norm_pcc:
            normalized["patchClashConfig"] = norm_pcc

    if not normalized:
        raise ValueError("补丁中不包含任何有效可写入的白名单配置项")
    return normalized


def _flatten_leaf_paths(obj, prefix=""):
    items = []
    for key, val in obj.items():
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(val, dict):
            items.extend(_flatten_leaf_paths(val, path))
        else:
            items.append((path, val))
    return items


def _get_by_path(obj, dotted_path):
    cur = obj
    for part in dotted_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None, False
        cur = cur[part]
    return cur, True


def _set_by_path(obj, dotted_path, value):
    parts = dotted_path.split(".")
    cur = obj
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = copy.deepcopy(value)


def compute_key_diff(current_config, normalized_patch):
    """计算白名单叶子键级别 diff，返回 [(path, existed, old_val, new_val)]。"""
    diffs = []
    for path, new_val in _flatten_leaf_paths(normalized_patch):
        old_val, existed = _get_by_path(current_config, path)
        if (not existed) or (old_val != new_val):
            diffs.append((path, existed, old_val, new_val))
    return diffs


def apply_whitelist_patch(current_config, normalized_patch):
    """返回仅覆盖白名单叶子键的新配置副本，完整保留本机其他全部字段。"""
    updated = copy.deepcopy(current_config)
    for path, new_val in _flatten_leaf_paths(normalized_patch):
        _set_by_path(updated, path, new_val)
    return updated


def detect_config_path(system_name=None, env=None, home=None):
    """按操作系统自动探测 Bettbox 桌面端 config.json / shared_preferences.json 路径。"""
    sys_name = (system_name or platform.system()).lower()
    env_map = env if env is not None else os.environ
    home_dir = Path(home) if home is not None else Path.home()

    candidates = []
    if sys_name == "darwin":
        candidates.append(home_dir / "Library" / "Application Support" / "com.appshub.bettbox" / "config.json")
    elif sys_name == "windows":
        appdata = (env_map.get("APPDATA") or "").strip()
        local_appdata = (env_map.get("LOCALAPPDATA") or "").strip()
        if appdata:
            base = Path(appdata)
            candidates.append(base / "com.appshub" / "Bettbox" / "config.json")
            candidates.append(base / "com.appshub" / "Bettbox" / "shared_preferences.json")
            candidates.append(base / "com.appshub.bettbox" / "config.json")
            candidates.append(base / "Bettbox" / "config.json")
        if local_appdata:
            local_base = Path(local_appdata)
            candidates.append(local_base / "com.appshub" / "Bettbox" / "config.json")
            candidates.append(local_base / "com.appshub" / "Bettbox" / "shared_preferences.json")
            candidates.append(local_base / "com.appshub.bettbox" / "config.json")
            candidates.append(local_base / "Bettbox" / "config.json")
    else:
        candidates.append(home_dir / ".config" / "com.appshub.bettbox" / "config.json")
        candidates.append(home_dir / ".config" / "bettbox" / "config.json")

    for path in candidates:
        if path.is_file():
            return path
    if candidates:
        return candidates[0]
    raise FileNotFoundError("无法确定当前平台的 Bettbox 配置文件默认路径，请通过 --config-path 指定")


def load_bettbox_config_storage(config_path):
    """读取 Bettbox config.json 或 Windows shared_preferences.json（透明解析 flutter.config JSON 字符串）。

    返回 (inner_config_dict, storage_meta)。JSON 损坏或结构异常时直接报错拒写。
    """
    path = Path(config_path)
    try:
        raw_outer = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"配置文件 JSON 损坏，已拒绝处理: {path}: {exc}") from exc
    if not isinstance(raw_outer, dict):
        raise ValueError(f"目标配置文件根层级不是 JSON 对象: {path}")

    is_shared_prefs = ("flutter.config" in raw_outer) or (path.name.lower() == "shared_preferences.json")
    if is_shared_prefs:
        if "flutter.config" not in raw_outer:
            raise ValueError(f"shared_preferences.json 缺少 flutter.config 键，已拒绝处理: {path}")
        raw_inner = raw_outer["flutter.config"]
        if not isinstance(raw_inner, str):
            raise ValueError(f"shared_preferences.json 中的 flutter.config 必须为 JSON 字符串: {path}")
        try:
            inner_config = json.loads(raw_inner)
        except json.JSONDecodeError as exc:
            raise ValueError(f"shared_preferences.json 中的 flutter.config JSON 损坏，已拒绝处理: {path}: {exc}") from exc
        if not isinstance(inner_config, dict):
            raise ValueError(f"shared_preferences.json 中的 flutter.config 不是 JSON 对象: {path}")
        return inner_config, {"mode": "shared_preferences", "outer": raw_outer}

    return raw_outer, {"mode": "config_json", "outer": raw_outer}


def serialize_bettbox_config_storage(updated_inner, storage_meta=None):
    """按存储格式序列化配置：shared_preferences 仅更新 flutter.config 为紧凑 JSON 字符串并保留其余外层键。"""
    if storage_meta and storage_meta.get("mode") == "shared_preferences":
        updated_outer = copy.deepcopy(storage_meta["outer"])
        updated_outer["flutter.config"] = json.dumps(
            updated_inner,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return json.dumps(updated_outer, indent=2, ensure_ascii=False) + "\n"
    return json.dumps(updated_inner, indent=2, ensure_ascii=False) + "\n"


def load_patch_source(patch_file=None, patch_url=None, timeout=20):
    if bool(patch_file) == bool(patch_url):
        raise ValueError("必须且只能指定 --patch-file 或 --patch-url 之一")
    if patch_file:
        path = Path(patch_file)
        if not path.is_file():
            raise FileNotFoundError(f"补丁文件不存在: {path}")
        raw_text = path.read_text(encoding="utf-8")
    else:
        req = urllib.request.Request(
            patch_url,
            headers={"User-Agent": "Claude-Citadel-Bettbox-Sync/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_text = resp.read().decode("utf-8")
        except Exception as exc:
            # 脱敏报错：绝不打印 URL 或 token
            raise RuntimeError(f"拉取远端补丁失败: {type(exc).__name__}") from None
    try:
        return json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"补丁 JSON 语法解析失败: {exc}") from exc


def _list_running_bettbox_procs(sys_name):
    if sys_name == "darwin" or sys_name == "linux":
        res = subprocess.run(["ps", "-axo", "pid=,comm="], capture_output=True, text=True)
        found = []
        for line in res.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            pid_s, comm = parts
            base = Path(comm).name
            if base in ("Bettbox", "BettboxCore"):
                found.append((pid_s, base))
        return found
    if sys_name == "windows":
        ps_cmd = (
            "Get-Process -Name Bettbox,BettboxCore -ErrorAction SilentlyContinue "
            "| ForEach-Object { \"$($_.Id)|$($_.ProcessName)|$($_.Path)\" }"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True,
        )
        found = []
        for line in res.stdout.splitlines():
            parts = line.strip().split("|")
            if len(parts) >= 2 and parts[1]:
                found.append((parts[0], parts[1], parts[2] if len(parts) > 2 else ""))
        return found
    return []


def detect_windows_app_path(running_procs, explicit_app_path=None):
    if explicit_app_path:
        return explicit_app_path
    for item in running_procs:
        if len(item) >= 3 and item[1].lower() == "bettbox" and item[2]:
            return item[2]
    candidates = []
    for env_key, sub in (
        ("LOCALAPPDATA", ("Programs", "Bettbox", "Bettbox.exe")),
        ("ProgramFiles", ("Bettbox", "Bettbox.exe")),
        ("ProgramFiles(x86)", ("Bettbox", "Bettbox.exe")),
    ):
        root = os.environ.get(env_key)
        if root:
            candidates.append(Path(root).joinpath(*sub))
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def stop_bettbox_gracefully(sys_name, timeout=20):
    """优雅退出 Bettbox UI 并等待 BettboxCore 完全释放。返回捕获到的重启应用路径（如有）。"""
    running = _list_running_bettbox_procs(sys_name)
    detected_app = None
    if sys_name == "windows":
        detected_app = detect_windows_app_path(running)
    elif sys_name == "darwin":
        detected_app = "/Applications/Bettbox.app"

    if not running:
        log("未检测到运行中的 Bettbox / BettboxCore 进程，跳过停机步骤。")
        return detected_app

    log(f"检测到运行中进程（{len(running)} 个），正在优雅退出 Bettbox...")
    if sys_name == "darwin":
        subprocess.run(
            ["osascript", "-e", 'tell application "Bettbox" to quit'],
            capture_output=True, text=True, timeout=10,
        )
    elif sys_name == "windows":
        ps_cmd = (
            "$p = Get-Process -Name Bettbox -ErrorAction SilentlyContinue; "
            "if ($p) { $p | ForEach-Object { $_.CloseMainWindow() | Out-Null } }"
        )
        subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=10)
    else:
        subprocess.run(["pkill", "-TERM", "-x", "Bettbox"], capture_output=True, text=True)

    deadline = time.time() + timeout
    sent_term = False
    while time.time() < deadline:
        rem = _list_running_bettbox_procs(sys_name)
        if not rem:
            log("Bettbox 与 BettboxCore 已完全退出。")
            return detected_app
        if (not sent_term) and (deadline - time.time() < timeout * 0.4):
            sent_term = True
            if sys_name == "darwin":
                if any(p[1] == "Bettbox" for p in rem):
                    subprocess.run(["pkill", "-TERM", "-x", "Bettbox"], capture_output=True, text=True)
            elif sys_name == "windows":
                subprocess.run(
                    [
                        "powershell", "-NoProfile", "-Command",
                        "Stop-Process -Name Bettbox,BettboxCore -Force -ErrorAction SilentlyContinue",
                    ],
                    capture_output=True, text=True,
                )
        time.sleep(0.5)

    still = _list_running_bettbox_procs(sys_name)
    names = ", ".join(sorted({p[1] for p in still}))
    raise RuntimeError(
        f"等待 {timeout}s 后仍有进程未退出（{names}），已中止写入以避免运行态回写覆盖 config.json。"
        "请先手动完全退出 Bettbox 后重试。"
    )


def start_bettbox(sys_name, app_path=None):
    if sys_name == "darwin":
        target = app_path or "/Applications/Bettbox.app"
        log(f"正在重新拉起 Bettbox（{target}）...")
        res = subprocess.run(["open", "-a", target], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"拉起 Bettbox 失败: {res.stderr.strip()}")
    elif sys_name == "windows":
        if not app_path:
            raise RuntimeError("未能自动定位 Bettbox.exe，请通过 --app-path 指定安装路径或手动启动 Bettbox")
        log(f"正在重新拉起 Bettbox（{app_path}）...")
        subprocess.Popen([app_path], close_fds=True)
    else:
        target = app_path or "bettbox"
        log(f"正在重新拉起 Bettbox（{target}）...")
        subprocess.Popen([target], close_fds=True)


def _normalize_cidr_set(items):
    nets = set()
    for item in items or []:
        try:
            nets.add(str(ipaddress.ip_network(str(item).strip(), strict=False)))
        except ValueError:
            nets.add(str(item).strip())
    return nets


def verify_live_configs(config_data, normalized_patch, timeout=25):
    """轮询运行态 GET /configs，验证 route-exclude-address、endpoint-independent-nat 与 ipv6。"""
    pcc = config_data.get("patchClashConfig") or {}
    ctrl = str(pcc.get("external-controller") or "127.0.0.1:9090").strip()
    if not ctrl.startswith(("http://", "https://")):
        ctrl_url = f"http://{ctrl}/configs"
    else:
        ctrl_url = ctrl.rstrip("/") + "/configs"
    # secret 仅在内存中构造请求头，绝不打印或写入日志
    secret = str(pcc.get("secret") or "")
    headers = {"Authorization": f"Bearer {secret}"} if secret else {}

    expected_excludes = _normalize_cidr_set(
        (normalized_patch.get("networkProps") or {}).get("bypassPrivateRouteAddress") or []
    )
    expected_ein = (
        ((normalized_patch.get("patchClashConfig") or {}).get("tun") or {}).get("endpoint-independent-nat")
    )
    expected_ipv6 = (normalized_patch.get("patchClashConfig") or {}).get("ipv6")

    deadline = time.time() + timeout
    last_err = "尚未收到响应"
    last_live = None
    while time.time() < deadline:
        try:
            req = urllib.request.Request(ctrl_url, headers=headers)
            with urllib.request.urlopen(req, timeout=3) as resp:
                if resp.status == 200:
                    live = json.loads(resp.read().decode("utf-8"))
                    last_live = live
                    tun = live.get("tun") or {}
                    live_excludes = _normalize_cidr_set(tun.get("route-exclude-address") or [])
                    missing = sorted(expected_excludes - live_excludes)
                    ein_ok = (expected_ein is None) or (bool(tun.get("endpoint-independent-nat")) is expected_ein)
                    ipv6_ok = (expected_ipv6 is None) or (bool(live.get("ipv6")) is expected_ipv6)
                    if not missing and ein_ok and ipv6_ok:
                        return {
                            "ok": True,
                            "ipv6": bool(live.get("ipv6")),
                            "tun_enable": bool(tun.get("enable")),
                            "device": tun.get("device"),
                            "endpoint_independent_nat": bool(tun.get("endpoint-independent-nat")),
                            "route_exclude_count": len(tun.get("route-exclude-address") or []),
                            "route_exclude_address": tun.get("route-exclude-address") or [],
                        }
                    last_err = (
                        f"配置尚未完全对齐（missing_excludes={len(missing)}, ein_ok={ein_ok}, ipv6_ok={ipv6_ok}）"
                    )
        except Exception as exc:
            last_err = type(exc).__name__
        time.sleep(0.8)

    if last_live is not None:
        tun = last_live.get("tun") or {}
        live_excludes = _normalize_cidr_set(tun.get("route-exclude-address") or [])
        missing = sorted(expected_excludes - live_excludes)
        raise RuntimeError(
            f"运行态校验未通过（超时 {timeout}s）：missing_excludes={missing}, "
            f"endpoint-independent-nat={tun.get('endpoint-independent-nat')}, ipv6={last_live.get('ipv6')}"
        )
    raise RuntimeError(f"轮询运行态 GET /configs 超时（{timeout}s）：{last_err}")


def backup_and_write_config(config_path, updated_config, storage_meta=None):
    """备份原配置文件并通过临时文件原子替换写入。"""
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_path = config_path.with_name(f"{config_path.name}.bak-sync-{stamp}")
    shutil.copy2(config_path, backup_path)

    tmp_path = config_path.with_name(f"{config_path.name}.tmp.{os.getpid()}")
    serialized = serialize_bettbox_config_storage(updated_config, storage_meta=storage_meta)
    try:
        tmp_path.write_text(serialized, encoding="utf-8")
        try:
            mode = config_path.stat().st_mode & 0o777
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, config_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return backup_path


def print_diffs(diffs):
    if not diffs:
        log("键级 diff：无变更（本机 config.json 已与补丁完全一致）。")
        return
    log(f"键级 diff（共 {len(diffs)} 项）：")
    for path, existed, old_val, new_val in diffs:
        old_repr = repr(old_val) if existed else "<缺失>"
        print(f"  - {path}:")
        print(f"      旧值: {old_repr}")
        print(f"      新值: {new_val!r}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Bettbox 桌面端配置（config.json / shared_preferences.json）白名单停机幂等同步脚本（支持 macOS / Windows）"
    )
    parser.add_argument("--patch-file", help="本地 bettbox-desktop-patch.json 路径")
    parser.add_argument("--patch-url", help="远端 bettbox-desktop-patch.json Raw URL（如 Secret Gist）")
    parser.add_argument("--config-path", help="显式指定 Bettbox config.json 或 shared_preferences.json 路径（默认按 OS 自动探测）")
    parser.add_argument("--app-path", help="显式指定 Bettbox 可执行程序/应用包路径")
    parser.add_argument(
        "--extra-exclude",
        action="append",
        default=[],
        metavar="CIDR",
        help="可选（可重复）：额外绕行 CIDR/IP，校验后保序去重合并进 bypassPrivateRouteAddress",
    )
    parser.add_argument(
        "--extra-exclude-file",
        action="append",
        default=[],
        metavar="PATH",
        help="可选（可重复）：逐行读取额外绕行 CIDR/IP 文件（自动忽略空行与 # 注释），保序去重合并",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅校验补丁并打印键级 diff，不停止进程不写磁盘")
    parser.add_argument("--no-restart", action="store_true", help="写入后不自动拉起 Bettbox（跳过运行态校验）")
    parser.add_argument("--force-restart", action="store_true", help="即使磁盘无 diff 也重启并校验运行态")
    parser.add_argument("--wait-timeout", type=int, default=25, help="停机/启动校验超时秒数（默认 25）")
    args = parser.parse_args(argv)

    raw_patch = load_patch_source(patch_file=args.patch_file, patch_url=args.patch_url)
    normalized_patch = validate_patch_payload(raw_patch)
    extra_cidrs = load_extra_excludes(
        extra_excludes=args.extra_exclude,
        extra_exclude_files=args.extra_exclude_file,
    )
    if extra_cidrs:
        normalized_patch = merge_extra_excludes(normalized_patch, extra_cidrs)

    config_path = Path(args.config_path).expanduser() if args.config_path else detect_config_path()
    if not config_path.is_file():
        raise FileNotFoundError(f"未找到 Bettbox 配置文件: {config_path}")

    current_config, storage_meta = load_bettbox_config_storage(config_path)

    diffs = compute_key_diff(current_config, normalized_patch)
    log(f"目标配置文件: {config_path}（格式: {storage_meta['mode']}）")
    print_diffs(diffs)

    if args.dry_run:
        log("--dry-run 模式结束，未修改任何文件或进程。")
        return 0

    sys_name = platform.system().lower()
    if not diffs and not args.force_restart:
        log("磁盘配置已与补丁完全一致；校验当前运行态...")
        if not args.no_restart:
            try:
                summary = verify_live_configs(current_config, normalized_patch, timeout=5)
                log(
                    f"运行态已一致（device={summary['device']}, ipv6={summary['ipv6']}, "
                    f"endpoint-independent-nat={summary['endpoint_independent_nat']}, "
                    f"route-exclude-address={summary['route_exclude_count']} 条），幂等跳过重启。"
                )
                return 0
            except RuntimeError as exc:
                log(f"磁盘一致但运行态未对齐（{exc}），将执行重启以重新加载...", "WARN")

    detected_app = stop_bettbox_gracefully(sys_name, timeout=args.wait_timeout)
    # 停机后重新读取一次磁盘，确保拿到 Bettbox 退出前最后一次落盘的最新状态（如最新 selectedMap）
    fresh_config, fresh_storage_meta = load_bettbox_config_storage(config_path)
    fresh_diffs = compute_key_diff(fresh_config, normalized_patch)
    if fresh_diffs:
        updated_config = apply_whitelist_patch(fresh_config, normalized_patch)
        backup_path = backup_and_write_config(
            config_path,
            updated_config,
            storage_meta=fresh_storage_meta,
        )
        log(f"已备份原配置至: {backup_path}")
        log(f"已原子写入 {len(fresh_diffs)} 项白名单配置至: {config_path}")
    else:
        updated_config = fresh_config
        log("停机复读确认磁盘已与补丁一致，跳过覆写。")

    if args.no_restart:
        log("已指定 --no-restart，请手动启动 Bettbox 以生效。")
        return 0

    start_bettbox(sys_name, app_path=args.app_path or detected_app)
    summary = verify_live_configs(updated_config, normalized_patch, timeout=args.wait_timeout)
    log(
        f"运行态校验通过：device={summary['device']}, tun.enable={summary['tun_enable']}, "
        f"ipv6={summary['ipv6']}, endpoint-independent-nat={summary['endpoint_independent_nat']}, "
        f"route-exclude-address={summary['route_exclude_count']} 条"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as err:
        log(str(err), "ERROR")
        sys.exit(1)
