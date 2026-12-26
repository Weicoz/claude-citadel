# Claude Citadel 使用指南

## 一、本地构建与全量校验

```sh
# 1. 运行全量单元测试（含离线 mihomo -t 内核语法校验）
python3 -m unittest discover -s tests -v

# 2. 使用脱敏示例配置执行本地编译验证
python3 build.py --profile profile.example.yaml
```

### 客户端自动容灾切换（`🔀 中转节点` → `🛟 Fallback`）

- Clash / Clash-Mobile / Stash 默认保留 `⚡ 自动择优` 以兼容已有 `selectedMap`，同时拆出 `⚡ 中转 TCP 择优`（排除 Hysteria2）与 `⚡ 中转 Hy2 择优`（懒探测），由 `🛟 Fallback` 按「TCP 择优 → Hy2 择优 → 非排除静态直连」顺序自动降级。
- 客户端升级配置后，可在策略组面板将 `🔀 中转节点` 手动切换至 `🛟 Fallback`，以启用 HTTPS 探针（`https://www.gstatic.com/generate_204`）与协议分层自动容灾。

---

## 二、Bettbox 桌面端配置幂等同步（`scripts/sync_bettbox_desktop.py`）

用于将 `build.py` 派生的白名单补丁（`bettbox-desktop-patch.json`）幂等同步到 macOS / Windows 桌面端 Bettbox 配置，自动探测 `config.json` 与 Windows `%APPDATA%` / `%LOCALAPPDATA%` 下的 `com.appshub\Bettbox\{config.json,shared_preferences.json}`（同目录优先 `config.json`），透明兼容 `shared_preferences.json` 的 `flutter.config` 紧凑 JSON 字符串读写，完整保留本机订阅、窗口、`secret` 与外层其余键。支持可选 `--extra-exclude`（可重复）与 `--extra-exclude-file`（忽略空行与 `#` 注释）追加本机额外绕行 CIDR。

```sh
# 先 --dry-run 预览键级差异
python3 scripts/sync_bettbox_desktop.py --patch-file output/bettbox-desktop-patch.json --dry-run

# 可选附加本机额外排除段（示例使用 RFC 5737 保留网段）
python3 scripts/sync_bettbox_desktop.py \
  --patch-file output/bettbox-desktop-patch.json \
  --extra-exclude 203.0.113.0/24 \
  --extra-exclude-file /path/to/extra-excludes.txt \
  --dry-run

# 确认无误后执行停机写入与运行态校验
python3 scripts/sync_bettbox_desktop.py --patch-file output/bettbox-desktop-patch.json
```

---

## 三、E7 国际服节点可用性拨测（`scripts/e7_route_check.py`）

### 1. 用途与判别原理

《第七史诗》国际服在部分代理节点下启动会报 `302`。本脚本纯 Python 3 标准库实现，逐个临时切换 Mihomo / Bettbox 的目标选择器（默认 `🕹️ Game`），绕过系统环境代理，经本地 mixed 端口（默认 `127.0.0.1:7897`）使用**原始 socket**按域名直连发送：

```http
GET http://mgs-t.playstove.com/ HTTP/1.1
Host: mgs-t.playstove.com
Connection: close
```

- **PASS**：收到任意非 `502` 的 HTTP 状态行（健康节点实测返回 `HTTP/1.1 404`）。
- **FAIL**：返回 `502 Bad Gateway`、空响应、连接被关闭、超时或非 HTTP 响应；失败默认按 `--retries 2` 复测（最多 3 次尝试），降低瞬时抖动误杀。

### 2. 为什么严禁使用 URLTest / delay API 或 443 网页判别

- **禁止 Mihomo URLTest / delay API**：URLTest 会在本地先解析域名再按 IP 拨号，与客户端实际走域名代理握手路径不同，会误报“全通”。
- **禁止 443 官网页面（如 `epic7.onstove.com`）**：官网 HTTPS 连通性与游戏主登录网关可用性无关，不能替代 `mgs-t.playstove.com` 实测。
- **按节点级维护而非按供应商一刀切**：同一供应商下不同协议与单节点的可用性可能差异显著，须依据实测结果维护精确 Go RE2 过滤正则。

### 3. 跨平台控制器发现优先级

脚本按以下顺序自动解析控制器与本地代理参数（高优先级覆盖低优先级）：

1. **命令行参数**：`--api`、`--secret`、`--proxy-host`、`--proxy-port`
2. **环境变量**：`MIHOMO_API`、`MIHOMO_SECRET`、`MIHOMO_PROXY_HOST`、`MIHOMO_PROXY_PORT`
3. **本机 Bettbox 配置文件**（或 `--bettbox-prefs <路径>` 显式指定）：
   - Windows：优先 `%APPDATA%\com.appshub\Bettbox\shared_preferences.json`（`flutter.config` 嵌套结构），其次 `config.json`
   - macOS：`~/Library/Application Support/com.appshub.bettbox/config.json`（顶层 `patchClashConfig` 结构）
   - Linux：`~/.config/com.appshub.bettbox/config.json`
4. **兜底默认值**：`proxy_host = 127.0.0.1`、`proxy_port = 7897`

### 4. 常用命令示例

```sh
# 查看帮助与全部参数
python3 scripts/e7_route_check.py --help

# 仅列出候选叶子节点（不切换选择器、不发起拨测）
python3 scripts/e7_route_check.py --list

# 跨平台显式指定控制器与本地 mixed 端口（也可改用 MIHOMO_* 环境变量）
MIHOMO_API="http://127.0.0.1:9090" MIHOMO_SECRET="<your-secret>" \
  python3 scripts/e7_route_check.py --proxy-host 127.0.0.1 --proxy-port 7897

# 按 provider 或节点名正则过滤，并输出完整报告与脱敏 PASS 清单（含 Go RE2 建议正则）
python3 scripts/e7_route_check.py \
  --provider provider-a \
  --provider relay_provider_3 \
  --node-regex "HK|JP|US" \
  --timeout 8 --retries 2 \
  --json-out /tmp/e7-report.json \
  --marks-out /tmp/e7-marks.json

# 探测结束后自动切到首个 PASS 节点（默认行为为恢复原选择）
python3 scripts/e7_route_check.py --set-best
```

### 5. 安全边界

- **选择器必恢复且回读核验**：无论正常结束还是 `Ctrl+C`/异常中止，`try/finally` 都会恢复原选择器（`--set-best` 时仅切首个 PASS）并调用 `GET /proxies` 回读核验；不修改任何其它配置。
- **绝不输出凭据**：`secret` 仅在内存中用于构造 `Authorization: Bearer` 请求头，任何日志、异常信息、标准输出与 JSON 报告均不会打印或写入 `secret`。
- **落盘前脱敏硬断言**：`--marks-out` 在写入 UTF-8（无 BOM）JSON 前会强制拦截 IPv4/IPv6、URL、凭据参数、Bearer/Token、Gist 地址、长十六进制 ID 与显式 `secret`，并校验生成的 `suggested_include_regex` / `suggested_exclude_regex` 严格兼容 Go RE2（无零宽断言、无反向引用、无非法空白转义）。
- **真机复核要求**：若在客户端切换节点后人工验证游戏登录，必须彻底重启游戏客户端，不可只点游戏内重试按钮。
