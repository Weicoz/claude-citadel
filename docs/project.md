# Claude Citadel 项目导航

## 项目目标

统一维护单份私有 `profile.yaml`，自动编译并校验面向 6 大主流代理客户端（Clash / Clash-Mobile / Stash / Surge / Loon / Shadowrocket / Quantumult X）的配置文件，同时沉淀配套运维与拨测脚本，做到节点、规则与客户端配置解耦。

## 关键架构决定

- **公开仓脱敏红线**：本仓为公开仓库，严禁提交 `profile.yaml`、真实机场/供应商名、公网 IP、UUID、私钥、订阅链接、Token 或个人路径；私有配置统一保存在个人 GitHub Secret Gist 与 `.gitignore` 中的本地 `profile.yaml`。
- **离线内核熔断**：所有 Clash / Clash-Mobile / Stash 编译产物发布前必须通过 `bin/mihomo -t` 离线语法校验。
- **HTTPS 探针与协议分层自动切换**：默认健康检查统一为 `https://www.gstatic.com/generate_204`（`expected-status: "204"`、`timeout: 3000`、`tolerance: 80`、`interval: 60`，Clash / Clash-Mobile 透传 `max-failed-times: 2`）；耗尽或过期订阅自动剔除出 `auto_provider_ids`（保留手动组）；镜像 Gist 订阅通过内部隐藏组 `🔄 订阅更新`（`DIRECT` → 静态直连，无 `proxy-providers` 依赖）拉取防死锁；`🛟 Fallback` 固定按 `⚡ 中转 TCP 择优` → `⚡ 中转 Hy2 择优` → 非排除静态直连分层降级，严禁包含 `exclude_from_auto` 来源。
- **单源多组与客户端隔离**：通过 `relays.custom_proxies` 的 `clients` 过滤、`claude_exits.include_relay_exits` 轻量引用及 `diy_groups` 悬空引用过滤，保证单一节点在不重复定义、不展开假链式组合的前提下跨端安全复用。
- **Bettbox 桌面端防回退**：桌面端 `tun.route-exclude-address` 与 NAT 参数由 `scripts/sync_bettbox_desktop.py` 经白名单停机幂等同步（兼容 `config.json` 与 Windows `shared_preferences.json` 的 `flutter.config`，支持 `--extra-exclude` / `--extra-exclude-file` 附加本机绕行段），避免客户端热重载覆写订阅层配置。
- **E7 国际服节点实测拨测**：`scripts/e7_route_check.py` 绕过系统代理与 Mihomo URLTest，经本地 mixed 端口原始 socket 按域名直连 `GET http://mgs-t.playstove.com/` 判定节点真实可用性，并输出严格脱敏且兼容 Go RE2 的节点过滤正则。

## 现状与主要组件

| 路径 | 职责 |
| :--- | :--- |
| `build.py` | 跨 6 大客户端配置编译引擎、`mihomo -t` 离线校验与 Bettbox 桌面补丁派生 |
| `templates/` | Clash / Stash / Surge / Loon / Shadowrocket / Quantumult X 基础模板 |
| `rules/` | 项目内联分流规则（含 `claude.*`、`game.list` 与公开补充规则） |
| `scripts/sync_bettbox_desktop.py` | 跨 macOS / Windows 的 Bettbox 桌面端 `config.json` 白名单停机幂等同步脚本 |
| `scripts/e7_route_check.py` | 跨平台《第七史诗》国际服代理节点可用性拨测与脱敏 Go RE2 清单生成脚本 |
| `tests/` | 纯标准库离线单元测试套件（`test_builder.py`、`test_game.py`、`test_bettbox_sync.py`、`test_e7_route_check.py`） |

## 待办与维护约定

- 改动 `build.py`、`templates/`、`rules/` 或 `scripts/` 后，必须运行 `python3 -m unittest discover -s tests -v`。
- 提交公开仓前，必须核查 `git diff` 零私有信息泄露且不触碰 `profile.yaml`。

## 文档链接

- [README.md](../README.md)：项目总览、配置结构与客户端导入说明
- [使用指南（docs/guide.md）](guide.md)：本地构建、桌面端同步与 E7 节点拨测脚本操作手册
- [AGENTS.md](../AGENTS.md)：项目代理协作与安全红线规范
