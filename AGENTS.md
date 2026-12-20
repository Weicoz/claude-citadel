# Claude Citadel 项目代理协作规范

## 硬性协作约束

- **本项目（claude-citadel）严禁委派给 Claude / Claude Code 执行开发、排障或配置发布，所有代理委派必须交由 Antigravity（agy）执行。**
- 任何需要拆分子任务、后台执行或跨会话协作的场景，必须且仅能委派给 Antigravity（agy），不得调用 Claude / Claude Code CLI、子代理或会话处理本仓库代码、配置与发布流程。

## 安全红线（Public 仓库）

- 本仓库为公开仓库，严禁提交 `profile.yaml`、订阅 URL、订阅 token、节点密码、服务器域名/IP、Gist PAT 或任何个人私有配置。
- 严禁在终端日志、测试断言、提交信息或回复中回显明文 token、密码或私有订阅链接。
- 私有配置仅保存在个人 GitHub Secret Gist 与本地已加入 `.gitignore` 的 `profile.yaml` 中。

## 开发与校验约定

- 修改 `build.py`、模板（`templates/`）或规则（`rules/`）后，必须运行全量单元测试：`python3 -m unittest discover -s tests -v`。
- Clash / Clash-Mobile / Stash 产物发布前必须通过 `bin/mihomo -t` 离线内核语法校验。
