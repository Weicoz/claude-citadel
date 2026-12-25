# Claude Citadel

> 🚀 **全平台全协议多机场与 Claude 独立出口自动化同步系统**
>
> 节点与规则深度解耦：自主管理 1~4 家机场、Claude 独立出口与 DIY 专属通道，全自动继承权威上游规则，一键编译并发布至私有 Secret Gist，全平台免密秒级消费。

> [!CAUTION]
> **硬性协作约束**：本项目（`claude-citadel`）严禁委派给 Claude / Claude Code 执行开发、排障或配置发布，所有代理委派必须交由 Antigravity（`agy`）执行（详见 [`AGENTS.md`](AGENTS.md)）。

---

## ✨ 核心特性

- **6 大主流客户端全适配**：
  - **Clash / Mihomo** (`claude-citadel-clash.yaml`) - 桌面端与 Android 标配，支持 Meta 增强特性与 MRS 格式
  - **Stash** (`claude-citadel-stash.yaml`) - iOS / macOS 平台规则优化版，双重兼容 header 格式
  - **Surge** (`claude-citadel-surge.conf`) - iOS / macOS 专业级规则、`underlying-proxy` 链式代理与 `policy-path`
  - **Loon** (`claude-citadel-loon.conf`) - iOS 现代轻量级代理，原生 `[Proxy Chain]` 链式代理
  - **Shadowrocket** (`claude-citadel-shadowrocket.conf`) - iOS 小火箭一键订阅，原生 `chain=中转节点`
  - **Quantumult X** (`claude-citadel-qx.conf`) - iOS 经典神机代理，Filter Remote 与小写规则自动转译
- **Claude 独立出口物理隔离与代理链控制**：
  - Claude / Anthropic 专用节点（原生住宅 IP、自建 VPS、专线）物理隔离于常规中转池，日常流量与测速绝不经过 Claude 节点。
  - 支持 **`use_relay_chain: true / false`** 开关（经由中转链式前置拨号 vs 直接直连拨号）。
- **DIY 自定义策略组与专属通道**：
  - 彻底摆脱固定标签限制，支持自由 DIY 任意策略组（如 `🏢 公司专网`、`🕸️ 私有组网`、`🎮 游戏专线`）。
  - DIY 策略组挂载的独立节点**绝不混入机场测速池**；不配置 DIY 时客户端配置完全干净，零多余分组。
- **项目专属规则标识 (`claude-citadel-`)**：
  - 模板层生成的所有规则集与分流提供者均带有 `claude-citadel-` 专属前缀，品牌与路由归属清晰明确。
- **单 Gist 双向闭环**：
  - 输入（`profile.yaml`）与 6 端输出汇聚在同一个 GitHub Secret Gist。手机网页即可调整节点与规则。
- **离线内核校验与熔断保护**：
  - 集成 `mihomo -t` 内核离线语法检验。格式写错时自动熔断并保留旧配置，绝不污染云端 Gist，网络绝不断网。

---

## 🏗️ 架构拓扑

```mermaid
flowchart LR
    %% 1. 配置与规则输入源
    subgraph SRC ["📥 配置与分流规则源"]
        P["📄 个人私有 profile.yaml<br/>(机场订阅 + 住宅出口 + DIY规则)"]
        R["🌐 上游权威分流规则<br/>(Claude / OpenAI / Apple / 社区)"]
    end

    %% 2. 云端自动化流水线
    subgraph CI ["⚙️ GitHub Actions 云端自动化引擎 (定时轮询 / 手动触发)"]
        BUILD["⚙️ build.py 跨端编译引擎"]
        VAL{"🔍 mihomo -t<br/>内核语法校验"}
        ERR["🛑 自动熔断拦截<br/>(保留历史可用版本)"]

        BUILD --> VAL
        VAL -->|❌ 语法错误| ERR
    end

    %% 3. 私有分发中心
    GIST["☁️ 私有 Secret Gist<br/><b>免密分发中心</b><br/>(一键自动回写 6 端产物)"]

    %% 4. 全平台客户端
    subgraph CLIENTS ["📱 全平台终端免密消费 (Clients)"]
        C1["⚡ Clash / Mihomo<br/>claude-citadel-clash.yaml"]
        C2["🚀 Surge<br/>claude-citadel-surge.conf"]
        C3["🎈 Loon<br/>claude-citadel-loon.conf"]
        C4["🔮 Stash<br/>claude-citadel-stash.yaml"]
        C5["🚀 Shadowrocket<br/>claude-citadel-shadowrocket.conf"]
        C6["⚙️ Quantumult X<br/>claude-citadel-qx.conf"]
    end

    P -->|读取配置| BUILD
    R -->|注入规则| BUILD
    VAL -->|✅ 校验通过| GIST

    GIST --> C1
    GIST --> C2
    GIST --> C3
    GIST --> C4
    GIST --> C5
    GIST --> C6
```

---

## 一、整个配置怎么配

系统的一切配置均收敛在单一配置文件 **`profile.yaml`** 中（位于你的私有 GitHub Secret Gist）。结构分为四大模块：

### 1. Claude 专用出口 (`claude_exits`)
为 Claude 分配专用出口，日常流量绝不流经此处：
```yaml
claude_exits:
  # 代理链开关：
  # - true: 住宅 IP 国内直连受阻时，流量先经过机场中转节点，再由中转节点发往该出口（规避阻断）
  # - false: 直接直连拨号（适合低延迟专线或原生可直连 VPS）
  use_relay_chain: true

  # 手动独立节点 (支持 socks5, http, ss, trojan, vmess 等所有协议)
  custom_proxies:
    - name: "🇺🇸 专属出口 (SOCKS5)"
      type: socks5
      server: 198.51.100.1
      port: 1080
    - name: "🇺🇸 专属出口 (HTTP)"
      type: http
      server: 198.51.100.1
      port: 8080

  # 轻量引用 relays.custom_proxies 中的直连节点进 🇺🇸 海外出口（不重复定义、不走链路展开、遵守 clients 过滤）
  include_relay_exits:
    - "🇺🇸 自建美西直连"

  # 专属订阅 (若拥有专门解锁 Claude 的专线机场订阅)
  subscriptions: []
```

#### 链路组合（`chain_all_relay_nodes`）
开启后，`🇺🇸 海外出口` 会为「每个前置节点 × 每个出口」各生成一条固定条目，选中即完成 `前置节点拨号 → 出口 IP 发出`。切一次选项、测一次延迟，就能判断哪条线通到出口。

```yaml
claude_exits:
  chain_all_relay_nodes: true   # 默认 false
```

- 每个出口额外生成三个组，均可在 `claude_exits.chain_groups` 里改名或关闭：
  - `⚡ <出口> 自动择优`：url-test，取该出口最快链路。
  - `🛟 <出口> Fallback`：取该出口首个存活链路。
  - `📍 <出口> 链路`：select，该出口的全部固定链路清单，用于逐条排查。关闭后条目平铺回出口组。
  - 组名与条目名支持模板：`names.auto_select` / `names.fallback` / `names.picker` 用 `{exit}`，`names.combo` 用 `{node}` 与 `{exit}`。
- 前两组开启 `lazy`，未被选中时不探测成员，运行期无常态开销；`probe` 下的探测地址、期望状态码、间隔、超时、容差都可覆盖。
- 组内顺序：原出口 → 自动择优 → Fallback → 链路子组。主组固定 4 条/出口，链路清单收在子组里。
- 组合条目继承出口的协议与凭据，并裁掉出口自带的单点测速字段，体积约省 10%。
- 条目数 = 前置节点数 × 出口数。实测 139 个前置节点 × 2 个出口：278 条链路、主组 8 条、配置约 180KB。
- 前置节点来自两处：`relays.custom_proxies` 的具名节点，以及 `relays.subscriptions` 的订阅节点。
- 订阅节点在构建时拉取并内联为 `🔗` 前缀的隐藏静态节点，不进入任何策略组、不参与测速。
- 必须内联的原因：`dialer-proxy` 只在配置解析阶段按名字查静态节点，`proxy-providers` 注入的节点此时不存在，直接引用会报 `dialer-proxy not found` 并导致配置加载失败。
- 仅对 Clash / Stash 生效，其余 4 端输出保持不变。
- 订阅拉取失败时跳过该订阅的链路组合并告警，构建继续；节点改名或下线后，下次构建自动重算。

### 2. 通用中转池 (`relays`)
用于日常网页浏览、OpenAI、Steam、Google、Telegram 等公网流量：
```yaml
relays:
  # 支持接入 1~4 家或更多机场订阅，系统自动聚合
  subscriptions:
    - name: "猫咪云"
      emoji: "🐱"
      url: "https://sub.airport1.com/api/v1/client/subscribe?token=xxx"
    - name: "良心专线"
      emoji: "❤️"
      url: "https://sub.airport2.com/api/v1/client/subscribe?token=yyy"

  # 来源优先级（可选）：链路组合、机场测速组与中转清单都按此排序，
  # 名字取自订阅 name 或节点名里的 [前缀]；未列出的来源排在最后，留空则保持原顺序。
  order: ["liangxin", "miaona", "Amy"]

  # 不加入自动择优与 Fallback 的来源（可选，仅对 Clash / Stash 生效）：
  # 匹配规则同 order（订阅 name、节点名 [前缀] 或完整节点名，大小写不敏感）。
  # 命中来源会从 ⚡ 自动择优、🛟 Fallback 及出口链路自动择优 / Fallback 中排除，
  # 仍保留在手动中转组、地区组、📍 出口链路与专属 DIY 组中供手动点选。
  exclude_from_auto: ["Amy"]

  # 手动直连中转节点 (如自建香港/日本直连 VPS；支持可选 clients: [...] 按客户端过滤)
  custom_proxies:
    - name: "🇯🇵 自建日本直连"
      type: ss
      server: 198.51.100.2
      port: 8388
      cipher: aes-256-gcm
      password: "password123"
    - name: "🇺🇸 自建美西直连"
      type: vless
      server: 203.0.113.10
      port: 443
      uuid: "00000000-0000-4000-8000-000000000001"
      network: tcp
      tls: true
      udp: true
      flow: xtls-rprx-vision
      servername: www.example.com
      client-fingerprint: chrome
      reality-opts:
        public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        short-id: "01234567"
      clients: [clash, clash-mobile, stash, loon]
```

### 3. DIY 自定义策略组与专属通道 (`diy_groups`)
任意自定义业务策略组。挂载的独立节点**不会混入机场测速池**，且绑定的分流规则享有最高优先级：
```yaml
diy_groups:
  # 示例 A：公司专网直连与网段分流
  - name: "🏢 公司专网"
    type: select
    proxies: [] # 走本地 DIRECT 或自建网关
    rules:
      - "IP-CIDR,192.168.10.0/24,no-resolve"
      - "DOMAIN-SUFFIX,company.internal"

  # 示例 B：私有虚拟组网 (EasyTier / Tailscale / WireGuard)
  - name: "🕸️ 私有组网"
    type: select
    proxies:
      - name: "EasyTier SOCKS5"
        type: socks5
        server: 127.0.0.1
        port: 15555
    rules:
      - "IP-CIDR,10.200.0.0/16,no-resolve"
      - "IP-CIDR,10.201.0.0/16,no-resolve"
      - "PROCESS-NAME,easytier-core"
```

### 4. 自定义分流规则扩展 (`custom_rules`)
置顶注入特定业务规则（与模板完全相同的行会被合并，其余规则保持置顶）：
```yaml
custom_rules:
  # 直连放行 (Direct)
  direct:
    rules:
      - "DOMAIN-SUFFIX,example.com"
      - "DOMAIN-SUFFIX,nas.local"
      - "PROCESS-NAME,custom-app"

  # 强制走海外中转 (Relay)
  relay:
    rules:
      - "DOMAIN-SUFFIX,custom-blocked-site.com"

  # 强制走 Claude 出口 (Claude Exit)
  claude_exit:
    rules:
      - "DOMAIN-SUFFIX,my-anthropic-mirror.com"
```

### 5. 游戏独立规则组 (`🕹️ Game`)

`rules/game.list` 是可扩展的游戏域名规则集；在私有 `profile.yaml` 的 `diy_groups` 中新增同名 `🕹️ Game` 组即可让规则命中独立策略组，不影响其他流量。首批收录《第七史诗》国际服域名，后续游戏直接往 `rules/game.list` 追加域名或 IP 规则即可。

```yaml
custom_rules:
  final:
    rules:
      - "PROCESS-NAME,MuMuNxDevice.exe,🕹️ Game"

diy_groups:
  - name: "🕹️ Game"
    type: select
    url: "http://cp.cloudflare.com/generate_204"
    expected-status: "204"
    include_relay_nodes: true
    proxies: ["🐱 miaona", "❤️ liangxin", "💠 nvenix", "✈️ Amy", "⚡ miaona 自动择优", "⚡ liangxin 自动择优", "⚡ nvenix 自动择优", "⚡ Amy 自动择优", "🇭🇰 香港节点", "🇯🇵 日本节点", "🇸🇬 新加坡节点", "🇹🇼 台湾节点", "🇺🇸 美国节点", "🔀 中转节点", "🇺🇸 海外出口", "⚡ 自动择优", "🛟 Fallback", "DIRECT"]
    rules:
      - "DST-PORT,3333"
    remote_rulesets:
      - "https://fastly.jsdelivr.net/gh/Weicoz/claude-citadel@main/rules/game.list"
```

- `playstove.com`、`onstove.vn` 等 13 条实测域名覆盖《第七史诗》国际服登录、补丁与 CDN。
- `DST-PORT,3333` 覆盖全球服 AWS Global Accelerator 无 SNI 的 3333 主网关端口。
- `PROCESS-NAME,MuMuNxDevice.exe,🕹️ Game` 放在 `GEOIP,CN` 之后、`MATCH` 之前，只兜底 MuMu 模拟器未被国内直连规则命中的海外游戏流量。
- `include_relay_nodes: true` 复用与 `🔀 中转节点` 相同的干净全机场节点池（`use` 挂全部机场 `proxy-providers` + `proxies` 追加非链路普通静态机场节点），彻底排除 `include-all: true` 会混入的 `🔗` 隐藏链式节点、`→` 组合链路、Claude 落地出口及 EasyTier 等私有组网节点，默认首选实测放行 3333 的 `🐱 miaona`，同时支持一键切到 `🇺🇸 海外出口`；显式配置的 `url` / `expected-status` 会按需透传至 Clash / Clash-Mobile / Stash。

Clash / Mihomo 还可在 `network.sniffer` 开启 `parse-pure-ip`，让模拟器的纯 IP HTTPS 流量还原 SNI 后命中域名规则。

> [!TIP]
> 仓库内置纯标准库跨平台拨测脚本 [`scripts/e7_route_check.py`](scripts/e7_route_check.py)，可经本地 mixed 端口原始 socket 逐节点探测 `mgs-t.playstove.com`、自动恢复选择器并输出脱敏 Go RE2 过滤清单，详细用法见 [`docs/guide.md`](docs/guide.md)。

---

## 二、效果是怎么样（分流拓扑与实际效果）

配置编译后，各客户端的实际流量走向呈现**确定性分流**：

| 流量类别 | 命中特征 | 路由策略组 | 默认行为与说明 |
| :--- | :--- | :--- | :--- |
| **Claude / Anthropic** | `claude.ai`、`anthropic.com`、桌面 Claude 进程 | `🇺🇸 海外出口` | 严格经由专用出口发出。若开启代理链，先由机场中转跳板连接出口，防止握手封锁。 |
| **OpenAI / ChatGPT** | `openai.com`、`chatgpt.com`、API 域名 | `🤖 OpenAI` | 默认优先走 `🇺🇸 海外出口`，亦可手工切换为日/美/新/港节点或全局中转。 |
| **Google AI** | `gemini.google.com`、`generativelanguage.googleapis.com`、Gemini CLI / Antigravity（`cloudcode-pa.googleapis.com`、`daily-cloudcode-pa.googleapis.com`、`aicode.googleapis.com`、`antigravity.google.com`） | `🚀 Google AI` | 默认优先走 `🇺🇸 海外出口` 或中转池。`googleapis.com` 前缀域名不再被 gfw 规则集误吞到 `🌐 海外服务`。 |
| **Reddit** | `reddit.com`、`redd.it`、`redditstatic.com`、`redditmedia.com`、`redditmail.com`、`redditstatus.com`、`redditinc.com`、`redditspace.com`、`reddithelp.com` | `🇺🇸 海外出口` | 六个客户端模板均内联，排在 gfw 规则集之前，不会被 GFWList 截到 `🌐 海外服务`。 |
| **Apple 服务** | Apple 官方规则库、App Store、iCloud | `🍎 Apple` | 默认直连 `DIRECT`，可切 `🇭🇰 香港`、`🇯🇵 日本`、`🇺🇸 美国`、`🇸🇬 新加坡`、`🇹🇼 台湾`。 |
| **Steam 游戏** | Steam 官方规则库、商店、CDN | `🎮 Steam` | 默认直连 `DIRECT`，下载不耗代理流量；可自由切换至日本/香港等低延迟节点。 |
| **Telegram / 邮件** | Telegram 精确 CIDR、常见海外邮箱服务 | `✈️ Telegram` / `📧 邮件收件` | 自动择优中转出口。 |
| **DIY 专属服务** | 公司内网 `192.168.10.0/24`、EasyTier `10.200.0.0/16` | `🏢 公司专网` / `🕸️ 私有组网` | 精确匹配对应独立节点或直连通道，日常公网测速不经过此通道。 |
| **国内直连白名单** | 常见国内网站、Oracle Cloud、国内主流 AI (Kimi/DeepSeek/通义) | `DIRECT` | 本地高速直连，不绕行海外代理。 |
| **通用海外网站** | GFWList、国外媒体、未列入特定规则的海外请求 | `🌐 海外服务` | 经由 `🔀 中转节点` 自动择优。 |

---

> [!NOTE]
> 规则集（`rule-providers`）经 `🔀 中转节点` 下载。该组需要至少一个存活节点才能拉到规则；刚启动或订阅刚更新时可能短暂出现空规则集，稍后会自动重试。

> [!NOTE]
> 机场订阅（`proxy-providers`）固定走 `DIRECT` 下载。订阅域名本身必须能直连访问；若订阅域名也被阻断，节点与规则集下载会一起失败，此时需要先手动导入节点或改用可直连的订阅地址。

## 三、怎么拿这个链接（订阅生成与获取）

配置和生成后的 6 大客户端配置文件全部存放在你的 **GitHub Secret Gist** 中。

### 第一步：创建你的私有配置 Gist
1. 打开 [GitHub Gist](https://gist.github.com/)，点击新建。
2. 页面右下角确保选择 **Create secret gist**（创建私有 Gist，防止凭据外泄）。
3. 文件名输入 `profile.yaml`，内容参考上方说明填写。
4. 创建后，记录浏览器地址栏中 URL 最后一串 32 位的哈希字符串，此即你的 **`GIST_ID`**。

### 第二步：在仓库中配置自动编译密钥
1. 访问你的 GitHub 仓库（若使用模板创建，请确保选择 **Private** 私有仓库）。
2. 进入 **Settings** -> **Secrets and variables** -> **Actions**。
3. 添加两个密钥：
   - `GIST_ID`：第一步获取的 Gist ID。
   - `GIST_PAT`：具有 `gist` 读写权限的 [GitHub Personal Access Token](https://github.com/settings/tokens)。

### 第三步：触发编译与获取 Raw 链接
1. 进入仓库的 **Actions** 页面，选择 **自动构建与同步订阅** -> 点击 **Run workflow**。
2. 编译成功后，刷新你的 Gist 页面，会看到仓库自动回写了全套 6 大客户端配置文件：
   - `claude-citadel-clash.yaml`
   - `claude-citadel-stash.yaml`
   - `claude-citadel-surge.conf`
   - `claude-citadel-loon.conf`
   - `claude-citadel-shadowrocket.conf`
   - `claude-citadel-qx.conf`
3. 点击对应文件右上角的 **Raw** 按钮，浏览器地址栏中的链接即为最终订阅链接，格式为：
   ```text
   https://gist.githubusercontent.com/<你的用户名>/<你的GIST_ID>/raw/claude-citadel-<客户端文件名>
   ```

---

## 四、最终用户怎么去使用（6 大客户端导入步骤）

获得上述 Raw 链接后，直接在对应客户端导入即可：

### 1. Clash / Mihomo (Clash Verge / Mihomo Party / Flclash)
1. 复制 `.../raw/claude-citadel-clash.yaml`。
2. 打开客户端 -> 进入 **订阅/配置 (Profiles)** -> 粘贴链接并点击 **导入/下载**。
3. 规则模式选择 **Rule (规则模式)**。

### 2. Stash (iOS / macOS)
1. 复制 `.../raw/claude-citadel-stash.yaml`。
2. 打开 Stash -> 进入 **配置列表** -> 点击 **从 URL 下载** -> 粘贴链接并下载。
3. 勾选使用该配置。

> [!NOTE]
> Stash 不支持为 rule-providers 指定下载代理。因此 `stash.yaml` 的规则集统一使用 `fastly.jsdelivr.net` 镜像（Stash 官方文档示例所用域名），并在规则中把该域名固定为 `DIRECT`：规则集在客户端启动时就要下载，一旦下载链路依赖机场节点存活，节点未就绪或抖动就会出现「直连规则 / 规则集加载为空」；直连机器上的 CDN 反而最稳。`cdn.jsdelivr.net` 在国内长期不稳定（DNS 污染 / TCP 阻断），是规则集更新失败最常见的原因，不要换回去。其余客户端（Clash / Surge / Loon / Shadowrocket / Quantumult X）的 CDN 路由规则同样已从 `cdn.jsdelivr.net` 统一改为 `fastly.jsdelivr.net`，`cdn.jsdelivr.net` 本身仍由 `gfw` 规则集的 `+.jsdelivr.net` 兜底走海外服务。若你的网络连 fastly 也不可达，可把 `fastly.jsdelivr.net/gh/` 整体替换为可访问的 GitHub 代理前缀，并同步改掉那条 `DOMAIN,fastly.jsdelivr.net,DIRECT`。jsDelivr 对分支地址有约 12 小时 CDN 缓存，规则更新不会立即生效。

### 3. Surge (iOS / macOS)
1. 复制 `.../raw/claude-citadel-surge.conf`。
2. 打开 Surge -> 进入 **配置 (Profiles)** -> 选择 **从 URL 安装配置 (Install Profile from URL)**。
3. 粘贴链接并确认生效。

### 4. Loon (iOS)
1. 复制 `.../raw/claude-citadel-loon.conf`。
2. 打开 Loon -> 进入 **配置 (Configuration)** -> 点击右上角新建/下载远程配置。
3. 粘贴链接更新并加载配置。

### 5. Shadowrocket 小火箭 (iOS)
1. 复制 `.../raw/claude-citadel-shadowrocket.conf`。
2. 打开小火箭 -> 点击右上角 `+` -> 类型选择 **Subscribe (订阅)**。
3. 粘贴链接，保存后点击更新节点与分流。

### 6. Quantumult X (iOS)
1. 复制 `.../raw/claude-citadel-qx.conf`。
2. 打开 Quantumult X -> 进入右下角风车设置 -> 选择 **下载配置文件**。
3. 粘贴链接覆盖加载。

> [!NOTE]
> Surge / Loon / Shadowrocket / Quantumult X 的 `RULE-SET` 由客户端自行下载，无法像 Clash 那样在配置里指定下载代理。若所在网络无法直连 GitHub，请把模板中的 `raw.githubusercontent.com` 规则集地址替换为可访问的镜像。

### 7. 各端 IP 防泄露加固

各客户端能表达的加固项已写入模板，导入即生效：

| 能力 | Clash / Stash | Surge | Loon | Quantumult X | Shadowrocket |
| :--- | :--- | :--- | :--- | :--- | :--- |
| TUN 接管全部流量 | `tun.auto-route` + `strict-route` | `include-all-networks = true` | TUN 默认接管 | TUN 默认接管 | `compatibility-mode = 3` |
| 本地网络排除 | 由规则决定 | `include-local-networks = false` | `bypass-tun` | `excluded_routes` | `include-local-networks = false` |
| DNS 劫持 | `tun.dns-hijack: any:53` | Enhanced Mode 默认 | `hijack-dns = *:53` | `dns_exclusion_list` | `hijack-dns = *:53` |
| 节点不支持 UDP 时拒绝 | 规则层 `DST-PORT` 拦截 | `udp-policy-not-supported-behaviour = REJECT` | `allow-udp-proxy` 控制 | `fallback_udp_policy = reject` | `udp-policy-not-supported-behaviour = REJECT` |
| STUN 防泄漏 | 规则拒绝 3478/19302/19305 | 不支持（仅能靠规则） | 不支持 | `udp_drop_list = STUN` | `stun-response-ip = 1.1.1.1` |

仍需在 App 内手动设置：

| 设置 | 说明 |
| :--- | :--- |
| 全局路由 = 配置 | 按规则分流，而非全局代理 |
| 订阅 / 节点 → UDP 转发 | 客户端状态；且节点必须本身支持 UDP |

> [!IMPORTANT]
> 各端 UDP 转发能否生效取决于节点本身是否支持 UDP。本项目实测固定出口节点的 SOCKS5 UDP 不可用（10 次探测 0 次成功），因此固定出口只承载 TCP；UDP 流量会被拒绝或回退直连，请按需在客户端选择支持 UDP 的节点。

> [!NOTE]
> Surge / Loon / Shadowrocket / Quantumult X 的 `RULE-SET` 由客户端自行下载，无法像 Clash 那样在配置里指定下载代理。若所在网络无法直连 GitHub，请把模板中的 `raw.githubusercontent.com` 规则集地址替换为可访问的镜像。

### 7. 移动端 IP 防泄露加固

Shadowrocket 的加固参数已写入 `shadowrocket.conf` 的 `[General]` 段（隐式参数，优先级高于 App 内同名开关）：

| 配置项 | 值 | 作用 |
| :--- | :--- | :--- |
| `compatibility-mode` | `3` | TUN Only，全部请求经 TUN，等价于 设置 → 代理 → 代理类型 → None |
| `include-all-networks` | `true` | 所有网络进入 TUN |
| `include-local-networks` | `false` | 本地网络不进 TUN，不影响局域网设备 |
| `tun-excluded-routes` | 回环 / 链路本地 / 组播 / 广播 | 仅旁路这些网段；`10/8`、`172.16/12`、`192.168/16` 保留在 TUN 内，交由 IP-CIDR 规则决定 |
| `hijack-dns` | `*:53` | 劫持硬编码 DNS 查询 |
| `stun-response-ip` | `1.1.1.1` | STUN 返回固定地址，防止 WebRTC 暴露真实公网 IP |
| `stun-response-ipv6` | `::1` | 同上（IPv6） |
| `udp-policy-not-supported-behaviour` | `REJECT` | 节点不支持 UDP 时拒绝，而非直连泄漏 |
| `icmp-auto-reply` | `true` | ping 自动回复，减少探测 |

仍需在 App 内手动设置（配置无法覆盖）：

| 设置路径 | 值 | 原因 |
| :--- | :--- | :--- |
| 首页 → 全局路由 | 配置 | 决定按规则分流还是全局代理 |
| 设置 → UDP → 启用转发 | 开启 | 订阅与节点级 UDP 开关属于客户端状态 |
| 首页 → 订阅 / 节点 → UDP 转发 | 开启 | 同上，且节点必须本身支持 UDP |

> [!IMPORTANT]
> UDP 转发能否生效取决于节点是否支持 UDP。节点不支持时，UDP 流量会被 `REJECT` 或回退直连，STUN 类探测仍可能看到真实出口 IP。

> [!NOTE]
> Surge / Loon / Shadowrocket / Quantumult X 的 `RULE-SET` 由客户端自行下载，无法像 Clash 那样在配置里指定下载代理。若所在网络无法直连 GitHub，请把模板中的 `raw.githubusercontent.com` 规则集地址替换为可访问的镜像。

### 7. 移动端 IP 防泄露加固（客户端手动设置）

以下项目属于客户端 UI 开关，**无法写入 `.conf` 配置文件**，导入后需在客户端内手动设置一次：

| 设置路径 | 值 | 作用 |
| :--- | :--- | :--- |
| 设置 → 代理 → 代理类型 | None | TUN 接管全部请求，避免部分流量绕过代理 |
| 设置 → 隧道 → 强制路由 | 开启 | 强制所有流量进入隧道 |
| 设置 → 隧道 → 包括所有网络 | 开启 | 覆盖全部网段 |
| 设置 → 隧道 → 包括本地网络 | 关闭 | 局域网设备访问不受影响 |
| 设置 → UDP → 启用转发 | 开启 | 节点与订阅的 UDP 转发同步打开，否则 UDP 走直连暴露真实 IP |
| 设置 → UDP → 禁用 STUN | 开启 | 降低 WebRTC 暴露公网 IP 的风险 |
| 首页 → 全局路由 | 配置 | 按规则分流，国内直连、海外按策略组走代理 |

> [!IMPORTANT]
> UDP 转发能否生效取决于节点本身是否支持 UDP。节点不支持时，UDP 流量会回退直连，STUN 类探测仍会看到真实出口 IP。

### 8. Bettbox 客户端 TUN 绕行与防回退配置

在 macOS / Windows 桌面端使用 **Bettbox**（基于 Mihomo 的 Flutter 客户端）时，刷新订阅、热重载或重启后，实时内核中的 `tun.route-exclude-address` 会回退为 8 条默认私网 CIDRs（即使订阅 YAML 中已配置自定义 `route-exclude-address`）。原因与防回退策略如下：

#### 1) 回退根因与配置优先级（源码级行为）
- **订阅层 `tun:` 会被无条件覆写**：Bettbox 每次加载、刷新或热重载订阅时，客户端通过 `buildPatchParams()` 构造完整 `general.tun` 并在内核 `applyPatch()` 中直接覆盖订阅 YAML 里的整个 `tun:` 段（包括 `route-exclude-address`、`endpoint-independent-nat`、`strict-route`、`mtu` 等）。
- **`overrideTunnel` 与 TUN 无关**：`config.json` 中的 `overrideTunnel` 仅控制端口转发隧道列表（`tunnels: []`），不会阻止客户端覆写 `tun:`。
- **真正决定桌面端 `route-exclude-address` 的唯一入口**：`patchClashConfig.tun.route-exclude-address` 在桌面端会被 `TunExt.getRealTun()` 忽略；最终值完全由 `networkProps.bypassPrivateRoute` 与 `networkProps.bypassPrivateRouteAddress` 决定：
  - `networkProps.bypassPrivateRoute = true` 且 `networkProps.bypassPrivateRouteAddress = []`（空数组）：回退为内置 8 条默认私网 CIDRs（`127.0.0.0/8`、`::1/128`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`fd00::/8`、`fe80::/10`）。
  - `networkProps.bypassPrivateRoute = false`：直接下发 `[]`，同样清空订阅中的排除地址。
- **运行期手改 `config.json` 会被冲掉**：Bettbox 启动时将 `config.json` 载入内存状态；运行期间外部直接改写磁盘 `config.json` 不会同步回内存，下次任意 UI 操作或防抖保存都会用内存旧值覆写磁盘。同样，临时调用 `PATCH /configs` 或手改 `profiles/*.yaml` 也会在刷新/重启后失效。

#### 2) 桌面端（macOS / Windows）必须在 Bettbox UI 持久化的项目
修改前请直接在 **Bettbox 客户端 UI → 配置 → 网络** 中操作（或彻底退出 Bettbox UI 与 `BettboxCore` 进程后再改 `config.json` 并重启）：

| UI 配置项 | 对应字段 | 推荐持久化值 | 说明 |
| :--- | :--- | :--- | :--- |
| **绕过私有网络（开关）** | `networkProps.bypassPrivateRoute` | **开启** | 保持开启，避免局域网与默认私网进入 TUN |
| **绕过私有网络 → 右侧齿轮（地址列表）** | `networkProps.bypassPrivateRouteAddress` | **保留默认 8 条私网 CIDRs + 追加固定绕行地址** | 追加 Tailscale `100.64.0.0/10` 及私有 `profile.yaml` 中维护的固定中继服务器公网 `/32`；注：`10.0.0.0/8` 已覆盖 `10.144.144.0/24`、`10.155.155.0/24` 等 EasyTier 虚拟网段 |
| **独立端点 NAT** | `patchClashConfig.tun.endpoint-independent-nat` | **开启** | 防止客户端默认的 `false` 覆写订阅中的 `true`，保障 EasyTier / 远程串流 UDP P2P 打洞为全锥型 NAT |
| **严格路由（Windows / Linux）** | `patchClashConfig.tun.strict-route` | 按需开启 | 桌面端 Windows / Linux 可在 UI 持久化；macOS 保持默认即可 |
| **IPv6** | `patchClashConfig.ipv6` | **关闭（勿改）** | 与订阅模板保持一致，避免双栈泄露 |

#### 2.5) 推荐：单一 `profile.yaml` 自动派生 3 份产物 + 跨 PC 幂等同步脚本
为避免在多台 macOS / Windows 机器上逐台手工点 UI，本项目采用「**单一私有 `profile.yaml` → 3 份独立产物**」机制：

| 产物文件（均落地 `output/` 与私有 Secret Gist） | 目标端 | 职责边界 |
| :--- | :--- | :--- |
| `claude-citadel-clash.yaml` | **PC 桌面端**（macOS / Windows） | 节点、策略组、规则（含桌面进程规则与固定中继 DIRECT）、DNS/Fake-IP、Sniffer、QUIC 参数；同时保留完整 `tun.route-exclude-address` 供非 Bettbox 客户端消费 |
| `claude-citadel-clash-mobile.yaml` | **Android 移动端**（Android Bettbox） | 移动端专属节点（`EasyTier WG` / `Tailscale`）、自动剔除桌面进程规则并按 `mobile_tun_exclude_remove` 隔离虚拟网段 |
| `bettbox-desktop-patch.json` | **仅限 PC 桌面端 Bettbox** | 自动从 `profile.yaml` 的 `network.tun_exclude_address` 合并 8 条默认私网 CIDRs 派生，仅含白名单安全键（`networkProps.bypassPrivateRoute*`、`endpoint-independent-nat: true`、`ipv6: false`、`overrideSniffer/Experimental: false`），**零包含** token/secret/订阅/网卡名/窗口状态 |

使用仓内零依赖脚本 [`scripts/sync_bettbox_desktop.py`](scripts/sync_bettbox_desktop.py) 可在多台 PC 上一键幂等同步（自动探测 macOS `config.json` 与 Windows `%APPDATA%` / `%LOCALAPPDATA%` 下 `com.appshub\Bettbox\{config.json,shared_preferences.json}` 等路径，同目录同时存在时优先 `config.json`，并透明读写 `shared_preferences.json` 中的 `flutter.config` 紧凑 JSON 字符串；停 Bettbox UI 与 `BettboxCore` → 自动备份 `.bak-sync-*` → 仅覆写白名单键、完整保留各机本地 `profiles`/`selectedMap`/`interface-name`/`windowProps`/`secret` 及外层键 → 自动拉起并校验实时 `GET /configs`）。另支持可选通用参数 `--extra-exclude`（可重复）与 `--extra-exclude-file`（逐行忽略空行与 `#` 注释）将宿主机附加 CIDR 保序去重合并进 `bypassPrivateRouteAddress`：

```bash
# macOS（先 --dry-run 核对键级 diff，再去掉 --dry-run 正式执行）
python3 scripts/sync_bettbox_desktop.py --patch-file output/bettbox-desktop-patch.json --dry-run
python3 scripts/sync_bettbox_desktop.py --patch-file output/bettbox-desktop-patch.json

# 或直接从你的私有 Secret Gist Raw URL 拉取，并按需附加本机额外排除段（示例为 RFC 5737 保留段）
python3 scripts/sync_bettbox_desktop.py \
  --patch-url "https://gist.githubusercontent.com/<USER>/<GIST_ID>/raw/bettbox-desktop-patch.json" \
  --extra-exclude 203.0.113.0/24 \
  --extra-exclude-file ~/.config/bettbox-extra-excludes.txt
```

```powershell
# Windows (PowerShell)：自动兼容 config.json 与 shared_preferences.json（先 --dry-run 核对，再正式执行）
python scripts\sync_bettbox_desktop.py --patch-url "https://gist.githubusercontent.com/<USER>/<GIST_ID>/raw/bettbox-desktop-patch.json" --dry-run
python scripts\sync_bettbox_desktop.py --patch-url "https://gist.githubusercontent.com/<USER>/<GIST_ID>/raw/bettbox-desktop-patch.json"
```

> [!WARNING]
> `bettbox-desktop-patch.json` 与 `scripts/sync_bettbox_desktop.py` **仅适用于 PC 桌面端（macOS / Windows）**。Android 端 Bettbox 只需在手机 App UI 独立配置一次（见下文第 3 节），**严禁**对 Android 端使用 PC 补丁或跨端恢复桌面备份。

#### 3) Android 端 Bettbox 关键差异（切勿照搬桌面列表）
> [!CAUTION]
> 在 **Android 端**，`networkProps.bypassPrivateRouteAddress` 写入的是 `tun.routeAddress`（**包含路由白名单**，即非私网补集），而不是桌面端的 `route-exclude-address`。**绝对不要把桌面端排除地址直接填入 Android 端「绕过私有网络」列表**，否则会导致绝大多数公网流量无法进入 TUN。

- Android 端消费 `claude-citadel-clash-mobile.yaml`，由 `profile.yaml` 的 `network.mobile_tun_exclude_remove` 自动剔除 `10.144.144.0/24` 与 `100.64.0.0/10`，通过内置 `EasyTier WG` / `Tailscale` 节点访问私网；如本机另开 EasyTier App，请在 Bettbox 的分应用代理黑名单中排除该 App。

#### 4) 动态公网 IP（家庭宽带 / UPnP 节点）处理原则
- **严禁**将家庭动态公网 IP 写入公开仓库，也**不建议**静态硬编码到私有 `profile.yaml` 的 `tun_exclude_address`（运营商重拨后即失效，且桌面端 Bettbox 会忽略订阅层 `route-exclude-address`）。
- **推荐组合方案**：
  1. 为动态公网宿主配置 **DDNS 域名**，并将该域名加入私有 `profile.yaml` 的 `network.fake_ip_filter_extra`、`network.nameserver_policy_extra`（国内 DoH）与 `custom_rules.direct.rules`（`DOMAIN,<ddns>,DIRECT`）；
  2. 保持 EasyTier 进程规则（`PROCESS-NAME,easytier-core,DIRECT` 等）置顶，并在桌面端 Bettbox UI 开启 **独立端点 NAT（`endpoint-independent-nat`）**；
  3. 若宿主机确需对动态公网 IP 做内核态旁路，由宿主机现有的动态同步任务维护操作系统静态路由，而不要在运行期直接改写 Bettbox 的 `config.json`。

---

## 🤖 零本地环境：使用仓库专属 Skill 自动化配置云端 Action

> [!TIP]
> **绝大多数用户完全不需要克隆仓库到本地，也不需要安装 Python 或任何运行环境。**
> 直接在你的 AI Agent（Claude Code、Antigravity、Codex 等）中加载本项目自带的 **`claude-citadel`** Skill，即可全自动完成云端配置与定时更新维护！

本仓库已内置开箱即用的专属 Skill：[`skills/claude-citadel/SKILL.md`](file:///Users/weicoz/File/git/claude-citadel/skills/claude-citadel/SKILL.md)（同时软链至 `.agents/skills/claude-citadel` 与 `.claude/skills/claude-citadel`）。

### Skill 自动化引导涵盖：
1. **GitHub 权限引导**：指导生成仅含 `gist` 权限的 Personal Access Token 并配置为仓库 Secret（`GIST_PAT` 与 `GIST_ID`）。
2. **`profile.yaml` 辅助生成**：协助用户梳理机场订阅、Claude 专用节点、代理链开关与 DIY 自定义策略组。
3. **触发云端 Actions 编译**：调用 GitHub Actions 自动拉取上游规则、编译 6 大客户端配置并通过 `mihomo -t` 内核语法校验。
4. **回传 6 端订阅链接**：自动获取带 `claude-citadel-` 前缀的 6 端 Raw 链接并提供对应客户端一键导入指引。
5. **托管全自动定时更新**：解释每日定时轮询机制，以及后续用户在网页端修改 `profile.yaml` 后的静默热更新流程。

---

## 🛠️ 可选：本地开发与离线校验

如果你是开发者或希望在本地调试规则，可以使用以下命令：

```sh
# 1. 运行本地回归测试套件 (包含 6 项结构与内核离线校验)
python3 -m unittest discover -s tests -v

# 2. 本地渲染并输出到 output/
python3 build.py --profile profile.example.yaml
```
