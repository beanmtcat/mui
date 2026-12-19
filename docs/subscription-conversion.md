# 订阅协议转换方案

> P1–P4 已实现。第 1 节记录改造前的行为，第 5 节保留初始设计。已定范围见第 10–12 节。“待实测”的组合继续跳过，待对应客户端验证后再启用。

## 1. 改造前的行为

### 1.1 代码位置

| 位置 | 作用 |
| --- | --- |
| `internal/shared/subscription.go` | `SubscriptionItem`（节点 + 服务器 + 已解出的凭据）、`PublishedAddress`、`RenderSubscription(format, items)`（一个大 `switch`，三种格式）、`ShareURI` |
| `internal/shared/surge_profile.go` / `surge_profile.conf` | Surge 完整配置：模板校验（必须有 `{{PROXIES}}`、`[Rule]` 以 `FINAL` 结尾）、`#!MANAGED-CONFIG` 行、与代理组重名检查 |
| `internal/server/subscriptions.go` | 订阅 CRUD、`validateSubscriptionNode`（按格式拒绝成员）、`subscriptionItems`（筛选已生效节点、链路入口、故障后缀、排序）、`subscriptionItem`（按订阅解出多用户凭据）、`subscriptionDownload`（`GET /s/{token}`）、`previewSubscription` |
| `internal/server/client_agent.go` | `cleanUserAgent` 与 `clientPatterns`：已能从 UA 识别 Surge、Stash、Shadowrocket、Quantumult X、Loon、Egern、sing-box 各平台等，目前只用于访问日志 |
| `internal/server/external.go` | “外部节点”（卖家节点）：只录入连接信息、不装 Agent、强制单用户 |
| `web/src/pages/Subscriptions.tsx`、`web/src/forms/SubscriptionDialog.tsx` | 订阅列表、格式选择、预览、“查看链接”弹窗（Surge 额外显示导入帮助） |
| `web/src/components/QRCode.tsx` | 已有二维码组件（`qrcode-generator`），目前只在设置页使用 |

### 1.2 节点协议

| 协议 | 关键字段 | 订阅中的凭据 |
| --- | --- | --- |
| Shadowsocks | 传统 AEAD（`aes-*-gcm`、`chacha20-ietf-poly1305`）与 SS 2022（`2022-blake3-*`） | SS 2022 多用户为 `服务器密钥:用户密钥`；传统 AEAD 共用节点密码 |
| Snell v5 / v6 | 新节点强制经 ShadowTLS v3 接入；v5 可带 `obfs=http` | 每条订阅独立的 ShadowTLS 密码；旧 Agent 仍需 sing-box 专有 `userkey` |
| AnyTLS | `TLSName` 作 SNI，默认校验证书 | 每订阅独立密码 |
| SOCKS5 | 仅 TCP（未放行 UDP ASSOCIATE） | 每订阅独立用户名/密码 |

地址取 `Node.PublishAddress` → 服务器域名 → IPv4 → IPv6；链路条目用入口地址，但保留落地节点的 TLS 身份。

### 1.3 输出格式

订阅在创建时绑定**一种**格式 `Subscription.Format ∈ {sing-box, surge, v2rayn}`：

- `sing-box`：`{"outbounds": [...]}` 片段（Snell 通过 `detour` 接 ShadowTLS 出站）。
- `surge`：`[Proxy]` 节点列表；`?profile=1` 时按 Surge 模板输出带 `#!MANAGED-CONFIG` 的完整配置。
- `v2rayn`：Base64 编码的 `ss://`、`anytls://`、`socks://` URI 列表，跳过 Snell。

### 1.4 链接与鉴权

- `GET /s/{token}`，无需登录。token 随机生成，库里存哈希（查找用）和加密副本（后台可再次查看）；可轮换。
- 订阅禁用、到期、token 无效统一返回 404；按 IP 限速 120 次；全部节点待生效时返回 503 加 `Retry-After: 30`；全部不可用时返回 503 并附原因。
- 每次下载记录 IP、UA，后台识别客户端。响应 `Cache-Control: no-store`。
- 当前**没有** `subscription-userinfo`、`profile-update-interval` 等响应头，也没有 `?target=`。
- 格式会影响成员校验：`checkSubscriptionMembers` 会拒绝该格式不兼容的节点或链路。凭据按“订阅 × 节点”生成，**与格式无关**，所以同一 token 输出多种格式不涉及 Agent 侧改动，这是本方案的前提。

## 2. “协议转换”指什么

### 方向 (a)：同一订阅按客户端输出多种格式（推荐先做）

同一 token 根据 `?target=` 或 UA，把本面板节点渲染成 Mihomo、sing-box、Surge、Shadowrocket、Quantumult X 等格式。

- 用户最常遇到的问题是“客户换了客户端，就得新建一条订阅”。做完 (a)，一条订阅能给所有客户端用，流量统计、到期和凭据都不用拆分。
- 数据全部在本面板内，安全边界不变，只是新增几个纯函数渲染器，容易测试，风险低。
- 现有 `RenderSubscription` 的 switch 已经出现三份重复的“过滤 → 拼行”逻辑，借这次机会重构成“中间模型 + 渲染器”，后面再加格式成本很低。

### 方向 (b)：导入外部订阅或节点，转成本面板格式

粘贴外部订阅 URL 或 `ss://`、Clash YAML，解析成本面板的“外部节点”，再放进订阅分发。

- 面板已有“外部节点”概念（`external.go`），(b) 本质上是“批量录入外部节点”的入口，加上可选的定时刷新。
- 代价：服务端要主动请求用户给的 URL，需要完整的 SSRF 防护；外部协议种类远多于本面板支持的四种（VMess、VLESS、Trojan、Hysteria2、TUIC 等），大部分只能跳过；外部节点的凭据和流量不受面板控制，无法按订阅统计。
- 结论：作为可选的后续阶段。第一版可以只做“粘贴文本导入”，不拉 URL，就不涉及 SSRF。

**推荐：先做 (a)，(b) 放到第 4 阶段并缩小范围。**

## 3. 输出格式与兼容性矩阵

### 3.1 支持的 target

| target | 别名 | 输出 | 完整配置 `profile=1` |
| --- | --- | --- | --- |
| `surge` | — | `[Proxy]` 列表（现状） | ✅ 现有 Surge 模板 |
| `sing-box` | `singbox` | `{"outbounds":[...]}`（现状） | P3：完整 JSON（含 selector/urltest/dns/route 模板） |
| `v2rayn` | — | Base64 URI 列表（现状） | — |
| `mihomo` | `clash`、`clash-meta` | `proxies:` YAML | P3：Mihomo 模板（proxy-groups + rule-providers） |
| `stash` | — | 与 `mihomo` 相同的 `proxies:` YAML，按 Stash 的能力表筛选 | — |
| `uri` | `shadowrocket`、`base64` | 与 `v2rayn` 相同写法的 Base64 URI 列表，按 Shadowrocket 的能力表筛选 | — |
| `quanx` | `quantumultx`、`qx` | `[server_remote]` 资源格式的节点行 | — |
| `loon` | — | Loon 节点行 | — |

P2 一次加入表中全部 target（2026-12-19 已定）。

不认识的 target 返回 400 并列出可选值，不做静默回退。

### 3.2 协议 × 客户端兼容性矩阵

图例：✅ P2 已输出；⚠️ 待实测，P2 先按不支持处理（跳过并给出原因“待实测，暂不输出”）；❌ 不支持，跳过并给出原因。

| 协议 / 特性 | Surge | sing-box | Mihomo | Stash | Shadowrocket | Quantumult X | Loon | v2rayN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SS 传统 AEAD | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| SS 2022 AES（单用户） | ✅ | ✅ | ✅ | ⚠️ | ✅ | ⚠️ | ✅ | ✅ |
| SS 2022 多用户 `psk:upsk` | ✅ | ✅ | ⚠️ 需实测 iPSK | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ✅ |
| SS 2022 chacha20 | ❌（现状） | ✅ | ⚠️ | ⚠️ | ⚠️ | ❌ | ⚠️ | ✅ |
| SOCKS5（仅 TCP） | ✅ | ✅ | ✅ `udp: false` | ✅ | ✅ | ✅ | ⚠️ 写法待确认 | ✅ |
| AnyTLS | ✅ Mac 6.4.3+ / iOS 5.17+ | ✅ | ✅ 较新版本 | ⚠️ | ⚠️ | ❌ | ⚠️ | ✅ 需 sing-box 内核 |
| Snell v5 + ShadowTLS v3 | ✅ | ✅（现状输出） | ❌ Mihomo 仅支持 Snell v1–v3 | ⚠️ | ⚠️ | ❌ | ⚠️ | ❌ |
| Snell v6 + ShadowTLS v3 | ✅ | ✅（现状输出） | ❌ | ❌ | ⚠️ | ❌ | ❌ | ❌ |
| Snell 旧 Agent `userkey` | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

开关：新格式的能力表在 `internal/shared/subconv/caps.go`。⚠️ 项中，SS 2022（单用户、多用户、chacha20）、AnyTLS 和 Loon 的 SOCKS5 已有输出代码，实测通过后把对应开关改为 `true` 并更新 golden 即可；Snell + ShadowTLS 在新格式中还没有输出代码，需要时再实现。

规则：

1. 矩阵写成代码里的能力表：每个渲染器实现 `Check(p ProxyNode) error`，返回中文原因（例如“Mihomo 不支持 Snell v5，请改用 Surge / sing-box 链接”）。表格中的结论以这张能力表为准，并有测试覆盖。
2. ⚠️ 项**默认按不支持处理**，实测通过后再打开，避免下发客户端解析失败的配置。部分客户端遇到一个不认识的节点就会让整份配置导入失败。
3. 跳过的节点：公开下载只是不输出该节点；后台“预览”（带 target）列出跳过原因；后台“查看链接”弹窗按客户端提示“该订阅有 N 个节点不会出现在 X 中”。
4. sing-box 为重名节点追加数字后缀，跳过已有名称。ShadowTLS 出站使用同一套规则，确保每个 `detour` 都指向对应的出站。名称和字段转义按格式处理：Surge/Loon/QX 继续拒绝含保留字符的名称；YAML 和 JSON 一律通过序列化库生成，**禁止字符串拼接**。

### 3.3 成员校验的变化

现在 `validateSubscriptionNode` 会因格式不兼容拒绝保存。多格式之后：

- 订阅的 `Format` 改名为语义上的“默认格式”，新增取值 `auto`（按 UA 识别）。
- 保存时只对**默认格式**做硬校验（保持现状）；其他格式的不兼容改为后台提示，不阻止保存。
- `auto` 订阅保存时不做硬校验，只提示“以下节点在 X、Y 客户端中不可用”。

## 4. URL 与参数设计

```
GET /s/{token}                         # 按订阅默认格式（与现在完全一致）
GET /s/{token}?target=mihomo           # 显式指定客户端格式
GET /s/{token}?target=mihomo&profile=1 # 完整配置（仅支持的格式）
GET /s/{token}?target=auto             # 强制按 UA 识别
```

判定顺序：

1. 有 `target`：按 `target` 渲染。`target=auto` 走第 3 步。
2. 没有 `target`，且订阅默认格式不是 `auto`：按默认格式渲染。**存量订阅行为不变**，这一点必须保证。
3. 默认格式为 `auto`（或请求带 `target=auto`）：用 `client_agent.go` 的 UA 规则映射 target，见下表；识别不出时回退到 `uri`（2026-12-19 已定）。
4. `profile=1` 只对有完整配置模板的 target（`surge`、`mihomo`）有效，其余返回 400。`auto` 订阅的 `?profile=1` 先按 UA 选出 target，再输出该客户端的完整配置，因此同一条链接可以同时给 Surge 和 Mihomo 客户端“从 URL 安装配置”。

UA 映射（P3 实现，规则与访问日志的客户端识别共用一张表，自上而下取第一条匹配）：

| UA 特征 | 识别为 | 输出 target |
| --- | --- | --- |
| `Surge iOS/…`、`Surge Mac/…`、`Surge/…` | Surge | `surge` |
| `Stash/…` | Stash | `stash` |
| `Shadowrocket/…` | Shadowrocket | `uri` |
| `Quantumult X/…`（含 `Quantumult%20X/…`） | Quantumult X | `quanx` |
| `Loon/…` | Loon | `loon` |
| `SFI/`、`SFM/`、`SFT/`、`SFA/`、`sing-box …` | sing-box 官方客户端 | `sing-box` |
| `clash-verge/…`、`FlClash/…`、`ClashMetaForAndroid/…`、`ClashX…/…`、`Clash for Windows/…`、`mihomo/…`、`clash.meta/…`、以 `clash` 开头 | Mihomo / Clash 系 | `mihomo` |
| `v2rayN/…`、`v2rayNG/…` | v2rayN / v2rayNG | `v2rayn` |
| `Egern/…`、`Hiddify…`、`NekoBox/…`、`karing/…`、subconverter、curl、Wget、程序请求、浏览器、其他 | — | 回退 `uri` |

说明：原版 Clash（Clash for Windows、旧 ClashX）不认识 AnyTLS、SS 2022，按 `mihomo` 输出时这类节点会让配置加载失败；目前这些 UA 多数已是 Mihomo 内核，暂不单独区分。

其他参数第一版不做（`filter`、`rename`、`emoji` 等）。参数越多，后台预览和客户端行为越难对上；有需求再加。

`Vary: User-Agent` 只在实际按 UA 识别时返回。

### 4.1 Mihomo 完整配置模板（P3）

- 模式与 Surge 模板一致：内置默认模板（`internal/shared/subconv/mihomo_profile.yaml`）+ 后台可新建、编辑的自定义模板，订阅可选模板；默认模板未自定义时随版本升级。
- 保存和渲染时只接受一份 YAML 文档，各层映射中的键不得重复。重复键错误会标明两处行号。
- 模板是一份 Mihomo YAML 配置：顶层 `proxies` 由面板生成（模板中不能自带非空 `proxies`）；`proxy-groups` 的 `proxies` 列表里写字符串 `"{{PROXY_NAMES}}"`（必须加引号）会被替换为全部节点名，至少一个代理组要引用它；`rules` 必须以 `MATCH,` 规则结尾。渲染通过 yaml 库解析和重新编码，保留模板中的注释和键顺序。
- 节点与模板中的代理组或内置策略（`DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE`）重名、或与前面的节点重名时，不放入配置并给出原因；没有可用节点、模板不合法时返回 503 并说明原因。
- 存储：新表 `mui_mihomo_templates`，结构与 `mui_surge_templates` 相同，订阅新增 `mihomoTemplateId` 字段；Surge 模板表和数据不动。
- Stash **不复用** Mihomo 模板：默认模板会用到 Mihomo 专有能力（如 `GEOIP` 数据库自动下载、AnyTLS 节点），Stash 的能力表也与 Mihomo 不同，复用会得到 Stash 无法加载的配置。Stash 本期继续用节点列表（可在 Stash 配置中通过 `proxy-providers` 引用），以后如有需要再单独做 Stash 模板。
- 订阅可选模板：Surge 模板用于默认格式为 Surge 或“自动识别”的订阅；Mihomo 模板对所有订阅可选，因为任何订阅都能通过 `?target=mihomo&profile=1` 输出 Mihomo 完整配置。

## 5. 后端模块划分

```
subscriptionItems()            (server, 不变：筛选、生效判断、凭据、健康后缀、排序)
        │  []SubscriptionItem
        ▼
shared/subconv/model.go        Normalize(items) → []ProxyNode   （统一中间模型）
        │
        ▼
shared/subconv/registry.go     Lookup(target) → Renderer
        │
        ├── surge.go     （迁移现有 surge 分支 + surge_profile.go）
        ├── singbox.go   （迁移现有 sing-box 分支）
        ├── uri.go       （ShareURI + v2rayn / uri 两种 Base64 列表）
        ├── mihomo.go    （新增）
        ├── quanx.go     （新增）
        └── loon.go      （新增，可选）
```

中间模型（只放渲染需要的字段，不带 ID、服务器内网地址、内层 Snell 端口等内部信息）：

```go
type ProxyNode struct {
    Name     string
    Type     string // ss | snell | anytls | socks5
    Server   string
    Port     int
    UDP      bool   // 由协议推导：SS=true，SOCKS5=false……
    Username, Password string
    SS       struct{ Method string; MultiUser bool }
    Snell    struct{ Version int; Obfs string; UserKey string }
    TLS      struct{ SNI string; Insecure bool }
    ShadowTLS *struct{ Version int; Password, SNI string }
}

type Renderer interface {
    Target() string
    Supports(ProxyNode) error                       // 能力表
    RenderList([]ProxyNode) ([]byte, error)
    RenderProfile(nodes []ProxyNode, managedURL, template string) ([]byte, error) // 可返回 ErrNoProfile
    ContentType(profile bool) string
    FileName(sub string, profile bool) string
}
```

公共流程 `Render(target, items, opts) (body, excluded, err)`：Normalize → 逐个 `Supports` → 名称去重（不同格式规则不同，交给渲染器实现）→ `RenderList` / `RenderProfile`。原 `RenderSubscription` 留作薄包装，避免一次改动波及调用方。

依赖：仓库目前没有 YAML 库。Mihomo 输出可以选：

- 引入 `gopkg.in/yaml.v3`（推荐，后面解析外部 Clash 订阅也要用）；或
- 用 `encoding/json` 按流式写法输出每个代理（JSON 是合法 YAML），完全不加依赖。

`subscriptionDownload` 只做三件事：解析 target、取 Renderer、写响应头。访问日志新增一列 `target`，后台可以看到客户实际用的是哪种格式。

## 6. 管理前端改动

1. **订阅表单**：“格式”改为“默认格式”，增加“自动识别（按客户端）”选项；不兼容提示改成按客户端分组的警告。
2. **“查看链接”弹窗**改为按客户端分页签：Surge / Mihomo（Clash Verge、FlClash、Stash）/ sing-box / Shadowrocket / Quantumult X / v2rayN。每页包含：
   - 链接（带 `target`）、复制按钮、`MaskedValue` 遮罩（沿用现有组件）；
   - 二维码（复用 `components/QRCode.tsx`，默认折叠，点击才显示，防止截屏泄露）；
   - 一键导入链接（`surge:///install-config?url=`、`clash://install-config?url=`、`sing-box://import-remote-profile?url=`、`shadowrocket://add/sub://…`、`quantumult-x:///add-resource?remote-resource=…`；各 scheme 以客户端文档为准，实测后再加）；
   - 该客户端会跳过的节点及原因（调用预览接口，带 `?target=`）；
   - 已有的 Surge 导入帮助移到 Surge 页签。
3. **预览**：用格式下拉框选择节点列表、Surge 或 Mihomo 完整配置。`GET /api/subscriptions/{id}/preview?target=mihomo&profile=1` 和下载共用模板与筛选逻辑。无可用节点时，下载返回 503，后台预览返回 200、`count=0`、空正文、`problem` 和 `excluded`。链接页用 `summary=1` 只取检查结果。预览不记下载日志。旧版订阅只保存令牌哈希时，Surge 完整配置预览省略 `#!MANAGED-CONFIG` 行，并通过 `notice` 提示。原链接下载仍包含自动更新地址。Surge 模板只展开一次，节点名或密码里的占位符按原文保留。
   - 自动识别表单用 `POST /api/subscriptions/compatibility` 传入 `nodeIds` 和 `routeIds`，按客户端显示协议和名称兼容性提示。检查不读取密码，实际生效状态、凭据和完整配置重名以保存后的预览为准。
4. **访问记录**：显示 target 列。
5. 第 3 阶段：“Surge 模板”页泛化为“配置模板”，按类型（Surge / Mihomo / sing-box）管理。

## 7. 安全

- **token**：维持现状（随机、哈希查找、加密保存、可轮换）。`target`、`profile` 是白名单枚举，不参与路径拼接或模板选择以外的任何逻辑。
- **不泄露内部字段**：渲染器只能读 `ProxyNode`，拿不到 `Node`/`Server` 原始结构，从结构上隔离 ID、服务器 IP（使用发布地址时）、内层端口、Agent 信息等。为每个渲染器加一条测试：输出中不能出现节点 ID、服务器 ID 和未发布的 IP。
- **公开错误信息**：现在全部节点不可用时，503 正文会带节点名和原因。多格式之后建议公开接口只返回概括（“该客户端没有可用节点”），详细原因只在后台预览中显示（待拍板）。
- **响应头**：加 `X-Content-Type-Options: nosniff`；`Content-Disposition` 用 `filename*=UTF-8''…`，订阅名中的引号和换行要转义。
- **模板注入**：订阅名、节点名进入 YAML/JSON 时一律通过序列化处理；进入 Surge/QX/Loon 时沿用保留字符拒绝规则。
- **二维码与一键导入**：二维码默认隐藏；一键导入的 scheme 链接只在本地生成，不发给第三方服务（不使用公共订阅转换后端、短链服务）。
- **外部订阅拉取（方向 b）的 SSRF 防护**：
  - 只有已登录管理员能触发；只允许 `http`/`https`，端口不限但要记录到审计日志；
  - 自定义 `net.Dialer.Control`，在**实际连接时**检查目标 IP（防 DNS 重绑定），拒绝 loopback、私有网段、链路本地（含 `169.254.169.254` 云元数据）、CGNAT `100.64/10`、组播、`0.0.0.0/8`、IPv6 ULA/链路本地、IPv4 映射的 IPv6；
  - 不跟随重定向，或最多跟随 3 次且每一跳重新校验；
  - 超时 10 秒，响应体上限 2 MiB，忽略 `HTTP_PROXY` 环境变量，不带 Cookie，使用固定 UA；
  - 解析阶段限制节点数（例如 500）、YAML 深度和别名展开（防 billion laughs）；
  - 导入的凭据与现有节点密钥一样加密存储；导入结果先预览，管理员确认后才写入。

## 8. 缓存与流量头

- **服务端缓存**：第一版不做。渲染是纯内存计算，瓶颈在 `subscriptionItems` 的数据库查询和生效判断；节点生效状态会变化，缓存容易下发过期内容。如果以后访问量大，可以按 `(订阅 ID, target, profile)` 做 10–30 秒的进程内缓存，节点、订阅、模板变更时清除。
- **客户端缓存**：保留 `Cache-Control: no-store`。暂不做 ETag/304，因为现在每次下载都记访问日志，304 的语义需要另外定义。
- **更新间隔**：`profile-update-interval: 12`（小时，Mihomo/Clash 系列读取）；Surge 继续用 `#!MANAGED-CONFIG interval=43200`；sing-box 远程配置由客户端自行设置。
- **`subscription-userinfo`**：所有 target 都返回
  `subscription-userinfo: upload=<上行>; download=<下行>; total=<配额>; expire=<到期 Unix 秒>`
  - `upload`/`download` 取 `mui_user_totals` 中该订阅的累计值（与后台列表一致）；
  - `expire` 取 `ExpiresAt`，未设置则省略该字段；
  - `total`：订阅没有流量配额，固定为 `total=0`（2026-12-19 已定；各客户端对 0 的显示待实测）；
  - 限制：传统 AEAD SS 和单用户节点的流量无法按订阅拆分，不计入，后台应注明。

## 9. 测试

1. **重构等价测试（第 1 阶段的关键）**：重构前先为现有 `sing-box`、`surge`、`surge profile`、`v2rayn` 输出生成 golden 文件（`internal/shared/subconv/testdata/*.golden`），重构后必须逐字节一致。现有 `subscription_test.go`、`surge_profile_test.go` 保留。后续修复将 sing-box 内部 ShadowTLS 标签改为 `shadowtls-节点名`，冲突时追加数字，并同步修改 `detour`。手工引用旧内部标签的配置需要更新。
2. **能力矩阵表驱动测试**：协议（含 SS 各加密方式、Snell v5/v6 ± obfs、旧 `userkey`、AnyTLS、SOCKS5）× target，断言输出或跳过及原因文案。矩阵改动必须同时改测试。
3. **语法回读**：Mihomo 输出用 YAML 库解析回来，校验字段；sing-box 输出 `json.Unmarshal`，CI 中有 sing-box 可执行文件时再跑 `sing-box check`；URI 解析回来与原值比较（含中文名、`+`、`@`、`:` 等特殊字符）。
4. **泄露测试**：输出中不出现节点 ID、服务器 ID、内层端口、未发布的 IP。
5. **HTTP 测试**（`internal/server`）：无 target 时行为不变；各 target 的 Content-Type 和文件名；非法 target 返回 400；不支持完整配置时 `profile=1` 返回 400；`auto` + 各种 UA 的映射；`subscription-userinfo` 的数值和到期时间；访问日志记录 target；禁用、到期订阅返回 404。
6. **SSRF 测试**（方向 b）：用自定义解析器指向 `127.0.0.1`、`169.254.169.254`、`[::1]`、`10.x`、DNS 重绑定（第一次解析为公网、第二次为内网）、302 跳到内网、超大响应体、慢速响应。
7. **真机清单**：每个客户端 × 协议手工验证一次，结果回填 §3.2，⚠️ 改为 ✅ 后再打开能力开关。

## 10. 分阶段实施

| 阶段 | 内容 | 对外行为变化 |
| --- | --- | --- |
| P1 重构 | 建立 `subconv` 包、中间模型、渲染器注册表；三种现有格式迁移过去；golden 测试 | 无 |
| P2 多格式 | `?target=`（surge / sing-box / v2rayn / uri / mihomo / stash / quanx / loon，节点列表）；⚠️ 组合先跳过并留好开关；`subscription-userinfo`、`profile-update-interval`、`nosniff`；预览支持 target；访问日志记 target；前端按客户端分页签的链接、二维码、一键导入、跳过提示 | 新增，存量链接不变 |
| P3 自动与完整配置 | 默认格式 `auto` + UA 识别（回退 `uri`）；Mihomo 完整配置模板（内置默认 + 自定义，模板管理页泛化为多客户端）；“查看链接”的 Mihomo 页签加完整配置链接与一键导入；⚠️ 能力开关本期不打开；sing-box 完整配置暂不做 | 新增，存量链接不变 |
| P4 粘贴导入 | 方向 (b) 第一步：节点页“导入外部节点”，粘贴分享链接列表（`ss://`、`socks://`/`socks5://`、`anytls://`，明文多行或整段 Base64）→ 预览 → 按地址自动建/复用外部节点服务器 → 一次事务写入；详见 §12。**本期不做** URL 拉取、定时刷新、Clash YAML 与 Surge `[Proxy]` 解析，留待后续 | 新增，存量数据与链接不变；无数据库迁移 |

每个阶段单独提交 PR，P1 合并后再开始 P2。

## 11. 待拍板的问题

1. ~~是否同意先做方向 (a)，(b) 只作可选的 P4，并且第一版只做粘贴导入、不拉 URL？~~ **已定（2026-12-19）**：同意，按此方向推进。
2. ~~是否新增默认格式“自动识别”？~~ **已定（2026-12-19）**：做。新增默认格式“自动识别”（`auto`），按 UA 输出对应格式，复用 `client_agent.go` 的识别规则，识别不出时回退到 `uri`；已有订阅格式不变，只在新建、编辑时多一个选项；带 `?target=` 时以 target 为准。
3. ~~首批支持哪些客户端？~~ **已定（2026-12-19）**：一次全加，P2 同时做 Mihomo、URI 列表（Shadowrocket）、Quantumult X、Loon、Stash；矩阵中“待实测”的组合一律先按不支持处理，跳过并给出中文原因，代码留好开关，实测后再打开。
4. ~~`subscription-userinfo` 用累计流量还是按周期？~~ **已定（2026-12-19）**：用订阅累计流量，`total=0`，不加配额字段，不改数据库；有到期日时带 `expire`。
5. ~~是否要做 Mihomo 完整配置模板？~~ **已定（2026-12-19）**：做，`?target=mihomo&profile=1` 输出完整配置，模式与 Surge 模板一致（内置默认 + 可编辑的自定义模板，订阅可选模板），模板管理页泛化为管理 Surge 和 Mihomo，已有 Surge 模板数据和行为不变；Stash 不复用（见 §4.1）。sing-box 完整配置暂不做；“待实测”的能力开关本期一个都不打开。
6. ~~公开下载接口在“无可用节点”时是否保留节点名和原因？~~ **已定（2026-12-19）**：保持现状，不改。
7. ~~后台是否展示二维码和一键导入链接？~~ **已定（2026-12-19）**：“查看链接”弹窗展示二维码和一键导入链接，二维码默认折叠。
8. ~~P4 导入做到什么范围？~~ **已定（2026-12-19）**：只做粘贴文本导入，不拉 URL、不定时刷新，因此不涉及 SSRF；只解析分享链接列表，Clash YAML、Surge `[Proxy]` 留待后续；按地址自动建外部节点服务器；重复节点跳过、不覆盖；确认导入整体回滚（见 §12.4）。

## 12. 粘贴导入外部节点（P4）

### 12.1 输入

- 管理员在节点页点“导入外部节点”，粘贴文本。文本可以是逐行的分享链接，也可以是整段 Base64（v2rayN、Shadowrocket 订阅内容）：整段没有 `://` 且能按标准或 URL-safe Base64（可无填充、可含换行）解出含 `://` 的文本时，按解出的内容解析。
- 上限：文本 256 KiB，非空行 500 行。超出时整个请求返回 400，不做部分解析。
- 忽略空行、`#`、`//`、`;` 开头的注释行；没有 `://` 的其他行（如 Shadowrocket 的 `STATUS=`、`REMARKS=`）标为“无法识别，将跳过”。
- 支持的链接：

| 形式 | 示例 | 说明 |
| --- | --- | --- |
| SS SIP002（Base64 用户信息） | `ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#名字` | 用户信息可为标准或 URL-safe Base64，有无填充均可 |
| SS SIP002（百分号编码用户信息） | `ss://2022-blake3-aes-128-gcm:<psk 百分号编码>@host:443#名字`；整段编码（冒号也写成 `%3A`）同样接受 | SS 2022 按 SIP002 规范使用此形式；用户信息含 `%` 且解码后有冒号时按“加密方式:密码”读取（Base64 不含 `%`） |
| SS 旧式整段 Base64 | `ss://<base64(method:password@host:port)>#名字` | |
| SOCKS5 | `socks5://user:pass@host:1080#名字`、`socks://<base64(user:pass)>@host:1080#名字` | `socks://` 的用户信息可为 Base64（v2rayN）或百分号编码 |
| AnyTLS | `anytls://password@host:443/?sni=example.com#名字` | SNI 取 `sni`，其次 `peer`；都没有且地址是域名时用地址本身 |

- 地址支持域名、IPv4、方括号 IPv6（`[2001:db8::1]:443`）；名字（`#` 之后）按百分号解码，失败时保留原文；名字为空时用“协议 地址:端口”。
- 带 `plugin` 参数的 SS、SS 2022 多用户（`iPSK:uPSK`）、无认证 SOCKS5、加密方式不在本面板支持列表内的 SS，标为“无法导入”并给出原因。
- vmess、vless、trojan、hysteria/hysteria2/hy2、tuic、wireguard、ssr 等其他协议逐行列出，标为“不支持，将跳过”。

### 12.2 服务器归属

- 同一地址（IP 或域名，域名不区分大小写，IPv6 按规范化形式比较）的节点归到同一台服务器。
- 已有**外部节点**服务器的 IPv4、IPv6 或域名等于该地址时复用它；否则新建一台外部节点服务器（落地类型、手动防火墙，与“新建服务器”里选“外部节点”一致）。导入的节点绝不会挂到在线 Agent 或离线管理的服务器上，即使它们的地址相同。
- 新服务器默认名：从该地址下第一个节点名识别出地区时为“地区 地址”（如“香港 1.2.3.4”），否则为地址本身；国家代码取识别出的地区，识别不出时留空，预览中必须填写后才能导入。识别规则：国旗 emoji，常见中文、英文地名，以及作为独立词出现的两位代码（如 `HK`、`JP`，`UK` 视为 `GB`）。
- 预览中管理员可以改新服务器的名称和国家代码，也可以取消勾选单行。

### 12.3 重复与校验

- 地址、端口、协议都相同视为重复：与面板中已有节点（按其发布地址比较）重复时标“已存在，将跳过”；同一次粘贴内重复时，后出现的行标“与第 N 行重复，将跳过”。不会覆盖已有节点。导入的发布地址固定为分享链接中的规范化地址。若多条地址复用同一服务器，按服务器 ID 统一检查端口冲突。
- 外部节点固定单用户、允许直连，与手工录入外部节点的规则一致；预览和确认都复用节点创建的同一套校验（协议与加密方式、端口、名称长度、密码 / PSK 规则、同服务器端口冲突、AnyTLS 域名等），不通过的行标“无法导入”和原因。

### 12.4 接口与事务

- `POST /api/nodes/import/parse`：请求 `{"text": "..."}`，只解析、不写库。逐行返回行号、状态（`create` 将导入 / `duplicate` / `unsupported` / `invalid`）、协议、名称、地址、端口、原因，以及服务器归属（复用的服务器 ID 和名称，或新建服务器的临时键、默认名称和国家代码）。响应不回传密码。
- `POST /api/nodes/import`：请求 `{"text": "...", "lines": [行号...], "servers": {"临时键": {"name": "...", "country": "XX"}}}`。服务端重新解析同一段文本（不信任前端预览结果），只导入勾选且状态为“将导入”的行；任一勾选行在确认时校验失败（包括行号不存在、已重复、不支持或预览后端口被占用），**整体回滚、不写入任何服务器或节点**，返回 409 和逐行原因；全部通过时在一个事务里建服务器和节点，返回新建的服务器和节点，写一条 `node.import` 审计日志。
- 选择整体回滚而不是部分成功：导入是一次性的批量动作，部分成功会留下只有一部分节点的新服务器，管理员很难判断哪些要重导；整体回滚后改正预览里的问题再导一次即可，预览中的重复项默认不勾选。
- 导入的节点立即可以在订阅里选择；外部节点不排队下发任务。
