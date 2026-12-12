# 开发交接：v0.3.3 · 指令、订阅与多后端任务构建

**M09（Issue #22）已完成本地与 Linux 双 umask 回归，现停止开发，等待 Astra 中期独立验收（未提前进入 M10、M11）。**

先读 [v0.3.3 开发与验收规范](v0.3.3-spec.md)、[M09 指令解析与预览使用说明](v0.3.3-m09-usage.md)，结合 [Koipy 指令与规则](koipy-inventory.md)、[预检说明](v0.3.1-usage.md) 和 [M07 权限接口](v0.3.2-management-api.md) 核对。已验收代码基线为 `dcfa15a`（规范提交 `8fd7c9f`）。

1. **M09（Issue #22，已完成第一轮 R01–R03 修复，等待 Astra 第二轮中期独立验收）**：
   - `internal/migrate/static_catalog.go`：从 M01–M04 抽取只读静态目录 `LoadStaticCatalog` / `LoadStaticCatalogBytes` 与共享 `ResolveChecks`（排除 `admin`/`user`/`inviteGroup` 与全部私人 URL，保留 20 项官方预留检测项与 M04 统一 `rank` 稳定混排、`topo`/`analyze` 同族状态及保守 `pipeline` 调度解析）。
   - `internal/command`（`types.go`、`sort.go`、`parser.go`、`resolver.go`、`m09_a07_a08_test.go`）：交付完全配置驱动的 `bot.commands[]` 注册（零硬编码）、静态模板与本人加密私人规则双路径精确区分大小写隔离、M07 零时间透传实时鉴权（含受控锁等待跨到期回归与 `DecideFullIP` 独立裁决）、严格区分无选择与显式来源选择并逐项核对当前候选集合（含空主机 `https://` 拒绝，R01）、`PlanPreview` 与 `TextReplyContent()` 业务正文分离且 `output` 白名单先行校验防配置原文/大小写归一化泄露（R02）、按规范 §5.1 修正 `/speed` 矩阵继承顺序为 `query > template > personal_rule > entry_default` 并保留无矩阵完整 6 项含 `UDP_TYPE` 及 `/topo` 独立方向与隐私约束（R03）、Koipy 原生查询/位置参数单次解码与别名保序去重、`d=61` 越界忽略告警 / `d=45` 及线程超限阻断（绝不静默截断）、9 种排序别名/中文名及纯结果视图稳定排序、`CapabilitySummary` 四维能力区分与深拷贝隔离。
   - **留待 M17 衔接记录（自定义完整 IP 拓扑指令）**：M09 仅对内置 `CommandKindTopo`（`/topo`、`/analyze`）触发 M07 `DecideFullIP`，显式绑定双 GEO 的自定义模板指令当前保守按普通命令拒绝完整 IP；M17 接入前须定义受信的专用拓扑指令分类并与 M07 `AllowedFullIPCommands` 严格对齐，严禁放宽普通拓扑权限或仅按指令名/任意 GEO 检测项/白名单外别名直接放行。
   - 离线合成交付：[examples/koipy-m09-resolve.synthetic.yaml](../examples/koipy-m09-resolve.synthetic.yaml)、[examples/m09-resolve-demo/main.go](../examples/m09-resolve-demo/main.go) 与 [docs/v0.3.3-m09-usage.md](v0.3.3-m09-usage.md)。未拉取订阅、未修改调度器、未启动 Telegram 机器人、未触碰生产环境。
2. **M10 → M11（暂未开始，等待 M09 中期验收通过后推进）**：中期验收通过后，依次交付受控输入与过滤（A09–A10）、逐后端任务计划和三种调度模式（A11–A14）。分别提交，完成后等待综合验收，不提前进入 v0.3.4。
3. 仅使用合成配置、临时隔离库与本机回环，不启用真实 Bot，不接入生产或真实订阅。交付边界是任务构建与执行，不是机器人交互或绘图。

## v0.3.2 历史交接（M06–M08 已通过综合独立验收）

**`dcfa15a` 已通过 Astra 第四轮综合独立验收，A01–A06 全部通过。** 详见 [v0.3.2 开发规范](v0.3.2-spec.md)、[M06 使用、迁移与恢复说明](v0.3.2-m06-usage.md)、[M07/M08 身份与门户管理 API 说明](v0.3.2-management-api.md)、[存储契约](v0.2-storage.md) 和 [迁移差异](migration.md)。基线 `2c43050` 已通过 v0.3.1 第二轮独立只读验收，M06 提交 `1b77f05` 已通过 Astra 第二轮中期独立验收（A01–A04 全通过）。本阶段全部验收仅使用合成输入、临时隔离库与本机回环，**不代表已批准导入生产或真实门户已无缝接入**。

1. **M06（Issue #19，已通过 Astra 中期独立验收，基线 `1b77f05`）**：已交付 `koigo migrate plan` / `koigo migrate apply`、独立双密钥 AES-256-GCM 加密与分域 HMAC、schema v2 → v3 增量事务升级（兼容原生 v0.2 且不向 `serve` 新增强制密钥）、全派生路径（含 `-journal`/`.lock`/`-wal`/`-shm` 及硬软链接别名与游离侧车文件）冲突保护、35 项规则 `RuntimeConfig` 全量无损映射与 `legacy_limits` 隔离、`m06-v2`/`format_version=2` 旧有损批次版本隔离、独占锁与单事务回滚/可识别空库安全续跑/`commit_unknown` 核对指引，A01–A04 全部通过。
2. **M07（Issue #20，已通过 A05，含排队跨到期首次读取）**：已交付 `internal/store/grants.go`（零缓存实时只读授权查询、单事务单主体授权变更、区分有效期内续期与失效/自然到期后重授并在失效重授或撤权时同事务清除残留 `full_ip`、仅本人活跃私人规则解密、加密元数据校验）与 `internal/access/telegram.go`（无损 64 位个人 UID/负群 ID 解析、四类身份隔离、`TelegramPolicy` 默认拒绝不放宽、完整 IP 独立 Fail-Closed 判定含 UTC `now >= expires_at` 边界与默认关闭管理员豁免）；配套 A05 及 R01 自然到期/续期/旧收据重放/重启回归测试。
3. **M08（Issue #21，已通过 A06，含事务内到期判定）**：已交付 `internal/management`（独立本机回环监听器、默认关闭、独立环境 Bearer 令牌与 6 项细粒度 scope、严格禁止复用任务 API 令牌/旧管理密码/查询参数、无 CORS、`Cache-Control: no-store`、零敏感日志）并接入 `internal/config/serve.go` 与 `cmd/koigo/serve.go`（显式绑定已初始化隔离库、启动前只读预检与加锁后复检、单实例独占 `.lock`、协调优雅停机）；提供 `POST /management/v1/grants/{lookup,change,receipt}`、无阻断试迁移合成样例 [examples/koipy-trial-migrate.synthetic.yaml](../examples/koipy-trial-migrate.synthetic.yaml)、服务管理合成示例 [examples/serve-management.synthetic.yaml](../examples/serve-management.synthetic.yaml)、已在干净临时目录端到端实跑通过的演示文档与完整 A06/R01/R02 回归测试。明确声明新接口需门户侧适配，不模拟旧门户整份配置读写。
4. 全程仅用合成输入、临时隔离库与本机回环。不连接生产、不改旧门户、不启动机器人、不使用真实数据。

## v0.3.1 历史交接（M01–M05 已通过独立只读验收）

v0.2 基线 `242b5bd` 已通过独立离线验收及限定范围双后端延迟联调。Sub-Store 经过筛选转接，未验生产直连；运行取消不代表远端确认。此前开发说明保留作历史参考。

## v0.3.1 开发进度（M01–M05 已完成 R01–R07 原生格式修复，第二轮独立验收通过）

> 离线单元测试、竞态检查与 Koipy 2.x 原生拼写合成示例验证已完成，详见 [v0.3.1 使用说明与问题码表](v0.3.1-usage.md)；仅使用合成输入且严格只读离线，**不代表真实验收或生产迁移批准**，未提前进入 v0.3.2。

|任务|已交付模块|状态与判据|
|---|---|---|
|[M01 (#14)](https://github.com/JJDonald/KoiGo/issues/14)|`internal/migrate`（`diag.go`、`yamlutil.go`、`koipy.go`、`check.go`）、`cmd/koigo/migrate.go`|离线完成（含 R01/R02 原生字段层级补齐）：覆盖 16 个 Koipy 顶层段及原生字段（`bot-token`/`api-id`/`api-hash`/`autoResetCommands`/`echoLimit` 浮点、`slaveConfig.speedScheduling`/`healthCheck`/`option.apiVersion`/`option.dnsServer`、`caCertFile`/`clientCertFile`/`clientKeyFile`/`mtls`/`reverse*`、上传参数、`subconverter`/`subscription.age`/`webapi`/`image`）；对象级安全阻断同步反映到计数与预览；坏 YAML/重复键安全退出 1 且零原文泄露；只读目录零副产物；兼容 v0.1/v0.2 CLI。|
|[M02 (#15)](https://github.com/JJDonald/KoiGo/issues/15)|`internal/migrate/m02_users_rules.go`|第一轮独立验收通过：无损 `int64` 大 UID 与负群号建模、admin/user 跨角色去重保权、邀请群不授一般权限、空 admin 不自动认主；规则精确匹配（精确重复阻断、大小写冲突警告不合并、四类归属隔离、跨主体同 URL 不合并）；`bot.commands` 仅按 `rule` 显式绑定（普通指令不升级）、带 URL 规则未经许可阻断、同名邀请按钮覆盖、`topo/analyze` 关联。|
|[M03 (#16)](https://github.com/JJDonald/KoiGo/issues/16)|`internal/migrate/m03_backends_runtime.go`|离线完成（含 R01/R02/R03/R07 修复）：按 Koipy 原生层级读取 `option.apiVersion`、`option.dnsServer`、`speedScheduling`、`healthCheck` 与顶层冲突检测；缺省 `invoker` 仅依据旧 Bot token 结构判断可派生性（不再误判为 admin）；仅正向 API v1/v2 支持，反向 `reverse: true`/`msr-v1`、缺 `token`、`mtls` 不全与 API v2 `DYNAMIC:ALL` 精确阻断；区分原配置显式上限与目标执行服务参考策略上限。|
|[M04 (#17)](https://github.com/JJDonald/KoiGo/issues/17)|`internal/migrate/m04_scripts_resources.go`|离线完成（含 R04/R05/R06 修复）：`gojajs` 原生 `content` 自动区分文件路径与内联代码并走 `--resources` 根内只读/防逃逸校验；完整识别全部 20 个官方预留名称（分开标记“不支持执行”与“不认识名称”）、严格校核 `gofunc` 合法性、实现内置与 JS 统一 `rank` 稳定混排且 GEO 双方向独立分离；按字段类型校验 `image.pixelThreshold`、`speedFormat`、`invert` 及 `image.color` 结构化对象与 `delay`/`speed` 数组。|
|[M05 (#18)](https://github.com/JJDonald/KoiGo/issues/18)|`internal/migrate/m05_preview.go`、`examples/koipy-check-{ok,blocked}.synthetic.yaml`、`docs/v0.3.1-usage.md`|离线完成（含 R01–R07 原生样例与回归）：按命令序号输出脱敏静态预览（含统一混排预留标识/匿名脚本引用、区分规则值/后端默认值/策略上限/未选后端，选择未定不编造参数、节点数、流量与费用）；交付 Koipy 2.x 原生拼写的正常（exit 0）与含阻断（exit 2）合成示例、完整问题码表与零泄露回归。|

## v0.2 历史交接

- [分阶段任务与验收标准](v0.2-spec.md)：T10 → T03/T09 → T01 → T02 → T04 → T05/T06 → T07 → T08。按 T 编号和依赖推进，非 GitHub issue 序号。
- [HTTP 与 SSE](v0.2-api.md) · [SQLite 与恢复](v0.2-storage.md) · [GitHub 任务](https://github.com/JJDonald/KoiGo/issues)。先交付本地输入闭环，阶段提交附回归证据。v0.2 文档是开发要求，不表示服务已实现。
- 开发和 CI 仅使用合成输入与本地回环服务，任何真实后端、订阅、测速、部署或切换单独授权。

## 建议阅读顺序

1. [v0.1 CLI 使用与验收说明](v0.1-cli.md)：命令用法、输出契约、退出码与验收矩阵。
2. [路线图](roadmap.md)与[架构草案](design.md)：首版 CLI 的职责、状态和验收。
3. [Miaospeed 协议](miaospeed-protocol.md)：结构顺序、签名投影、帧、单位和合成摘要。
4. [迁移差异](migration.md)：读写边界、真实兼容风险、切换条件。
5. [Koipy 功能盘点](koipy-inventory.md)：30 个主命令及配置、权限、回调。分期为建议，不表示首版范围扩大。

## 首轮开发进度

|任务|已交付模块|状态与判据|
|---|---|---|
|[#1 协议核实](https://github.com/JJDonald/KoiGo/issues/1)|`internal/miaospeed`（`types.go`、`sign.go`、`validation.go`、`matrix.go`、`frame.go`）|离线完成：从 Go 结构体独立生成 JSON 并复现 462/477/531 字节与三组摘要；验证 `encoding/json` 与 `jsoniter.ConfigDefault` 字符串转义一致；预检阻断 API v3/v4 及未知版本。API 1/2 已在目标构建实测。|
|[#2 执行器](https://github.com/JJDonald/KoiGo/issues/2)|`internal/miaospeed/client.go`、`redact.go`；`internal/task`（`types.go`、`merger.go`、`executor.go`）|离线与 Mock WS 完成：支持正向 WS/WSS（默认校验证书、支持自定义 CA/mTLS/HTTP 代理）、排队不计数、同名不合并、重复去重与冲突标记、终帧乱序不按索引/重名猜测回填、全槽位缺终帧单独标记、Error 不被吞掉、取消即释放连接并标 `remote_cancel_confirmed=false`。|
|[#3 CLI](https://github.com/JJDonald/KoiGo/issues/3)|`internal/config`、`cmd/koigo`、`examples/*.synthetic.yaml`|离线与 Mock WS 完成：接受本地私有配置与已解析节点，拒绝远程订阅 URL；`stdout` 纯 JSON、`stderr` 实时进度（text/jsonl）；凭据与代理口令脱敏、默认脱敏 IP。真实延迟与下载范围见验收记录。|

## v0.2 开发进度（基线 242b5bd）

> 离线单测、竞态检查与本机回环 Mock 验证已完成，详见 [v0.2 使用与迁移说明](v0.2-usage.md)。限定联调范围见页首，不代表生产上线批准。

|任务|已交付模块|状态与判据|
|---|---|---|
|[T10 (#4 · P0)](https://github.com/JJDonald/KoiGo/issues/4)|`internal/miaospeed/matrix.go`、`internal/task/quality.go`|离线完成：逐指标 `quality`/`quality_reason`、按模式 `usable`（双零延迟与零速均不计有效、合法 `0%` 丢包与不解锁保持有效）、独立 RTT/HTTP/下载有效均值与排行（无有效返回 `null`），保留 v0.1 `SlotStatus` 与 CLI 退出码。|
|[T03 (#5 · P0)](https://github.com/JJDonald/KoiGo/issues/5)|`internal/store`（纯 Go `modernc.org/sqlite` + 进程文件锁）|离线完成：WAL/`synchronous=FULL`/单写连接、版本化原子迁移与回滚、7 张契约表与索引、启动恢复（`queued`/`running` 收敛且释放保留配额、终态不变、零自动重发）、原始库/WAL 零敏感泄露验证。|
|[T09 (#6 · P0)](https://github.com/JJDonald/KoiGo/issues/6)|`internal/access`、`internal/store` 配额事务|离线完成：环境令牌常量时间 SHA-256 匹配、缺失启动失败、主体后端/模式/并发/队列/日配额硬限制、跨主体隔离（404）、默认脱敏视图。|
|[T01 (#7 · P0) & T02 (#8 · P0)](https://github.com/JJDonald/KoiGo/issues/7)|`internal/scheduler`、`internal/events`|离线与 Mock WS 完成：唯一后端注册（仅正向 API 1/2）、全局/每后端/每主体三重并发限制、主体轮转防队头阻塞、无 DB 事务覆盖网络耗时、T02 业务终态聚合（`succeeded`/`partial`/`failed`/`cancelled`/`interrupted`）、排队取消零拨号、运行中取消保留已收槽位且 `remote_cancel_confirmed=false`。|
|[T04 (#9 · P0) & T05 (#10 · P0)](https://github.com/JJDonald/KoiGo/issues/9)|`internal/config/serve.go`、`internal/api`、`cmd/koigo/serve.go`|离线与回环完成：`koigo serve --config` 启动恢复与优雅停机、HTTP v1 全路由（严格 JSON、1 MiB 限额、先鉴权幂等再拉取、HMAC 主体游标、无 CORS）、后置提交 SSE（`Last-Event-ID`、先订阅后读库、过期 `reset`、204 终态、心跳、慢读者有界断开不阻塞执行器）。|
|[T06 (#11 · P1)](https://github.com/JJDonald/KoiGo/issues/11)|`internal/health`、`internal/scheduler`|离线与回环完成：默认关闭、独立管理禁用/健康/最近任务状态、仅受限 WS 握手不发任务、3 败隐藏/2 胜恢复、`auth_error` 需人工核查、不可用队列单元失败且不自动改投。|
|[T07 (#12 · P1)](https://github.com/JJDonald/KoiGo/issues/12)|`internal/importer/policy.go`、`subscription.go`|离线与回环 TLS 完成：默认关闭、主体+管理员源白名单、HTTPS/禁重定向/10s/解压后 2 MiB（防 gzip 炸弹）、DNS 全记录公网校验与 IP 直连、统一节点危险选项与公网/受控域名后缀策略、整单拒绝零副作用零泄露。|
|[T08 (#13 · P1)](https://github.com/JJDonald/KoiGo/issues/13)|`internal/importer/substore.go`、`cmd/koigo/serve.go`|离线与回环完成：默认关闭、可替换 `SubStoreAdapter` 接口、预授权资源别名与环境认证头只读 GET、接入统一节点过滤与容量限制、失败零任务/配额副作用、关闭时 `inline` 路径正常。|

## 兼容边界

- 参考实现是工作台 Python 执行器，非机器人本体。计费口径、跨构建兼容、正式迁移等不在通过范围。
- AirportR 4.8.0 发布说明提及 API 4，但所查标签源码只处理 0–3。代码中已按预检阻断 API 4 及未知版本，不会按版本字符串猜测或重发耗流量任务。
- 首版仅正向 API 1/2（0 需显式 `--allow-legacy-v0`）。上行（API 3）、反向（`msr-v1`）、远程订阅、数据库、Telegram、网页和生产迁移分别按路线图分期。
- 按协议独立实现，不依赖原 Koipy 容器。不得提交真实凭据、私有节点、生产报文或完整配置。真实联调、部署和切换需另行授权。
