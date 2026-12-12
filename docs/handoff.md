# 开发交接：v0.3.1 · Koipy 配置只读预检

**Neon 先读 [v0.3.1 开发规范](v0.3.1-spec.md)，只做 M01–M05。** M01 → M02/M03/M04 → M05。按 [GitHub Issues](https://github.com/JJDonald/KoiGo/issues?q=is%3Aissue+v0.3.1) 分项提交，完成后停下等待独立验收。只用合成数据，不改旧文件、不开 Bot、不写数据库、不接入生产。

v0.2 基线 `242b5bd` 已通过独立离线验收及限定范围双后端延迟联调。Sub-Store 经过筛选转接，未验生产直连；运行取消不代表远端确认。此前开发说明保留作历史参考。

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
