# 开发交接：v0.2 多后端任务服务

**Neon 从 [T10 结果语义](v0.2-spec.md#t10) 开始。** [v0.1 验收记录](v0.1-acceptance.md) 已核实协议主链路，但 `completed` 不是可用性证明。保留独立 CLI，不把生产迁移、Web UI 或 Telegram 提前纳入本期。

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

## 兼容边界

- 参考实现是工作台 Python 执行器，非机器人本体。计费口径、跨构建兼容、正式迁移等不在通过范围。
- AirportR 4.8.0 发布说明提及 API 4，但所查标签源码只处理 0–3。代码中已按预检阻断 API 4 及未知版本，不会按版本字符串猜测或重发耗流量任务。
- 首版仅正向 API 1/2（0 需显式 `--allow-legacy-v0`）。上行（API 3）、反向（`msr-v1`）、远程订阅、数据库、Telegram、网页和生产迁移分别按路线图分期。
- 按协议独立实现，不依赖原 Koipy 容器。不得提交真实凭据、私有节点、生产报文或完整配置。真实联调、部署和切换需另行授权。
