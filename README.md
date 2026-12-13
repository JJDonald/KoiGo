# KoiGo

KoiGo 是一个用 Go 开发的测速控制中心。目标是让 Telegram 机器人和 Web 工作台共用同一套任务队列、权限和结果，实际测速由已有的 Miaospeed 后端执行。

**当前阶段：[v0.3.4 Telegram 测试机器人](docs/v0.3.4-spec.md)** · **[v0.3.4 统一使用手册与验收索引](docs/v0.3.4-usage.md)** · [开发交接](docs/handoff.md) · [M12 使用说明](docs/v0.3.4-m12-usage.md) · [M13 使用与合成演示说明](docs/v0.3.4-m13-usage.md) · [M14 使用与端到端演示说明](docs/v0.3.4-m14-usage.md)。第一批 **M12（Issue #25，A15–A17）** 已于 [`99ec5be`](https://github.com/JJDonald/KoiGo/commit/99ec5be) 通过 Astra 第六轮中期独立验收；第二批 **M13（Issue #26，A18–A21）** 已于 [`f5ed2e7`](https://github.com/JJDonald/KoiGo/commit/f5ed2e7) 通过 Astra 第四轮独立验收；第三批 **M14（Issue #27，A22–A24：延迟与下载基础 PNG 渲染、媒体投递、`3999/4000` 路由、超页按需翻页及 `v034-bot-demo` 端到端回环演示）** 已于 [`6a8ac59`](https://github.com/JJDonald/KoiGo/commit/6a8ac59) 通过 Astra 第四轮独立验收（A22–A24 全部通过，M14-R01 至 R09 历轮问题全部关闭，Linux 双 `umask` 全量 Race 16/16，Issue #27 已关闭）。M12、M13、M14 均已分别完成独立验收，现以 `6a8ac59` 为基线进入 **v0.3.4 综合独立验收**（暂不创建 Tag/Release，暂不进入 v0.3.5）。全程仅用合成数据、隔离库与本机回环，未批准接入真实 Telegram、实网联调或生产部署。

[v0.3.3 指令、订阅与多后端任务构建](docs/v0.3.3-spec.md) 已于 [`760050e`](https://github.com/JJDonald/KoiGo/commit/760050e) 通过第四轮综合独立验收（M09–M11，A07–A14 全通过，R01–R04 全部关闭）。[使用与演示说明](docs/v0.3.3-usage.md)

[v0.3.2 隔离试迁移、Telegram 身份与门户授权接口](docs/v0.3.2-spec.md) 已通过综合独立验收（`dcfa15a`，A01–A06）。[v0.1 单后端 CLI](docs/v0.1-acceptance.md) 已实测，[v0.2 多后端服务](docs/v0.2-usage.md) 已通过独立离线验收及限定范围双后端延迟联调，[v0.3.1 只读预检（M01–M05）](docs/v0.3.1-usage.md) 已通过两轮真实配置独立只读验收。本项目独立开发，不是 Koipy 官方版本或分支。兼容范围以逐项验证结果为准；离线/回环测试通过不等于生产上线批准或真实门户无缝接入。

## 架构概览

v0.1 提供独立 CLI（`koigo run/validate/version`），v0.2 在保持 CLI 完全兼容的基础上新增单实例多后端服务（`koigo serve --config <private-file>`），直接复用 Go 执行器包、SQLite 持久化、主体鉴权配额、共享并发调度、后置提交 SSE 流以及默认关闭的 P1 健康探测与受限导入器：

```text
HTTP v1 / SSE API ──▶ 主体鉴权与配额 ──▶ SQLite (WAL) + 后置提交事件流
                                              │
CLI / 共享并发调度器 ──▶ Go 任务执行器 ──▶ Miaospeed（正向 API 1/2）
```

### 快速开始（离线自检）

```bash
go test -race -count=1 ./...
go vet ./...
go build -o bin/koigo ./cmd/koigo
```

- **[v0.3.4 统一使用手册、完整配置指南与 A15–A24 综合验收索引](docs/v0.3.4-usage.md)** · **[v0.3.4 端到端合成演示](examples/v034-bot-demo/main.go)**
- **[v0.3.4 M14 基础 PNG 出图、媒体投递与端到端演示说明（A22–A24）](docs/v0.3.4-m14-usage.md)** · **[M14 合成服务配置示例](examples/serve-telegram-m14.synthetic.yaml)** · **[M14 合成 Koipy 样例](examples/koipy-m14-bot.synthetic.yaml)**
- **[v0.3.4 M13 完整文字闭环与端到端合成演示说明（A18–A21）](docs/v0.3.4-m13-usage.md)** · **[M13 端到端合成演示](examples/v034-m13-bot-demo/main.go)** · **[M13 合成服务配置示例](examples/serve-telegram-m13.synthetic.yaml)** · **[M13 合成 Koipy 样例](examples/koipy-m13-bot.synthetic.yaml)**
- **[v0.3.4 M12 Telegram 适配与本机回环演示说明（A15–A17）](docs/v0.3.4-m12-usage.md)** · **[M12 本机回环演示](examples/v034-m12-bot-demo/main.go)** · **[M12 合成服务配置示例](examples/serve-telegram-m12.synthetic.yaml)** · **[M12 合成 Koipy 样例](examples/koipy-m12-bot.synthetic.yaml)**
- **[v0.3.3 完整使用与三模式调度说明（M09–M11）](docs/v0.3.3-usage.md)** · **[A14 端到端离线回环演示](examples/v033-e2e-demo/main.go)**
- **[v0.3.3 M09 指令解析、规则组合与脱敏预览说明](docs/v0.3.3-m09-usage.md)** · **[M09 合成配置示例](examples/koipy-m09-resolve.synthetic.yaml)** · **[离线解析演示](examples/m09-resolve-demo/main.go)**
- **[v0.3.2 隔离试迁移与恢复说明（M06）](docs/v0.3.2-m06-usage.md)** · **[M07/M08 身份与门户管理 API 说明](docs/v0.3.2-management-api.md)** · **[M08 合成配置示例](examples/serve-management.synthetic.yaml)**
- **[v0.2 本地服务使用、字段迁移与信任边界](docs/v0.2-usage.md)** · **[合成服务配置示例](examples/serve.synthetic.yaml)**
- **[v0.2 任务规格与验收标准](docs/v0.2-spec.md)** · [HTTP 与 SSE 契约](docs/v0.2-api.md) · [SQLite 与恢复设计](docs/v0.2-storage.md)
- **[v0.1 CLI 使用与验收状态](docs/v0.1-cli.md)** · [v0.1 实测验收记录](docs/v0.1-acceptance.md)
- **[开发交接与任务顺序](docs/handoff.md)**
- [Koipy 功能兼容清单](docs/koipy-inventory.md)
- [Miaospeed 协议分析与离线签名样例](docs/miaospeed-protocol.md)
- [迁移差异与验收清单（公开版）](docs/migration.md)
- [路线图与版本验收标准](docs/roadmap.md)
- [架构、任务状态与兼容边界](docs/design.md)
- [开发任务](https://github.com/JJDonald/KoiGo/issues)

## 参与讨论

欢迎在 Issues 中说明后端版本、期望行为和可复现的差异。请用虚构节点及脱敏输出，不要提交订阅链接、机器人令牌、完整配置、用户信息或真实网络地址。第三方脚本、字体及图片不会默认随项目分发。
