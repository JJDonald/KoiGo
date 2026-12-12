# KoiGo

KoiGo 是一个用 Go 开发的测速控制中心。目标是让 Telegram 机器人和 Web 工作台共用同一套任务队列、权限和结果，实际测速由已有的 Miaospeed 后端执行。

**当前进度：[v0.1 单后端 CLI 主链路已实测](docs/v0.1-acceptance.md)，下一阶段为 [v0.2 多后端服务](docs/v0.2-spec.md)。节点可用性与协议完成度需分开统计。** 本项目独立开发，不是 Koipy 官方版本或分支。兼容范围以逐项验证结果为准。

## 第一版要做什么？

先做一个命令行工具：选择一个已授权的正向 Miaospeed 后端，提交少量节点，实时显示进度，输出结构化结果，支持中途取消。先验证这条链路，再引入数据库、机器人和网页。

```text
CLI → Go 任务执行器 → Miaospeed（正向 WebSocket）
          ↓
      进度事件与 JSON 结果
```

### 快速开始（离线自检）

```bash
go test -race ./...
go build -o bin/koigo ./cmd/koigo
```

- **[v0.1 CLI 使用与验收状态](docs/v0.1-cli.md)**
- **[开发交接与任务顺序](docs/handoff.md)**
- [Koipy 功能兼容清单](docs/koipy-inventory.md)
- [Miaospeed 协议分析与离线签名样例](docs/miaospeed-protocol.md)
- [迁移差异与验收清单（公开版）](docs/migration.md)
- [路线图与版本验收标准](docs/roadmap.md)
- [架构、任务状态与兼容边界](docs/design.md)
- [开发任务](https://github.com/JJDonald/KoiGo/issues)

## 参与讨论

欢迎在 Issues 中说明后端版本、期望行为和可复现的差异。请用虚构节点及脱敏输出，不要提交订阅链接、机器人令牌、完整配置、用户信息或真实网络地址。第三方脚本、字体及图片不会默认随项目分发。
