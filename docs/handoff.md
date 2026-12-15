# 开发交接：v0.3.5 · 流媒体解锁脚本、拓扑分析与外部图表渲染

## v0.3.5 第一批 M15（A25–A26 第一轮修订 M15-R1 已完成，等待第二轮独立验收）

> **验收与安全边界声明**：本批首轮提交 **`b8a9e48`**（基于 `6a893ad`）经第一轮独立审查（有条件通过，对照上游 Miaospeed `4.8.1` `73799a5`），现已基于修订基线 **`e69f737`** 完成全部 **M15-R1（R1–R3 必改 + N01–N04 小问题）** 修订，完整保留 v0.1–v0.3.4（含 M01–M14）全部功能、权限与安全回归契约，**未越界开发 M16、M17、M18、G 线 Classic 渲染或 v0.3.6**，零 CGO 依赖，测试全程使用合成配置、隔离临时 SQLite 数据库与本机回环（`fakeapi.Server`、合成订阅服务、真实签名校验模拟 Miaospeed API v1/v2 WebSocket 后端），**零真实 Bot Token、零真实订阅、零外网访问、不代表实网联调或生产部署批准**。提交并推送至 `main` 后立即停止等待第二轮独立审查。

|任务|验收标准|当前状态|
|---|---|---|
|M15|A25–A26：上游内置 `gojajs` 资源同步、受控安全装载、GEO `ScriptTypeIP` 与 `ScriptTypeMedia` 严格隔离及单 `ip` 脚本语义、Telegram 检测项按 `rank` 稳定混排多选、Schema `v8 → v9` 脚本清单持久化投影、Miaospeed API v1/v2 真实签名下发、`TEST_SCRIPT` 与脱敏 GEO 归并/清洗/有效状态区分|首轮 `b8a9e48` 有条件通过；**M15-R1（R1–R3 / N01–N04，基于 `e69f737`）已完成**并通过静态检查与 Linux 双 `umask`（`022` / `077`）全量 Race 16/16 回归，**待第二轮独立验收**|
|M16|A27–A28：拓扑聚类（`TopoResultView`）、受信自定义拓扑指令与零时间双次 `DecideFullIP` 完整 IP 视图|**未开始（待 M15 验收后排期）**|
|M17|A29–A30：`tools/koipy-render` Rust 渲染器、`internal/render/extproc.go` 与解锁/拓扑 PNG 渲染|**未开始**|
|M18|A31：`examples/v035-bot-demo`、`docs/v0.3.5-usage.md` 与综合演示|**未开始**|

- **M15 第一轮修订记录（M15-R1，审查对象 `b8a9e48`，修订基线 `e69f737`）**：
  - **R1（`^N/A\d*$` 判为不可用 `script_no_response`）**：[matrix.go](../internal/miaospeed/matrix.go) 新增 `ReasonScriptNoResponse = "script_no_response"`，将归一化后匹配 `^N/A\d*$`（忽略大小写，覆盖 15 个内置脚本的 `N/A` 及 `disney+.js` 的 `N/A1`–`N/A5`）的脚本结果判为 `MatrixQualityNoData` + `script_no_response` 并原样保留 `Text`；`"不解锁"`、`"失败"`、`"失败(IP阻止)"`、`"解锁(US)"`、`"未知"`、`"原生/非原生"` 等目标站结论维持 `MatrixQualityValid`；[quality.go](../internal/task/quality.go) 在 `evaluateCustomUsability` 中按确定优先级输出原因码，确保纯脚本单元全 `N/A` 不可用、至少一个有效结论（含 `"不解锁"`）加 `N/A` 仍可用，含延迟列混合任务判定不变；[view.go](../internal/render/view.go) 在文字视图中原样展示 `N/A`/`N/A1`（不改写为“无数据”）并补充 `script_no_response` → `脚本无响应`。
  - **R2（上游真实 5 字段解码与按脚本生效耗时区分超时/异常）**：[matrix.go](../internal/miaospeed/matrix.go) 删除对上游不存在的 `Timeout`/`Error` 字段的依赖，仅解码 `ScriptTestDS` 真实 5 字段（`Key`、`Text`、`Color`、`Background`、`TimeElapsed`），新增 `ClampScriptTimeoutMs`（按上游 `engine.RunWithTimeout` 钳至 `[1000, 60000]ms`，默认 `10000ms`）与 `DecodeMatrixWithScriptTimeouts`（容差 `ScriptTimeoutToleranceMs = 250ms`）：空 `Text` 且 `TimeElapsed >= 生效超时 - 250ms` 判 `script_timeout`，其余空 `Text` 判 `script_error`，`disney+.js` 真实返回 `"脚本出错"` 维持 `script_error`；[executor.go](../internal/task/executor.go) 与 [merger.go](../internal/task/merger.go) 将请求中每个 `ScriptTypeMedia` 脚本的 `TimeoutMillis` 按 `Key` 透传至解码层；同步将 [m15_script_test.go](../internal/miaospeed/m15_script_test.go)、[m15_script_merger_test.go](../internal/task/m15_script_merger_test.go) 与 [m15_a25_a26_e2e_test.go](../internal/command/m15_a25_a26_e2e_test.go) 中对应超时/异常测试载荷改为上游真实 5 字段空 `Text` + 接近超时/短耗时形态。
  - **R3（上游 Miaospeed GEO 单脚本语义与冲突 Fail-Closed）**：上游 `service/macros/geo/macro.go` 仅取 `Configs.Scripts` 中第一个 `ip` 类型脚本同时用于入口和出口（未下发 `ip` 脚本时由后端使用内置 `DEFAULT_GEOIP_SCRIPT`），**不支持在同一请求中按方向独立注入两个不同 GEO 脚本**。[validation.go](../internal/miaospeed/validation.go) 增加单请求 `ip` 脚本数 `<= 1` 校验；[m15_script_loader.go](../internal/migrate/m15_script_loader.go) 与 [admit.go](../internal/command/admit.go) 实现：同时请求双方向且覆写 SHA256 相同时自动去重仅下发 1 个 `ip` 脚本；双方向覆写内容不同，或仅单侧配置覆写而请求双方向时，在 `Resolve`/`Prepare` 阶段 Fail-Closed 阻断并返回 `script_geo_override_conflict`（诊断提示“后端对入口和出口共用同一个 GEO 脚本”，零外连、零扣额）；仅请求单一方向且配置该方向覆写时行为不变。
  - **N01（脚本超时范围三处对齐）**：[m15_script_loader.go](../internal/migrate/m15_script_loader.go)、[matrix.go](../internal/miaospeed/matrix.go)、报错文案与本交接文档统一对齐上游 `1000–60000ms`、默认 `10000ms`。
  - **N02（KoiGo 侧署名说明）**：保留上游原样 [THIRD-PARTY-LICENSES.md](../resources/THIRD-PARTY-LICENSES.md)，新增 KoiGo 侧脚本归属与许可说明 [resources/scripts/NOTICE.md](../resources/scripts/NOTICE.md)（上游地址、`a1b622bd78c0c5d74f19c7d3ebe015f31018ed75`、上游 `Cargo.toml` MIT 许可声明、全部 17 个文件清单与 Git Blob SHA-1）。
  - **N03（选择器资格缓存，消除重复读盘）**：[resolver.go](../internal/command/resolver.go) 在 `BindExecutionRuntime`/`EnableGojaScripts` 阶段预计算并缓存 `selectableGoja`，[m13_selection.go](../internal/telegram/m13_selection.go) 经 `Resolver.CanSelectGojaScript` 查内存缓存零重复读盘；真正下发前的 `Resolve`/`Prepare`/`Admit` 仍保留实时 Fail-Closed `LoadTaskScripts` 校验。
  - **N04（路线图状态更新）**：仅更新 [docs/roadmap.md](roadmap.md) 中 v0.3.4 行过时的“暂不进入 v0.3.5”状态文字，路线图其余内容未动。
- **上游脚本资源与许可同步**：
  - 从开源仓库 `https://github.com/koipy-org/koipy`（`rust` 分支 `a1b622bd78c0c5d74f19c7d3ebe015f31018ed75`）逐字节同步并校验 17/17 文件 Git Blob SHA-1 至 [resources/THIRD-PARTY-LICENSES.md](../resources/THIRD-PARTY-LICENSES.md)、15 个内置解锁脚本 [resources/scripts/builtin/](../resources/scripts/builtin/)（`Claude.js`、`bilibili.js`、`copilot.js`、`disney+.js`、`dns.js`、`hijack.js`、`iprisk.js`、`netflix.js`、`openai.js`、`spotify.js`、`ssh22.js`、`tiktok.js`、`viu.js`、`wikipedia.js`、`youtube.js`）以及 [resources/scripts/geo/geoip.js](../resources/scripts/geo/geoip.js)，并配套 [resources/scripts/NOTICE.md](../resources/scripts/NOTICE.md)。
  - **上游 `geoip.js` 资产说明**：上游 `a1b622b` 的 `resources/scripts/geo/geoip.js` 为加密/混淆二进制资产（含 NUL 与非 UTF-8 字节），仓库按原样保留同步文件；运行时受控装载器对可下发 `gojajs` 内容强制校验合法 UTF-8 且零 NUL 字节（Fail-Closed 返回 `script_content_invalid_utf8`）。自定义 GEO 覆写脚本须提供明文 UTF-8 JS，并遵守上游后端入口/出口共用单个 `ip` 脚本的约束。
- **A25 受控装载与隔离（`internal/migrate`、`internal/miaospeed`）**：
  - [koipy.go](../internal/migrate/koipy.go)、[m04_scripts_resources.go](../internal/migrate/m04_scripts_resources.go)、[static_catalog.go](../internal/migrate/static_catalog.go) 扩展可选脚本 `timeout` 字段、仅内存持有的 `RawFilePath`/`InlineContent`（`json:"-"`）及 `StaticCatalog.ResourcesRoot`；修正 `isGojaContentFileRef` 先检测 URL Scheme 防止远程地址误判为内联 JS；保留裸 `ResolveChecks`（`allowGoja=false`）100% 兼容 M09 离线边界。
  - 新增纯 Go 零 CGO 受控装载器 [m15_script_loader.go](../internal/migrate/m15_script_loader.go) 及跨平台硬链接检测 [m15_hardlink_unix.go](../internal/migrate/m15_hardlink_unix.go) / [m15_hardlink_windows.go](../internal/migrate/m15_hardlink_windows.go) / [m15_hardlink_other.go](../internal/migrate/m15_hardlink_other.go)：仅允许内联或 `resources_root` 内普通只读文件（支持受控 `/app/resources/...` 容器前缀映射），Fail-Closed 阻断 URL、`..`、未映射绝对路径、符号链接逃逸、硬链接（`Nlink > 1`）、目录/非普通文件、单脚本 `> 256 KiB`、单任务总脚本 `> 1 MiB`、空白/非法 UTF-8/NUL 与越界超时（`< 1000ms` 或 `> 60000ms`，默认 `10000ms`），错误文本零宿主机路径与原文泄露；严格隔离普通 `ScriptTypeMedia`（`script#<idx>`）与 GEO `ScriptTypeIP`（同一请求最多 1 个 `ip` 脚本，由后端入口与出口共用）；预留未实现 `gofunc` 与 `cpython` 保持阻断/`unsupported`。
  - [validation.go](../internal/miaospeed/validation.go) 强化请求校验，拒绝重复 `Script.ID`、非法 `Script.Type`、空脚本内容、`TEST_SCRIPT` 引用 `ScriptTypeIP` 以及同请求超过 1 个 `ip` 类型 GEO 脚本。
- **A25–A26 命令管线、Telegram 多选、Schema v8 → v9 与真实签名下发（`internal/command`、`internal/store`、`internal/scheduler`、`internal/telegram`）**：
  - [migrations.go](../internal/store/migrations.go)、[types.go](../internal/store/types.go)、[store.go](../internal/store/store.go) 实施纯增量事务 Schema 升级 **v8 → v9**，新增 `task_scripts`、`unit_scripts` 与索引 `idx_task_scripts_task_ordinal`、`idx_unit_scripts_unit_ordinal`，100% 兼容 `v1–v8` 历史库升级；`AdmitTask` 原子去重持久化脚本清单与 `ContentSHA256`（SQLite/WAL/SHM 零原始 JS 正文），`GetTaskSnapshot` 按序回读 `UnitSnapshot.Scripts`。
  - [resolver.go](../internal/command/resolver.go)、[prepare.go](../internal/command/prepare.go)、[admit.go](../internal/command/admit.go) 在 `BindExecutionRuntime`/`EnableGojaScripts` 启用已核验 `gojajs` 与普通脱敏 GEO 执行并缓存选择器资格，在 `Resolve` 与抓取前 `Prepare` 双层 Fail-Closed 校验（阻断场景零外部抓取、零配额扣减）；将 `(ScriptID, ContentSHA256)` 纳入幂等哈希；编译 `TEST_SCRIPT` 矩阵、`wireScripts` 与 `scriptManifests` 至 `UnitExecutionSpec`（`PlanPreview` 仅暴露匿名 `script#<idx>`）。
  - [scheduler.go](../internal/scheduler/scheduler.go) 将编译后的 `Scripts` 注入 Miaospeed API v1/v2 `Configs.Scripts` 真实签名下发，并将纯脚本/纯 GEO（无延迟与下载矩阵）单元正确路由至 `task.ModeCustom`。
  - [runtime_assembly.go](../internal/telegram/runtime_assembly.go) 透传 `ResourcesRoot`；[m13_selection.go](../internal/telegram/m13_selection.go) 将可执行内置检测项与已核验 `gojajs`（仅 `ScriptTypeMedia`，走 `Resolver` 资格缓存零重复读盘）按 `rank` 升序稳定混排（自动排除 GEO `ScriptTypeIP`、禁用/阻断、`cpython` 与不支持的 `gofunc`），完整保留多页翻页、跨页保序多选、回显、清空与返回；[m14_render.go](../internal/telegram/m14_render.go) 在 M17 外部图表渲染落地前将含 `TEST_SCRIPT` 或原始 GEO 槽位的单元路由至安全结构化文字视图（不影响延迟/下载 M14 PNG 路由）。
- **A26 `TEST_SCRIPT` / GEO 归并、清洗与视图（`internal/miaospeed`、`internal/task`、`internal/render`）**：
  - [matrix.go](../internal/miaospeed/matrix.go) 新增 `ReasonScriptTimeout`/`ReasonScriptError`/`ReasonScriptNoResponse`、`ClampScriptTimeoutMs`、`DecodeMatrixWithScriptTimeouts`、`SanitizeMatrixText`（剔除 ASCII/C1 控制符、换行/制表符与 Unicode 双向覆盖/隔离/零宽字符并限制字长）、`MissingScriptMatrix` 与幂等 `MaskIP`（防止多层脱敏将 `a.b.*.*` 二次遮蔽为 `***`）；严格按上游 5 字段与脚本生效耗时区分 `script_timeout`/`script_error`、`^N/A\d*$` 判 `no_data`/`script_no_response`，并将明确业务结论（如 `"解锁(US)"`、`"不解锁"`、`"失败"`、`"失败(IP阻止)"`、`"自制(JP)"`、`"未知"`、`"原生"`、`"非原生"`）识别为 `MatrixQualityValid`。
  - [merger.go](../internal/task/merger.go)、[executor.go](../internal/task/executor.go)、[quality.go](../internal/task/quality.go) 按请求 `(MatrixType, Params/Key)` 精确归并多脚本列、透传每脚本 `TimeoutMillis` 并拒绝未请求多余键污染，纯脚本/GEO 任务须至少一个请求脚本给出有效结论（含 `"不解锁"`）才计为 `usable = true`，全 `N/A`/超时/异常/缺失或节点初始化失败严格计为不可用并输出确定性原因码。
  - [view.go](../internal/render/view.go) 扩展 `ScriptColumns`/`ScriptCells` 与脱敏 `GeoInbound`/`GeoOutbound` 展示及中文故障标签；`N/A`/`N/A1`–`N/A5` 照原样展示；纯脚本任务隐藏无意义的 `RTT 无数据 | HTTP 无数据`，非脚本任务输出保持逐字节不变。
- **M15-R1 回归测试与验证结果**：
  - 新增/更新测试：[m15_script_loader_test.go](../internal/migrate/m15_script_loader_test.go)（含 N01 `1000–60000ms` 边界、N02 `NOTICE.md` 与 R3 GEO 单脚本去重/冲突单测）、[m15_script_test.go](../internal/miaospeed/m15_script_test.go)（含 R1 `N/A`–`N/A12`、R2 真实 5 字段耗时超时/异常与 `"脚本出错"`、R3 拒绝双 `ip` 脚本）、[m15_script_merger_test.go](../internal/task/m15_script_merger_test.go)（含 R1 全 `N/A` 不可用、`"不解锁"`+`N/A` 可用、混合延迟+`N/A` 仍可用与 R2 真实空 `Text` 耗时归并）、[m15_schema_v9_test.go](../internal/store/m15_schema_v9_test.go)、[telegram_test.go](../internal/store/telegram_test.go)（`v1–v8 → v9` 全版本增量升级）、[m15_view_test.go](../internal/render/m15_view_test.go)（含 R1 文字视图 `N/A`/`N/A1` 原样输出）、[m15_a25_a26_e2e_test.go](../internal/command/m15_a25_a26_e2e_test.go)（含 API v1/v2 双后端签名校验与篡改反例、R1/R2 真实载荷端到端归并、R3 双方向同内容仅发 1 个 `ip` 脚本、双方向冲突与单侧覆写双方向 Fail-Closed 零外连/零扣额及 DB/WAL 零 JS 正文审计）、[m15_selection_test.go](../internal/telegram/m15_selection_test.go)（含多页 `rank` 混排与 N03 选择器资格缓存+实时下发 Fail-Closed 回归）。
  - 静态检查（Windows + Linux `go1.27.0 linux/amd64`）：`CGO_ENABLED=0 go build ./...` 通过、`go vet ./...` 通过、`gofmt -l cmd internal examples` 为空、`git diff --check e69f737` 无空白问题。
  - Linux 双 `umask` 全量 Race 回归（WSL Ubuntu `go1.27.0 linux/amd64`）：
    - `umask 022`：`go test -race -count=1 ./...` — **16/16 测试包全通过**（5m03s）
    - `umask 077`：`go test -race -count=1 ./...` — **16/16 测试包全通过**（4m31s）
- **明确未覆盖项（留待后续批次）**：M16 拓扑聚类（`TopoResultView`）与完整 IP 渲染/受信自定义拓扑指令；M17 `tools/koipy-render` Rust 渲染器与解锁/拓扑 PNG 输出；M18 `examples/v035-bot-demo` 与 `docs/v0.3.5-usage.md`；v0.3.6 指令；实网联调与生产部署。

## v0.3.4 历史交接（M12–M14 已通过独立验收）

**M12（Issue #25，A15–A17）已于 [`99ec5be`](https://github.com/JJDonald/KoiGo/commit/99ec5be) 通过 Astra 第六轮中期独立验收；M13（Issue #26，A18–A21 文字闭环）已于 [`f5ed2e7`](https://github.com/JJDonald/KoiGo/commit/f5ed2e7) 通过 Astra 第四轮独立验收；M14（Issue #27，A22–A24：延迟与下载基础 PNG、媒体投递及 `v034-bot-demo` 端到端回环演示）已于 [`6a8ac59`](https://github.com/JJDonald/KoiGo/commit/6a8ac59) 通过 Astra 第四轮独立验收（A22–A24 全部通过，M14-R01 至 R09 历轮问题全部关闭，Linux 双 `umask` 全量 Race 16/16，Issue #27 已关闭）。M12、M13、M14 均已分别完成独立验收，现以 `6a8ac59` 为已验收代码基线，准备进入 v0.3.4 综合验收（暂不进入 v0.3.5，不进行实网联调或生产部署）。**

先读 [v0.3.4 开发与验收规范](v0.3.4-spec.md) 第 0–5 节与 **[v0.3.4 统一使用手册与 A15–A24 综合验收索引](v0.3.4-usage.md)**，结合 [M14 使用与端到端演示说明](v0.3.4-m14-usage.md)、[M13 使用与合成演示说明](v0.3.4-m13-usage.md)、[M12 使用说明](v0.3.4-m12-usage.md)、[Koipy 指令与交互](koipy-inventory.md)、[身份权限](v0.3.2-spec.md)、[M09 指令接口](v0.3.3-m09-usage.md)、[任务计划与调度](v0.3.3-usage.md) 和 [HTTP/SSE 契约](v0.2-api.md)。

|任务|交付与验收|开工条件|
|---|---|---|
|M12 · A15–A17|`serve` 可选 Bot 入口、可信身份、基本命令、安全确认更新、本人按钮与会话。用本机 Bot API 替身演示，测速指令止于 M09 候选预览。|**已于 `99ec5be` 通过 Astra 第六轮中期独立验收（A15–A17 全通过，R01–R06 全关闭，Issue #25 已关闭）**|
|M13 · A18–A21|正式配置驱动后端注册、缺项多选补全、受控读取、同一计划确认与准入、共享事件流和队列、取消、撤权、恢复与安全文字结果回传。|**已于 `f5ed2e7` 通过 Astra 第四轮独立验收（A18–A21 全通过，M13-R01 至 R08 全关闭，Issue #26 已关闭）**|
|M14 · A22–A24|延迟与下载基础 PNG、媒体投递及端到端回环演示。|**已于 `6a8ac59` 通过 Astra 第四轮独立验收（A22–A24 全通过，M14-R01 至 R09 历轮问题全关闭，Issue #27 已关闭）**|

- M14 完整保留已验收的 M07、M09、M10、M11、M12（`99ec5be`）与 M13（`f5ed2e7`）全部功能与安全契约，禁止接入真实 Bot Token、真实私人订阅、生产数据库及真实测速后端，不产生实际外部测速流量；测试仅用合成配置、隔离库和本机回环。独立实网联调、真实下载及部署均需另行授权。
- 各任务分别提交 SHA、演示命令、结果、未覆盖项及规范 §5.1 的构建、静态检查和 Linux 双 umask Race 回归。
- **v0.3.4 第一轮综合验收修复（基于 `a4c190b`，`V034-R01` / `V034-R02` 与 M12 演示说明统一）**：
  - **V034-R01（后端配置差异脱敏诊断与维护者可见性）**：`internal/migrate`（`m03_backends_runtime.go`/`static_catalog.go`）向 `StaticBackend` 透传域隔离 `InvokerFingerprint`（零明文身份）及 `TLS`/`SkipCertVerify` 状态；`internal/telegram/runtime_assembly.go` 对 `serve` 与静态目录可比对的 `invoker`、`tls`、`skipCertVerify` 差异发出脱敏 `warning`/`info` 诊断并保持 `serve` 显式配置权威、保留 API 版本与固定下载目标 Fail-Closed 阻断；`cmd/koigo/serve.go`（阻断路径）与 `internal/telegram/service.go`（`NewService` 启动日志 + `RuntimeDiagnostics()`）将全部诊断实际呈现给维护者；同步在 [v0.3.4-usage.md](v0.3.4-usage.md) §1.6 逐项区分强制阻断、脱敏诊断提醒与无法自动核对字段。
  - **V034-R02（首次安装路径转换与完整可复现步骤）**：不改动既有相对 `serve.yaml` 所在目录的路径解析契约，在 [v0.3.4-usage.md](v0.3.4-usage.md) §1.2 补齐从干净检出、编译、持久化全部 8 个环境变量（强调密钥跨启动不变与禁止真实 Bot Token）、复制并转换 `./private/serve.yaml` 路径（`./m14-trial.db`/`./koipy-static.yaml`/`./resources`）、迁移、字体、离线预检启动到优雅退出的完整可复现步骤；同步统一 `examples/v034-m12-bot-demo` 的 `capability_boundary` 描述为实际 `schema v8`。

### v0.3.4 M14 已验收记录（Issue #27 已关闭，基线 `6a8ac59`）

> **验收与安全边界声明**：M14 基础 PNG 渲染、媒体投递、超页按需翻页与 `v034-bot-demo` 端到端回环演示及四轮审阅加固（A22–A24 全部通过、M14-R01 至 M14-R09 历轮问题全部关闭：含 R07-C1/C2 图片/文字/照片降级文档三条路径 2.5 秒跨退避期零旧请求补发与旧按钮永久失效、R08-B 100 长中文节点 `35+15+34+16` 行拆分与 `65→50→16→0` 剩余节点/按钮/正文编号一致、独立 6/54 双后端签名收包与计费、100 节点图片动态重分页、`unknown` 保护、连续限流、错误分类、历史回归及 Linux 双 `umask` 全量 Race 16/16 全部通过）已于 **`6a8ac59`** 正式通过 Astra 第四轮独立验收，Issue #27 已关闭。M12（`99ec5be`）、M13（`f5ed2e7`）、M14（`6a8ac59`）均已分别完成独立验收，准备进入 v0.3.4 综合验收，**暂不进入 v0.3.5**。全部 M14 验收仅基于合成配置、隔离临时 SQLite 数据库与本机回环服务，**零真实 Bot Token、零真实 Telegram、零真实私人订阅、零生产库操作、零实际外部测速流量，不代表实网联调或生产部署批准**。

- **文档与合成样例**：[v0.3.4 M14 使用、字体配置与端到端演示说明](v0.3.4-m14-usage.md) · [v0.3.4 端到端合成演示程序](../examples/v034-bot-demo/main.go)（`go run ./examples/v034-bot-demo`，自动清理 `0700` 临时目录，支持 `--font` / `--out-dir` / `--synthetic-font`）· [M14 合成服务配置示例](../examples/serve-telegram-m14.synthetic.yaml) · [M14 合成 Koipy 样例](../examples/koipy-m14-bot.synthetic.yaml)。
- **渲染内核（`internal/render`）**：
  - `view.go`：PNG 与文字共享单次 `command.SortViewIndices` 排序与统计的只读 `UnitResultView`（含 `DesensitizedViewSummary` 脱敏摘要）、`(unit_id, input_index)` 对齐、默认十进制 `MB/s` 与可选 `Mbps`/`MiB/s`、`SPEED_PER_SECOND` 逐秒样本缺口保留（不填零插值）、`0ms(无效)`/`超时`/`失败`/`冲突`/`缺失` 严格语义区分、空结果或无有效节点（`usable == 0`）拒绝出假绿图自动回退文字、历史查看 `输入序号`/`输入序` 降级、计划与结算费用不一致双列展示、控制符与双向覆盖字符清洗。
  - `font.go`：严格限定在本地 `telegram.resources_root` 内加载 `.ttf`/`.otf`/`.ttc`（阻断 URL、`..`、绝对路径、符号链接逃逸、`> 48 MiB`），启动预检 CJK/ASCII 字形覆盖率拒绝纯西文字体，按像素宽度安全截断 UTF-8 长名并安全替换缺失字形/Emoji。
  - `pool.go` & `png.go` & `route.go`：独立有界绘图并发池、预分配宽高与总像素校验、`max_encoded_bytes` 超限自动折半重分页、纯内存 `png.Encode`（零临时文件、零 `tEXt`/`zTXt`/`iTXt` 元数据块）、`3999`/`4000` 非裁剪 `sendPhoto`/`sendDocument` 路由（兼顾 `W+H <= 10000`、宽高比 `<= 20` 与 10/20 MiB 体积阈值）、固定安全文件名与 `<= 1024` 字符说明。
  - `testfont/synthfont.go`：纯 Go 原创 TrueType CJK/西文合成测试字体生成器，仅用于无系统字体离线单测与无头演示兜底，仓库不随附第三方受版权保护字体。
- **配置、客户端、模拟服务端与 Bot 接入**：
  - `internal/config/telegram_serve.go` 扩展可选 `render_limits.{font_path,mono_font_path,max_encoded_bytes,photo_max_dimension,speed_unit,timezone}` 并严格校验本地相对路径与时区；`internal/command/resolver.go` 更新 `output=image` 基础出图能力标记，保留 `json`/`video`/`realtime` 等既有约束。
  - `internal/telegram/types.go`、`client.go` 新增可选 `MediaBotAPI`（`SendPhoto`/`SendDocument` `multipart/form-data` 上传、PNG 魔数/文件名/说明/大小预检与统一严校验信封，保留 M12 6 方法 `BotAPI` 与 M13 `FileBotAPI` 不变）；`internal/telegram/fakeapi/server.go` 新增默认关闭的 `AllowMedia` multipart 审记与故障注入。
  - `internal/telegram/m14_render.go`、`service.go`、`m13_execution.go`、`session.go`、`commands.go` 接入私聊 PNG 投递（测试群保持零图汇总）、渲染后/429 后实时零时间 M07 复检、`unknown` 零重试/零补发文字、`sendPhoto` 明确拒收单次降级 `sendDocument`、403/失效会话/失效话题止损不改发、超 `max_pages_per_task` 发起人签名按需翻页面板。
- **回归测试**：新增 `internal/render/render_test.go`、`internal/config/m14_examples_test.go`、`internal/telegram/m14_media_client_test.go`、`internal/telegram/m14_acceptance_test.go`（A22–A23 全项）、`internal/telegram/m14_r01_r06_test.go`（第一轮独立验收 M14-R01 至 M14-R06 全部九组独立反例回归）、`internal/telegram/m14_r07_r09_test.go`（第二轮 M14-R02-B/C、M14-R07-A/B、M14-R08、M14-R09、自动首页 `unknown` 诚实提示，以及第三轮 M14-R07-C1/C2 在途 429 退役取消/断连 `unknown` 保持/多任务隔离与 M14-R08-B 长中文文字分片行范围与剩余节点数一致回归）与 `cmd/koigo/serve_telegram_m14_test.go`（正式配置 `koigo serve` PNG 投递与重启 `/status` 零重测查看）。
- **第三轮独立验收修复（基于 `270f925`，M14-R07-C1/C2、M14-R08-B）**：
  - **M14-R07-C1 / C2（分页退役独立可取消操作生命周期）**：为每个 `resultPager` 建立独立的 `opCtx`/`opCancel` 生命周期（派生自 `s.retryCtx`）；`retireResultPager`（失权、抑制、过期、目的地损毁或停机清理）立即触发 `opCancel()`，在 `< 1ms` 内终止已在途的 `deliverPNGPageWithRetry`、`sendTextPageDeliveryWithRetry` 429 退避等待及 `runResultPagerEditRetryLoop` 面板编辑退避，并在每次实际上传、重试与照片降级文档前同时核验操作有效性与实时零时间 M07 授权，即使原等待期限结束前重新授权也绝不再自动发送任何页面；对明确 429 后因退役停止的页面记为 `suppressed`，同时实际 HTTP 外发保持独立 `s.outboundCtx` 使已在途断连/超时仍诚实记为 `unknown`，且互不影响其他任务或正常重试。
  - **M14-R08-B（文字分片精确行范围、剩余节点数与按钮/正文编号统一）**：`internal/render/view.go` 新增 `TextPageSlice`、`FormatUnitTextPageSlices` 与 `FormatUnitTextSliceChunks`，为每个完整行文字分片保留顺序逻辑页码 `PageNum` 与精确 `[RowStart, RowEnd)`，统一使用 `FormatPageLabel`（如 `第 1 页（行 1-35/100）`、`第 2 页（行 36-50/100）`、`第 3/4 页（行 51-84/100）`、`第 4/4 页（行 85-100/100）`），消除错位的“第 1 页（文字分片 2/2）”/“第 3 页（文字分片 2/2）”；`resultPageItem` 统一保存 PNG 与文字分片的 `[RowStart, RowEnd)`，修复 `remainingRowsLocked` 在待发项为文字分片时误把剩余页数显示为节点数的问题，并使分页面板“下一待加载”、按钮页码、剩余节点数与实际正文编号 100% 一致。
- **第二轮独立验收修复（基于 `21ee59d`，M14-R02-B/C、M14-R07-A/B、M14-R08、M14-R09 及自动首页 `unknown` 诚实提示）**：
  - **M14-R02-B（跨后端限流耗尽状态向上传播）**：`deliverUnitResultDM` / `deliverUnitPNGPagesDM` / `deliverUnitTextPagesDM` 返回结构化 `unitDeliveryResult`，在任意单后端 429 重试耗尽时立即终止外层多后端自动投递循环（不切换至下一后端、不立即发送溢分页提示），严禁绕过 `retry_after`。
  - **M14-R02-C（全部上传入口统一退避与实时权限检查）**：按需分页的 `Load` / `Retry` / `Skip` 全部统一核验 `mediaRateLimitUntil`（及 `runResultPagerAction` 入口二次兜底）与实时零时间 M07 授权，杜绝跳过动作绕过 429 退避期限，覆盖第 3/4 次等待期间撤权与自然到期。
  - **M14-R07-A / R07-B（失权与抑制退役旧分页、释放缓存并禁复活/虚假加载）**：新增 `retireResultPager` 在确认失权（撤权/到期）、429 等待后抑制或检测到 SQLite 既有 `suppressed` 收据时立即从 `resultPagers` 移除（`ActiveResultPagerCount` 归零）并释放缓存视图；`handleResultPagerCallback` 在应答“正在加载”前预检 SQLite `suppressed` 收据，`session.go` 对已退役 `pg_` 令牌诚实引导至新 `/status` 入口，禁止虚假加载、禁止复活旧按钮、禁止盲目补发。
  - **M14-R08（动态重分页非误导页码展示）**：`PagePlan`/`RenderedPage` 新增 `TotalUncertain`，图面页眉/页脚、Telegram `caption`、文字回退与未渲染 PNG 分页面板共享 `FormatPageLabel`/`FormatResultCaptionForPage`；存在未渲染后续行时展示不误导的当前页与行范围（如 `第 1 页（行 1-50/100）`、`第 2 页（行 51-75/100）`），末页行集闭合时展示准确总页数（如 `第 3/3 页（行 76-100/100）`），绝不重复上传已发图片。
  - **M14-R09（严格照片格式降级白名单）**：将 `isExplicitPhotoFormatRejection` 收敛为明确 400 照片/图像格式错误白名单（`PHOTO_INVALID_DIMENSIONS`/`PHOTO_SAVE_FILE_INVALID`/`PHOTO_EXT_INVALID`/`PHOTO_CROP_SIZE_SMALL`/`PHOTO_TOO_BIG`/`IMAGE_PROCESS_FAILED` 等），并将 `CHAT_RESTRICTED` 等权限受限 400 归入 `isDestinationBrokenError`，阻断非照片 400 误降级 `sendDocument`。
  - **自动首页 `unknown` 诚实提示**：保持 `unknown` 计入自动页预算与零盲重发，溢出时将诚实 `unknown` 说明写入分页面板，无溢出时发送不含结果行表的脱敏状态提示引导 `/status`。
- **第一轮独立验收修复（基于 `0988076`，M14-R01 至 M14-R06）**：
  - **M14-R01-A / R01-B（统一编码字节上限重分页与完整行文本拆分）**：`internal/render/png.go` 新增 `PlanSlicePagination`/`RepaginateFromIndex`，`internal/render/view.go` 新增 `FormatUnitTextSlicePages`（按完整行边界拆分至多个 `<= 4096` 字符分片，零行截断、零静默丢行）；`internal/telegram/m14_render.go` 将自动投递与按需翻页统一收口至共享的 `prepareUnitPageForDelivery`，后续页与按需页同样执行 `max_encoded_bytes` 折半重分页与完整行文本分片，每条发出消息独立登记 SQLite 投递记录。
  - **M14-R02（429 重试耗尽严禁降级 `sendDocument` 或绕过退避）**：`deliverPNGPageWithRetry` 与 `sendTextPageDeliveryWithRetry` 显式区分 429 耗尽与 `isExplicitPhotoFormatRejection`（仅限明确 400 图片格式拒收）；429 耗尽记录 `rate_limited` + 未来 `retry_not_before` 并立即停发，绝不改走 `sendDocument` 或绕过 `retry_after`。
  - **M14-R03-A / R03-B / R03-C（非阻塞按需分页状态机、可见按钮一致性与失败恢复）**：移除跨 I/O 的 `opMu`，改用短锁 `busy` 标志 + 后台协程使 429 等待期间二次点击 `< 5ms` 应答（R03-A）；分页按钮显式绑定 `(unitIdx, pageIdx)`，`deliveredRev`/`deliveredActions` 仅在 `EditMessageText` 成功后推进，编辑 429 走统一 `editRateLimitUntil` + 后台定时重试，退避期内点击可见旧按钮绝不误发下一页或提前重试编辑（R03-B）；页面明确 `failed`（或 429 耗尽）时更新面板提供 `重试本页`（`allowRetryFailed=true` 且受 `mediaRateLimitUntil` 约束）与 `跳过本页，加载下一页`，同时严格保留 `unknown` 零盲重发（R03-C）。
  - **M14-R04（`unknown` 计入自动页预算）**：自动发送循环在 `TelegramDeliverySent` 与 `TelegramDeliveryUnknown` 两种结果下均扣减 `remainingAutoPages`，`max_pages_per_task=1` 且第一页 `unknown` 时不再自动续发第二页。
  - **M14-R05（不可用节点置尾排序）**：`internal/render/view.go` 仅对 `Status == "completed" && Usable` 的槽位填充排序指标指针，下载任务按 RTT/HTTP 排序时 `usable=false`（如 `zero_download`）严格排在所有正常可用节点之后。
  - **M14-R06（运行时视图全量审计、过期分页自动回收与路线图同步）**：`ServiceOptions` 新增 `OnUnitViewRendered`、`PagerTTL`、`PagerReapInterval`，启动后台定时回收器自动清理无人点击的过期 `resultPager` 与 `statusPanel`；`examples/v034-bot-demo` 改为捕获真实运行时渲染视图并与 SQLite 槽位/输入索引/快照归属逐项核对，补齐收据表统计、回调耗时、各 API 调用次数、`callback_data` 负载、`events` 与原始 DB/WAL/SHM 字节零泄露审计；同步更新 `docs/roadmap.md`。

### v0.3.4 M13 已验收记录（Issue #26 已关闭，基线 `f5ed2e7`）

> **验收与安全边界声明**：M13 文字闭环实现及四轮审阅加固（A18–A21 全部通过、M13-R01 至 M13-R08 全部关闭，含回复来源隔离、敏感草稿释放、统一面板限流与进度合并、真实远端排队语义、撤权抑制后零自动补发、`/status` 刷新限流保活、运行中任务卡统一追踪器刷新及 `/status` 查看进度全路径实时鉴权与动态快照重建，独立 6/54 实际签名收包与费用结算及 Linux 双 umask 全量 Race 15/15 全部通过）已于 **`f5ed2e7`** 正式通过 Astra 第四轮独立验收，Issue #26 已关闭。全部 M13 验收仅基于合成配置、隔离临时 SQLite 数据库与本机回环服务（`fakeapi.Server`、合成订阅 HTTP 服务、模拟 Miaospeed API v1/v2 WebSocket 后端），**零真实 Bot Token、零真实私人订阅、零生产库操作、零实际外部测速流量，不代表生产上线或实网联调批准**。M14 开发必须完整保留 M12 与 M13 已验收的全部功能与安全契约。

- **文档与合成样例**：[v0.3.4 M13 使用与端到端合成演示说明](v0.3.4-m13-usage.md) · [M13 端到端合成演示程序](../examples/v034-m13-bot-demo/main.go)（仓库根目录直接运行 `go run ./examples/v034-m13-bot-demo`，自动清理 `0700` 临时目录，退出码 `0`）· [M13 合成服务配置示例](../examples/serve-telegram-m13.synthetic.yaml) · [M13 合成 Koipy 目录样例](../examples/koipy-m13-bot.synthetic.yaml)。
- **正式配置、对齐与 Schema v8**：`internal/config/telegram_serve.go`（`default_ping_url`、`default_download_url`、`subconverter.*` 严格要求不透明 `tg:<id>`）、`internal/telegram/runtime_assembly.go`（`ValidateRuntimeAlignment` 精确 ID 对齐与冲突启动前阻断、`BuildAdmitPolicy`、`BuildSubconverterPolicy`，绝不用 `expected_bot_id` 替换后端 `invoker`）、`internal/store/migrations.go` / `store.go` / `telegram.go`（纯增量 schema v8，新增 `task_id` 列、`idx_telegram_session_receipts_task` 与独立 `telegram_result_deliveries` 投递状态表，`task_active`/`task_terminal` 跨重启不失效、不被回收，`FindTaskByIdemHash`）、`cmd/koigo/serve.go`（生产默认启用正式 M13 执行链路，M12 回归测试显式保留 `telegramPreviewOnly`）。
- **受控 `getFile` 与 A18–A19**：`internal/telegram/types.go`、`client.go`、`identity.go`、`fakeapi/server.go` 扩展可选 `FileBotAPI`（`getFile` + 有界流式 `DownloadFile`，保留 M12 6 方法 `BotAPI` 不变与禁重定向/TLS/脱敏）；`internal/telegram/m13_selection.go` 与 `internal/command/admit.go`（`LookupCommittedByKey`）实现 3+ 页跨页保序后端多选、检测/排序兼容补全、`output=json` 守卫、单快照受控 `Prepare`、§3.2.5 脱敏确认页（`6 节点单元 / 54 工作单元`）、确认后不可变 `Admit`（整单健康检查、并发双击/重复更新/确认与取消交错/提交未知对账/同键重放 `0/0` 与双快照 `ErrIdempotencyConflict`）。
- **共享调度、事件流与 A20–A21**：`internal/telegram/m13_execution.go`、`session.go`、`commands.go`、`service.go` 接入共享 `scheduler.Scheduler`（`sequential`/`pipeline`/`concurrent`）、真实 `UnitDispatchStates` 与远端 `unit.queue`、先订阅 `events.Broker` 再补齐 SQLite（支持 `Overflow` 重订阅、裁剪游标重置与订阅前已完成任务、节流单调编辑与终态覆盖）、全阶段取消（`Prepare` / 排队 / 运行中）、实时零时间 M07 复检（确认前、锁等待跨到期、每页结果前、429 等待后到期抑制，且再授权不自动补发）、独立 `telegram_result_deliveries`（403 投递失败不影响任务终态或重测）、十进制 `MB/s` 与有据 `原序号`/`输入序` 安全文字结果，以及重启后私聊 `/status` 找回与显式零重测查看持久化结果。
- **第一轮独立验收修复（M13-R01 至 M13-R06）**：
  - **M13-R01（回复来源隔离）**：`internal/telegram/identity.go` 新增 `ExtractReplyContextDetailed` 与 `effectiveMessageThreadID`，严格绑定回复消息发起人（`From.ID`）、聊天（`Chat.ID`/`Type`）、有效话题（严格区分 `0` 与非 `0`，如普通私聊 `0` vs 话题 `77`、话题 `88` vs `77`）、可访问性及有效候选内容；`internal/telegram/commands.go` 对无效/越界回复直接阻断且绝不回退到位置参数、同名私人规则或 URL（`getFile`/下载/订阅/转换器全为 `0`）。
  - **M13-R02（敏感输入释放）**：`internal/telegram/session.go` 拆分 `clearDraftSensitiveInputsLocked()` 与会话销毁；草稿提交（进入 `task_active`/`task_terminal`）、取消、失败或过期时即刻清空 `m13RawCommand`、`m13ReplyCtx`、`m13ReplyDocs`、`m13Selection`、步骤候选映射与 `m13ConfirmLogicalKey`，`PreparedPlan` 在活跃读取者归零后清空，同时完整保留任务进度、取消、显式查看与快照证明（`m13TaskSnapshotRef`/`m13TaskIndexMap`）。
  - **M13-R03（统一面板限流与进度合并）**：`panelSession` 新增统一 `panelRateLimitUntil` 与 `panelLastEditAt`，覆盖首次任务编辑、自动进度、手工刷新、通用延迟重试与终态摘要；新提交任务首编辑不启动 M12 通用重试循环，自动进度与终态摘要共享同一限流截止时间与节流基准（无 429 时严格遵守 `progress_min_interval`，终态覆盖积压进度但绝不绕过明确 429，零重复终态编辑）。
  - **M13-R04（真实远端排队语义）**：`internal/telegram/m13_execution.go` 按 SQLite 持久化字段 `queuing` 解析 `unit.queue` 并展示真实远端排队数（`远端排队 N`），在 `queuing <= 0`、`slot.updated`、`unit.finished`、已有完成槽位或终态时立即清除旧排队提示，不虚构本地排队名次。
  - **M13-R05（抑制后零自动补发终态）**：新增 `isM13TaskPanelDeliveryBlocked` 结合内存不可逆抑制标记（`m13TaskDeliverySuppressed`/`m13TaskTerminalDelivered`）与持久化 `telegram_result_deliveries` 双重核查；已抑制结果绝不被通用面板重试、进度更新、终态刷新或手工刷新自动恢复，重新授权后仅允许本人经 `/status` 明确请求查看。
  - **M13-R06（`/status` 刷新限流保活与重试）**：`statusPanel` 分离 `deliveredRev`/`deliveredActions` 与待投递 `nextRev`，先诚实应答“正在刷新任务列表…”，仅在 `EditMessageText` 验证成功后推进可见版本；遇到 429 时保留可见按钮不失效并按 `retry_after` 后台复核实时 M07 权限后自动重试恢复。
- **第二轮独立验收修复（M13-R07 及来源读取期撤权文案修正）**：
  - **M13-R07（运行中任务卡手动刷新统一追踪器化）**：[session.go](../internal/telegram/session.go) 与 [m13_execution.go](../internal/telegram/m13_execution.go) 将运行中任务卡 `[刷新]` 意图统一交由任务单通道追踪器 `runTaskTracker` 与共享执行原语 `executeM13TaskPanelProgressEdit` 序列化处理——按钮应答返回后、获取 `editMu` 锁后且实际 `EditMessageText` 前强制重查实时零时间 M07 授权（覆盖撤权与授权到期，**R07-A**）；每次在 `editMu` 内实时读取 SQLite 最新快照并通过 `updateTaskSnapshotMonotonicLocked` 严格保持事件序号单调，杜绝旧快照回写（**R07-B**）；手动刷新遇 429 后保持 `m13TaskManualRefreshWanted` 并自动挂载 `retry_after` 定时器，不依赖后端新事件即期满复核权限/终态/快照恢复且幂等容忍 `message is not modified`（**R07-C**）。
  - **来源读取期撤权提示修正**：[commands.go](../internal/telegram/commands.go) 与 [m13_selection.go](../internal/telegram/m13_selection.go) 新增 `formatSanitizedPrepareRejection`，在 `Prepare` 阶段来源读取开始后发生撤权或拒阻时准确提示“已停止处理，未创建任务”，不再误报“未读取外部来源”。
- **第三轮独立验收修复（M13-R08 及同源外发路径加固）**：
  - **M13-R08-A（首次与重试外发全路径实时复核）**：[service.go](../internal/telegram/service.go) 将 `sendTextMessageWithRateLimitRetry` 重构为基于 `sendDynamicTextMessageWithRateLimitRetry` 的统一引擎，在无历史退避记录的**首次发送前**、动态读库构建后及每次 429 重试前均无条件执行 `recheckAuth`（覆盖撤权与授权到期）；同步加固 `stActInspect`、`stActViewResult`、`stActRefresh`、`attemptRefreshStatusPanelOnce`（持 `editMu` 读库后再复核）、`handleM13TaskViewResultAction`、`sendOrEditDeliveryWithRetry` 及 `m13_selection.go` 交互步骤回调应答后的实时权限校验，并修正 `stActRefresh` 的 `remRL` 单调时钟读取。
  - **M13-R08-B（动态任务进度实时重建与终态防回退）**：[m13_execution.go](../internal/telegram/m13_execution.go) 改造 `stActInspect` 与 `handleStatusCommand` 接入动态构建回调，每次实际发送前现读 SQLite 最新快照与实时调度状态；若等待 `answerCallbackQuery` 期间任务已进入终态则据实发送基于最新快照的简明 `【任务已结束】` 提示（绝不发送旧“运行中”进度或自动重发整套报告），若 429 重试等待期间已进入终态则直接舍弃过时的运行中重试消息。
- **回归测试**：新增 `internal/config/m13_examples_test.go`、`internal/store/telegram_test.go`（`TestSchemaV8TaskIDAndResultDeliveries`）、`internal/telegram/runtime_assembly_test.go`、`internal/telegram/m13_file_client_test.go`、`internal/telegram/m13_acceptance_test.go`（A18–A21 全项）、`internal/telegram/m13_r01_r06_test.go`（M13-R01 至 M13-R06 六项独立反例）、`internal/telegram/m13_r07_test.go`（M13-R07A/B/C 与来源读取期撤权文案）、`internal/telegram/m13_r08_test.go`（M13-R08A/B 四组独立反例、授权到期、429 动态重建及同源 `/status` 入口回归）与 `cmd/koigo/serve_telegram_m13_test.go`（正式配置驱动 `koigo serve` 端到端与对齐冲突熔断）。

### v0.3.4 M12 已验收记录（Issue #25 已关闭，基线 `99ec5be`）

> **验收与安全边界声明**：M12 实现及六轮审阅加固（A15–A17 全部通过、R01–R06 全部关闭，含第五轮 R06-A3 跨回复类型 429 截止时间统一加固，SQLite schema 保持增量 v7 零结构变更、100% 无损兼容 v1–v6 升级，连续两次限流、两次异常退出、双向权限切换及 Linux 双 umask 全量 Race 15/15 通过）已于 **`99ec5be`** 正式通过 Astra 中期独立验收，Issue #25 已关闭。全部 M12 验收仅基于合成配置、隔离临时库与 `127.0.0.1` 本机回环 Bot API 替身，**未接入真实 Telegram 或生产环境，不代表生产上线或实网联调批准**。M13 开发必须完整保留 M12 已验收的全部功能与安全契约。

- **文档与合成样例**：[v0.3.4 M12 使用与回环演示说明](v0.3.4-m12-usage.md)（已同步 §1.3 启动边界、schema v4 → v5 → v6 → v7 增量升级、R01–R06 及 R06-A1/R06-A2/R06-A3/R06-B/R04-B 说明）· [M12 本机回环演示程序](../examples/v034-m12-bot-demo/main.go)（仓库根目录直接运行 `go run ./examples/v034-m12-bot-demo`，自动清理 `0700` 临时目录，退出码 `0`）· [M12 合成服务配置示例](../examples/serve-telegram-m12.synthetic.yaml) · [M12 合成 Koipy 目录样例](../examples/koipy-m12-bot.synthetic.yaml)。
- **A15 启动与隔离**：`internal/config/telegram_serve.go` 与 `internal/config/serve.go` 定义默认关闭的严格 `telegram` 配置契约、环境变量隔离密钥、分域 HMAC（绝不从 Bot Token 派生）、M08 关闭时独立隔离库校验及后端可选能力字段；`internal/store/telegram.go` 与增量 schema v4 → v5 → v6 → v7 新增脱敏游标、四类收据表与普通回复发送退避表 `telegram_send_backoffs`（v6 增量添加 `telegram_origin_receipts.retry_not_before` 与 `RecordTelegramOriginPreDeliveryFailure`，v7 新增独占 `rate_limited` 投递态、`RecordTelegramOriginRateLimited`、`TransitionTelegramOriginToInFlight`、`Get/Upsert/DeleteTelegramSendBackoff` 以及 R06-A3 统一原语 `GetEffectiveTelegramSendBackoff`、`ClearTelegramOriginSendBackoff` 与跨表原子迁移/单调 `MAX`，`TryClaimTelegramOriginReceiptWithLegacyScopes` 原子兼容真实 v4 升级库历史孤儿会话）；`internal/telegram/client.go` 与 `service.go` 实现受限 6 方法 Bot API 客户端（零 `deleteWebhook`/`setMyCommands`/`getFile`、禁 3xx 重定向、校验 `ok` 信封、显式区分 `ErrUncertainResponse`/`FromTelegramEnvelope`/`IsExplicitTelegramRejection` 并严格核验 `sendMessage`/`editMessageText` 返回的 `message_id` 与 `chat.id`）、`Service.Start` 只读 Bot 预检阶段 Fail-Closed 零写拒启与有序停机；`cmd/koigo/serve.go` 复用单实例锁、单次共享 `RecoverOnStartup` 与既有服务生命周期。
- **A16 身份与命令**：`internal/telegram/identity.go`、`entities.go`、`commands.go` 实现无损 64 位大 UID / 负群 ID / 话题提取与 **R01 私聊话题（`message_thread_id`）全链路隔离**（出站回复、私聊 `/id`、按钮绑定与待补充文本输入匹配）、严格 `from` 归属（阻断匿名管理员 `sender_chat`、频道、其他 Bot 与转发伪造）、UTF-16 实体切片与 `@ownbot`/`@otherbot`/`@ownbot?d=8` 处理、`/start`、游客与授权动态 `/help`、私聊/群聊隐私边界 `/id`、脱敏 `/version`/`/about`、纯文本 `text_only` `/notice` 及 M09 候选预览（管理员不可读他人私人规则，群聊私人规则引导私聊且不自动私发）。
- **A17 更新、会话与 R02–R06 加固**：`internal/telegram/poller.go`、`session.go`、`commands.go`、`service.go` 与 `internal/telegram/fakeapi` 实现单一长轮询协程、**R02 延迟连续前缀确认与非终态（`in_flight`/`accepted`）启动回卷恢复（`MinIncompleteTelegramUpdateID`、零更新明文）**、**R05 长时静默（默认 `>= 7d`）请求前主动 `offset=0` 重锚与首个收敛连续前缀直接锚定（即使低位已含终态收据，跨 >100 批绝不回跳旧高游标，零预投递丢弃、零负 offset）**、**R06-A1 预览面板 429 等待前原子持久化独占 `rate_limited` + 真实壁钟 `retry_not_before`（先于日志与等待落盘，支持单次与双重 `os.Exit` 异常退出恢复、活体等待竞争拒绝、重启后无条件四重守卫复检 + `TransitionTelegramOriginToInFlight` 消除 `T±0.5ms` 边界；同时对 HTTP 在途崩溃 `pending` 严格失效为 `restart_invalidated` 并在重投时诚实落盘 `delivery_unknown` 零盲重发）**、**R06-A2 普通命令回复统一跨重启 `retry_after` 持久化（`telegram_send_backoffs`，绝不污染 `telegram_origin_receipts`/`telegram_session_receipts`，异常退出与优雅停机安全，授权门控回复等待后实时零时间 M07 复检，完成后自动清理且不阻塞跨批次无关回调）**、**R06-A3 同原始消息跨回复类型（面板 ↔ 普通拒绝文本）429 `retry_not_before` 统一与废弃草稿退役（沿用 schema v7：方向 1 经只读 `GetEffectiveTelegramSendBackoff` 遵守原面板截止时间并在发送拒绝文本后经 `ClearTelegramOriginSendBackoff` 原子退役废弃 `rev=1 failed` 草稿为 `rev=2/expired/suppressed/retry=0` 防再授权复活；方向 2 经 `TryClaimTelegramOriginReceiptWithLegacyScopes` 原子迁移 `telegram_send_backoffs` 至独占 `rate_limited` 并删退避行、遵守剩余等待与实时撤权抑制；跨表写入单调 `MAX` 防缩短，双方向均覆盖优雅停机、真实子进程 `os.Exit(0)` 与 `<500ms` 跨批次非阻塞回调）**、**R06-B 单轮询有序滑动窗口（有界 `40ms → 80ms` 探查、零忙轮询、静默跳过已跟踪更新、不越过未完成头部确认，彻底解除跨批次 `429` 等待对无关用户 `< 500ms` 按钮应答的阻塞）**、`update_id`/`callback_query.id`/业务逻辑键三层独立去重与 **R03 跨重启原子原始消息去重及真实 v4 → v7 升级库历史孤儿保护（兼容 v4 归零私聊话题且保 v5–v7 隔离、区分已确认/已失效/投递前显式 4xx 失败/`delivery_unknown` 及有界清理）**、**R04 / R04-B 严格三态投递分类与消息身份双层核验（`ErrUncertainResponse`/200 `result:null`/200 `result:{}`/缺失或错配 `message_id`/`chat.id`/非 JSON 代理 429/5xx 网关错误/EOF 一律归为 `delivery_unknown`，零盲重发、零替代面板，后续点击先于版本检查返回诚实锁定提示）、诚实即时 `<1s` 回调应答（`正在更新面板…`）、显式 429 合并面板编辑恢复与不可恢复显式 4xx 失败单次替代面板/安全退出**、`<= 64` 字节签名不透明回调令牌、3 页交互面板、错人/旧版/跨话题拒绝（原面板零变更）、并发双击单胜者 CAS（止于 `confirmed_preview`，“暂未提交”）、同用户并行独立会话、同库重启失效与 7 表面零明文泄露审计（`tasks=0`、`quota_daily=0`）；另含独立测试断言边界修正：`internal/migrate/m06_acceptance_test.go` 改为按动态阻断发现项匹配 `target_locked`（无 M06 生产逻辑改动）。

## v0.3.3 历史交接（M09–M11 已通过综合独立验收）

**`760050e` 已通过 Astra 第四轮综合独立验收，A07–A14 全部通过，R01–R04 全部关闭。** 保留准入与认领实时验权、后端端点指纹、单快照 DNS、请求幂等和历史重放契约。只有实际执行的快照标识相符才复用完整预览；其他情况从持久化成本恢复摘要，不带入未执行快照的节点和 DNS。

[v0.3.3 规范](v0.3.3-spec.md) · [使用与演示](v0.3.3-usage.md) · [M09 专项说明](v0.3.3-m09-usage.md)。本阶段起始代码基线 `dcfa15a`，规范提交 `8fd7c9f`，M09 中期验收提交 `d513463`。

1. **M09（Issue #22，已于 `d513463` 通过 Astra 第三轮中期独立验收，A07–A08 PASS）**：
   - `internal/migrate/static_catalog.go` 与 `internal/command`（`types.go`、`sort.go`、`parser.go`、`resolver.go`、`m09_a07_a08_test.go`）：完成配置驱动命令注册、静态模板与本人加密私人规则双路径大小写隔离、M07 零时间实时鉴权、严格显式来源选择校验与回复候选为空阻断（R01）、`PlanPreview` 与 `TextReplyContent()` 业务正文分离及 `output`/`SourceKind` 白名单先行防原文泄露（R02）、`/speed` 矩阵继承优先级（R03）、单次解码与 9 种排序别名及离线合成演示 [examples/m09-resolve-demo/main.go](../examples/m09-resolve-demo/main.go)。
   - **留待 M17 衔接记录（自定义完整 IP 拓扑指令）**：保持仅内置 `CommandKindTopo`（`/topo`、`/analyze`）触发 M07 `DecideFullIP`，显式绑定双 GEO 的自定义模板指令继续保守拒绝完整 IP，留待 M17 引入受信专用拓扑指令分类后统一对齐。
2. **M10（Issue #23，提交 `e280bcc`，A09–A10 完成）**：
   - `internal/access/telegram.go`：向 `TelegramPolicy` 补齐默认关闭的订阅与 Sub-Store 许可字段并接入 `buildPrincipal`。
   - `internal/importer/subconverter.go`：实现外部 Subconverter 四重门控（默认禁用、仅支持 `$Host/$Port/$Target/$EncodedURL` 单次编码、真实 query 键 `target` 检查、私人规则默认禁止转发、内置模式显式 `unsupported`）、复用生产 SSRF 校验传输层与重定向目的地白名单、不支持文档类型检测（`age`/`http://`/直链 URI）及安全订阅 DNS 提取（`ExtractSafeSubscriptionDNS`）。
   - `internal/command/prepare.go`、`internal/command/m10_a09_a10_test.go` & `internal/importer/subconverter_test.go`：实现显式单快照 `Prepare` / `PrepareWithLocalNodes`、`PreparedPlan` 禁止直接 JSON 序列化与 `ClearSensitive()`、读取前/中实时 M07 鉴权复检、RE2 先包含后排除保序重名过滤与原始序号映射、过滤前硬上限与过滤后策略上限独立校验及 A09–A10 回环计数与零泄露回归。
3. **M11（Issue #24，A11–A14 完成）**：
   - `internal/store`（`grants.go`、`types.go`、`store.go`）：抽取事务内共享 `lookupTelegramGrantStateTx`（零重入锁、先读授权行再取真实 UTC 时间），为 `AdmitTask` 补齐每单元独立配额 `AdmitUnitSpec`（复用既有 schema v3）与实时鉴权检查，新增 `ClaimUnitWithAuth` 与 `AbortQueuedUnitsForAuth`。
   - `internal/scheduler/scheduler.go`：修正基线三处限制（每单元独立时长/线程、直接投影可执行矩阵含 `UDP_TYPE`、逐后端独立 `DNSServers`）；实现事件驱动 `sequential`、`pipeline`（仅在 SQLite 提交首个真实节点槽位后单次放行，排队帧/重复帧/终帧/取消/鉴权中止/停机/存储故障绝不误放行；`waiting_predecessor`/`waiting_capacity` 零占槽）与 `concurrent` 三种调度模式；认领阶段实时验权失败零拨号、一次释放预留配额并保留已完成单元；100% 兼容 v0.2 Bearer HTTP v1 路径。
   - `internal/command/admit.go`、`internal/command/resolver.go`、`internal/command/m11_a11_a14_test.go`：实现 `BuildUnitPlans` 与 `Admit`（混合 API v1/v2 签名收包、固定下载 URL 覆盖 `speedFiles`、API v2 禁用 `DYNAMIC:ALL`、显式空 `dnsServer: []` 与缺失分离及订阅 DNS 注入/非法回退诊断、精确 6/54 计额、主体隔离幂等与写锁跨自然到期首次拒绝回归）。
   - 端到端交付：[examples/v033-e2e-demo/main.go](../examples/v033-e2e-demo/main.go) 与 [docs/v0.3.3-usage.md](v0.3.3-usage.md)，干净临时目录覆盖试迁移、选择补全、过滤、预览、提交、真实回环 API v1/v2 签名收包、`ping`/`speed` 双模式与配额回读、跨用户拒绝、同主体重放、SQLite/WAL/stdout 零明文审计与三档能力表。
4. 验收仅使用合成配置、临时隔离库与本机回环，未启用真实 Bot，未接入生产或真实订阅。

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
