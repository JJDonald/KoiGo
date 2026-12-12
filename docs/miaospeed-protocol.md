# Miaospeed 协议分析与 KoiGo 实现约束

2026-12-12｜正向链路为主。证据分为标签源码、文档、离线计算和设计建议；未运行实际后端，未发送真实节点、测速请求或取消帧。版本兼容是按分支和请求结构判断的，不能仅按产品版本排序。

## 1. 版本决策

主参照是 [AirportR/miaospeed 4.8.0](https://github.com/AirportR/miaospeed/releases/tag/4.8.0)，标签解析到 `73799a562b4d6d8601ccd0e2023da5d54325e83a`。发布说明称新增 `Extra`、API v4；该提交 `interfaces/api_request.go` 没有 Extra，配置常量和 `SignRequest` 仅处理 0–3，未知版本分支返回随机值。源码与发布说明冲突，**不能据此认定发布二进制实现或不实现 v4**。需由相应构建的明确协议资料或隔离联调确认。

|请求 API|签名用 Configs|AirportR 标签行为|KoiGo 策略|
|---|---|---|---|
|0、1|基础十项，无 ApiVersion，无上行项|走 V1，未要求首个排队帧|默认 1；0 作为旧输入兼容，不主动选 0|
|2|基础十项后追加 ApiVersion|入队后可收到空记录 Progress；无上行项|首版必须识别；Koipy 文档不允许该版本用 DYNAMIC:ALL|
|3|再追加 UploadURL、UploadDuration、UploadThreading|也可能有排队帧；上行需后端另行开启|单独能力开关，未启用不得把空值当实测零速|
|4 或未知|未证实|不可由 4.8.0 版本号推导|预检阻断，不能轮番改签名重发真实任务|

分支差异：对照 [MiaoMagic](https://github.com/MiaoMagic/miaospeed/tree/763484f832fbbe4d0d00e682af2441d4b5f45595) 的单一 Clone 签名路径与 [ohmycggk v5](https://github.com/ohmycggk/miaospeed-v5/tree/4d2f479fb62647250efb0c287bbed0ada4b004cf) 的多版本路径，后者 `service/server.go` 入队通知条件是 `==2`，而 AirportR 是 `>=2`。客户端不能以“必须收到排队帧”为启动条件，也不能把版本号、API、`Basics.Version` 三者混用。

## 2. 正向生命周期

```text
解析后端配置 → 建立 WS/WSS → 提交一个 JSON 文本请求
  → 后端检查 Challenge、Invoker、测速策略 → 选择队列
  → [排队通知] → 零至多条带 Index 的 Progress → Result
  ↘ HTTP 拒绝 / Error / 超时 / 断线 / 本地取消
```

- URL 由 TLS、address、path 组成，路径和反代前缀不可丢失。默认校验证书，私有 CA、客户端证书和代理是各自的连接选项。网络连通、WS 升级、请求鉴权、允许测速、结果完整是五个不同状态。健康页不能用握手时间代替节点 RTT。
- `Basics.ID` 是调用方标签；标签源码用新生成的 ID 建立队列项，响应 `ID` 来自该项。客户端保存本地任务 ID、后端 ID、连接实例和远端任务 ID，不要求请求 ID 与响应 ID 相等。错误帧可能没有 ID。
- 后端可在同一连接读多个请求，但连接退出会清理关联任务。v0.1 使用一条连接一个执行单元，避免取消串扰。`Queuing` 是后端等待计数快照，不保证是本任务排位；速度与普通连接测试分队列。上行的队列选择与启用开关有关。
- 前端区分拨号超时、空闲超时、总期限、后端 `TaskTimeout`（毫秒）。线程数是单节点测速并发，不是后端并发数。`TaskRetry` 是后端内部重试，不授权客户端自动重新提交。

## 3. 请求结构与签名投影

顺序按目标 Go struct，而不是键名字母序。以下是协议数据而非建议对外暴露的配置模型。

|层|字段（按顺序）|注意|
|---|---|---|
|根|Basics, Options, Configs, Vendor, Nodes, RandomSequence, Challenge|随机串每次生成，非空；Challenge 为字符串|
|Basics|ID, Slave, SlaveName, Invoker, Version|均为字符串；Invoker 是后端认可的调用身份，不是网页用户 UID|
|Options|Filter, Matrices|过滤已在客户端做时 Filter 为空；矩阵数组每项 Type, Params|
|Configs 基础|STUNURL, DownloadURL, DownloadDuration, DownloadThreading, PingAverageOver, PingAddress, TaskRetry, DNSServers, TaskTimeout, Scripts|时长按秒；DNS 字符串数组；脚本数组。数值不写成字符串|
|Scripts 元素|ID, Type, Content, TimeoutMillis|检测脚本示例 Type 为 media，IP 类另有 ip；Content 是内容而非主端文件路径|
|Nodes 元素|Name, Payload|Clash 模式下 Payload 是单个节点的 YAML **字符串**；不能传整个订阅或直接嵌 JSON 对象|

**签名与发送分两步。** 在目标标签中 Clone 系列没有复制 Vendor，因此签名投影中 Vendor 为 `""`，Challenge 同样置 `""`，不是省略字段；线上的节点供应器值为 `Clash`，Challenge 填计算结果。API 1 投影不带版本，发送端可以显式携带 `ApiVersion:1`，Koipy 文档也有直接裁掉版本的实现。API 2/3 按上表取字段，3 即使只测延迟也不能随意省略签名里的上行零值。不要把 V1 的历史空随机串兼容路径用在新任务。

目标序列化器为 jsoniter，紧凑 UTF-8；注意 `&`、`<`、`>` 转义，YAML 换行和脚本内容也是输入。空数组与 null 不同，空字符串与缺键不同；明确 `[]`，不对签名结构滥用 `omitempty`。原始请求体哈希与按 struct 重建的签名不是一回事。

**摘要规则**（`utils/challenge.go`）：先写入签名投影的 JSON 字节。段序列是共享 token 加上外层去空白后按 `|` 分段的 build token。每一轮读取当前 SHA-512 摘要，把“当前段的字节 + 原始摘要字节”继续写入同一个哈希状态；空段按源码占位 `SOME_TOKEN` 处理，不因此允许缺失后端凭据。最后用带 `=` 填充的 URL-safe Base64 编码。不是 HMAC，也不是逐轮重置。签名不提供保密性，需要 TLS。

## 4. 帧解析与结果归并

`SlaveResponse` 包含 ID、MiaoSpeedVersion、Error、Result、Progress；可空字段不能只按键是否存在判断。先看非空 Error，再处理非空 Progress 与 Result。下面是为说明字段而压缩的合成帧。

```json
{"ID":"r1","Progress":{"Index":0,"Queuing":2,"Record":{"Grouping":"","ProxyInfo":{"Name":"","Address":"","Type":""},"InvokeDuration":0,"Matrices":null}}}
```

这是排队通知，**不是节点 0 已完成**。Go 值类型使空 ProxyInfo 仍是有键对象。`Queuing` 可以为 0，且真实首节点的 Index 也是 0。用记录整体是否为零值判断，而不是对象真假或先后顺序。

```json
{"ID":"r1","Progress":{"Index":1,"Queuing":0,"Record":{"ProxyInfo":{"Name":"示例","Type":"Trojan"},"InvokeDuration":103,"Matrices":[{"Type":"TEST_PING_RTT","Payload":"{\"Value\":28}"}]}}}
```

`Progress.Index` 对应请求 Nodes 的零基下标。`Record` 含 Grouping、ProxyInfo、InvokeDuration（毫秒）和 Matrices。后端 Yield 的初始化失败记录可能为 `InvokeDuration=-1`、空矩阵，和排队零值不是一回事。有效响应中的网络失败、未解锁、不支持、解析错误、未收到数据要分开，不能全填 0。

**终帧**：`Result.Request` 回显请求，可能含节点、脚本和其他敏感内容，不能落入普通日志、历史或 SSE。`Result.Results` 是记录数组，不带 Index。源码 `Yield` 在退出时 `results.Push(result)`，容器 Push 用 append，ForEach 返回存储顺序。并行时既不保证输入顺序，也不保证与进度帧到达顺序完全相同。

### 建议归并算法

1. 为每个 `(执行单元, 输入序号)` 创建槽位，保留原始显示名。拒绝越界索引；队列帧只更新等待信息。只有真实节点事件能释放流水线后继。
2. 同一槽位相同事件只统计一次，冲突记录标为待核实；失败结果也要显示节点级原因。不要仅按名称去重。
3. 终帧先与已有结果核对。只有能证明唯一对应才补缺；若目标实现能稳定回显唯一别名，可在隔离环境验证后采用。否则保存未匹配计数并报不完整，不能按数组位置或重名猜测。
4. 例：两个同名节点，1 先完成，0 后完成，终帧为 `[记录1,记录0]`。若只收到进度 1，按终帧下标补 0 会复制记录 1。宁可明确缺一项也不要虚报完整。
5. 用户取消关闭本单元连接；目标服务在读取退出后尝试移除队列项，但无逐任务停止确认。界面标本地取消、远端未确认。无有效结果且异常为 failed，部分有效为 partial；所有槽位齐全但无终帧，保留数据并单独标记终帧缺失。服务端 Error 不得被成功计数吞掉。

## 5. 矩阵与单位

外层 `Matrices[]` 为 Type、Payload，Payload 通常是 JSON 字符串，需二次解析。逐列报告解析错误。下表涵盖 Koipy 文档 20 个预留名及脚本通道；不是所有分支都具备所有项。

|Type|结果口径与限制|
|---|---|
|`TEST_PING_RTT`、`TEST_PING_CONN`|Value 毫秒；TCP 往返和 HTTP 体感分开|
|`TEST_PING_MAX_RTT`、`TEST_PING_MAX_CONN`|最大延迟；后者在所查标签常量被注释且未注册，不能仅凭文档或存在 DS 类型判定可用|
|`TEST_PING_TOTAL_RTT`、`TEST_PING_TOTAL_CONN`|目标 DS 为 Values 数组，不应误按单个累计 Value 解码|
|`TEST_PING_SD_RTT`、`TEST_PING_SD_CONN`|浮点 Value，波动标准差|
|`TEST_PING_PACKET_LOSS`、`TEST_HTTP_CODE`|丢包百分数 0–100，不再乘 100；状态码为 Values 数组|
|`SPEED_AVERAGE`、`SPEED_MAX`、`SPEED_PER_SECOND`|均速、峰值为 uint64 Value；曲线为 Speeds、Average、Max。下载循环按约一秒窗口统计字节，平均值为累计字节除设定秒数。存 B/s，显示 bit/s 才乘 8|
|`USPEED_AVERAGE`、`USPEED_MAX`、`USPEED_PER_SECOND`|上行独立列；Koipy 文档要求支持上行的分支、开启 upload、API 3；不能把无能力结果当 0|
|`UDP_TYPE`|Value 字符串，保留原分类，非布尔|
|`GEOIP_INBOUND`、`GEOIP_OUTBOUND`|Domain、IPv4Stack、IPv6Stack、旧 MainStack；保留多地址及协议族，出口、入口和源地址均按权限脱敏|
|`TEST_HIJACK_DETECTION`|SpeedIP、RealIP；原生矩阵，文档要求后端高于 4.6.2，同样需要脱敏|
|`TEST_SCRIPT`|Params 引用 Scripts.ID；返回 Key、Text、Color、Background、TimeElapsed。名称、类型、超时和脚本实际运行结果分开；找不到 ID 不算检测成功|

Koipy 指令可接受 1–60 秒，AirportR 基础配置 `Check()` 为下载 1–30 秒、线程 1–32、重试 1–10、Ping 样本 1–16、超时 10–10000 ms，越界可回默认。不能假定每条构建路径都会调用同一校验；KoiGo 记录请求值、实际下发值、后端能力来源。标签源码中任一方向线程超过 8 会先做 Ping 再执行其他宏，对照时要对齐线程与测速顺序。

## 6. 反向模式（非首版）

`msr-v1` 是独立的建连协商，不是把正向 URL 倒过来。后端主动连接，hello 携带协议、版本、随机数、时间、签名和可选角色；面板验证并以 ack 确认身份、会话、心跳和连接池能力，拒绝时返回错误。普通 session 随后复用任务协议；control 连接可按 Seq 协调 scale/Pool。不能将控制消息送入节点解码器。需单独验收证书、重连、时钟偏差、连接池和任务隔离。

## 7. 离线复核与放行标准

以下是纯虚构的签名输入，不是可执行的节点配置。示例段为 `example`、`one`、`two`。无末尾换行。V2 在 Scripts 后加 `,"ApiVersion":2`；V3 改为 `,"ApiVersion":3,"UploadURL":"","UploadDuration":0,"UploadThreading":0`。

```json
{"Basics":{"ID":"demo","Slave":"local","SlaveName":"A\u0026B","Invoker":"0","Version":"1.0"},"Options":{"Filter":"","Matrices":[{"Type":"TEST_PING_RTT","Params":""}]},"Configs":{"STUNURL":"","DownloadURL":"","DownloadDuration":3,"DownloadThreading":1,"PingAverageOver":1,"PingAddress":"","TaskRetry":1,"DNSServers":[],"TaskTimeout":3000,"Scripts":[]},"Vendor":"","Nodes":[{"Name":"示例","Payload":"name: 示例\n"}],"RandomSequence":"demo-only","Challenge":""}
```

```text
1 462 RLfOSXrRZZG4vAWlmVdkQcwEN8-lH70fSAWtse0YdkQgGP8RO5Sm_ECqN3lrh_ZAcUddvpY18TOKgLt5B1lNbQ==
2 477 WIKCdBLZa0Z0DKmAXW_M0ygbBzpg8FzOeRLLI7waR-NDrHf99PamU_Fa2itZ0Fho3ae7rl6kdCP4o6tm-SLJbQ==
3 531 5iUiJiyi115rLxT5Z6OXiymMuIVPTDPqKrZ2qMC3XK8sfiJvQw97C5O86M7CCHdKT_Y67QrvosepQk-Li2U_GQ==
```

三行依次是 API、UTF-8 字节数、摘要。

### Go 独立结构体序列化复核记录（2026-12-12）

- 已对照 `json-iterator/go`（`ConfigDefault`、`stream_str.go`）核对字符串转义行为：其 `WriteStringWithHTMLEscaped` 对控制字符、`\"`、`\\`、`\n`、`\r`、`\t`、HTML 字符（`<`、`>`、`&`）、无效 UTF-8（`\ufffd`）及 `U+2028`/`U+2029` 的转义规则与 Go 标准库 `encoding/json` 完全一致；且 `SlaveRequest` 签名结构体不含浮点数或 `map`，字段顺序由结构体声明顺序严格决定。
- `internal/miaospeed/sign_test.go` 已从 Go 结构体独立序列化（非复用预制字节）复现上述 API 1（462 B）、API 2（477 B）、API 3（531 B）及 API 0 兼容路径的精确字节数和 SHA-512 URL-safe Base64 摘要，并覆盖了非 ASCII、脚本内容、空数组（`[]` 而非 `null`）、多行 YAML、HTML 转义、`build token` 空段 `SOME_TOKEN` 与 API v4 拒绝用例。
- **真实验证范围**：目标 4.8.0 的 API 1/2 鉴权、排队、终帧、取消和 API 1 下载结果见[联调验收](v0.1-acceptance.md)。不能由此推断所有构建或计费口径。

**首版放行**：API 1 延迟闭环 → API 2 空排队帧与零号节点 → 同名乱序、重复、缺帧、断线和取消 → 限额下载并核对单位。确认身份、流量预算和版本后才发任务。API 3 上行、API 4、反向连接不得借前两项通过而宣称支持。

## 源码定位（固定提交）

- [interfaces/api_request.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/interfaces/api_request.go)
- [interfaces/api_request_config.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/interfaces/api_request_config.go)
- [utils/challenge.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/utils/challenge.go)
- [service/server.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/service/server.go)
- [interfaces/api_response.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/interfaces/api_response.go)
- [service/testingpollitem.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/service/testingpollitem.go)
- [utils/structs/asyncarr.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/utils/structs/asyncarr.go)
- [interfaces/matrix.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/interfaces/matrix.go)
- [interfaces/matrix_fields.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/interfaces/matrix_fields.go)
- [service/matrices/matrices.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/service/matrices/matrices.go)
- [service/macros/ping/ping.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/service/macros/ping/ping.go)
- [service/macros/speed/speed.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/service/macros/speed/speed.go)
- [interfaces/reverse.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/interfaces/reverse.go)
- [service/reverse.go](https://github.com/AirportR/miaospeed/blob/73799a562b4d6d8601ccd0e2023da5d54325e83a/service/reverse.go)
