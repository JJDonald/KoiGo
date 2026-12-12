# Koipy 功能兼容清单 · KoiGo 设计输入

2026-12-12｜范围：Koipy 2.x 公开功能、配置及对接契约。不是已实现列表。旧 GitBook 标注已迁移，现站 2.1.X 更新页最上方仍是 2026-08-30 的 2.1.0-dev，不能据此推断某个闭源镜像的补丁行为，也不能证明作者已停更。

**分期建议**：A＝v0.1 协议；B＝v0.2 任务服务；C＝v0.3 机器人与迁移；D＝v0.4 展示与管理；E＝另行评估；X＝不照搬。权限列是原产品语义，收紧项另列。资料索引见末尾。

## 1. 指令与权限

按官方总览逐项展开为 30 个主命令（5 游客、11 用户、14 管理员），另列别名；菜单按钮、历史名称不重复计数。

|权限|命令与别名|行为与验收重点|期|
|---|---|---|---|
|游客|`/help`|按已启用命令生成帮助；固定菜单不等于授权|C|
|游客|`/version`|版本、构建信息，显示自身版本|C|
|游客|`/id`|发起者 UID 与会话 ID 分开|C|
|游客受限|`/subinfo` `/traffic` `/流量查询`|链接流量信息；未配置 HTTP 代理时拒绝游客；规则名需授权且有权读取|C|
|游客|`/about`|项目与第三方许可，不复制原品牌声明|C|
|用户|`/test`|链接、规则、回复消息或文档；选择后端、排序、矩阵，支持多选和原生劫持检测|C|
|用户|`/speed`|RTT、HTTP、下行平均/峰值/逐秒、UDP；进度及中止|C|
|用户|`/uspeed`|同上改为上行；后端能力、启动开关及 API 3 三项均须满足|C 条件支持|
|用户|`/topo` `/analyze`|入口、出口；内部拓扑排序覆盖普通排序；别名同步开关|C|
|用户|`/invite`|回复目标，选择测试参数，深链到私聊，收取订阅后结果返回原会话|C|
|用户|`/re`|重用最近一次构建的任务，可覆盖源、过滤器、后端、线程；重新校验权限与配额|C|
|用户|`/rule` `/new`|无参列本人规则；名字查详情；URL 加可选名字创建，缺名随机，允许本人覆盖；管理员可看全部|C|
|用户|`/remove`|单条或多条删除，逐条核对归属|C|
|用户|`/checkslave` `/checkslaves`|按 ID 或备注过滤；图片、JSON、文字；分开测量握手、PING 和版本|C|
|用户|`/demo`|按当前主题生成模拟图，调色工具入口，不写业务记录|D|
|用户|`/license`|原激活信息；不迁移原许可证或激活机制|X|
|管理员|`/panel`|运行信息、配置编辑、保存与重载；旧 `/system` 已替换|D|
|管理员|`/reload`|重新读取配置，区分文件与未保存草稿|C|
|管理员|`/grant`|回复或指定目标、批量 UID，写 user 并重载，不提升为管理员|C|
|管理员|`/ungrant`|撤销用户，后续交互及时失权，不改 admin|C|
|管理员|`/get`|JSON 路径读配置；建议仅返回允许展示的字段|D|
|管理员|`/set`|类型推断、修改内存草稿，独立保存；建议限定可写路径|D|
|管理员|`/del`|删除配置路径；不允许误删鉴权、后端凭据|D|
|管理员|`/lang`|切换已加载语言；原版新增或改语言文件需重启|D|
|管理员|`/log` `/logs`|最近日志、可指定条数；只提供脱敏摘要|D|
|管理员|`/nightshift`|黑底白字与透明度互斥|D|
|管理员|`/setantigroup`|切换防拉群，区分邀请授权与允许加入群组|C|
|管理员|`/leave`|退出当前或指定群|C|
|管理员|`/reboot` `/restart`|重启进程，建议交给部署层，不默认开放聊天控制|X|
|管理员|`/killme`|退出进程，同上|X|

## 2. 交互状态和规则

- **角色与传输不同**：游客是未授权用户，Guest Mode 是 Telegram 更新方式。`admin/user` 可含 UID、用户名；用户匹配用户名忽略大小写。群组、匿名身份、机器人和个人发送者需分别建模，不能把聊天 ID 一律视为 UID。`strictMode` 控制按钮是否仅发起人可点；原版非严格模式允许其他授权用户代操作甚至中止测速。建议默认仅本人或管理员取消，旧语义需显式选择。
- **普通模式 C**：私聊、群组、回复/引用文件、分页、多选、编辑进度、取消与回传；机器人网络代理、IPv6、文本解析、`echoLimit`、`cacheTime`、防拉群、固定菜单重置分开配置。回调按钮需绑定任务、用户及会话，过期按钮不能再次扣费。
- **邀请 C**：发起者须授权或处于 `inviteGroup`，目标无需长期授权。一个 UID 同时一个邀请会话；重复邀请同一消息忽略。目标经深链确认后 60 秒内私发链接、消息或文件。检查 URL/域名黑名单；无权限目标禁用自定时长、实时渲染、隐藏后端。不得把订阅原文转发回群。
- **访客 D**：被 @ 或回复触发，只能一次回复再编辑同一内联消息；可引用文件，不支持邀请和实时渲染，显式实时请求应拒绝。共享限频、记录审计。原版有许可证分级，KoiGo 改用自身策略。
- **旁路 E**：原方案依赖 MTProto 多实例分流，只处理启用的自定义指令。单个 Bot API 消费者并不等价；先定义 Telegram 适配层，不承诺旁路兼容。
- **规则 C**：`name/url/script/runtime/slaveid/owner`；名字唯一，管理员例外，其余隔离。无 URL 的模板与私有订阅分开。后端失配时返回选择页，不能静默换到别的后端；脚本未指定则进入选择器。`bot.commands` 的 `name/enable/rule/pin/text/attachToInvite` 分别控制触发、绑定、菜单和邀请。绑定不存在不能自动取得权限；内置项禁用与仅隐藏邀请按钮不同。`full/ping/udptype` 等邀请按钮不自动视作独立命令。

### 输入归并（B/C）

|项目|规则|
|---|---|
|优先级|可覆写项：位置参数 > 查询参数 > 规则。全局 runtime 与单后端 option 按字段合并，不能统一深合并；全局 sort 等不保证继承。安全上限独立于用户优先级。|
|位置|源、包含、排除；引用消息时首位可为占位符。先包含再排除，之后查 `speedNodes`，超限拒绝。Python 正则与 Go RE2 对回溯、前后查找的差异须预检。|
|后端|`s/slave/sg/slaves` 重复键或逗号分隔，去重；已指定后端或排序则跳过相应页面。`r` 文档标为开发中，不当成稳定入口。|
|参数|`include/exclude`、`script` 逗号列表、`duration/d` 1–60 超界忽略、`thread/t`、`output`、`realtime`、`nocvt`。解析成功不等于后端实际采用。|
|排序|原序 `origin/o`；HTTP `h/http`、`rh/rhttp`；均速 `as/aspeed`、`ras/arspeed/raspeed`；峰值 `ms/mspeed`、`rms/rmspeed/mrspeed`；RTT `rtt/rrtt`，及中文名。保留原始序号处理同值。|

## 3. 从订阅到报告的模块清单

|模块|原行为与兼容要求|期|
|---|---|---|
|订阅入口|Clash YAML `proxies` 为核心；HTTP(S)、规则、文档或协议链接。配置 User-Agent、HTTP 代理、缓存；`network.socks5Proxy` 文档为预留。限制重定向、目标地址、大小、耗时；缓存按可见范围隔离。|B|
|转换|外置 subconverter/Sub-Store 通过模板、默认参数、占位编码改写请求；已有 `target=` 避免重复转换；`disableSubCvt/nocvt` 跳过。本地 builtin 下载后处理，原版标为实验性。|B/E|
|加密订阅|可选 age 公钥头、私钥解密 ASCII armor，再处理明文；普通内容仍可读。加密内容不能未经同意交给外部转换器。|E|
|运行选项|`pingURL/speedFiles/speedNodes/speedThreads/duration/entrance/ipstack/sort/includeFilter/excludeFilter/output/realtime/disableSubCvt/protectContent/enableDNSInject`。DNS 注入将订阅 DNS 编码为 mihomo 条目置前，缺失或无效回到后端 DNS。|B/C|
|连接|正向 WS/WSS、路径、独立 HTTP 代理、CA、mTLS、Invoker、构建令牌、隐藏/备注/ID；反向 msr-v1 和历史 fulltclash 单列，不自动转换。|A/B/E|
|健康|`numSamples/showStatusStyle/autoHideOnFailure/showID`；DEAD/INVALID 从动态列表隐藏，不删除；静态隐藏、断联、无权限分开。反向后端原版跳过主动探测。|B|
|多后端|`sequential` 等前一后端结束；`pipeline` 等前一后端首个实际节点完成；其他值无门控。前序失败也须能结束等待。拓扑 `geoClustering` 合并相近结果，不影响速度图。|B|
|脚本|`gojajs` 内联或文件内容由后端 Goja 执行；`gofunc` 表示预留项，`cpython` 不作为可用能力。`name` 解析、按 `rank` 升序混排；GEOIP 两项走专门脚本覆写，不在普通选择器显示。|B/C|
|检测内容|连通性、稳定性、上下行、UDP、劫持、出入口、流媒体、AI、区域、DNS、IP 风险；后四类等依赖脚本及外部服务，不是 Go 核心内置承诺。脚本授权、版本和超时独立管理。|B/C|
|图与文件|image、JSON、video；单后端、含测速、节点数合适且 FFmpeg 可用才生成视频，否则退图片。实时渲染默认单后端上限 40，多后端分摊且以进度为主；媒体内容保护与本地保存分开。|C/D/E|
|绘图主题|标题、Logo、风险提示、像素阈值、字体、Emoji、渐变、量化压缩、反色、水印、背景、网格、延迟与速度阈值、脚本状态、IP 风险和出口色。byte/bit × 1000/1024，默认 byte/decimal。|D|
|语言与日志|`translation.lang/resources`、文案占位符、语义色/十六进制、定制 Emoji、日志级别。日志不得原样写入订阅、配置和回调体。|D|

## 4. 扩展与管理契约

**HTTP 回调 C**：`onMessage` 在收到测试指令时，`onPreSend` 在请求构造后，`onResult` 在最终加工前。JSON POST 包含 `message/replyToMessage/config/slaveRequest/result/addons`。204 继续；200 按类型处理：JSON 合并，纯文或 PNG/JPEG 追加，缺 Content-Type 时可按附件处理。原文写 `>400` 中止，400 本身和超时策略须单独核实。访客更新编辑原消息。原接口可包含完整配置，建议最小字段投影、明确受信目标、限制响应可改字段；涉及权限的回调失败不得默认放行。

**WebAPI C/D**：文档描述 enable、地址、非空密码、TLS 证书、允许来源及健康检查。管理兼容需分别验证健康、读取、校验、写入、应用、导出。仅有路径不代表请求体和保存语义已经验证。配置更新要区分暂存、持久化、运行态，避免多个写入者互相覆盖。建议提供按用户授权增删的原子接口，旧整表写入走版本校验。

**产品边界**：网页测速、地图、SSE、历史对比、兑换码、独立 IP 权限、定时测速均按外部集成或新增能力管理，不计为 Koipy 原生。新项目不复制激活体系、私有脚本或未获许可资源。

## 5. 迁移验收

1. 只读导入，按对象报告保留、转换、阻断、未识别；保留未知字段，不以空值覆盖源配置。区分私有订阅、公共模板、命令引用及缺失 owner。
2. 分别验证普通/管理员/未授权、私聊/群组/访客、邀请过期、跨用户按钮、授权撤销、隐藏后端和完整 IP。授权失败不得退化成普通公开任务。
3. 同一输入跨入口对照有效后端、参数来源、矩阵顺序、结果单位与脱敏内容；结果不要求像素相同。按阶段验收，不用“能连接”代替“可迁移”。
4. 正式切换前再核实闭源版本差异、旧接口保存与回退语义；不并行消费生产机器人更新，不双写授权库。

## 对照资料

- 指令：[指令详解](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/) · [/test](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/test) · [/speed](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/speed) · [/uspeed](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/uspeed) · [/topo](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/topo) · [/invite](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/invite) · [/rule](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/rule) · [/log](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/log) · [/remove](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/remove) · [/help](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/help) · [/about](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/about) · [/version](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/version) · [/id](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/id) · [/demo](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/demo) · [/license](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/license) · [/lang](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/lang) · [/re](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/re) · [/checkslave](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/checkslave) · [/subinfo](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/subinfo) · [/reload](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/reload) · [/reboot](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/reboot) · [/get、/set、/del](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/cfg) · [/setantigroup](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/setantigroup) · [/leave](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/leave) · [/grant](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/grant) · [/nightshift](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/nightshift) · [/panel](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/panel) · [指令参数](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/zhi-ling-can-shu) · [位置参数](https://doc.koipy.dev/doc/zhi-ling-xiang-jie/wei-zhi-can-shu)
- 配置：[配置详解](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/) · [必填配置](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/bi-tian-pei-zhi) · [bot](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/bot) · [network](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/network) · [subscription](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/subscription) · [image](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/image) · [runtime](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/runtime) · [scriptConfig](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/scriptconfig) · [webapi](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/webapi) · [slaveConfig](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/slaveconfig) · [subconverter](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/subconverter) · [admin](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/admin) · [translation](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/translation) · [log-level](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/log-level) · [user](https://doc.koipy.dev/doc/pei-zhi-xiang-jie/user)
- 机制：[自定义指令](https://doc.koipy.dev/doc/zi-ding-yi-zhi-ling) · [关于规则](https://doc.koipy.dev/doc/guan-yu-gui-ze/) · [指令映射](https://doc.koipy.dev/doc/guan-yu-gui-ze/zhi-ling-ying-she) · [回调功能](https://doc.koipy.dev/doc/hui-tiao-gong-neng) · [以旁路模式运行bot](https://doc.koipy.dev/doc/yi-pang-lu-mo-shi-yun-xing-bot) · [访客模式](https://doc.koipy.dev/doc/fang-ke-mo-shi) · [导入语言包](https://doc.koipy.dev/doc/yu-yan-bao/dao-ru-yu-yan-bao) · [制作语言包](https://doc.koipy.dev/doc/yu-yan-bao/zhi-zuo-yu-yan-bao) · [v2.1.X](https://doc.koipy.dev/doc/geng-xin-ri-zhi/v2.1.x)
