# KoiGo Upstream Script Resources Notice

本目录（`resources/scripts/`）中的内置流媒体解锁脚本与 GEO 脚本同步自上游开源仓库 `koipy-org/koipy`。上游自带的 `resources/THIRD-PARTY-LICENSES.md` 为 `koipy-rs` 自身 Rust 依赖清单（如 `tokio`、`grammers` 等），在本仓库中按原样保留以备溯源；针对 KoiGo 引入上述脚本资源的归属与许可声明，以本文件为准。

## 上游来源与许可

- **上游仓库**：`https://github.com/koipy-org/koipy`
- **同步分支与提交**：`rust` 分支 `a1b622bd78c0c5d74f19c7d3ebe015f31018ed75`
- **上游许可**：MIT License（上游仓库 `Cargo.toml` 声明 `license = "MIT"`，作者已在官方频道宣布开源）
- **使用边界**：KoiGo 主进程从不本地解释执行任何 JavaScript，仅按受控安全边界读取已核验的 `gojajs` 明文脚本并随签名请求下发至 Miaospeed 后端；`resources/scripts/geo/geoip.js` 为上游加密/混淆二进制资产，按原样保留同步文件，不会作为明文 JS 载荷直接下发。

## 同步文件清单与 Git Blob SHA-1

以下 17 个文件与上游提交 `a1b622bd78c0c5d74f19c7d3ebe015f31018ed75` 逐字节一致：

| 仓库路径 | Git Blob SHA-1 |
|---|---|
| `resources/THIRD-PARTY-LICENSES.md` | `0acad49bf2d374473be6bf3a66fba872fedb170b` |
| `resources/scripts/builtin/Claude.js` | `eb14aca4c82b3c00239df32c33a866c124e27a3c` |
| `resources/scripts/builtin/bilibili.js` | `f5c7bf1b6094a7d9682721bdf011e34536ae81c8` |
| `resources/scripts/builtin/copilot.js` | `85928b6a05450c01a74ed0abcd2d850657522736` |
| `resources/scripts/builtin/disney+.js` | `1203d5b4094be0a9af148b48d11c608307f112a8` |
| `resources/scripts/builtin/dns.js` | `2e5279e6903fe04dd2c4bfcdfaa306f61e0cbdd9` |
| `resources/scripts/builtin/hijack.js` | `7e2a6171dad7f110658e668b9edef9b8d21207c0` |
| `resources/scripts/builtin/iprisk.js` | `b0cc519e3749a73135a02b51d8804ce33d51082` |
| `resources/scripts/builtin/netflix.js` | `b5b370689a4fc8d353d1c4d80a8257c345cfcc8d` |
| `resources/scripts/builtin/openai.js` | `02c373092e9980d0bd0082bf39f1cda2d19f5cc6` |
| `resources/scripts/builtin/spotify.js` | `f492bcbdea7ba671a0d33894fd23b2544bb86e9e` |
| `resources/scripts/builtin/ssh22.js` | `fbb0bc3c1a7bd4fa2620cf90bcfde723a521f747` |
| `resources/scripts/builtin/tiktok.js` | `73902227189b3cf7c81947fc081aae0627c0d515` |
| `resources/scripts/builtin/viu.js` | `75dd0ba147226dd2f68dddc710526b63d581e57f` |
| `resources/scripts/builtin/wikipedia.js` | `5e338e8f2b9f29de3261121b0f48c5f83b318995` |
| `resources/scripts/builtin/youtube.js` | `d1bb7ac30c4d46c4a7e979231b041ea020e30400` |
| `resources/scripts/geo/geoip.js` | `fe89f549ad5b18e5a8afa90ed6aa9ce20db8c145` |
