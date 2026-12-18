# hongqi-research

红旗智联（手机 App）登录/控车 SDK 与 T-Box TSP 协议研究、台架 mock/替换云服务端、Web/CLI 控制客户端。

> **仅限自有账号、自有车辆、实验台架与授权研究。**  
> 本项目与一汽/红旗及任何车机/T-Box/云服务厂商无关，不是官方 SDK，不是生产云。  
> 使用前请阅读 [`DISCLAIMER.md`](./DISCLAIMER.md)、[`NOTICE.md`](./NOTICE.md)、[`SECURITY.md`](./SECURITY.md)。
>
> **仓库地址**：https://github.com/zhengziyi220-wq/hongqi-research （私有仓库）

## ⚠️ 重要提示（先看）

- **本仓库不包含任何证书、私钥、密码、token、rootkey、APK、固件或用户数据。** 登录 SDK 需要你自行提供合法证书/设备标识；T-Box 替换需要你自行解决自有 T-Box 的 rootkey 与写权限。
- **车辆控制有真实风险。** 解锁、后备箱、发动机、空调等操作可能造成人身/财产损害；仅在安全环境、车主许可下测试。
- **替换 T-Box 官方云可能影响 eCall/OTA/远程诊断/防盗/保修等。** 本仓库的 T-Box 服务端是台架/研究实现，**不是生产级替换**，也**未在真实 T-Box 上验证**。
- **合规风险。** 协议/常量来自对自有 APK/固件的逆向研究，可能受第三方知识产权/条款/法律约束；公开发布前请自行做法律与合规评估。**建议把 T-Box 替换部分放在私有/受控仓库**（见 [`docs/open-source-notes.md`](./docs/open-source-notes.md)）。
- **当前已推送到 GitHub 私有仓库**（`zhengziyi220-wq/hongqi-research`），推送前已做 secret 扫描与人工 review。仓库当前为 private，转 public 前请重新做合规评估与 secret 复查。

## 目录

```text
.
├─ sdk/                    # App 登录 + 控车 SDK（Node.js，参考实现）
│  ├─ hq_sdk.js            # SDK + CLI
│  ├─ controls.js          # 59 条控车命令目录
│  ├─ SDK.md / CONTROLS.md / business-api.md
│  ├─ login-control-protocol.md
│  ├─ README.md / package.json
│  ├─ certs/README.md      # 证书资产说明（不包含证书）
│  └─ examples/quickstart.js
├─ tbox/
│  ├─ README.md
│  ├─ server/              # Go TSP 服务端 + Docker + Web 控制台 + tboxctl CLI
│  ├─ legacy-js/           # JS 协议库/mock/自测/配置/Unicorn rootkey 脚本
│  └─ docs/                # T-Box 协议/PKI/业务消息/3048 分析
├─ docs/
│  ├─ architecture.md      # 三条链路：App TSP2 / BFF vs T-Box TSP 替换
│  ├─ replace-official-cloud.md  # 自有车辆/台架替换方法（含风险/回滚）
│  ├─ assets-and-credentials.md  # 需要自备的证书/rootkey/设备条件
│  ├─ verification.md      # 验证矩阵与限制
│  ├─ headunit-3048.md     # 3048 车机分析（脱敏）
│  └─ open-source-notes.md # 脱敏说明 + 发布清单
├─ reverse/
│  ├─ README.md
│  └─ ghidra_scripts/      # Ghidra 反编译/引用分析辅助脚本
├─ LICENSE                 # MIT（仅原创代码/文档；第三方/逆向内容见 NOTICE）
├─ NOTICE.md / DISCLAIMER.md / SECURITY.md / CONTRIBUTING.md
```

## 组件状态

| 组件 | 状态 | 说明 |
|---|---|---|
| App SDK（登录/控车） | ✅ 登录、查询、`FIND_VEHICLE` 自有车辆验证；59 条命令目录 | 真实密码/其余控车需自测；证书/设备标识自备；见 [`docs/verification.md`](./docs/verification.md) |
| Go TSP 服务端 + Web/CLI | ✅ 离线自测/模拟 T-Box/Node 互通通过 | `go test ./...` 通过；**未在真实 T-Box 联调**；Docker 文件已备但本机无 Docker 引擎未实际构建 |
| JS 旧版协议库/mock | ✅ 20 组单元测试 + 集成通过 | 保留作协议参考与模拟 T-Box；Go 服务端为推荐实现 |
| T-Box 真实替换 | ❌ 未验证 | 需要 rootkey/写权限/网络；PKI 仅最小应答；RootKey 轮换/OTA 未实现 |
| 3048 车机 | 📄 仅分析 | 未刷写；GWM 证书不是 T-Box 密钥；见 [`docs/headunit-3048.md`](./docs/headunit-3048.md) |

## 快速开始

### A. App 登录 + 控车 SDK

```bash
cd sdk
# 提供你自己的证书、密码、CA、deviceId（仓库不包含）：
export HQ_PFX_PATH=/path/to/your/appdefault.pfx
export HQ_PFX_PASS='<your-pfx-password>'
export HQ_CA_PATH=/path/to/your/ca_bundle.pem
export HQ_DEVICE_ID='<your-App-deviceId>'

node hq_sdk.js selftest
node hq_sdk.js sms-code  <手机号>
node hq_sdk.js sms-login <手机号> <验证码> [deviceId]
```

详见 [`sdk/README.md`](./sdk/README.md)、[`docs/assets-and-credentials.md`](./docs/assets-and-credentials.md)。

> 控车会真实操作车辆；先读 [`DISCLAIMER.md`](./DISCLAIMER.md)，并确认车辆/车主许可。

### B. T-Box 台架服务端（Go + Docker）

```bash
cd tbox/server
go test ./...
go run . --rootkey-file ./data/rootkey.conf --tsp-addr :1088 --http-addr 127.0.0.1:8080 --api-key '<long-random-key>'

# Docker
cp .env.example .env   # 编辑 CONTROL_API_KEY / OUR_HOST / OUR_IP
docker compose up -d --build
```

启动后：

- TSP：`1088/tcp`（T-Box 连接）；
- Web 控制台：`http://127.0.0.1:8080/ui/`；
- CLI：`go build -o bin/tboxctl ./cmd/tboxctl`，然后 `./bin/tboxctl --server ... --api-key ... status`。

![Web 控制台](tbox/server/docs/ui-screenshot.png)

完整部署与替换步骤见 [`docs/replace-official-cloud.md`](./docs/replace-official-cloud.md)、[`tbox/server/README.md`](./tbox/server/README.md)。

### C. 旧 JS 协议库自测

```bash
cd tbox/legacy-js
node tbox_tsp_selftest.js
# ALL TESTS PASSED (20 unit groups + integration)
```

## 推荐使用路线

1. **只做自己的 App/服务器控车、不改 T-Box**：走官方 TSP2 BFF 代理（见 [`docs/architecture.md`](./docs/architecture.md) 路径 A）。风险最低，不需要 rootkey。
2. **研究 T-Box 直连自建 TSP**：在隔离实验台架按 [`docs/replace-official-cloud.md`](./docs/replace-official-cloud.md) 进行；先 `PKI_MODE=none`、先只读/寻车、备份/回滚齐全。
3. **完整替换官方云**：本仓库不提供生产级 eCall/OTA/诊断/证书/运营实现；不建议按“生产替代”使用。

## 不包含的内容

- 红旗智联 APK、3048 车机包、T-Box 固件、解包/反编译/反虚拟化产物；
- App 默认证书/私钥、用户证书/私钥、CA 文件、P10/P12/BKS、证书密码；
- 真实 rootkey、`rootkey.conf`、QSEE 数据、T-Box 设备 dump；
- 真实账号手机号/VIN/IMEI/deviceId/token/PIN/位置/设备数据；
- 第三方 APK/作者证书/账号/PIN、SDK 清单原始数据、探测脚本、Frida 日志等。

详见 [`docs/open-source-notes.md`](./docs/open-source-notes.md)。

## 安全与合规

- 不要把 rootkey、证书、token、API Key、VIN/手机号等提交到仓库或公开；
- 控制 API 默认绑定 `127.0.0.1`；远程访问需 HTTPS 反向代理 + 强 API Key + 网络隔离；
- T-Box TSP 为裸 TCP 自定义协议，不含 TLS；只在隔离实验网络使用；
- 替换 T-Box 官方云前先备份、确认回滚，并评估 eCall/OTA/保险/保修/法规影响；
- 本项目不提供法律意见；发布/使用前请咨询专业人士。

## 许可

- 我们原创的代码/文档采用 [MIT](./LICENSE)；
- 逆向得到的协议/常量、第三方商标/材料不在授权范围内，详见 [`NOTICE.md`](./NOTICE.md)；
- 仓库内未包含任何第三方专有二进制/证书/固件。

## 发布状态

当前已 push 到 GitHub **私有仓库** [`zhengziyi220-wq/hongqi-research`](https://github.com/zhengziyi220-wq/hongqi-research)（`main` 分支）。发布前的检查清单、拆分建议和命令见 [`docs/open-source-notes.md`](./docs/open-source-notes.md)；若改为 public，请先完成其中的法律/合规评估与 secret 复查。
