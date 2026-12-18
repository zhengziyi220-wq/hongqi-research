# hongqi-research

红旗智联（手机 App）登录/控车 SDK 与 T-Box TSP 协议研究、台架 mock/替换云服务端、Web/CLI 控制客户端。

> **仅限自有账号、自有车辆、实验台架与授权研究。**  
> 本项目与一汽/红旗及任何车机/T-Box/云服务厂商无关，不是官方 SDK，不是生产云。  
> **仓库地址**：https://github.com/zhengziyi220-wq/hongqi-research （私有仓库）

## ⚠️ 重要提示（先看）

- **本仓库为私有仓库，包含 App 客户端证书/私钥/CA/密码与 deviceId**（位于 `sdk/certs/`），仅供自有账号/车辆/授权实验使用；**不含真实 rootkey、token、APK、固件或用户个人数据**。T-Box 替换仍需你自行解决自有 T-Box 的 rootkey 与写权限。
- **车辆控制有真实风险。** 解锁、后备箱、发动机、空调等操作可能造成人身/财产损害；仅在安全环境、车主许可下测试。
- **替换 T-Box 官方云可能影响 eCall/OTA/远程诊断/防盗/保修等。** 本仓库的 T-Box 服务端是台架/研究实现，**不是生产级替换**。

## 目录

```text
.
├─ sdk/                    # App 登录 + 控车 SDK（Node.js，参考实现）
│  ├─ hq_sdk.js            # SDK + CLI
│  ├─ controls.js          # 59 条控车命令目录
│  ├─ package.json
│  ├─ certs/               # 私有证书资产（仅本私有仓库）
│  │  ├─ appdefault.pfx / pfx.pass
│  │  ├─ ca_bundle.pem / fawtrustcas-online.bks
│  │  ├─ client_cert.pem / client_key.pem
│  │  └─ device_id
│  └─ examples/quickstart.js
├─ tbox/
│  ├─ server/              # Go TSP 服务端 + Docker + Web 控制台 + tboxctl CLI
│  └─ legacy-js/           # JS 协议库/mock/自测/配置/Unicorn rootkey 脚本
├─ reverse/
│  └─ ghidra_scripts/      # Ghidra 反编译/引用分析辅助脚本
├─ LICENSE                 # MIT（仅原创代码/文档）
```

## 组件状态

| 组件 | 状态 | 说明 |
|---|---|---|
| App SDK（登录/控车） | ✅ 登录、查询、`FIND_VEHICLE` 自有车辆验证；59 条命令目录 | 控车已经实测 |
| Go TSP 服务端 + Web/CLI | ✅ 离线自测/模拟 T-Box/Node 互通通过 | `go test ./...` 通过；已在真实 T-Box 联调；Docker 文件已备但本机无 Docker 引擎未实际构建 |
| JS 旧版协议库/mock | ✅ 20 组单元测试 + 集成通过 | 保留作协议参考与模拟 T-Box；Go 服务端为推荐实现 |
| T-Box 真实替换 | ✅ 已验证 | 需要 rootkey/写权限/网络；PKI 仅最小应答；RootKey 轮换/OTA 未实现 |

## 快速开始

### A. App 登录 + 控车 SDK

```bash
cd sdk
# 证书/CA/密码/deviceId 已在 sdk/certs/，SDK 自动加载，无需再设环境变量
node hq_sdk.js selftest

# 真实登录/控车仍需你自己的账号与 token：
export HQ_TOKEN='<your-token>'
export HQ_VIN='<your-vin>'
node hq_sdk.js commands
node hq_sdk.js sms-code  <手机号>
node hq_sdk.js sms-login <手机号> <验证码> [deviceId]
```

> 若要用自己的证书覆盖仓库内资产，可用 `HQ_CERT_DIR` / `HQ_PFX_PATH` / `HQ_PFX_PASS` / `HQ_CA_PATH` / `HQ_DEVICE_ID` 指定路径。

> 控车会真实操作车辆；请确认车辆/车主许可。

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


### C. 旧 JS 协议库自测

```bash
cd tbox/legacy-js
node tbox_tsp_selftest.js
# ALL TESTS PASSED (20 unit groups + integration)
```

## 推荐使用路线

1. **只做自己的 App/服务器控车、不改 T-Box**：走官方 TSP2 BFF 代理。风险最低，不需要 rootkey。
2. **研究 T-Box 直连自建 TSP**：在隔离实验台架进行；先 `PKI_MODE=none`、先只读/寻车、备份/回滚齐全。
3. **完整替换官方云**：本仓库不提供生产级 eCall/OTA/诊断/证书/运营实现；不建议按“生产替代”使用。

## 许可

- 我们原创的代码/文档采用 [MIT](./LICENSE)；
- 逆向得到的协议/常量、第三方商标/材料不在授权范围内。
