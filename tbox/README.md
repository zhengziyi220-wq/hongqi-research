# T-Box 协议研究与台架服务端

> **仅限自有 T-Box/实验台架/授权研究。** 先读 [`../DISCLAIMER.md`](../DISCLAIMER.md)。
> 本目录不包含 T-Box 固件、rootkey、QSEE 数据或真实设备数据。

## 内容

| 路径 | 说明 |
|---|---|
| [`server/`](./server/README.md) | **Go TSP 服务端（推荐）**：TCP 1088 + Docker + Web 控制台 + `tboxctl` CLI + 测试 |
| [`legacy-js/`](./legacy-js/README.md) | 旧版 JS 协议库/mock/模拟 T-Box 自测、`telematics.ini` 加解密、Unicorn rootkey 脚本 |
| [`docs/tbox-tsp-protocol.md`](./docs/tbox-tsp-protocol.md) | 第一轮协议逆向：配置、帧、消息表、鉴权、RtCtrl、rootkey 派生 |
| [`docs/tbox-pki-business.md`](./docs/tbox-pki-business.md) | 第二轮：证书/PKI、Cond/RtSet/Location/Diag/Heartbeat 等业务消息 |
| [`docs/tbox-tsp-mock.md`](./docs/tbox-tsp-mock.md) | JS mock 使用说明与协议背景（Go 版见 server/README） |
| [`docs/tbox-3048.md`](./docs/tbox-3048.md) | T-Box 包与 3048 车机关系/本地入口分析（较早） |

## 快速开始（服务端）

```bash
cd server
go test ./...
go run . --rootkey-file ./data/rootkey.conf --tsp-addr :1088 --http-addr 127.0.0.1:8080 --api-key '<long-random-key>'

# 或 Docker
cp .env.example .env
docker compose up -d --build
docker compose logs -f tbox-tsp
```

启动后：

- T-Box TSP：`1088/tcp`；
- Web 控制台：`http://127.0.0.1:8080/ui/`；
- 控制 API：`http://127.0.0.1:8080`（`/status`、`/control`、`/healthz`）；
- CLI：`go build -o bin/tboxctl ./cmd/tboxctl`。

## 台架替换方法

方法、前置条件、rootkey/telematics.ini、PKI、验证与回滚见：

- [`../docs/replace-official-cloud.md`](../docs/replace-official-cloud.md)
- [`../docs/assets-and-credentials.md`](../docs/assets-and-credentials.md)

## 说明

- 服务端是台架 mock/研究实现，**不是生产云**；
- 真实 T-Box 联调尚未完成；PKI 仅最小应答、RootKey 轮换/Upgrade/OTA 未实现；
- Go 服务端测试使用合成 VIN/rootkey，**不是真实设备值**；
- 不包含 T-Box 固件/rootkey；你需要自己的设备访问与 rootkey。
