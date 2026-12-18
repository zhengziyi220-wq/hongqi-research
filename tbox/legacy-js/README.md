# 旧版 JS 协议库、mock TSP 与 rootkey 工具

> 研究/台架参考实现。Go 服务端（`../server`）是推荐实现；本目录保留用于协议对照和模拟 T-Box 自测。
> 需要 Node.js 18+；`emulate_nts.py` 额外需要 Python 3 + Unicorn（自备）和**你自己的** `libnts_crypt.so`（仓库不包含固件）。

## 文件

| 文件 | 说明 |
|---|---|
| `tbox_tsp_proto.js` | 协议库：帧/SHA1/AES、时间戳、Data_Response、AuthToken/Source/Service_Request、Vehicle_Descriptor、鉴权握手、RtCtrl、RootKey、PKI、业务消息、`TBoxMockServer`、`TBoxClientSim` |
| `tbox_mock_tsp.js` | JS mock TSP CLI 服务端（TCP 1088 + HTTP 控制 API + `--pki`） |
| `tbox_tsp_selftest.js` | 离线自测：模拟 T-Box 完成握手、PKI、业务通道、控车/ACK（20 组单元 + 集成） |
| `tbox_telematics_crypt.js` | `telematics*.ini` server/ip/port 加解密与替换 |
| `emulate_nts.py` | Unicorn 运行 `libnts_crypt.so` 验证 rootkey 派生（路径需自备/设置环境变量） |

## 运行

```bash
cd tbox/legacy-js
node tbox_tsp_selftest.js

node tbox_mock_tsp.js --port 1088 --rootkey <64hex> --http 8080
node tbox_telematics_crypt.js decrypt <telematics.ini>
node tbox_telematics_crypt.js set <telematics.ini> <server> <ip> <port> [out.ini]
```

`emulate_nts.py`：

```bash
export NTS_CRYPT_SO=/path/to/your/libnts_crypt.so
export UNICORN_PY_PATH=/path/to/python/unicorn/site-packages  # optional
python emulate_nts.py get_realkey
python emulate_nts.py decrypt <64hex>
```

## 注意

- 测试用 rootkey（`dc0161...`）是**合成值**，不是任何真实 T-Box 的 rootkey；不要写入真实设备；
- 协议库包含逆向得到的固定根密钥/配置密钥等常量；发布/使用前请评估法律与合规（见 [`../../NOTICE.md`](../../NOTICE.md)）；
- 真实 T-Box 未验证；PKI/业务消息有未完成部分；
- 不包含固件、APK、rootkey.conf、证书或用户数据。
