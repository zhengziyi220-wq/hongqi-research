# 开源整理说明与发布检查清单

## 1. 从原始研究工程中移除了什么

本仓库是从私有研究工程中**挑出代码/文档并脱敏**后的子集，已移除：

- 红旗智联 APK、3048 车机包/固件、T-Box 固件包、解包/反编译/反虚拟化产物；
- App 默认客户端证书/私钥、用户证书/私钥、P10/P12/BKS、CA 私钥/文件；
- 证书密码、BKS/P12 存储密码、第三方 APK 内的作者证书/账号/PIN/密码；
- 当前账号的手机号、VIN、IMEI、deviceId、token、refresh token、验证码、位置、账号 ID；
- 真实 T-Box 的 rootkey、rootkey.conf、QSEE 数据、设备 dump、内存扫描、短信数据库、设备文件包；
- 第三方 APK、SDK 清单 CSV/类索引、探测脚本、Frida 日志、截图/XML 等原始分析材料；
- 原始工作区路径下的反编译目录、Ghidra 工程数据库（仅保留 Ghidra 脚本）；
- 真实测试设备默认 deviceId、证书密码等硬编码值。

> 说明：当前本地工作副本的 `sdk/certs/` 下可放置被 `.gitignore` 忽略的私有资产（App 默认证书、CA、`pfx.pass`、`device_id`），以便 SDK 在私有环境开箱运行；它们**不会**进入 public 仓库。另有一个单独的 `private-assets` 压缩包用于备份/私有部署；不要把它提交到 public 仓库。

## 2. 脱敏/改写

- SDK 文档中的当前账号标识/位置/验证码已替换为占位符；
- SDK 证书密码/存储密码替换为 `<your-...>` 占位符；
- `hq_sdk.js` 移除默认证书密码/默认 deviceId，改为环境变量或参数提供，并在登录/控车时校验；
- 3048 报告中的 `projectKey` 值已替换为 `<redacted-projectKey>`；
- 测试 VIN 使用 `TESTVIN0000000001`；测试 rootkey 为合成值（不是真实 T-Box rootkey）；
- 未复制 `hongqi-link-findings.md`（含第三方作者证书/账号/PIN 信息）。

## 3. 仍然存在的逆向内容

以下内容来自对自有 APK/固件的逆向研究，可能涉及第三方知识产权/条款：

- TSP2 登录/控车接口、请求头/签名/加密常量（如 `appkey`、`aesKey`、`visitorAppKey` 等）；
- T-Box TSP 帧格式、rootkey 包装固定 key、`telematics.ini` 配置 key、鉴权握手/TLV/消息表；
- 证书/PKI 流程、`Default-Tbox-D357.pfx` 日志标签等分析结论。

它们是为了互操作/自有设备研究而记录；**发布前请做法律/合规评估**。见 [`NOTICE.md`](../NOTICE.md)。

## 4. 发布前检查清单

- [ ] 确认仓库 owner/repo 名、License、README 免责声明；
- [ ] 确认是否公开 T-Box 云替换部分；建议公开 SDK/文档、T-Box 部分私有/受控发布（见下）；
- [ ] 在干净目录执行 secret 扫描（如 gitleaks/trufflehog 或至少 `git grep` 关键字）；
- [ ] 检查 git 历史：本仓库为新建历史，不要把旧工程 `.git` 带进来；
- [ ] 检查 `certs/`、`rootkey.conf`、`.env`、`data/`、`bin/`、截图/日志无敏感信息；
- [ ] 确认测试值均为合成值；
- [ ] 确认 README 不宣称“官方/生产可用/真实 T-Box 已验证”；
- [ ] 建议先建 **private** repo，检查 GitHub 页面/预览/附件，再决定 public；
- [ ] 开启 GitHub Secret scanning / Dependabot / Security advisories；
- [ ] 对 T-Box 替换方法做法律/保险/车辆安全评估；
- [ ] 确认 GitHub 仓库的描述/话题不鼓励非授权使用（例如“own-vehicle lab research, authorized use only”）。

### 推荐拆分

| 仓库 | 内容 | 建议可见性 |
|---|---|---|
| `hongqi-research` | App 登录/控车 SDK、协议文档、脱敏后的研究说明 | public 可行（仍需法律评估） |
| `hongqi-tbox-lab` | T-Box TSP 协议、mock/replacement 服务端、rootkey/config 方法 | 建议 private / gated / 经法律评估后再决定 |

当前仓库把两部分放在一起，便于你自行拆分。

### 如果要做“含私有证书资产”的 private 仓库

当前本地工作副本中的 `sdk/certs/` 已经放了被 `.gitignore` 忽略的 App 默认证书/CA/`pfx.pass`/`device_id`，因此本地 SDK 可以开箱运行；它们**不会**进入 public 主分支。

如需让一个 **private** 仓库包含这些资产（不建议公开），请在**独立的 private 仓库/分支**中操作，并确认成员/权限/历史：

```bash
# 仅在 private 仓库中执行；不要在 public 仓库执行
git add -f sdk/certs/appdefault.pfx sdk/certs/ca_bundle.pem sdk/certs/fawtrustcas-online.bks \
  sdk/certs/client_cert.pem sdk/certs/client_key.pem sdk/certs/pfx.pass sdk/certs/device_id
git commit -m "Private assets for local lab SDK (DO NOT PUBLISH)"
```

再次提醒：`appdefault.pfx`/`client_key.pem` 是共享应用客户端私钥；`device_id` 是设备/账号标识；`pfx.pass` 是证书密码。公开会导致证书/设备被滥用、账号风险和法律/合规问题。

## 5. 实际推送步骤

本仓库已在本地初始化 git 并 commit；**尚未推送到 GitHub**（当前环境没有 GitHub CLI/凭据，且公开发布前建议先人工 review）。

```bash
cd re/opensource/hongqi-research

# 先创建空仓库（建议先 private），不要初始化 README/LICENSE
git remote add origin git@github.com:<your-account>/<repo>.git
git branch -M main
git push -u origin main
```

也可以使用 HTTPS + token/credential manager：

```bash
git remote add origin https://github.com/<your-account>/<repo>.git
git push -u origin main
```

如果先拆成两个仓库：

```bash
# 从当前仓库拆出 sdk/ + docs/ 到 public 仓库；tbox/ 留在 private 仓库
```

## 6. 注意

- 本仓库的 `LICENSE`（MIT）只覆盖我们原创代码/文档；逆向得到的协议/常量、第三方商标/材料不在授权范围内；详见 `NOTICE.md`。
- 不要将真实 `rootkey.conf`、证书、token、APK、固件或用户数据加入后续 commit；如果误提交，应立即轮换相应密钥/凭证并清理历史。
- 发布 T-Box 替换方法可能带来滥用/法律风险；建议限制访问并保留明确的使用条款。
