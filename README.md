# coomi-relay

`coomi-relay` 是 Coomi 多设备会话流转的自托管中继服务。服务端只负责设备关系、消息排队和 WebSocket 转发，永远不解密客户端载荷。X25519 密钥、会话密钥和明文都只存在客户端。

## 结构

- `crates/coomi-sync-protocol`：供 Android、CLI 和桌面客户端复用的纯协议/加密库，无网络 IO。
- `crates/coomi-relay`：`axum` 单二进制服务端，使用 bundled SQLite 保存设备、配对码和离线消息。
- `docs/protocol.md`：HTTP、WebSocket、信封和加密流程的线协议定义。

## 本地运行

需要 Rust 1.95 或更新版本：

```bash
TMPDIR=$HOME/tmp CARGO_BUILD_JOBS=2 cargo run -p coomi-relay
```

默认监听 `0.0.0.0:3000`，数据库为当前目录的 `coomi-relay.sqlite`。可用环境变量覆盖：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `3000` | HTTP 端口 |
| `DATABASE_PATH` | `coomi-relay.sqlite` | SQLite 文件路径 |
| `MESSAGE_TTL_DAYS` | `7` | 离线消息保留天数 |
| `MAX_MESSAGE_BYTES` | `4194304` | 单个 envelope 的 JSON 字节上限 |

运行测试：

```bash
TMPDIR=$HOME/tmp CARGO_BUILD_JOBS=2 cargo test
```

## Docker 自托管

直接使用预构建镜像（由 GitHub Actions 发布到 GHCR）：

```bash
docker run -d --name coomi-relay --restart unless-stopped -p 3000:3000 \
  -e DATABASE_PATH=/data/coomi-relay.sqlite \
  -v "$PWD/data:/data" \
  ghcr.io/mioyulin/coomi-relay:latest
```

或本地构建：

```bash
docker build -t coomi-relay .
docker run --rm -p 3000:3000 \
  -e DATABASE_PATH=/data/coomi-relay.sqlite \
  -v "$PWD/data:/data" \
  coomi-relay
```

生产环境应使用 HTTPS/WSS 终止代理、持久化 `/data`、限制管理网络访问，并为 SQLite 文件做备份。服务本身不提供用户账号系统、设备撤销界面或多副本协调。

## 安全模型

- 注册接口生成 bearer token；服务端只存 token 的 SHA-256 哈希，响应中的 token 只返回一次。
- 设备在本地生成 X25519 密钥对，私钥不上传。消息使用 X25519 + HKDF-SHA256 + ChaCha20-Poly1305 加密。
- 服务端只校验 envelope 的 JSON 大小、发送者身份和目标是否属于同一 `account_group`，不解释 ciphertext。
- 配对码是 6 位数字，10 分钟过期且一次性使用。持有已注册设备 token 的设备才可创建或兑换配对码。
- 离线消息默认保留 7 天，启动时和每小时清理一次。
- 目前 bearer token 没有刷新/撤销 API；SQLite 是单实例存储；内存在线连接和限流状态不会跨进程共享。

## 协议概览

所有客户端信封包含 `v: 1`。客户端通过设备公钥为目标设备派生会话密钥，明文载荷序列化后加密为 `ciphertext`。中继只存储和转发信封；WebSocket 断线后客户端使用消息 ID 的 `since` 游标补拉，并在成功处理后 ack 删除队列项。

详细字段、状态码和示例见 [docs/protocol.md](docs/protocol.md)。

