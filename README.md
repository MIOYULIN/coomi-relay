# coomi-relay

`coomi-relay` 是 Coomi 多设备会话流转的自托管中继服务。服务端只负责设备关系、消息排队和 WebSocket 转发，永远不解密客户端载荷。X25519 密钥、会话密钥和明文都只存在客户端。

## 结构

- `crates/coomi-sync-protocol`：供 Android、CLI 和桌面客户端复用的纯协议/加密库，无网络 IO。
- `crates/coomi-relay`：`axum` 单二进制服务端，使用 bundled SQLite 保存设备、配对码和离线消息。
- `docs/protocol.md`：HTTP、WebSocket、信封和加密流程的线协议定义。

## 部署方式

部署完成后，中继地址就是 `http://<服务器IP>:3000` 或反向代理后的 `https://<域名>`，
在 Android 设备页、桌面设备页或 CLI 的
`coomi sync config --relay <地址> --name <设备名>` 中填入即可。

默认监听 `0.0.0.0:3000`，数据库为当前目录的 `coomi-relay.sqlite`。可用环境变量覆盖：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `3000` | HTTP 端口 |
| `DATABASE_PATH` | `coomi-relay.sqlite` | SQLite 文件路径 |
| `MESSAGE_TTL_DAYS` | `7` | 离线消息保留天数 |
| `MAX_MESSAGE_BYTES` | `4194304` | 单个 envelope 的 JSON 字节上限 |

### 方式一：预构建 Docker 镜像（推荐）

镜像由 GitHub Actions 发布到 GHCR，无需本地编译：

```bash
docker run -d --name coomi-relay --restart unless-stopped -p 3000:3000 \
  -e DATABASE_PATH=/data/coomi-relay.sqlite \
  -v "$PWD/data:/data" \
  ghcr.io/mioyulin/coomi-relay:latest
```

### 方式二：Docker Compose

仓库自带 `compose.yaml`（默认拉预构建镜像，文件内注释了源码构建的切换方法）：

```bash
git clone https://github.com/MIOYULIN/coomi-relay.git
cd coomi-relay
docker compose up -d
docker compose logs -f
```

### 方式三：Docker 源码构建

```bash
git clone https://github.com/MIOYULIN/coomi-relay.git
cd coomi-relay
docker build -t coomi-relay .
docker run -d --name coomi-relay --restart unless-stopped -p 3000:3000 \
  -e DATABASE_PATH=/data/coomi-relay.sqlite \
  -v "$PWD/data:/data" \
  coomi-relay
```

### 方式四：源码编译 + systemd（无 Docker）

需要 Rust 1.95 或更新版本（https://rustup.rs）：

```bash
git clone https://github.com/MIOYULIN/coomi-relay.git
cd coomi-relay
cargo build --release -p coomi-relay

sudo useradd --system --home /var/lib/coomi-relay coomi
sudo mkdir -p /var/lib/coomi-relay
sudo chown coomi:coomi /var/lib/coomi-relay
sudo install -m 0755 target/release/coomi-relay /usr/local/bin/coomi-relay
sudo install -m 0644 deploy/coomi-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now coomi-relay
sudo systemctl status coomi-relay
```

升级时重新编译、覆盖 `/usr/local/bin/coomi-relay` 后
`sudo systemctl restart coomi-relay` 即可，数据库文件不受影响。

### 方式五：源码直接运行（开发/临时试用）

```bash
git clone https://github.com/MIOYULIN/coomi-relay.git
cd coomi-relay
cargo run --release -p coomi-relay
```

同局域网试用时，手机填运行机器的局域网 IP 即可，如 `http://192.168.1.10:3000`。

### HTTPS 反向代理（生产推荐）

中继本身只提供 HTTP，公网部署建议用 Caddy 或 Nginx 做 HTTPS/WSS 终止，
客户端填 `https://<域名>`。Caddy 示例（自动签发证书）：

```
relay.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

Nginx 示例（需自行配置证书）：

```nginx
server {
    listen 443 ssl;
    server_name relay.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 3600s;
    }
}
```

生产环境应持久化数据目录、为 SQLite 文件做备份，并限制管理网络访问。
服务本身不提供用户账号系统、设备撤销界面或多副本协调。

运行测试：

```bash
cargo test
```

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

