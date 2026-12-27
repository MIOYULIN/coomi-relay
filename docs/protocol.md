# Coomi Relay 线协议 v1

本文定义当前实现的 HTTP 和 WebSocket 协议。所有 JSON 对象使用 UTF-8。除特别说明外，所有需要鉴权的请求必须带：

```http
Authorization: Bearer <device-token>
```

## 1. 版本和安全边界

- 协议版本是整数 `1`。
- 每个客户端加密 envelope 必须有 `"v": 1`。
- 服务端的 `envelope` 字段是不透明 JSON。服务端不验证其中的明文、不持有 X25519 私钥、不执行解密。
- 服务端仍会限制 envelope 序列化后的大小，默认最多 `4 MiB`，由 `MAX_MESSAGE_BYTES` 配置。

## 2. 设备注册

`POST /v1/devices` 不需要 bearer token。

请求：

```json
{
  "device_id": "018f4d3a-8c8d-4a22-9f0e-9e0e0a6e8b4a",
  "name": "Laptop",
  "public_key": "<base64 32-byte X25519 public key>"
}
```

服务端为设备创建新的 `account_group`，并返回：

```json
{
  "device_id": "018f4d3a-8c8d-4a22-9f0e-9e0e0a6e8b4a",
  "token": "<opaque bearer token>"
}
```

服务端仅保存 token 的 SHA-256 哈希。客户端必须安全保存原 token；当前版本没有 token 刷新或撤销接口。

## 3. 配对

### 创建配对码

`POST /v1/pairing-codes`

响应：

```json
{
  "code": "123456",
  "expires_at": 1798320600
}
```

配对码为 6 位十进制数字，有效期 10 分钟，只能兑换一次。

### 兑换配对码

`POST /v1/pairing-codes/{code}/redeem`

请求设备必须已注册，并且请求体中的 `device_id` 必须与 bearer token 对应的设备相同：

```json
{
  "device_id": "018f4d3a-8c8d-4a22-9f0e-9e0e0a6e8b4a"
}
```

成功后，兑换方加入创建方的 `account_group`，双方互为 peers。配对码创建者和兑换者不能是同一设备。

### 查询 peers

`GET /v1/devices/peers`

响应是数组：

```json
[
  {
    "id": "...",
    "name": "Phone",
    "public_key": "<base64>",
    "last_seen": 1798320000
  }
]
```

`last_seen` 是 Unix 秒时间戳。客户端应从这里获取目标设备公钥，而不是信任消息里的公钥。

## 4. 客户端加密 envelope

客户端库导出的 envelope 结构如下：

```json
{
  "v": 1,
  "from_device": "<UUID>",
  "to_device": "<UUID>",
  "nonce": "<base64 12-byte nonce>",
  "ciphertext": "<base64 ChaCha20-Poly1305 ciphertext and tag>",
  "kind": "session_snapshot",
  "session_id": "<UUID or null>",
  "version_vector": null
}
```

`version_vector` 目前是预留字段，存在时由客户端自行定义并保持 JSON 兼容。`nonce` 每次 seal 随机生成，不能复用同一密钥下的 nonce。

### 密钥派生

1. 发送方使用自己的 X25519 私钥和目标公钥计算共享秘密。
2. 使用 HKDF-SHA256，salt 为空，info 为 `coomi-relay/session-key/v1 || from_device_bytes || to_device_bytes`，输出 32 字节密钥。
3. 使用 ChaCha20-Poly1305 和随机 12 字节 nonce 加密 `Payload` 的 JSON 字节。

接收方使用目标私钥和发送方公钥执行相同派生。认证失败必须丢弃 envelope，不应把明文错误暴露给中继服务端。

### 明文载荷

载荷使用 `{"type": ..., "data": ...}` 表示：

```json
{
  "type": "SessionSnapshot",
  "data": {
    "session_id": "<UUID>",
    "updated_at": "2026-12-27T00:00:00Z",
    "revision": 4,
    "session_json": {"client_specific": "原样保留"}
  }
}
```

此外支持 `Attachment`：`session_id`、`name`、`mime`、`data_base64`；以及 `Ping`：可选 `nonce`。`session_json` 是 `serde_json::Value`，三端应透传未知字段。

## 5. 消息队列

### 发送

`POST /v1/messages`

```json
{
  "to_device_id": "<peer UUID>",
  "envelope": {"v": 1, "...": "opaque client ciphertext"}
}
```

服务端要求目标是同一 `account_group` 的 peer。消息先写入 SQLite，再尝试向在线目标设备推送。响应：

```json
{"id": 18}
```

单设备的简单内存限流为每 60 秒最多 60 条；超过返回 `429`。消息超过大小上限返回 `400`。

### 拉取

`GET /v1/messages?since=<cursor>`

`since` 是上次处理的消息 ID，缺省为 `0`。服务端只返回当前 bearer 设备的队列：

```json
{
  "messages": [
    {"id": 18, "envelope": {"v": 1, "...": "..."}}
  ],
  "next_cursor": 18
}
```

客户端应先验证并解密成功，再 ack；网络重试可以安全地重复拉取同一 ID。

### 确认

`POST /v1/messages/{id}/ack` 成功返回 `204 No Content`，并删除当前设备队列中的该消息。其他设备不能 ack。

消息创建时间超过 `MESSAGE_TTL_DAYS` 后删除，服务启动时清理一次，之后每小时清理一次。

## 6. WebSocket

`GET /v1/ws` 使用 bearer token 鉴权并升级为 WebSocket。服务端向目标设备发送文本 JSON：

```json
{
  "id": 18,
  "envelope": {"v": 1, "...": "..."}
}
```

连接建立时会发送当前尚未 ack 的消息，随后发送新入队消息。服务端每 30 秒发送 WebSocket ping；客户端应支持 pong。连接断开后，客户端必须以最后成功处理的 cursor 调用 `GET /v1/messages?since=...`，不能只依赖推送。

## 7. 错误和限制

错误响应统一为：

```json
{"error": "human-readable message"}
```

常见状态码：`400` 参数或大小错误，`401` bearer 无效，`403` 目标不是 peer，`404` 配对码/消息不存在，`409` 设备已注册，`429` 发送频率超限。

