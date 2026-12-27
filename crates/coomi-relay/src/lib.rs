use axum::{
    extract::{Path, Query, State, WebSocketUpgrade},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::Utc;
use futures_util::StreamExt;
use rand::{rngs::OsRng, Rng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

const DEFAULT_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const RATE_MAX_MESSAGES: u32 = 60;

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub database_path: String,
    pub message_ttl_days: i64,
    pub max_message_bytes: usize,
    /// 测试或嵌入式调用可覆盖为秒；生产配置仍使用 MESSAGE_TTL_DAYS。
    pub message_ttl_seconds: Option<i64>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 3000,
            database_path: "coomi-relay.sqlite".to_owned(),
            message_ttl_days: 7,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            message_ttl_seconds: None,
        }
    }
}

impl Config {
    pub fn from_env() -> Self {
        let defaults = Self::default();
        Self {
            port: env::var("PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(defaults.port),
            database_path: env::var("DATABASE_PATH").unwrap_or(defaults.database_path),
            message_ttl_days: env::var("MESSAGE_TTL_DAYS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(defaults.message_ttl_days),
            max_message_bytes: env::var("MAX_MESSAGE_BYTES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(defaults.max_message_bytes),
            message_ttl_seconds: None,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

struct Inner {
    db: Mutex<Connection>,
    config: Config,
    online: Mutex<HashMap<Uuid, mpsc::Sender<WsEvent>>>,
    rate: Mutex<HashMap<Uuid, RateWindow>>,
}

struct RateWindow {
    started: Instant,
    messages: u32,
    bytes: usize,
}

impl AppState {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let connection = Connection::open(&config.database_path)?;
        initialize_schema(&connection)?;
        let cutoff = Utc::now().timestamp() - ttl_seconds(&config);
        connection.execute(
            "DELETE FROM messages WHERE created_at < ?1",
            params![cutoff],
        )?;
        let state = Self {
            inner: Arc::new(Inner {
                db: Mutex::new(connection),
                config,
                online: Mutex::new(HashMap::new()),
                rate: Mutex::new(HashMap::new()),
            }),
        };
        Ok(state)
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    pub async fn cleanup_expired(&self) -> anyhow::Result<usize> {
        let cutoff = Utc::now().timestamp() - ttl_seconds(&self.inner.config);
        let connection = self.inner.db.lock().await;
        Ok(connection.execute(
            "DELETE FROM messages WHERE created_at < ?1",
            params![cutoff],
        )?)
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/devices", post(register_device))
        .route("/v1/devices/peers", get(list_peers))
        .route("/v1/pairing-codes", post(create_pairing_code))
        .route("/v1/pairing-codes/{code}/redeem", post(redeem_pairing_code))
        .route("/v1/messages", get(list_messages).post(send_message))
        .route("/v1/messages/{id}/ack", post(ack_message))
        .route("/v1/ws", get(websocket_handler))
        .with_state(state)
}

pub fn spawn_cleanup_task(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            interval.tick().await;
            let _ = state.cleanup_expired().await;
        }
    })
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: "missing or invalid bearer token".into(),
        }
    }
    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }
    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }
    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }
    fn internal(error: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: error.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    device_id: Uuid,
    name: String,
    public_key: String,
}

#[derive(Debug, Serialize)]
struct RegisterResponse {
    device_id: Uuid,
    token: String,
}

async fn register_device(
    State(state): State<AppState>,
    Json(body): Json<RegisterRequest>,
) -> Result<Json<RegisterResponse>, ApiError> {
    let public_key = B64
        .decode(body.public_key)
        .map_err(|_| ApiError::bad_request("public_key must be base64"))?;
    if public_key.len() != 32 {
        return Err(ApiError::bad_request("public_key must contain 32 bytes"));
    }
    if body.name.trim().is_empty() || body.name.len() > 200 {
        return Err(ApiError::bad_request("name must be 1..200 bytes"));
    }
    let token = random_token();
    let token_hash = hash_token(&token);
    let group = Uuid::new_v4().to_string();
    let connection = state.inner.db.lock().await;
    connection.execute(
        "INSERT INTO devices (device_id, name, public_key, token_hash, account_group, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![body.device_id.to_string(), body.name, public_key, token_hash, group, Utc::now().timestamp()],
    ).map_err(|error| {
        if error.to_string().contains("UNIQUE") { ApiError::conflict("device_id is already registered") } else { ApiError::internal(error) }
    })?;
    Ok(Json(RegisterResponse {
        device_id: body.device_id,
        token,
    }))
}

#[derive(Debug, Serialize)]
struct PairingCodeResponse {
    code: String,
    expires_at: i64,
}

async fn create_pairing_code(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<PairingCodeResponse>, ApiError> {
    let device_id = authenticate(&state, &headers).await?;
    let expires_at = Utc::now().timestamp() + 600;
    let connection = state.inner.db.lock().await;
    for _ in 0..5 {
        let code = format!("{:06}", OsRng.gen_range(0..1_000_000));
        let result = connection.execute(
            "INSERT OR IGNORE INTO pairing_codes (code, device_id, expires_at, used) VALUES (?1, ?2, ?3, 0)",
            params![code, device_id.to_string(), expires_at],
        ).map_err(ApiError::internal)?;
        if result == 1 {
            return Ok(Json(PairingCodeResponse { code, expires_at }));
        }
    }
    Err(ApiError::internal("could not allocate pairing code"))
}

#[derive(Debug, Deserialize)]
struct RedeemRequest {
    device_id: Uuid,
}

async fn redeem_pairing_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
    Json(body): Json<RedeemRequest>,
) -> Result<StatusCode, ApiError> {
    let authenticated = authenticate(&state, &headers).await?;
    if authenticated != body.device_id {
        return Err(ApiError::forbidden("device_id does not match bearer token"));
    }
    let connection = state.inner.db.lock().await;
    let now = Utc::now().timestamp();
    let owner: Option<(String, i64)> = connection
        .query_row(
            "SELECT device_id, expires_at FROM pairing_codes WHERE code = ?1 AND used = 0",
            params![code],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(ApiError::internal)?;
    let Some((owner_id, expires_at)) = owner else {
        return Err(ApiError::not_found(
            "pairing code is invalid or already used",
        ));
    };
    if expires_at < now {
        return Err(ApiError::bad_request("pairing code has expired"));
    }
    if owner_id == body.device_id.to_string() {
        return Err(ApiError::bad_request("a device cannot pair with itself"));
    }
    let group: String = connection
        .query_row(
            "SELECT account_group FROM devices WHERE device_id = ?1",
            params![owner_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("pairing owner not found"))?;
    connection
        .execute(
            "UPDATE devices SET account_group = ?1, last_seen = ?2 WHERE device_id = ?3",
            params![group, now, body.device_id.to_string()],
        )
        .map_err(ApiError::internal)?;
    connection
        .execute(
            "UPDATE pairing_codes SET used = 1 WHERE code = ?1",
            params![code],
        )
        .map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
struct Peer {
    id: Uuid,
    name: String,
    public_key: String,
    last_seen: i64,
}

async fn list_peers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Peer>>, ApiError> {
    let device_id = authenticate(&state, &headers).await?;
    let connection = state.inner.db.lock().await;
    let group: String = connection
        .query_row(
            "SELECT account_group FROM devices WHERE device_id = ?1",
            params![device_id.to_string()],
            |row| row.get(0),
        )
        .optional()
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::unauthorized())?;
    let mut statement = connection.prepare("SELECT device_id, name, public_key, last_seen FROM devices WHERE account_group = ?1 AND device_id != ?2 ORDER BY device_id")
        .map_err(ApiError::internal)?;
    let rows = statement
        .query_map(params![group, device_id.to_string()], |row| {
            let id: String = row.get(0)?;
            let key: Vec<u8> = row.get(2)?;
            Ok(Peer {
                id: id.parse().unwrap_or(Uuid::nil()),
                name: row.get(1)?,
                public_key: B64.encode(key),
                last_seen: row.get(3)?,
            })
        })
        .map_err(ApiError::internal)?;
    let peers = rows
        .collect::<Result<Vec<_>, _>>()
        .map_err(ApiError::internal)?;
    Ok(Json(peers))
}

#[derive(Debug, Deserialize)]
struct SendMessageRequest {
    to_device_id: Uuid,
    envelope: Value,
}

#[derive(Debug, Serialize)]
struct SendMessageResponse {
    id: i64,
}

#[derive(Debug, Serialize, Clone)]
struct WsEvent {
    id: i64,
    envelope: Value,
}

async fn send_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SendMessageRequest>,
) -> Result<Json<SendMessageResponse>, ApiError> {
    let from = authenticate(&state, &headers).await?;
    if from == body.to_device_id {
        return Err(ApiError::bad_request("cannot send a message to self"));
    }
    let serialized = serde_json::to_string(&body.envelope).map_err(ApiError::internal)?;
    let size = serialized.len();
    if size > state.inner.config.max_message_bytes {
        return Err(ApiError::bad_request("envelope exceeds MAX_MESSAGE_BYTES"));
    }
    check_rate_limit(&state, from, size).await?;
    let id = {
        let connection = state.inner.db.lock().await;
        let allowed: Option<i64> = connection.query_row(
            "SELECT 1 FROM devices a JOIN devices b ON a.account_group = b.account_group WHERE a.device_id = ?1 AND b.device_id = ?2",
            params![from.to_string(), body.to_device_id.to_string()], |row| row.get(0),
        ).optional().map_err(ApiError::internal)?;
        if allowed.is_none() {
            return Err(ApiError::forbidden("target device is not a peer"));
        }
        connection.execute("INSERT INTO messages (to_device_id, from_device_id, envelope, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![body.to_device_id.to_string(), from.to_string(), serialized, Utc::now().timestamp()]).map_err(ApiError::internal)?;
        connection.last_insert_rowid()
    };
    let event = WsEvent {
        id,
        envelope: body.envelope,
    };
    let sender = {
        state
            .inner
            .online
            .lock()
            .await
            .get(&body.to_device_id)
            .cloned()
    };
    if let Some(sender) = sender {
        if sender.send(event).await.is_err() {
            state.inner.online.lock().await.remove(&body.to_device_id);
        }
    }
    Ok(Json(SendMessageResponse { id }))
}

async fn check_rate_limit(state: &AppState, device_id: Uuid, bytes: usize) -> Result<(), ApiError> {
    let mut rate = state.inner.rate.lock().await;
    let entry = rate.entry(device_id).or_insert(RateWindow {
        started: Instant::now(),
        messages: 0,
        bytes: 0,
    });
    if entry.started.elapsed() >= RATE_WINDOW {
        *entry = RateWindow {
            started: Instant::now(),
            messages: 0,
            bytes: 0,
        };
    }
    if entry.messages >= RATE_MAX_MESSAGES {
        return Err(ApiError {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "message rate limit exceeded".into(),
        });
    }
    entry.messages += 1;
    entry.bytes += bytes;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct SinceQuery {
    since: Option<i64>,
}

#[derive(Debug, Serialize)]
struct QueuedMessage {
    id: i64,
    envelope: Value,
}

#[derive(Debug, Serialize)]
struct MessagesResponse {
    messages: Vec<QueuedMessage>,
    next_cursor: i64,
}

async fn list_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SinceQuery>,
) -> Result<Json<MessagesResponse>, ApiError> {
    let device_id = authenticate(&state, &headers).await?;
    let since = query.since.unwrap_or(0);
    let connection = state.inner.db.lock().await;
    let mut statement = connection.prepare("SELECT id, envelope FROM messages WHERE to_device_id = ?1 AND id > ?2 ORDER BY id LIMIT 1000").map_err(ApiError::internal)?;
    let rows = statement
        .query_map(params![device_id.to_string(), since], |row| {
            let envelope: String = row.get(1)?;
            Ok((row.get::<_, i64>(0)?, envelope))
        })
        .map_err(ApiError::internal)?;
    let mut messages = Vec::new();
    for row in rows {
        let (id, envelope) = row.map_err(ApiError::internal)?;
        messages.push(QueuedMessage {
            id,
            envelope: serde_json::from_str(&envelope).map_err(ApiError::internal)?,
        });
    }
    let next_cursor = messages.last().map(|message| message.id).unwrap_or(since);
    Ok(Json(MessagesResponse {
        messages,
        next_cursor,
    }))
}

async fn ack_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    let device_id = authenticate(&state, &headers).await?;
    let connection = state.inner.db.lock().await;
    let deleted = connection
        .execute(
            "DELETE FROM messages WHERE id = ?1 AND to_device_id = ?2",
            params![id, device_id.to_string()],
        )
        .map_err(ApiError::internal)?;
    if deleted == 0 {
        return Err(ApiError::not_found("message not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn websocket_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let device_id = authenticate(&state, &headers).await?;
    Ok(ws.on_upgrade(move |socket| websocket_session(socket, state, device_id)))
}

async fn websocket_session(
    mut socket: axum::extract::ws::WebSocket,
    state: AppState,
    device_id: Uuid,
) {
    let (sender, mut receiver) = mpsc::channel::<WsEvent>(64);
    state.inner.online.lock().await.insert(device_id, sender);
    // 连接建立时先推送尚未确认的消息，客户端仍可用 since 游标去重。
    if let Ok(pending) = pending_messages(&state, device_id).await {
        for event in pending {
            if let Ok(text) = serde_json::to_string(&event) {
                if socket
                    .send(axum::extract::ws::Message::Text(text.into()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
    let mut heartbeat = tokio::time::interval(Duration::from_secs(30));
    loop {
        tokio::select! {
            event = receiver.recv() => {
                let Some(event) = event else { break; };
                match serde_json::to_string(&event) {
                    Ok(text) => {
                        if socket
                            .send(axum::extract::ws::Message::Text(text.into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(axum::extract::ws::Message::Close(_))) | None => break,
                    Some(Ok(axum::extract::ws::Message::Pong(_))) => {},
                    Some(Ok(axum::extract::ws::Message::Ping(payload))) => {
                        if socket.send(axum::extract::ws::Message::Pong(payload)).await.is_err() { break; }
                    }
                    Some(Ok(_)) => {},
                    Some(Err(_)) => break,
                }
            }
            _ = heartbeat.tick() => {
                if socket.send(axum::extract::ws::Message::Ping(Vec::new().into())).await.is_err() { break; }
            }
        }
    }
    state.inner.online.lock().await.remove(&device_id);
}

async fn pending_messages(state: &AppState, device_id: Uuid) -> anyhow::Result<Vec<WsEvent>> {
    let connection = state.inner.db.lock().await;
    let mut statement = connection.prepare(
        "SELECT id, envelope FROM messages WHERE to_device_id = ?1 ORDER BY id LIMIT 1000",
    )?;
    let rows = statement.query_map(params![device_id.to_string()], |row| {
        let envelope: String = row.get(1)?;
        Ok((row.get::<_, i64>(0)?, envelope))
    })?;
    let mut result = Vec::new();
    for row in rows {
        let (id, envelope) = row?;
        result.push(WsEvent {
            id,
            envelope: serde_json::from_str(&envelope)?,
        });
    }
    Ok(result)
}

async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<Uuid, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(ApiError::unauthorized)?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or_else(ApiError::unauthorized)?;
    let hash = hash_token(token);
    let connection = state.inner.db.lock().await;
    let id: Option<String> = connection
        .query_row(
            "SELECT device_id FROM devices WHERE token_hash = ?1",
            params![hash],
            |row| row.get(0),
        )
        .optional()
        .map_err(ApiError::internal)?;
    let Some(id) = id else {
        return Err(ApiError::unauthorized());
    };
    let device_id = id
        .parse()
        .map_err(|_| ApiError::internal("invalid device id in database"))?;
    connection
        .execute(
            "UPDATE devices SET last_seen = ?1 WHERE device_id = ?2",
            params![Utc::now().timestamp(), id],
        )
        .map_err(ApiError::internal)?;
    Ok(device_id)
}

fn random_token() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex_encode(&hasher.finalize())
}
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn ttl_seconds(config: &Config) -> i64 {
    config
        .message_ttl_seconds
        .unwrap_or(config.message_ttl_days.max(0) * 86_400)
        .max(0)
}

fn initialize_schema(connection: &Connection) -> anyhow::Result<()> {
    connection.execute_batch(
        "\
        PRAGMA foreign_keys = ON;
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            public_key BLOB NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            account_group TEXT NOT NULL,
            last_seen INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pairing_codes (
            code TEXT PRIMARY KEY,
            device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            to_device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
            from_device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
            envelope TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS messages_recipient_id ON messages(to_device_id, id);
        CREATE INDEX IF NOT EXISTS messages_created_at ON messages(created_at);
    ",
    )?;
    Ok(())
}

pub async fn serve(config: Config) -> anyhow::Result<()> {
    let state = AppState::new(config.clone())?;
    spawn_cleanup_task(state.clone());
    let address = SocketAddr::from(([0, 0, 0, 0], config.port));
    println!("coomi-relay listening on {address}");
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
