use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use coomi_relay::{build_router, AppState, Config};
use coomi_sync_protocol::{open, seal, DeviceKeypair, Payload, SessionSnapshot};
use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{path::PathBuf, time::Duration};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
struct RegisterResponse {
    device_id: Uuid,
    token: String,
}

#[derive(Debug, Deserialize)]
struct PairingCode {
    code: String,
    expires_at: i64,
}

#[derive(Debug, Deserialize)]
struct MessageList {
    messages: Vec<QueuedMessage>,
    next_cursor: i64,
}

#[derive(Debug, Deserialize)]
struct QueuedMessage {
    id: i64,
    envelope: Value,
}

#[derive(Debug, Deserialize)]
struct SendResponse {
    id: i64,
}

#[derive(Serialize)]
struct RegisterRequest {
    device_id: Uuid,
    name: String,
    public_key: String,
}

struct TestServer {
    base_url: String,
    state: AppState,
    task: tokio::task::JoinHandle<()>,
}

async fn start_server(ttl_seconds: Option<i64>) -> TestServer {
    let path = temp_db_path();
    let mut config = Config::default();
    config.database_path = path.to_string_lossy().into_owned();
    config.message_ttl_seconds = ttl_seconds;
    let state = AppState::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server_state = state.clone();
    let task = tokio::spawn(async move {
        axum::serve(listener, build_router(server_state))
            .await
            .unwrap();
    });
    TestServer {
        base_url: format!("http://{address}"),
        state,
        task,
    }
}

fn temp_db_path() -> PathBuf {
    std::env::temp_dir().join(format!("coomi-relay-test-{}.sqlite", Uuid::new_v4()))
}

async fn register(client: &Client, base: &str, name: &str) -> (DeviceKeypair, RegisterResponse) {
    let keypair = DeviceKeypair::generate();
    let id = Uuid::new_v4();
    let response = client
        .post(format!("{base}/v1/devices"))
        .json(&RegisterRequest {
            device_id: id,
            name: name.into(),
            public_key: B64.encode(keypair.public_key_bytes()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<RegisterResponse>()
        .await
        .unwrap();
    (keypair, response)
}

fn auth_request(request: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    request.bearer_auth(token)
}

#[tokio::test]
async fn registration_pairing_offline_decrypt_and_ack() {
    let server = start_server(None).await;
    let client = Client::new();
    let (alice_key, alice) = register(&client, &server.base_url, "Alice").await;
    let (bob_key, bob) = register(&client, &server.base_url, "Bob").await;
    let code = auth_request(
        client.post(format!("{}/v1/pairing-codes", server.base_url)),
        &alice.token,
    )
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json::<PairingCode>()
    .await
    .unwrap();
    assert!(code.expires_at > 0);
    auth_request(
        client.post(format!(
            "{}/v1/pairing-codes/{}/redeem",
            server.base_url, code.code
        )),
        &bob.token,
    )
    .json(&json!({"device_id": bob.device_id}))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let peers = auth_request(
        client.get(format!("{}/v1/devices/peers", server.base_url)),
        &alice.token,
    )
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json::<Vec<Value>>()
    .await
    .unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0]["id"], bob.device_id.to_string());

    let payload = Payload::SessionSnapshot(SessionSnapshot {
        session_id: Uuid::new_v4(),
        updated_at: "2026-12-27T00:00:00Z".into(),
        revision: 42,
        session_json: json!({"opaque": {"field": true}, "array": [1, 2]}),
    });
    let envelope = seal(
        &alice_key,
        &bob_key.public_key_bytes(),
        alice.device_id,
        bob.device_id,
        &payload,
    )
    .unwrap();
    let sent = auth_request(
        client.post(format!("{}/v1/messages", server.base_url)),
        &alice.token,
    )
    .json(&json!({"to_device_id": bob.device_id, "envelope": envelope}))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json::<SendResponse>()
    .await
    .unwrap();
    let list = auth_request(
        client.get(format!("{}/v1/messages?since=0", server.base_url)),
        &bob.token,
    )
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json::<MessageList>()
    .await
    .unwrap();
    assert_eq!(list.messages.len(), 1);
    assert_eq!(list.messages[0].id, sent.id);
    let received: coomi_sync_protocol::EncryptedEnvelope =
        serde_json::from_value(list.messages[0].envelope.clone()).unwrap();
    assert_eq!(
        open(&bob_key, &alice_key.public_key_bytes(), &received).unwrap(),
        payload
    );
    auth_request(
        client.post(format!("{}/v1/messages/{}/ack", server.base_url, sent.id)),
        &bob.token,
    )
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let empty = auth_request(
        client.get(format!("{}/v1/messages?since=0", server.base_url)),
        &bob.token,
    )
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json::<MessageList>()
    .await
    .unwrap();
    assert!(empty.messages.is_empty());
    server.task.abort();
}

#[tokio::test]
async fn websocket_push_and_unpaired_rejected() {
    let server = start_server(None).await;
    let client = Client::new();
    let (alice_key, alice) = register(&client, &server.base_url, "Alice").await;
    let (bob_key, bob) = register(&client, &server.base_url, "Bob").await;
    let (_, stranger) = register(&client, &server.base_url, "Stranger").await;
    let code = auth_request(
        client.post(format!("{}/v1/pairing-codes", server.base_url)),
        &alice.token,
    )
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json::<PairingCode>()
    .await
    .unwrap();
    auth_request(
        client.post(format!(
            "{}/v1/pairing-codes/{}/redeem",
            server.base_url, code.code
        )),
        &bob.token,
    )
    .json(&json!({"device_id": bob.device_id}))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let envelope = seal(
        &alice_key,
        &bob_key.public_key_bytes(),
        alice.device_id,
        bob.device_id,
        &Payload::Ping(coomi_sync_protocol::Ping {
            nonce: Some("ws".into()),
        }),
    )
    .unwrap();
    let rejected = auth_request(
        client.post(format!("{}/v1/messages", server.base_url)),
        &stranger.token,
    )
    .json(&json!({"to_device_id": bob.device_id, "envelope": envelope}))
    .send()
    .await
    .unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::FORBIDDEN);

    let ws_url = format!("{}/v1/ws", server.base_url.replace("http://", "ws://"));
    let request = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
        ws_url.as_str(),
    )
    .map(|mut req| {
        req.headers_mut().insert(
            "Authorization",
            format!("Bearer {}", bob.token).parse().unwrap(),
        );
        req
    })
    .unwrap();
    let (mut socket, _) = connect_async(request).await.unwrap();
    let envelope = seal(
        &alice_key,
        &bob_key.public_key_bytes(),
        alice.device_id,
        bob.device_id,
        &Payload::Ping(coomi_sync_protocol::Ping {
            nonce: Some("online".into()),
        }),
    )
    .unwrap();
    auth_request(
        client.post(format!("{}/v1/messages", server.base_url)),
        &alice.token,
    )
    .json(&json!({"to_device_id": bob.device_id, "envelope": envelope}))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let message = tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let pushed: Value = serde_json::from_str(&message.into_text().unwrap()).unwrap();
    assert!(pushed["id"].as_i64().unwrap() > 0);
    assert_eq!(pushed["envelope"]["v"], 1);
    server.task.abort();
}

#[tokio::test]
async fn expired_messages_are_cleaned() {
    let server = start_server(Some(1)).await;
    let client = Client::new();
    let (alice_key, alice) = register(&client, &server.base_url, "Alice").await;
    let (bob_key, bob) = register(&client, &server.base_url, "Bob").await;
    let code = auth_request(
        client.post(format!("{}/v1/pairing-codes", server.base_url)),
        &alice.token,
    )
    .send()
    .await
    .unwrap()
    .json::<PairingCode>()
    .await
    .unwrap();
    auth_request(
        client.post(format!(
            "{}/v1/pairing-codes/{}/redeem",
            server.base_url, code.code
        )),
        &bob.token,
    )
    .json(&json!({"device_id": bob.device_id}))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let envelope = seal(
        &alice_key,
        &bob_key.public_key_bytes(),
        alice.device_id,
        bob.device_id,
        &Payload::Ping(coomi_sync_protocol::Ping { nonce: None }),
    )
    .unwrap();
    auth_request(
        client.post(format!("{}/v1/messages", server.base_url)),
        &alice.token,
    )
    .json(&json!({"to_device_id": bob.device_id, "envelope": envelope}))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(server.state.cleanup_expired().await.unwrap(), 1);
    let list = auth_request(
        client.get(format!("{}/v1/messages?since=0", server.base_url)),
        &bob.token,
    )
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json::<MessageList>()
    .await
    .unwrap();
    assert!(list.messages.is_empty());
    server.task.abort();
}
