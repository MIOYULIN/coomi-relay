//! Coomi Relay 客户端协议类型与端到端加密实现。
//!
//! 本 crate 不包含网络 IO。私钥应只保存在客户端本地；中继服务端只会看到
//! `EncryptedEnvelope` 的不透明 JSON。

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

pub const PROTOCOL_VERSION: u8 = 1;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid private key length")]
    InvalidPrivateKey,
    #[error("invalid public key length")]
    InvalidPublicKey,
    #[error("invalid base64 field: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("ciphertext authentication failed")]
    Authentication,
    #[error("payload serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("key derivation failed")]
    KeyDerivation,
}

/// 客户端设备的 X25519 密钥对。私钥不会被序列化进任何信封。
pub struct DeviceKeypair {
    private: StaticSecret,
    public: PublicKey,
}

impl DeviceKeypair {
    pub fn generate() -> Self {
        let private = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&private);
        Self { private, public }
    }

    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        let private = StaticSecret::from(bytes);
        let public = PublicKey::from(&private);
        Ok(Self { private, public })
    }

    pub fn private_key_bytes(&self) -> [u8; 32] {
        self.private.to_bytes()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn public_key_base64(&self) -> String {
        B64.encode(self.public_key_bytes())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionSnapshot {
    pub session_id: Uuid,
    pub updated_at: String,
    pub revision: u64,
    /// 原样保留三端可能新增的字段，服务端与本库都不解释其内容。
    pub session_json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Attachment {
    pub session_id: Uuid,
    pub name: String,
    pub mime: String,
    pub data_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Ping {
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", content = "data")]
pub enum Payload {
    SessionSnapshot(SessionSnapshot),
    Attachment(Attachment),
    Ping(Ping),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub from_device: Uuid,
    pub to_device: Uuid,
    pub nonce: String,
    pub ciphertext: String,
    pub kind: String,
    pub session_id: Option<Uuid>,
    /// 为未来版本保留的向量时钟字段。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_vector: Option<serde_json::Value>,
}

pub fn seal(
    sender: &DeviceKeypair,
    recipient_public_key: &[u8],
    from_device: Uuid,
    to_device: Uuid,
    payload: &Payload,
) -> Result<EncryptedEnvelope, CryptoError> {
    let recipient_public_key: [u8; 32] = recipient_public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let recipient_public = PublicKey::from(recipient_public_key);
    let shared = sender.private.diffie_hellman(&recipient_public);
    let cipher = cipher_from_shared(shared.as_bytes(), from_device, to_device)?;
    let mut nonce = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let plaintext = serde_json::to_vec(payload)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
        .map_err(|_| CryptoError::Authentication)?;
    let session_id = match payload {
        Payload::SessionSnapshot(value) => Some(value.session_id),
        Payload::Attachment(value) => Some(value.session_id),
        Payload::Ping(_) => None,
    };
    let kind = match payload {
        Payload::SessionSnapshot(_) => "session_snapshot",
        Payload::Attachment(_) => "attachment",
        Payload::Ping(_) => "ping",
    };
    Ok(EncryptedEnvelope {
        v: PROTOCOL_VERSION,
        from_device,
        to_device,
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
        kind: kind.to_owned(),
        session_id,
        version_vector: None,
    })
}

pub fn open(
    recipient: &DeviceKeypair,
    sender_public_key: &[u8],
    envelope: &EncryptedEnvelope,
) -> Result<Payload, CryptoError> {
    if envelope.v != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion(envelope.v));
    }
    let sender_public_key: [u8; 32] = sender_public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let sender_public = PublicKey::from(sender_public_key);
    let shared = recipient.private.diffie_hellman(&sender_public);
    let cipher = cipher_from_shared(shared.as_bytes(), envelope.from_device, envelope.to_device)?;
    let nonce = B64.decode(&envelope.nonce)?;
    if nonce.len() != 12 {
        return Err(CryptoError::Authentication);
    }
    let ciphertext = B64.decode(&envelope.ciphertext)?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| CryptoError::Authentication)?;
    Ok(serde_json::from_slice(&plaintext)?)
}

fn cipher_from_shared(
    shared: &[u8],
    from_device: Uuid,
    to_device: Uuid,
) -> Result<ChaCha20Poly1305, CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, shared);
    let mut key = [0_u8; 32];
    let mut info = b"coomi-relay/session-key/v1".to_vec();
    info.extend_from_slice(from_device.as_bytes());
    info.extend_from_slice(to_device.as_bytes());
    hk.expand(&info, &mut key)
        .map_err(|_| CryptoError::KeyDerivation)?;
    Ok(ChaCha20Poly1305::new(Key::from_slice(&key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_and_decrypts_snapshot() {
        let alice = DeviceKeypair::generate();
        let bob = DeviceKeypair::generate();
        let from = Uuid::new_v4();
        let to = Uuid::new_v4();
        let payload = Payload::SessionSnapshot(SessionSnapshot {
            session_id: Uuid::new_v4(),
            updated_at: "2026-12-27T00:00:00Z".into(),
            revision: 7,
            session_json: serde_json::json!({"vendor_field": [1, 2, 3]}),
        });
        let envelope = seal(&alice, &bob.public_key_bytes(), from, to, &payload).unwrap();
        assert_eq!(
            open(&bob, &alice.public_key_bytes(), &envelope).unwrap(),
            payload
        );
    }

    #[test]
    fn wrong_key_cannot_decrypt() {
        let alice = DeviceKeypair::generate();
        let bob = DeviceKeypair::generate();
        let eve = DeviceKeypair::generate();
        let envelope = seal(
            &alice,
            &bob.public_key_bytes(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &Payload::Ping(Ping { nonce: None }),
        )
        .unwrap();
        assert!(open(&eve, &alice.public_key_bytes(), &envelope).is_err());
    }

    #[test]
    fn envelope_contains_protocol_version() {
        let envelope = EncryptedEnvelope {
            v: PROTOCOL_VERSION,
            from_device: Uuid::nil(),
            to_device: Uuid::nil(),
            nonce: "nonce".into(),
            ciphertext: "ciphertext".into(),
            kind: "ping".into(),
            session_id: None,
            version_vector: None,
        };
        let value: serde_json::Value = serde_json::to_value(envelope).unwrap();
        assert_eq!(value["v"], 1);
    }
}
