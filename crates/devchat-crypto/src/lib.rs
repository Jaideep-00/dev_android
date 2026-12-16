#[cfg(target_os = "android")]
pub mod android_keystore;
pub mod dpapi;
pub mod vault;

use base64::Engine as _;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key length or encoding")]
    InvalidKey,
    #[error("invalid signature format or verification failed")]
    InvalidSignature,
    #[error("authenticated encryption failed")]
    EncryptionFailed,
    #[error("authenticated decryption failed (wrong key or tampered AAD/ciphertext)")]
    DecryptionFailed,
    #[error("Windows DPAPI protection failed")]
    DpapiFailed,
    #[error("Android Keystore protection failed")]
    KeystoreFailed,
    #[error("Android Keystore protection failed: {0}")]
    KeystoreDetail(String),
    #[error("secure native storage is unsupported on this platform (Windows DPAPI or Android Keystore is required)")]
    UnsupportedPlatform,
    #[error("invalid backup envelope")]
    InvalidBackup,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeIdentityKeypair {
    pub author_id: String,
    pub public_key_hex: String,
    pub secret_key_hex: String,
}

pub const BACKUP_KDF_ITERATIONS: u32 = 600_000;
const MIN_BACKUP_KDF_ITERATIONS: u32 = 120_000;
const MAX_BACKUP_KDF_ITERATIONS: u32 = 5_000_000;

fn default_backup_cipher() -> String {
    "XChaCha20-Poly1305".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedBackupEnvelope {
    pub version: u8,
    pub kdf: String,
    pub iterations: u32,
    #[serde(default = "default_backup_cipher")]
    pub cipher: String,
    pub salt_base64: String,
    pub nonce_base64: String,
    pub ciphertext_base64: String,
}

pub fn generate_identity_keypair() -> NativeIdentityKeypair {
    let mut csprng = rand::rngs::OsRng;
    let signing = SigningKey::generate(&mut csprng);
    let verifying = signing.verifying_key();
    let pub_bytes = verifying.to_bytes();
    let fingerprint = sha256_hex(&pub_bytes);

    NativeIdentityKeypair {
        author_id: fingerprint[..16].to_string(),
        public_key_hex: hex::encode(pub_bytes),
        secret_key_hex: hex::encode(signing.to_bytes()),
    }
}

pub fn sign_payload(secret_key_hex: &str, message: &[u8]) -> Result<String, CryptoError> {
    let mut key_bytes = hex::decode(secret_key_hex).map_err(|_| CryptoError::InvalidKey)?;
    let arr: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey)?;
    let signing = SigningKey::from_bytes(&arr);
    let sig = signing.sign(message);
    key_bytes.zeroize();
    Ok(hex::encode(sig.to_bytes()))
}

pub fn verify_payload(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> Result<bool, CryptoError> {
    let pub_bytes = hex::decode(public_key_hex).map_err(|_| CryptoError::InvalidKey)?;
    let pub_arr: [u8; 32] = pub_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey)?;
    let verifying = VerifyingKey::from_bytes(&pub_arr).map_err(|_| CryptoError::InvalidKey)?;

    let sig_bytes = hex::decode(signature_hex).map_err(|_| CryptoError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);

    Ok(verifying.verify(message, &sig).is_ok())
}

pub fn generate_room_key_base64() -> String {
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let encoded = base64::engine::general_purpose::STANDARD.encode(key);
    key.zeroize();
    encoded
}

/// Encrypts room message plaintext using XChaCha20-Poly1305 with AAD binding.
/// Output format: `hex(24-byte nonce || ciphertext+tag)`.
pub fn encrypt_room_payload(
    key_base64: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    let mut key_bytes = base64::engine::general_purpose::STANDARD
        .decode(key_base64)
        .map_err(|_| CryptoError::InvalidKey)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(&key_bytes).map_err(|_| CryptoError::InvalidKey)?;
    key_bytes.zeroize();

    let mut nonce_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut combined = Vec::with_capacity(24 + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(hex::encode(combined))
}

pub fn decrypt_room_payload(
    key_base64: &str,
    aad: &[u8],
    ciphertext_hex: &str,
) -> Result<Vec<u8>, CryptoError> {
    let mut key_bytes = base64::engine::general_purpose::STANDARD
        .decode(key_base64)
        .map_err(|_| CryptoError::InvalidKey)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(&key_bytes).map_err(|_| CryptoError::InvalidKey)?;
    key_bytes.zeroize();

    let combined = hex::decode(ciphertext_hex).map_err(|_| CryptoError::DecryptionFailed)?;
    if combined.len() < 24 + 16 {
        return Err(CryptoError::DecryptionFailed);
    }
    let nonce = XNonce::from_slice(&combined[..24]);
    let ct = &combined[24..];

    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Derives a rotating 5-minute HMAC-SHA256 LAN discovery token from the room key.
pub fn derive_discovery_token(key_base64: &str, unix_secs: u64) -> Result<String, CryptoError> {
    let mut key_bytes = base64::engine::general_purpose::STANDARD
        .decode(key_base64)
        .map_err(|_| CryptoError::InvalidKey)?;
    let bucket = unix_secs / 300;
    let label = format!("devchat-discovery-v1:{bucket}");

    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&key_bytes).map_err(|_| CryptoError::InvalidKey)?;
    key_bytes.zeroize();
    mac.update(label.as_bytes());
    let digest = mac.finalize().into_bytes();
    Ok(hex::encode(&digest[..8]))
}

pub fn export_encrypted_backup(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<EncryptedBackupEnvelope, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::InvalidBackup);
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let mut derived = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        passphrase.as_bytes(),
        &salt,
        BACKUP_KDF_ITERATIONS,
        &mut derived,
    );

    let cipher =
        XChaCha20Poly1305::new_from_slice(&derived).map_err(|_| CryptoError::InvalidKey)?;
    derived.zeroize();

    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: b"devchat-identity-backup-v2",
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(EncryptedBackupEnvelope {
        version: 2,
        kdf: "PBKDF2-HMAC-SHA256".to_string(),
        iterations: BACKUP_KDF_ITERATIONS,
        cipher: "XChaCha20-Poly1305".to_string(),
        salt_base64: b64.encode(salt),
        nonce_base64: b64.encode(nonce_bytes),
        ciphertext_base64: b64.encode(ct),
    })
}

pub fn restore_encrypted_backup(
    envelope: &EncryptedBackupEnvelope,
    passphrase: &str,
) -> Result<Vec<u8>, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::InvalidBackup);
    }
    let aad: &[u8] = match envelope.version {
        1 => b"devchat-identity-backup-v1",
        2 => b"devchat-identity-backup-v2",
        _ => return Err(CryptoError::InvalidBackup),
    };
    if envelope.kdf != "PBKDF2-HMAC-SHA256" || envelope.cipher != "XChaCha20-Poly1305" {
        return Err(CryptoError::InvalidBackup);
    }
    if envelope.iterations < MIN_BACKUP_KDF_ITERATIONS
        || envelope.iterations > MAX_BACKUP_KDF_ITERATIONS
    {
        return Err(CryptoError::InvalidBackup);
    }

    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64
        .decode(&envelope.salt_base64)
        .map_err(|_| CryptoError::InvalidBackup)?;
    let nonce_bytes = b64
        .decode(&envelope.nonce_base64)
        .map_err(|_| CryptoError::InvalidBackup)?;
    let ct = b64
        .decode(&envelope.ciphertext_base64)
        .map_err(|_| CryptoError::InvalidBackup)?;

    if salt.len() != 16 || nonce_bytes.len() != 24 || ct.len() < 16 {
        return Err(CryptoError::InvalidBackup);
    }

    let mut derived = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        passphrase.as_bytes(),
        &salt,
        envelope.iterations,
        &mut derived,
    );

    let cipher =
        XChaCha20Poly1305::new_from_slice(&derived).map_err(|_| CryptoError::InvalidKey)?;
    derived.zeroize();

    cipher
        .decrypt(XNonce::from_slice(&nonce_bytes), Payload { msg: &ct, aad })
        .map_err(|_| CryptoError::DecryptionFailed)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

const SHORT_FINGERPRINT_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Encodes the top 30 bits of a SHA-256 public-key digest (or verified 128-bit `author_id` hex)
/// into a deterministic 6-character Crockford Base32 fingerprint (`7KQ2M9`), matching JS `shortFingerprintFromDigestHex`.
pub fn short_member_fingerprint(digest_hex: &str) -> String {
    let clean: String = digest_hex
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | ':'))
        .collect::<String>()
        .to_ascii_lowercase();
    if clean.len() < 8 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return "000000".to_string();
    }
    let Ok(top32) = u32::from_str_radix(&clean[..8], 16) else {
        return "000000".to_string();
    };
    let mut bits = top32 >> 2;
    let mut out = [b'0'; 6];
    for i in (0..6).rev() {
        out[i] = SHORT_FINGERPRINT_ALPHABET[(bits & 0x1f) as usize];
        bits >>= 5;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Derives the canonical ECDSA P-256 `author_id` (first 32 hex chars of SHA-256 over `{"x":...,"y":...}`)
/// matching TypeScript `deriveAuthorId`.
pub fn author_id_from_ec_p256_coords(x: &str, y: &str) -> String {
    #[derive(Serialize)]
    struct Coords<'a> {
        x: &'a str,
        y: &'a str,
    }
    let payload = serde_json::to_string(&Coords { x, y }).unwrap_or_default();
    let digest = sha256_hex(payload.as_bytes());
    digest.chars().take(32).collect()
}

pub fn sign_ed25519_bytes(secret_key: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let signing = SigningKey::from_bytes(secret_key);
    signing.sign(message).to_bytes()
}

pub fn ed25519_public_key_from_seed(secret_key: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret_key)
        .verifying_key()
        .to_bytes()
}

pub fn verify_ed25519_bytes(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(verifying) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    verifying.verify(message, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_and_verify() {
        let kp = generate_identity_keypair();
        let sig = sign_payload(&kp.secret_key_hex, b"hello lan").unwrap();
        assert!(verify_payload(&kp.public_key_hex, b"hello lan", &sig).unwrap());
        assert!(!verify_payload(&kp.public_key_hex, b"tampered", &sig).unwrap());
    }

    #[test]
    fn xchacha20_roundtrip_and_aad_binding() {
        let key = generate_room_key_base64();
        let aad = b"room1:1:alice:42";
        let ct = encrypt_room_payload(&key, aad, b"encrypted message").unwrap();
        let pt = decrypt_room_payload(&key, aad, &ct).unwrap();
        assert_eq!(pt, b"encrypted message");
        assert!(decrypt_room_payload(&key, b"room1:2:alice:42", &ct).is_err());
    }

    #[test]
    fn backup_export_and_restore() {
        let env = export_encrypted_backup(b"secret-identity-json", "hunter2-strong").unwrap();
        assert_eq!(env.version, 2);
        assert_eq!(env.iterations, BACKUP_KDF_ITERATIONS);
        assert_eq!(env.kdf, "PBKDF2-HMAC-SHA256");

        let restored = restore_encrypted_backup(&env, "hunter2-strong").unwrap();
        assert_eq!(restored, b"secret-identity-json");
        assert!(restore_encrypted_backup(&env, "wrong-passphrase").is_err());

        // Unsupported versions, weak KDF iterations, and corrupted salt/nonce/ciphertext fail
        let mut bad_ver = env.clone();
        bad_ver.version = 99;
        assert!(matches!(
            restore_encrypted_backup(&bad_ver, "hunter2-strong"),
            Err(CryptoError::InvalidBackup)
        ));

        let mut weak_iter = env.clone();
        weak_iter.iterations = 1_000;
        assert!(matches!(
            restore_encrypted_backup(&weak_iter, "hunter2-strong"),
            Err(CryptoError::InvalidBackup)
        ));

        let mut bad_salt = env.clone();
        bad_salt.salt_base64 = "AAAA".to_string();
        assert!(matches!(
            restore_encrypted_backup(&bad_salt, "hunter2-strong"),
            Err(CryptoError::InvalidBackup)
        ));

        let mut tampered_ct = env.clone();
        tampered_ct.ciphertext_base64 =
            base64::engine::general_purpose::STANDARD.encode(vec![0u8; 32]);
        assert!(matches!(
            restore_encrypted_backup(&tampered_ct, "hunter2-strong"),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn short_fingerprint_and_ec_p256_author_id_are_deterministic() {
        let author_id = author_id_from_ec_p256_coords("testX", "testY");
        assert_eq!(author_id.len(), 32);
        let fp = short_member_fingerprint(&author_id);
        assert_eq!(fp.len(), 6);
        assert_eq!(fp, short_member_fingerprint(&author_id.to_ascii_uppercase()));
        assert!(fp.chars().all(|c| SHORT_FINGERPRINT_ALPHABET.contains(&(c as u8))));
    }
}
