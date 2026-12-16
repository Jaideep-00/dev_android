/**
 * Device identity backed by Iroh's Ed25519 key pair.
 *
 * This crate is the **only** place in the codebase that depends on `iroh`.
 * It provides:
 * - SecretKey generation (32-byte seed)
 * - EndpointId derivation (Ed25519 public key as hex string)
 * - Ed25519 signing/verification for rendezvous announcements
 *
 * All other crates (devchat-net, devchat-core, etc.) must NOT depend on iroh.
 */
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hex::{decode, encode};
use iroh::SecretKey;
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid secret key bytes: {0}")]
    InvalidSecretKey(String),
    #[error("invalid endpoint id: {0}")]
    InvalidEndpointId(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("signing failed: {0}")]
    SigningFailed(String),
}

/// Generates a new 32-byte Ed25519 seed for device identity.
/// This seed is used to derive both the Iroh EndpointId and the Ed25519 signing key.
pub fn generate_identity() -> [u8; 32] {
    SecretKey::generate().to_bytes()
}

/// Derives the EndpointId (Ed25519 public key as lowercase hex) from a secret seed.
pub fn endpoint_id_from_secret(secret: &[u8; 32]) -> Result<String, IdentityError> {
    let sk = SecretKey::from_bytes(secret);
    Ok(sk.public().to_string())
}

/// Signs a rendezvous announcement payload using the identity seed as Ed25519 signing key.
/// Returns the signature as lowercase hex string.
pub fn sign_announcement(secret: &[u8; 32], payload: &str) -> Result<String, IdentityError> {
    let signing_key = SigningKey::from_bytes(secret);
    let signature: Signature = signing_key.sign(payload.as_bytes());
    Ok(encode(signature.to_bytes()))
}

/// Verifies a rendezvous announcement signature.
/// `endpoint_id` is the lowercase hex Ed25519 public key.
pub fn verify_announcement(
    endpoint_id: &str,
    payload: &str,
    signature_hex: &str,
) -> Result<bool, IdentityError> {
    let verifying_key_bytes = decode(endpoint_id)
        .map_err(|e| IdentityError::InvalidEndpointId(format!("invalid hex: {e}")))?;
    if verifying_key_bytes.len() != 32 {
        return Err(IdentityError::InvalidEndpointId(
            "endpoint_id must be 32 bytes (64 hex chars)".into(),
        ));
    }
    let verifying_key = VerifyingKey::from_bytes(&verifying_key_bytes.try_into().unwrap())
        .map_err(|e| IdentityError::InvalidEndpointId(format!("invalid key: {e}")))?;

    let signature_bytes = decode(signature_hex)
        .map_err(|e| IdentityError::InvalidSignature(format!("invalid hex: {e}")))?;
    if signature_bytes.len() != 64 {
        return Err(IdentityError::InvalidSignature(
            "signature must be 64 bytes (128 hex chars)".into(),
        ));
    }
    let signature = Signature::from_bytes(&signature_bytes.try_into().unwrap());

    Ok(verifying_key.verify(payload.as_bytes(), &signature).is_ok())
}

/// Creates the canonical payload string for a rendezvous announcement.
/// This MUST match the format used by the rendezvous server/client.
pub fn canonical_announcement_payload(
    version: u8,
    author_id: &str,
    endpoint_id: &str,
    relay_url: Option<&str>,
    direct_addrs: &[String],
    room_tags: &[String],
    issued_at_ms: u64,
    expires_at_ms: u64,
    nonce: &str,
) -> String {
    format!(
        "devchat:signaling:v{}:{}:{}:{}:{}:{}:{}:{}:{}",
        version,
        author_id,
        endpoint_id,
        relay_url.unwrap_or(""),
        direct_addrs.join(","),
        room_tags.join(","),
        issued_at_ms,
        expires_at_ms,
        nonce,
    )
}

/// Zeroizes a secret key in place.
pub fn zeroize_secret(secret: &mut [u8; 32]) {
    secret.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip() {
        let secret = generate_identity();
        let eid = endpoint_id_from_secret(&secret).unwrap();
        assert_eq!(eid.len(), 64);
        assert!(eid.chars().all(|c| c.is_ascii_hexdigit()));

        let payload = "test-payload";
        let sig = sign_announcement(&secret, payload).unwrap();
        assert_eq!(sig.len(), 128);

        let ok = verify_announcement(&eid, payload, &sig).unwrap();
        assert!(ok);

        // Wrong payload fails
        let ok = verify_announcement(&eid, "wrong", &sig).unwrap();
        assert!(!ok);
    }

    #[test]
    fn canonical_payload_format() {
        let payload = canonical_announcement_payload(
            1,
            "author-123",
            "abcd...ef", // 64 chars
            Some("https://relay.example.com"),
            &["192.168.1.1:41739".to_string()],
            &["room-tag-1".to_string(), "room-tag-2".to_string()],
            1_700_000_000_000,
            1_700_180_000_000,
            "nonce-123",
        );
        assert!(payload.starts_with("devchat:signaling:v1:"));
        assert!(payload.contains("author-123"));
        assert!(payload.contains("room-tag-1"));
        assert!(payload.contains("room-tag-2"));
    }
}
