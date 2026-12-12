use crate::CryptoError;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use std::sync::Arc;

const VAULT_ENVELOPE_MAGIC: &[u8; 4] = b"DCV1";
const VAULT_ENVELOPE_AAD: &[u8] = b"devchat-android-vault-v1";
const VAULT_NONCE_LEN: usize = 24;

/// Seals `plaintext` with a 32-byte Keystore-backed DEK using XChaCha20-Poly1305.
pub fn seal_vault_envelope(dek: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(dek).map_err(|_| CryptoError::InvalidKey)?;
    let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: VAULT_ENVELOPE_AAD,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let mut out =
        Vec::with_capacity(VAULT_ENVELOPE_MAGIC.len() + VAULT_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(VAULT_ENVELOPE_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Unseals an envelope produced by [`seal_vault_envelope`].
pub fn open_vault_envelope(dek: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let header_len = VAULT_ENVELOPE_MAGIC.len() + VAULT_NONCE_LEN;
    if blob.len() <= header_len || &blob[..4] != VAULT_ENVELOPE_MAGIC {
        return Err(CryptoError::DecryptionFailed);
    }
    let nonce = XNonce::from_slice(&blob[4..header_len]);
    let cipher = XChaCha20Poly1305::new_from_slice(dek).map_err(|_| CryptoError::InvalidKey)?;
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &blob[header_len..],
                aad: VAULT_ENVELOPE_AAD,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Platform-independent secret protection trait so `devchat-store` can use
/// Windows DPAPI on desktop and Android Keystore / OS secure storage on mobile
/// without hardcoding platform-specific cryptography into persistence logic.
pub trait SecretVault: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_os_backed(&self) -> bool;
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError>;
    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError>;
}

#[cfg(windows)]
pub struct WindowsDpapiVault;

#[cfg(windows)]
impl SecretVault for WindowsDpapiVault {
    fn backend_name(&self) -> &'static str {
        "windows-dpapi"
    }

    fn is_os_backed(&self) -> bool {
        true
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        crate::dpapi::protect_secret(plaintext)
    }

    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        crate::dpapi::unprotect_secret(ciphertext)
    }
}

#[cfg(target_os = "android")]
pub struct AndroidKeystoreVault;

#[cfg(target_os = "android")]
impl SecretVault for AndroidKeystoreVault {
    fn backend_name(&self) -> &'static str {
        "android-keystore"
    }

    fn is_os_backed(&self) -> bool {
        true
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        crate::android_keystore::protect_secret(plaintext)
    }

    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        crate::android_keystore::unprotect_secret(ciphertext)
    }
}

#[cfg(not(any(windows, target_os = "android")))]
pub struct UnsupportedPlatformVault;

#[cfg(not(any(windows, target_os = "android")))]
impl SecretVault for UnsupportedPlatformVault {
    fn backend_name(&self) -> &'static str {
        "unsupported"
    }

    fn is_os_backed(&self) -> bool {
        false
    }

    fn protect(&self, _plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::UnsupportedPlatform)
    }

    fn unprotect(&self, _ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::UnsupportedPlatform)
    }
}

/// Returns the default OS secret protection provider for the active target platform.
pub fn platform_default_vault() -> Arc<dyn SecretVault> {
    #[cfg(windows)]
    {
        Arc::new(WindowsDpapiVault)
    }
    #[cfg(target_os = "android")]
    {
        Arc::new(AndroidKeystoreVault)
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        Arc::new(UnsupportedPlatformVault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_envelope_roundtrip_and_tamper_rejection() {
        let dek = [0x42u8; 32];
        let wrong_dek = [0x24u8; 32];
        let secret = b"devchat-identity-key-material";
        let sealed = seal_vault_envelope(&dek, secret).expect("seal");
        assert_ne!(&sealed[4 + VAULT_NONCE_LEN..], secret);

        let opened = open_vault_envelope(&dek, &sealed).expect("open");
        assert_eq!(opened, secret);

        assert!(open_vault_envelope(&wrong_dek, &sealed).is_err());

        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(open_vault_envelope(&dek, &tampered).is_err());
        assert!(open_vault_envelope(&dek, b"bad").is_err());
    }
}
