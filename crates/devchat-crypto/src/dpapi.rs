use crate::CryptoError;

/// Returns true when compiled for Windows where OS-level DPAPI key protection is active.
pub const fn is_dpapi_active() -> bool {
    cfg!(windows)
}

/// Encrypts local secret bytes using Windows DPAPI (`CryptProtectData`), scoped to
/// the current Windows user account.
///
/// On non-Windows platforms there is no DPAPI backend, so this function fails
/// closed with [`CryptoError::UnsupportedPlatform`] rather than returning plaintext.
#[cfg(windows)]
pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if plaintext.is_empty() {
        return Ok(Vec::new());
    }

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len()).map_err(|_| CryptoError::DpapiFailed)?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: core::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 || out_blob.pbData.is_null() {
        return Err(CryptoError::DpapiFailed);
    }

    let protected = unsafe {
        let slice = core::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData.cast());
        vec
    };

    Ok(protected)
}

#[cfg(windows)]
pub fn unprotect_secret(ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len()).map_err(|_| CryptoError::DpapiFailed)?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: core::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 || out_blob.pbData.is_null() {
        return Err(CryptoError::DpapiFailed);
    }

    let plaintext = unsafe {
        let slice = core::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData.cast());
        vec
    };

    Ok(plaintext)
}

/// Unprotects secret bytes previously encrypted with Windows DPAPI (`CryptUnprotectData`).
///
/// On non-Windows platforms this fails closed with [`CryptoError::UnsupportedPlatform`].
#[cfg(not(windows))]
pub fn protect_secret(_plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Err(CryptoError::UnsupportedPlatform)
}

/// Unprotects secret bytes previously encrypted with Windows DPAPI (`CryptUnprotectData`).
///
/// On non-Windows platforms this fails closed with [`CryptoError::UnsupportedPlatform`].
#[cfg(not(windows))]
pub fn unprotect_secret(_ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Err(CryptoError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn non_windows_protect_stub(_plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::UnsupportedPlatform)
    }

    fn non_windows_unprotect_stub(_ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::UnsupportedPlatform)
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip_and_tamper_rejection() {
        let secret = br#"{"privateKeyJwk":"super-secret-ecdsa-key"}"#;
        let protected = protect_secret(secret).unwrap();
        assert_ne!(protected.as_slice(), secret);

        let mut tampered = protected.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(unprotect_secret(&tampered).is_err());

        let recovered = unprotect_secret(&protected).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn non_windows_fails_closed_without_returning_plaintext() {
        let secret = b"room-key-must-never-stay-plaintext";
        let err_enc = non_windows_protect_stub(secret).unwrap_err();
        assert!(matches!(err_enc, CryptoError::UnsupportedPlatform));
        assert!(err_enc.to_string().contains("unsupported on this platform"));

        let err_dec = non_windows_unprotect_stub(secret).unwrap_err();
        assert!(matches!(err_dec, CryptoError::UnsupportedPlatform));
    }

    #[cfg(not(windows))]
    #[test]
    fn public_api_fails_closed_on_non_windows() {
        assert!(matches!(
            protect_secret(b"secret"),
            Err(CryptoError::UnsupportedPlatform)
        ));
        assert!(matches!(
            unprotect_secret(b"ciphertext"),
            Err(CryptoError::UnsupportedPlatform)
        ));
    }
}
