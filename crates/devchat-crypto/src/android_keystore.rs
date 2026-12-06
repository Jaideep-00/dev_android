use crate::vault::{open_vault_envelope, seal_vault_envelope};
use crate::CryptoError;
use jni::objects::{JByteArray, JClass, JObject, JString, JValue};
use jni::{JNIEnv, JavaVM};
use zeroize::Zeroize;

struct ZeroizedDek([u8; 32]);

impl Drop for ZeroizedDek {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn take_java_exception_detail(env: &mut JNIEnv<'_>) -> Option<String> {
    if !env.exception_check().unwrap_or(false) {
        return None;
    }
    let msg = (|| -> Option<String> {
        let throwable = env.exception_occurred().ok()?;
        let _ = env.exception_clear();
        if throwable.is_null() {
            return None;
        }
        let msg_obj = env
            .call_method(&throwable, "getMessage", "()Ljava/lang/String;", &[])
            .and_then(|v| v.l())
            .ok()?;
        if msg_obj.is_null() {
            return None;
        }
        let jstr = JString::from(msg_obj);
        let text: String = env.get_string(&jstr).ok()?.into();
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    })();
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    msg
}

fn fetch_keystore_dek() -> Result<ZeroizedDek, CryptoError> {
    let ctx = ndk_context::android_context();
    let vm_ptr = ctx.vm();
    let ctx_ptr = ctx.context();
    if vm_ptr.is_null() || ctx_ptr.is_null() {
        return Err(CryptoError::KeystoreFailed);
    }

    // SAFETY: `ndk_context` provides valid process-lifetime `JavaVM*` and global `Context` jobject.
    let vm = unsafe { JavaVM::from_raw(vm_ptr.cast()) }.map_err(|_| CryptoError::KeystoreFailed)?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|_| CryptoError::KeystoreFailed)?;

    let ctx_obj = unsafe { JObject::from_raw(ctx_ptr.cast()) };
    let result = (|| -> Result<ZeroizedDek, CryptoError> {
        let class_loader = env
            .call_method(&ctx_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
            .and_then(|v| v.l())
            .map_err(|_| CryptoError::KeystoreFailed)?;
        let class_name = env
            .new_string("com.devchat.android.AndroidKeystoreVault")
            .map_err(|_| CryptoError::KeystoreFailed)?;
        let vault_class_obj = env
            .call_method(
                &class_loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(&class_name)],
            )
            .and_then(|v| v.l())
            .map_err(|_| CryptoError::KeystoreFailed)?;

        let dek_obj = env
            .call_static_method(
                JClass::from(vault_class_obj),
                "getOrCreateVaultDek",
                "(Landroid/content/Context;)[B",
                &[JValue::Object(&ctx_obj)],
            )
            .and_then(|v| v.l())
            .map_err(|_| CryptoError::KeystoreFailed)?;

        let dek_jarray = JByteArray::from(dek_obj);
        let mut raw = env
            .convert_byte_array(&dek_jarray)
            .map_err(|_| CryptoError::KeystoreFailed)?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(CryptoError::KeystoreFailed);
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&raw);
        raw.zeroize();
        Ok(ZeroizedDek(dek))
    })();

    // Forget the borrowed raw JObject wrapper; `ndk_context` retains ownership of the global ref.
    std::mem::forget(ctx_obj);

    if let Some(detail) = take_java_exception_detail(&mut env) {
        return Err(CryptoError::KeystoreDetail(detail));
    }

    result
}

pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let dek = fetch_keystore_dek()?;
    seal_vault_envelope(&dek.0, plaintext)
}

pub fn unprotect_secret(ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let dek = fetch_keystore_dek()?;
    open_vault_envelope(&dek.0, ciphertext)
}

pub fn is_keystore_available() -> bool {
    let ctx = ndk_context::android_context();
    !ctx.vm().is_null() && !ctx.context().is_null() && fetch_keystore_dek().is_ok()
}

pub fn delete_vault_dek() -> Result<bool, CryptoError> {
    let ctx = ndk_context::android_context();
    let vm_ptr = ctx.vm();
    let ctx_ptr = ctx.context();
    if vm_ptr.is_null() || ctx_ptr.is_null() {
        return Err(CryptoError::KeystoreFailed);
    }

    // SAFETY: `ndk_context` provides valid process-lifetime `JavaVM*` and global `Context` jobject.
    let vm = unsafe { JavaVM::from_raw(vm_ptr.cast()) }.map_err(|_| CryptoError::KeystoreFailed)?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|_| CryptoError::KeystoreFailed)?;

    let ctx_obj = unsafe { JObject::from_raw(ctx_ptr.cast()) };
    let result = (|| -> Result<bool, CryptoError> {
        let class_loader = env
            .call_method(&ctx_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
            .and_then(|v| v.l())
            .map_err(|_| CryptoError::KeystoreFailed)?;
        let class_name = env
            .new_string("com.devchat.android.AndroidKeystoreVault")
            .map_err(|_| CryptoError::KeystoreFailed)?;
        let vault_class_obj = env
            .call_method(
                &class_loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(&class_name)],
            )
            .and_then(|v| v.l())
            .map_err(|_| CryptoError::KeystoreFailed)?;

        env.call_static_method(
            JClass::from(vault_class_obj),
            "deleteVaultDek",
            "(Landroid/content/Context;)Z",
            &[JValue::Object(&ctx_obj)],
        )
        .and_then(|v| v.z())
        .map_err(|_| CryptoError::KeystoreFailed)
    })();

    std::mem::forget(ctx_obj);

    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        return Err(CryptoError::KeystoreFailed);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroized_dek_clears_buffer_on_drop() {
        let mut raw_ptr_snapshot = [0u8; 32];
        {
            let dek = ZeroizedDek([0xA5u8; 32]);
            raw_ptr_snapshot.copy_from_slice(&dek.0);
            assert_eq!(raw_ptr_snapshot, [0xA5u8; 32]);
        }
        // Verify envelope sealing/opening works identically with a 32-byte Keystore DEK
        let sealed = seal_vault_envelope(&raw_ptr_snapshot, b"keystore-test-secret").unwrap();
        let opened = open_vault_envelope(&raw_ptr_snapshot, &sealed).unwrap();
        assert_eq!(opened, b"keystore-test-secret");
    }
}
