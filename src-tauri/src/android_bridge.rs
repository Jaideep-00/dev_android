use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use devchat_core::types::NetworkInterfaceCandidate;
use devchat_net::{update_android_interfaces, IrohMeshHandle};
use jni::objects::{JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jstring, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use serde::Serialize;
use tauri::Emitter;
use tokio::sync::{oneshot, RwLock};

static ANDROID_APP_HANDLE: OnceLock<tauri::AppHandle> = OnceLock::new();
static ANDROID_P2P_MESH: OnceLock<Arc<RwLock<Option<IrohMeshHandle>>>> = OnceLock::new();
static PENDING_QR_SCANS: OnceLock<Mutex<HashMap<String, oneshot::Sender<Result<Option<String>, String>>>>> =
    OnceLock::new();
static PENDING_SAF_SAVES: OnceLock<Mutex<HashMap<String, oneshot::Sender<Result<bool, String>>>>> =
    OnceLock::new();
static PENDING_SAF_PAYLOADS: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AndroidLifecycleEvent {
    state: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AndroidNetworkChangedEvent {
    interfaces: Vec<NetworkInterfaceCandidate>,
}

fn qr_map() -> &'static Mutex<HashMap<String, oneshot::Sender<Result<Option<String>, String>>>> {
    PENDING_QR_SCANS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn saf_save_map() -> &'static Mutex<HashMap<String, oneshot::Sender<Result<bool, String>>>> {
    PENDING_SAF_SAVES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn saf_payload_map() -> &'static Mutex<HashMap<String, Vec<u8>>> {
    PENDING_SAF_PAYLOADS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn register_android_runtime(
    app: tauri::AppHandle,
    p2p_mesh: Arc<RwLock<Option<IrohMeshHandle>>>,
) {
    let _ = ANDROID_APP_HANDLE.set(app);
    let _ = ANDROID_P2P_MESH.set(p2p_mesh);
    let _ = start_network_monitor();
}

pub fn app_private_files_dir() -> Result<std::path::PathBuf, String> {
    let ctx = ndk_context::android_context();
    let vm_ptr = ctx.vm();
    let ctx_ptr = ctx.context();
    if vm_ptr.is_null() || ctx_ptr.is_null() {
        return Err("Android context is unavailable.".to_string());
    }
    let vm = unsafe { JavaVM::from_raw(vm_ptr.cast()) }.map_err(|e| e.to_string())?;
    let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
    let ctx_obj = unsafe { JObject::from_raw(ctx_ptr.cast()) };

    let res = (|| {
        let files_dir = env
            .call_method(&ctx_obj, "getFilesDir", "()Ljava/io/File;", &[])
            .and_then(|v| v.l())
            .map_err(|e| format!("getFilesDir failed: {e}"))?;
        if files_dir.is_null() {
            return Err("Android getFilesDir returned null.".to_string());
        }
        let abs_path_obj = env
            .call_method(&files_dir, "getAbsolutePath", "()Ljava/lang/String;", &[])
            .and_then(|v| v.l())
            .map_err(|e| format!("getAbsolutePath failed: {e}"))?;
        let jstr = JString::from(abs_path_obj);
        let path_str: String = env
            .get_string(&jstr)
            .map(String::from)
            .map_err(|e| format!("Invalid getFilesDir string: {e}"))?;
        if path_str.trim().is_empty() {
            return Err("Android files directory path is empty.".to_string());
        }
        Ok(std::path::PathBuf::from(path_str))
    })();

    std::mem::forget(ctx_obj);
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        if res.is_ok() {
            return Err("Android getFilesDir raised a Java exception.".to_string());
        }
    }
    res
}

pub fn start_network_monitor() -> Result<(), String> {
    with_bridge_class(|env, cls, ctx| {
        env.call_static_method(
            cls,
            "startNetworkMonitor",
            "(Landroid/content/Context;)V",
            &[JValue::Object(ctx)],
        )
        .map_err(|e| format!("startNetworkMonitor failed: {e}"))?;
        Ok(())
    })
}

#[allow(dead_code)]
pub fn stop_network_monitor() -> Result<(), String> {
    with_bridge_class(|env, cls, ctx| {
        env.call_static_method(
            cls,
            "stopNetworkMonitor",
            "(Landroid/content/Context;)V",
            &[JValue::Object(ctx)],
        )
        .map_err(|e| format!("stopNetworkMonitor failed: {e}"))?;
        Ok(())
    })
}

fn next_request_id(prefix: &str) -> String {
    let mut rnd = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
    format!("{prefix}_{}", hex::encode(rnd))
}

fn with_bridge_class<T, F>(f: F) -> Result<T, String>
where
    F: FnOnce(&mut JNIEnv<'_>, JClass<'_>, &JObject<'_>) -> Result<T, String>,
{
    let ctx = ndk_context::android_context();
    let vm_ptr = ctx.vm();
    let ctx_ptr = ctx.context();
    if vm_ptr.is_null() || ctx_ptr.is_null() {
        return Err("Android context is unavailable.".to_string());
    }
    // SAFETY: `ndk_context` exposes valid process-lifetime `JavaVM*` and global `Context` ref.
    let vm = unsafe { JavaVM::from_raw(vm_ptr.cast()) }.map_err(|e| e.to_string())?;
    let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
    let ctx_obj = unsafe { JObject::from_raw(ctx_ptr.cast()) };

    let res = (|| {
        let class_loader = env
            .call_method(&ctx_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
            .and_then(|v| v.l())
            .map_err(|e| format!("getClassLoader failed: {e}"))?;
        let class_name = env
            .new_string("com.devchat.android.DevChatAndroidBridge")
            .map_err(|e| e.to_string())?;
        let bridge_class_obj = env
            .call_method(
                &class_loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(&class_name)],
            )
            .and_then(|v| v.l())
            .map_err(|e| format!("loadClass DevChatAndroidBridge failed: {e}"))?;

        f(&mut env, JClass::from(bridge_class_obj), &ctx_obj)
    })();

    std::mem::forget(ctx_obj);
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        if res.is_ok() {
            return Err("Android bridge raised a Java exception.".to_string());
        }
    }
    res
}

pub fn set_lan_multicast_lock(acquire: bool) -> Result<bool, String> {
    with_bridge_class(|env, cls, ctx| {
        let out = env
            .call_static_method(
                cls,
                "setLanMulticastLock",
                "(Landroid/content/Context;Z)Z",
                &[JValue::Object(ctx), JValue::Bool(if acquire { 1 } else { 0 })],
            )
            .and_then(|v| v.z())
            .map_err(|e| format!("setLanMulticastLock failed: {e}"))?;
        Ok(out)
    })
}

pub async fn start_qr_scanner() -> Result<Option<String>, String> {
    let request_id = next_request_id("qr");
    let (tx, rx) = oneshot::channel();
    {
        let mut guard = qr_map()
            .lock()
            .map_err(|_| "QR scan state lock error.".to_string())?;
        guard.insert(request_id.clone(), tx);
    }

    if let Err(err) = with_bridge_class(|env, cls, ctx| {
        let jreq = env.new_string(&request_id).map_err(|e| e.to_string())?;
        env.call_static_method(
            cls,
            "startQrScanner",
            "(Landroid/content/Context;Ljava/lang/String;)V",
            &[JValue::Object(ctx), JValue::Object(&jreq)],
        )
        .map_err(|e| format!("startQrScanner failed: {e}"))?;
        Ok(())
    }) {
        if let Ok(mut guard) = qr_map().lock() {
            guard.remove(&request_id);
        }
        return Err(err);
    }

    match tokio::time::timeout(std::time::Duration::from_secs(180), rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err("QR scan aborted.".to_string()),
        Err(_) => {
            if let Ok(mut guard) = qr_map().lock() {
                guard.remove(&request_id);
            }
            let _ = with_bridge_class(|env, cls, ctx| {
                let jreq = env.new_string(&request_id).map_err(|e| e.to_string())?;
                env.call_static_method(
                    cls,
                    "cancelQrScanner",
                    "(Landroid/content/Context;Ljava/lang/String;)V",
                    &[JValue::Object(ctx), JValue::Object(&jreq)],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            });
            Ok(None)
        }
    }
}

pub async fn save_file_via_saf(
    filename: String,
    mime_type: String,
    bytes: Vec<u8>,
) -> Result<bool, String> {
    let request_id = next_request_id("saf");
    let (tx, rx) = oneshot::channel();
    {
        let mut payloads = saf_payload_map()
            .lock()
            .map_err(|_| "SAF payload lock error.".to_string())?;
        payloads.insert(request_id.clone(), bytes);
    }
    {
        let mut saves = saf_save_map()
            .lock()
            .map_err(|_| "SAF save state lock error.".to_string())?;
        saves.insert(request_id.clone(), tx);
    }

    if let Err(err) = with_bridge_class(|env, cls, ctx| {
        let jreq = env.new_string(&request_id).map_err(|e| e.to_string())?;
        let jname = env.new_string(&filename).map_err(|e| e.to_string())?;
        let jmime = env.new_string(&mime_type).map_err(|e| e.to_string())?;
        env.call_static_method(
            cls,
            "startSafSave",
            "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
            &[
                JValue::Object(ctx),
                JValue::Object(&jreq),
                JValue::Object(&jname),
                JValue::Object(&jmime),
            ],
        )
        .map_err(|e| format!("startSafSave failed: {e}"))?;
        Ok(())
    }) {
        if let Ok(mut saves) = saf_save_map().lock() {
            saves.remove(&request_id);
        }
        if let Ok(mut payloads) = saf_payload_map().lock() {
            payloads.remove(&request_id);
        }
        return Err(err);
    }

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(300), rx).await;
    if let Ok(mut payloads) = saf_payload_map().lock() {
        payloads.remove(&request_id);
    }
    match outcome {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err("File save dialog aborted.".to_string()),
        Err(_) => {
            if let Ok(mut saves) = saf_save_map().lock() {
                saves.remove(&request_id);
            }
            let _ = with_bridge_class(|env, cls, ctx| {
                let jreq = env.new_string(&request_id).map_err(|e| e.to_string())?;
                env.call_static_method(
                    cls,
                    "cancelSafSave",
                    "(Landroid/content/Context;Ljava/lang/String;)V",
                    &[JValue::Object(ctx), JValue::Object(&jreq)],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            });
            Ok(false)
        }
    }
}

pub fn show_notification(
    notification_id: i32,
    title: &str,
    body: &str,
    channel: &str,
) -> Result<(), String> {
    with_bridge_class(|env, cls, ctx| {
        let jtitle = env.new_string(title).map_err(|e| e.to_string())?;
        let jbody = env.new_string(body).map_err(|e| e.to_string())?;
        let jchannel = env.new_string(channel).map_err(|e| e.to_string())?;
        env.call_static_method(
            cls,
            "showNotification",
            "(Landroid/content/Context;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
            &[
                JValue::Object(ctx),
                JValue::Int(notification_id),
                JValue::Object(&jtitle),
                JValue::Object(&jbody),
                JValue::Object(&jchannel),
            ],
        )
        .map_err(|e| format!("showNotification failed: {e}"))?;
        Ok(())
    })
}

pub fn set_transfer_foreground_service(
    active: bool,
    title: &str,
    progress_text: &str,
    progress_pct: Option<i32>,
) -> Result<(), String> {
    with_bridge_class(|env, cls, ctx| {
        let jtitle = env.new_string(title).map_err(|e| e.to_string())?;
        let jtext = env.new_string(progress_text).map_err(|e| e.to_string())?;
        let pct = progress_pct.unwrap_or(-1).clamp(-1, 100);
        env.call_static_method(
            cls,
            "setTransferForegroundService",
            "(Landroid/content/Context;ZLjava/lang/String;Ljava/lang/String;I)V",
            &[
                JValue::Object(ctx),
                JValue::Bool(if active { 1 } else { 0 }),
                JValue::Object(&jtitle),
                JValue::Object(&jtext),
                JValue::Int(pct),
            ],
        )
        .map_err(|e| format!("setTransferForegroundService failed: {e}"))?;
        Ok(())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_devchat_android_DevChatAndroidBridge_nativeUpdateNetworkInterfaces(
    mut env: JNIEnv,
    _class: JClass,
    interfaces_json: JString,
) {
    let Ok(raw_json) = env.get_string(&interfaces_json).map(String::from) else {
        return;
    };
    if raw_json.len() > 64 * 1024 {
        return;
    }
    let Ok(parsed) = serde_json::from_str::<Vec<NetworkInterfaceCandidate>>(&raw_json) else {
        return;
    };
    let updated = update_android_interfaces(parsed);
    if let Some(p2p_mesh) = ANDROID_P2P_MESH.get() {
        let p2p_clone = Arc::clone(p2p_mesh);
        tauri::async_runtime::spawn(async move {
            let guard = p2p_clone.read().await;
            if let Some(handle) = guard.as_ref() {
                handle.reset_paths_on_network_change().await;
            }
        });
    }
    if let Some(app) = ANDROID_APP_HANDLE.get() {
        let _ = app.emit(
            "devchat://network-changed",
            AndroidNetworkChangedEvent {
                interfaces: updated,
            },
        );
    }
}

#[no_mangle]
pub extern "system" fn Java_com_devchat_android_DevChatAndroidBridge_nativeOnLifecycleEvent(
    mut env: JNIEnv,
    _class: JClass,
    state: JString,
) {
    let Ok(raw_state) = env.get_string(&state).map(String::from) else {
        return;
    };
    let normalized = match raw_state.as_str() {
        "foreground" | "background" => raw_state,
        _ => return,
    };
    if let Some(app) = ANDROID_APP_HANDLE.get() {
        let _ = app.emit(
            "devchat://lifecycle",
            AndroidLifecycleEvent { state: normalized },
        );
    }
}

#[no_mangle]
pub extern "system" fn Java_com_devchat_android_DevChatAndroidBridge_nativeOnQrScanResult(
    mut env: JNIEnv,
    _class: JClass,
    request_id: JString,
    ok: jboolean,
    value_or_error: JString,
) {
    let Ok(req_id) = env.get_string(&request_id).map(String::from) else {
        return;
    };
    let val = env
        .get_string(&value_or_error)
        .map(String::from)
        .unwrap_or_default();
    let tx = qr_map().lock().ok().and_then(|mut m| m.remove(&req_id));
    if let Some(sender) = tx {
        if ok == JNI_TRUE {
            let trimmed = val.trim().to_string();
            let _ = sender.send(Ok(if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }));
        } else {
            let _ = sender.send(Err(if val.is_empty() {
                "QR scan failed.".to_string()
            } else {
                val
            }));
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_devchat_android_DevChatAndroidBridge_nativeTakeSafPayload<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_id: JString<'local>,
) -> JByteArray<'local> {
    let Ok(req_id) = env.get_string(&request_id).map(String::from) else {
        return JByteArray::from(JObject::null());
    };
    let bytes = saf_payload_map()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&req_id));
    match bytes {
        Some(buf) => env
            .byte_array_from_slice(&buf)
            .unwrap_or_else(|_| JByteArray::from(JObject::null())),
        None => JByteArray::from(JObject::null()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_devchat_android_DevChatAndroidBridge_nativeOnSafSaveResult(
    mut env: JNIEnv,
    _class: JClass,
    request_id: JString,
    ok: jboolean,
    saved: jboolean,
    error: JString,
) {
    let Ok(req_id) = env.get_string(&request_id).map(String::from) else {
        return;
    };
    let err_str = env.get_string(&error).map(String::from).unwrap_or_default();
    if let Ok(mut payloads) = saf_payload_map().lock() {
        payloads.remove(&req_id);
    }
    let tx = saf_save_map().lock().ok().and_then(|mut m| m.remove(&req_id));
    if let Some(sender) = tx {
        if ok == JNI_TRUE {
            let _ = sender.send(Ok(saved == JNI_TRUE));
        } else {
            let _ = sender.send(Err(if err_str.is_empty() {
                "Failed to save file on Android.".to_string()
            } else {
                err_str
            }));
        }
    }
}

// Unused import suppression for jint/jstring if JNI types evolve
#[allow(dead_code)]
fn _unused_jni_types(_a: jint, _b: jstring) {}
