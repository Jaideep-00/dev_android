#![cfg_attr(not(target_os = "android"), allow(dead_code))]

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use tokio::sync::oneshot;
use zeroize::Zeroize;

/// Bounded per-process registry tracking pending QR scan requests between Rust and Android.
pub struct QrScanRegistry {
    pending: Mutex<HashMap<String, oneshot::Sender<Result<Option<String>, String>>>>,
}

impl QrScanRegistry {
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn insert(
        &self,
        request_id: String,
        tx: oneshot::Sender<Result<Option<String>, String>>,
    ) -> Result<(), String> {
        let mut guard = self
            .pending
            .lock()
            .map_err(|_| "QR scan state lock error.".to_string())?;
        guard.insert(request_id, tx);
        Ok(())
    }

    pub fn complete(&self, request_id: &str, outcome: Result<Option<String>, String>) -> bool {
        let tx = self
            .pending
            .lock()
            .ok()
            .and_then(|mut m| m.remove(request_id));
        if let Some(sender) = tx {
            let _ = sender.send(outcome);
            true
        } else {
            false
        }
    }

    pub fn cancel(&self, request_id: &str) -> bool {
        self.pending
            .lock()
            .ok()
            .and_then(|mut m| m.remove(request_id))
            .is_some()
    }
}

/// Bounded per-process registry tracking pending Android SAF file export payloads and completions.
pub struct SafExportRegistry {
    saves: Mutex<HashMap<String, oneshot::Sender<Result<bool, String>>>>,
    payloads: Mutex<HashMap<String, Vec<u8>>>,
}

impl SafExportRegistry {
    pub fn new() -> Self {
        Self {
            saves: Mutex::new(HashMap::new()),
            payloads: Mutex::new(HashMap::new()),
        }
    }

    pub fn register(
        &self,
        request_id: String,
        bytes: Vec<u8>,
        tx: oneshot::Sender<Result<bool, String>>,
    ) -> Result<(), String> {
        {
            let mut payloads = self
                .payloads
                .lock()
                .map_err(|_| "SAF payload lock error.".to_string())?;
            payloads.insert(request_id.clone(), bytes);
        }
        let insert_res = self
            .saves
            .lock()
            .map_err(|_| "SAF save state lock error.".to_string())
            .map(|mut saves| {
                saves.insert(request_id.clone(), tx);
            });
        if let Err(err) = insert_res {
            self.purge_payload(&request_id);
            return Err(err);
        }
        Ok(())
    }

    pub fn take_payload(&self, request_id: &str) -> Option<Vec<u8>> {
        self.payloads
            .lock()
            .ok()
            .and_then(|mut m| m.remove(request_id))
    }

    pub fn purge_payload(&self, request_id: &str) -> bool {
        if let Ok(mut payloads) = self.payloads.lock() {
            if let Some(mut buf) = payloads.remove(request_id) {
                buf.zeroize();
                return true;
            }
        }
        false
    }

    pub fn complete(&self, request_id: &str, outcome: Result<bool, String>) -> bool {
        self.purge_payload(request_id);
        let tx = self
            .saves
            .lock()
            .ok()
            .and_then(|mut m| m.remove(request_id));
        if let Some(sender) = tx {
            let _ = sender.send(outcome);
            true
        } else {
            false
        }
    }

    pub fn cleanup_expired(&self, request_id: &str) -> (bool, bool) {
        let removed_payload = self.purge_payload(request_id);
        let removed_save = self
            .saves
            .lock()
            .ok()
            .and_then(|mut m| m.remove(request_id))
            .is_some();
        (removed_payload, removed_save)
    }
}

static QR_REGISTRY: OnceLock<QrScanRegistry> = OnceLock::new();
static SAF_REGISTRY: OnceLock<SafExportRegistry> = OnceLock::new();

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn qr_registry() -> &'static QrScanRegistry {
    QR_REGISTRY.get_or_init(QrScanRegistry::new)
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn saf_registry() -> &'static SafExportRegistry {
    SAF_REGISTRY.get_or_init(SafExportRegistry::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn qr_registry_completes_and_cancels_cleanly() {
        let reg = QrScanRegistry::new();
        let (tx1, rx1) = oneshot::channel();
        reg.insert("qr_1".to_string(), tx1).unwrap();
        assert!(reg.complete("qr_1", Ok(Some("devchat://join?x=1".to_string()))));
        assert!(!reg.complete("qr_1", Ok(None)));
        assert_eq!(
            rx1.await.unwrap().unwrap().as_deref(),
            Some("devchat://join?x=1")
        );

        let (tx2, _rx2) = oneshot::channel();
        reg.insert("qr_timeout".to_string(), tx2).unwrap();
        assert!(reg.cancel("qr_timeout"));
        assert!(!reg.cancel("qr_timeout"));
    }

    #[tokio::test]
    async fn saf_registry_takes_and_cleans_up_expired_payloads() {
        let reg = SafExportRegistry::new();
        let (tx1, rx1) = oneshot::channel();
        reg.register("saf_1".to_string(), vec![1, 2, 3, 4], tx1)
            .unwrap();
        let taken = reg.take_payload("saf_1").expect("payload present");
        assert_eq!(taken, vec![1, 2, 3, 4]);
        assert!(reg.take_payload("saf_1").is_none());
        assert!(reg.complete("saf_1", Ok(true)));
        assert_eq!(rx1.await.unwrap().unwrap(), true);

        let (tx2, _rx2) = oneshot::channel();
        reg.register("saf_expired".to_string(), vec![9, 9, 9], tx2)
            .unwrap();
        assert_eq!(reg.cleanup_expired("saf_expired"), (true, true));
        assert_eq!(reg.cleanup_expired("saf_expired"), (false, false));
    }
}
