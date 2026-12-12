use devchat_core::transport::{TrafficLane, TransportPathKind};
use devchat_core::types::AuthorId;
use serde::{Deserialize, Serialize};

// Re-export the shared connection registry so existing call sites continue to work.
pub use devchat_core::transport::ConnectionRegistry;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportEnvelopeMeta {
    pub sender_id: AuthorId,
    pub endpoint_id: Option<String>,
    pub lane: TrafficLane,
    pub path: TransportPathKind,
    pub source_addr: String,
    pub received_at_ms: u64,
}
