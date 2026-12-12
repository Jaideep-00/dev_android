//! Cross-network P2P transport types and address validation.
//!
//! The actual transport implementation lives in the `devchat-quinn` crate.
//! This module keeps the shared address-validation helpers and re-exports the
//! common transport types so call sites do not depend on a specific backend.

use crate::MAX_BULK_TCP_PACKET_BYTES;
use devchat_core::transport::{EndpointAddr, TrafficLane, TransportPathKind};
use devchat_core::types::MAX_UDP_PACKET_BYTES;
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;

// Shared transport configuration/event types now live in devchat-core.
pub use devchat_core::transport::{IncomingP2pPacket, RelayConfig, RelayConfigMode};

pub const MAX_P2P_PEERS: usize = 64;

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("p2p endpoint error: {0}")]
    Endpoint(String),
    #[error("invalid peer endpoint id: {0}")]
    InvalidEndpointId(String),
    #[error("invalid relay URL: {0}")]
    InvalidRelayUrl(String),
    #[error("packet exceeds lane limit ({0} bytes)")]
    PacketTooLarge(usize),
    #[error("peer rejected frame or frame malformed")]
    InvalidFrame,
}

/// Maximum packet size accepted for a given traffic lane.
pub fn max_bytes_for_lane(lane: TrafficLane) -> usize {
    match lane {
        TrafficLane::Control => MAX_UDP_PACKET_BYTES,
        TrafficLane::Bulk => MAX_BULK_TCP_PACKET_BYTES,
    }
}

/// Classifies a remote socket address into the corresponding transport path kind.
pub fn classify_ip_path(addr: SocketAddr) -> TransportPathKind {
    match addr.ip() {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                TransportPathKind::LanDirect
            } else {
                TransportPathKind::DirectIpv4
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unique_local() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                TransportPathKind::LanDirect
            } else {
                TransportPathKind::DirectIpv6
            }
        }
    }
}

/// Validates a direct socket candidate received from external discovery (`hello`, QR, or rendezvous)
/// so untrusted peers cannot trigger loopback, link-local, multicast, or privileged-port (< 1024) probing.
pub fn validate_external_direct_addr(addr: SocketAddr) -> bool {
    if addr.port() < 1024 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
            {
                return false;
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return !mapped_v4.is_loopback()
                    && !mapped_v4.is_unspecified()
                    && !mapped_v4.is_multicast()
                    && !mapped_v4.is_broadcast()
                    && !mapped_v4.is_link_local();
            }
            true
        }
    }
}

/// Filters and orders validated candidate socket addresses (public IPv4/IPv6 first, then LAN/private)
/// bounded to [`crate::signaling::MAX_DIRECT_ADDRS`].
pub fn collect_valid_direct_addrs<I>(addrs: I) -> Vec<SocketAddr>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let mut public_v6 = Vec::new();
    let mut public_v4 = Vec::new();
    let mut private_addrs = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for sa in addrs {
        if !validate_external_direct_addr(sa) || !seen.insert(sa) {
            continue;
        }
        match sa.ip() {
            IpAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    if !mapped_v4.is_private() {
                        public_v4.push(sa);
                    } else {
                        private_addrs.push(sa);
                    }
                } else if !v6.is_unique_local() {
                    public_v6.push(sa);
                } else {
                    private_addrs.push(sa);
                }
            }
            IpAddr::V4(v4) if !v4.is_private() => public_v4.push(sa),
            _ => private_addrs.push(sa),
        }
    }

    public_v4
        .into_iter()
        .chain(public_v6)
        .chain(private_addrs)
        .take(crate::signaling::MAX_DIRECT_ADDRS)
        .collect()
}

/// Builds a backend-agnostic [`EndpointAddr`] from discovery components.
pub fn build_endpoint_addr(
    endpoint_id_str: &str,
    direct_addrs: &[SocketAddr],
    relay_url: Option<&str>,
) -> Result<EndpointAddr, P2pError> {
    let endpoint_id = endpoint_id_str.trim();
    if endpoint_id.is_empty() {
        return Err(P2pError::InvalidEndpointId("empty endpoint id".to_string()));
    }
    let relay_url = match relay_url {
        Some(raw) if !raw.trim().is_empty() => Some(raw.trim().to_string()),
        _ => None,
    };
    Ok(EndpointAddr {
        endpoint_id: endpoint_id.to_string(),
        direct_addrs: direct_addrs.to_vec(),
        relay_url,
        relayed_addr: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_loopback_link_local_and_privileged_ports() {
        assert!(!validate_external_direct_addr(
            "127.0.0.1:40000".parse().unwrap()
        ));
        assert!(!validate_external_direct_addr(
            "192.168.1.20:80".parse().unwrap()
        ));
        assert!(!validate_external_direct_addr(
            "169.254.1.1:40000".parse().unwrap()
        ));
        assert!(validate_external_direct_addr(
            "203.0.113.10:40000".parse().unwrap()
        ));
    }

    #[test]
    fn orders_public_before_private_and_bounds_the_list() {
        let addrs = vec![
            "192.168.1.10:40000".parse().unwrap(),
            "203.0.113.10:40000".parse().unwrap(),
            "198.51.100.20:40000".parse().unwrap(),
            "192.168.1.10:40000".parse().unwrap(),
        ];
        let filtered = collect_valid_direct_addrs(addrs);
        assert_eq!(filtered.len(), 3);
        assert!(filtered[0].ip().is_ipv4());
        assert!(!filtered[0].ip().to_string().starts_with("192.168."));
    }

    #[test]
    fn builds_endpoint_addr_from_components() {
        let addr = build_endpoint_addr(
            "  abcd  ",
            &["203.0.113.10:40000".parse().unwrap()],
            Some(" https://relay.example.com "),
        )
        .unwrap();
        assert_eq!(addr.endpoint_id, "abcd");
        assert_eq!(addr.direct_addrs.len(), 1);
        assert_eq!(addr.relay_url.as_deref(), Some("https://relay.example.com"));
        assert!(build_endpoint_addr("", &[], None).is_err());
    }
}
