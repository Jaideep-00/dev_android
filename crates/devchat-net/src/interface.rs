use devchat_core::safety::{is_usable_global_ipv6, is_usable_lan_ipv4};
use devchat_core::types::NetworkInterfaceCandidate;
use std::collections::HashSet;
#[cfg(not(target_os = "android"))]
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

const MAX_ANDROID_INTERFACE_CANDIDATES: usize = 32;

static ANDROID_INTERFACES: OnceLock<RwLock<Vec<NetworkInterfaceCandidate>>> = OnceLock::new();

fn android_iface_store() -> &'static RwLock<Vec<NetworkInterfaceCandidate>> {
    ANDROID_INTERFACES.get_or_init(|| RwLock::new(Vec::new()))
}

/// Replaces the cached Android network interfaces supplied by `ConnectivityManager`.
pub fn update_android_interfaces(
    candidates: Vec<NetworkInterfaceCandidate>,
) -> Vec<NetworkInterfaceCandidate> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut cleaned: Vec<NetworkInterfaceCandidate> = Vec::new();
    for mut item in candidates {
        let raw_ip = item.ipv4.trim().to_string();
        let trimmed_ip = if !raw_ip.is_empty() && is_usable_lan_ipv4(&raw_ip) {
            raw_ip
        } else {
            String::new()
        };
        let ipv6 = item
            .ipv6
            .take()
            .map(|v| v.trim().to_string())
            .filter(|v| is_usable_global_ipv6(v));
        if (trimmed_ip.is_empty() && ipv6.is_none()) || item.is_loopback || !item.is_up {
            continue;
        }
        item.ipv4 = trimmed_ip.clone();
        item.ipv6 = ipv6.clone();
        let dedup_key = if !trimmed_ip.is_empty() {
            trimmed_ip
        } else {
            ipv6.unwrap_or_default()
        };
        if seen.insert((item.name.clone(), dedup_key)) {
            cleaned.push(item);
            if cleaned.len() >= MAX_ANDROID_INTERFACE_CANDIDATES {
                break;
            }
        }
    }
    if let Ok(mut guard) = android_iface_store().write() {
        *guard = cleaned.clone();
    }
    cleaned
}

/// Returns the most recently cached Android interface candidates.
pub fn cached_android_interfaces() -> Vec<NetworkInterfaceCandidate> {
    android_iface_store()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Enumerates real host IPv4 and usable global/ULA IPv6 interfaces cross-platform.
/// On non-Android platforms this delegates to `if-addrs`. On Android, SELinux restricts
/// legacy POSIX `getifaddrs()`, so Android targets compile cleanly with netlink/JNI hooks.
#[cfg(not(target_os = "android"))]
pub fn enumerate_lan_interfaces() -> Vec<NetworkInterfaceCandidate> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };

    let mut v6_by_name: HashMap<String, String> = HashMap::new();
    for iface in &ifaces {
        if let if_addrs::IfAddr::V6(v6) = &iface.addr {
            let ip_str = v6.ip.to_string();
            if is_usable_global_ipv6(&ip_str) && !v6_by_name.contains_key(&iface.name) {
                v6_by_name.insert(iface.name.clone(), ip_str);
            }
        }
    }

    ifaces
        .into_iter()
        .filter_map(|iface| {
            let iface_is_loopback = iface.is_loopback();
            match iface.addr {
                if_addrs::IfAddr::V4(v4) => {
                    let ip = v4.ip.to_string();
                    let is_loopback = iface_is_loopback || v4.ip.is_loopback();
                    let ipv6 = v6_by_name.get(&iface.name).cloned();
                    Some(NetworkInterfaceCandidate {
                        description: format!("IPv4 Interface ({})", iface.name),
                        name: iface.name,
                        ipv4: ip,
                        ipv6,
                        is_up: true,
                        is_loopback,
                        has_internet: None,
                    })
                }
                _ => None,
            }
        })
        .collect()
}

#[cfg(target_os = "android")]
pub fn enumerate_lan_interfaces() -> Vec<NetworkInterfaceCandidate> {
    cached_android_interfaces()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_interface_cache_filters_link_local_v6_and_deduplicates() {
        let updated = update_android_interfaces(vec![
            NetworkInterfaceCandidate {
                name: "wlan0".to_string(),
                description: "Wi-Fi Local-Only (wlan0)".to_string(),
                ipv4: "192.168.1.44".to_string(),
                ipv6: Some("fe80::1".to_string()),
                is_up: true,
                is_loopback: false,
                has_internet: Some(false),
            },
            NetworkInterfaceCandidate {
                name: "wlan0".to_string(),
                description: "Wi-Fi (wlan0)".to_string(),
                ipv4: "192.168.1.44".to_string(),
                ipv6: Some("2001:db8::42".to_string()),
                is_up: true,
                is_loopback: false,
                has_internet: Some(true),
            },
            NetworkInterfaceCandidate {
                name: "lo".to_string(),
                description: "Loopback".to_string(),
                ipv4: "127.0.0.1".to_string(),
                ipv6: None,
                is_up: true,
                is_loopback: true,
                has_internet: Some(false),
            },
            NetworkInterfaceCandidate {
                name: "rmnet0".to_string(),
                description: "Cellular".to_string(),
                ipv4: "10.0.0.5".to_string(),
                ipv6: Some("2401:4900::1".to_string()),
                is_up: true,
                is_loopback: false,
                has_internet: Some(true),
            },
            NetworkInterfaceCandidate {
                name: "rmnet1".to_string(),
                description: "Cellular IPv6-only".to_string(),
                ipv4: "".to_string(),
                ipv6: Some("2401:4900::99".to_string()),
                is_up: true,
                is_loopback: false,
                has_internet: Some(true),
            },
        ]);

        assert_eq!(updated.len(), 3);
        assert_eq!(updated[0].name, "wlan0");
        assert_eq!(updated[0].has_internet, Some(false));
        assert_eq!(updated[0].ipv6, None);
        assert_eq!(updated[1].name, "rmnet0");
        assert_eq!(updated[1].ipv6.as_deref(), Some("2401:4900::1"));
        assert_eq!(updated[2].name, "rmnet1");
        assert_eq!(updated[2].ipv4, "");
        assert_eq!(updated[2].ipv6.as_deref(), Some("2401:4900::99"));
        assert_eq!(cached_android_interfaces().len(), 3);
    }
}
