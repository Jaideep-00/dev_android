use devchat_net::{load_tls_identity_from_pem, RendezvousServerHandle};
use std::net::SocketAddr;

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let bind = arg_value(&args, "--bind")
        .or_else(|| std::env::var("DEVCHAT_RENDEZVOUS_BIND").ok())
        .unwrap_or_else(|| "127.0.0.1:8443".to_string());
    let tls_cert = arg_value(&args, "--tls-cert")
        .or_else(|| std::env::var("DEVCHAT_RENDEZVOUS_TLS_CERT").ok());
    let tls_key =
        arg_value(&args, "--tls-key").or_else(|| std::env::var("DEVCHAT_RENDEZVOUS_TLS_KEY").ok());
    let reverse_proxy_http = args.iter().any(|a| a == "--allow-reverse-proxy-http");

    let handle = match (tls_cert, tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let cert_pem = std::fs::read(&cert_path)?;
            let key_pem = std::fs::read(&key_path)?;
            let (chain, key) = load_tls_identity_from_pem(&cert_pem, &key_pem)?;
            let srv = RendezvousServerHandle::start_tls(&bind, chain, key).await?;
            eprintln!("DevChat TLS rendezvous listening on {}", srv.local_addr);
            srv
        }
        (None, None) if reverse_proxy_http => {
            let parsed: SocketAddr = bind.parse()?;
            if !parsed.ip().is_loopback() {
                return Err(
                    "--allow-reverse-proxy-http requires a loopback --bind address; terminate TLS at nginx/Caddy or pass --tls-cert and --tls-key"
                        .into(),
                );
            }
            let srv = RendezvousServerHandle::start(&bind).await?;
            eprintln!(
                "DevChat reverse-proxy loopback HTTP rendezvous listening on {}",
                srv.local_addr
            );
            srv
        }
        _ => {
            return Err(
                "TLS is required: pass --tls-cert <cert.pem> --tls-key <key.pem> (or --allow-reverse-proxy-http with a loopback --bind behind a TLS reverse proxy)"
                    .into(),
            );
        }
    };

    tokio::signal::ctrl_c().await?;
    let active = handle.active_peer_count().await;
    eprintln!("Shutting down DevChat rendezvous ({active} active entries discarded)");
    Ok(())
}
