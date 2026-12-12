use devchat_net::RendezvousServerHandle;
use std::env;
use std::fs;
use std::process;

fn print_usage() {
    eprintln!(
        "Usage: devchat-rendezvous --bind <ip:port> [--tls-cert <cert.pem> --tls-key <key.pem> | --behind-tls-proxy]\n\
         Environment alternatives:\n\
           DEVCHAT_RENDEZVOUS_BIND=0.0.0.0:8787\n\
           DEVCHAT_RENDEZVOUS_TLS_CERT=/path/to/fullchain.pem\n\
           DEVCHAT_RENDEZVOUS_TLS_KEY=/path/to/privkey.pem\n\
           DEVCHAT_RENDEZVOUS_BEHIND_PROXY=1 (only when terminated by Caddy/Nginx HTTPS)"
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut bind_addr = env::var("DEVCHAT_RENDEZVOUS_BIND").unwrap_or_default();
    let mut cert_path = env::var("DEVCHAT_RENDEZVOUS_TLS_CERT").ok();
    let mut key_path = env::var("DEVCHAT_RENDEZVOUS_TLS_KEY").ok();
    let mut behind_proxy = env::var("DEVCHAT_RENDEZVOUS_BEHIND_PROXY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => {
                print_usage();
                return;
            }
            "--bind" if idx + 1 < args.len() => {
                bind_addr = args[idx + 1].clone();
                idx += 2;
            }
            "--tls-cert" if idx + 1 < args.len() => {
                cert_path = Some(args[idx + 1].clone());
                idx += 2;
            }
            "--tls-key" if idx + 1 < args.len() => {
                key_path = Some(args[idx + 1].clone());
                idx += 2;
            }
            "--behind-tls-proxy" => {
                behind_proxy = true;
                idx += 1;
            }
            unknown => {
                eprintln!("Unknown argument: {unknown}");
                print_usage();
                process::exit(2);
            }
        }
    }

    if bind_addr.trim().is_empty() {
        bind_addr = if behind_proxy {
            "127.0.0.1:8787".to_string()
        } else {
            "0.0.0.0:8443".to_string()
        };
    }

    let handle = match (cert_path, key_path, behind_proxy) {
        (Some(c), Some(k), _) => {
            let cert_pem = fs::read_to_string(&c).unwrap_or_else(|e| {
                eprintln!("Failed to read TLS cert {c}: {e}");
                process::exit(1);
            });
            let key_pem = fs::read_to_string(&k).unwrap_or_else(|e| {
                eprintln!("Failed to read TLS key {k}: {e}");
                process::exit(1);
            });
            RendezvousServerHandle::start_tls(&bind_addr, &cert_pem, &key_pem)
                .await
                .unwrap_or_else(|e| {
                    eprintln!("Failed to start TLS rendezvous server: {e}");
                    process::exit(1);
                })
        }
        (None, None, true) => RendezvousServerHandle::start(&bind_addr)
            .await
            .unwrap_or_else(|e| {
                eprintln!("Failed to start proxy-backend rendezvous server: {e}");
                process::exit(1);
            }),
        _ => {
            eprintln!(
                "Refusing plaintext listener without --tls-cert/--tls-key or --behind-tls-proxy."
            );
            print_usage();
            process::exit(2);
        }
    };

    println!(
        "DevChat rendezvous server listening on {} (ephemeral signed announcements only; zero message/key storage)",
        handle.local_addr
    );
    let _ = tokio::signal::ctrl_c().await;
    handle.shutdown();
}
