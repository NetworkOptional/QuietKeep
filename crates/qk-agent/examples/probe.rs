//! Dev client: enrolls with a token and runs a scan against a live agent.
//! Usage: probe <addr:port> <token>

use std::sync::Arc;

use qk_net::frame::{read_json, write_json};
use qk_net::tls::{client_config, peer_key_bytes};
use qk_net::{fingerprint_of_raw_key, Identity};
use qk_proto::{Request, Response};

#[tokio::main]
async fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:9844".into());
    let token = std::env::args().nth(2);
    let id = Identity::generate().unwrap();
    println!("client fingerprint {}", id.fingerprint());
    let cfg = Arc::new(client_config(&id).unwrap());
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("quietkeep").unwrap();
    let mut tls = connector.connect(name, stream).await.unwrap();
    let (_, conn) = tls.get_ref();
    let key = peer_key_bytes(conn.peer_certificates()).unwrap();
    println!("agent fingerprint {}", fingerprint_of_raw_key(&key));

    write_json(&mut tls, &Request::Hello).await.unwrap();
    let resp: Response = read_json(&mut tls).await.unwrap();
    println!("hello: {resp:?}");

    if let Some(token) = token {
        write_json(&mut tls, &Request::Enroll { token }).await.unwrap();
        let resp: Response = read_json(&mut tls).await.unwrap();
        println!("enroll: {resp:?}");
    }

    write_json(&mut tls, &Request::Scan).await.unwrap();
    let resp: Response = read_json(&mut tls).await.unwrap();
    match resp {
        Response::Scan { result, telemetry } => {
            println!("scan ok: {} updates, reboot required {}, {} packages, autoremove {}",
                result.updates.len(), result.reboot_required, result.packages.len(), result.autoremove);
            if let Some(t) = telemetry {
                println!("telemetry: load {:.2}/{}cpu mem {:.0}% disk {:.0}% up {}s os {}",
                    t.load1, t.cpus, t.mem_used_pct, t.disk_used_pct, t.uptime_s, t.os_name);
            }
            for u in result.updates.iter().take(3) {
                println!("  update: {} {}", u.name, u.available_version);
            }
        }
        other => println!("scan: {other:?}"),
    }
}
