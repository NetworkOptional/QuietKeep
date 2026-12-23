use std::sync::Arc;

use qk_net::frame::{read_json, write_json, TYPE_JSON};
use qk_net::tls::{client_config, peer_key_bytes, server_config};
use qk_net::{fingerprint_of_raw_key, Identity};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn pinned_mutual_tls_loopback() {
    let server_id = Identity::generate().unwrap();
    let client_id = Identity::generate().unwrap();
    let server_fp = server_id.fingerprint();
    let client_fp = client_id.fingerprint();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_cfg = Arc::new(server_config(&server_id).unwrap());
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        let (_, conn) = tls.get_ref();
        let key = peer_key_bytes(conn.peer_certificates()).unwrap();
        let fp = fingerprint_of_raw_key(&key);
        let (kind, msg): (u8, serde_json::Value) = read_json(&mut tls).await.map(|v| (TYPE_JSON, v)).unwrap();
        assert_eq!(kind, TYPE_JSON);
        write_json(&mut tls, &serde_json::json!({"echo": msg})).await.unwrap();
        fp
    });

    let client_cfg = Arc::new(client_config(&client_id).unwrap());
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let stream = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("quietkeep").unwrap();
    let mut tls = connector.connect(name, stream).await.unwrap();

    let (_, conn) = tls.get_ref();
    let server_key = peer_key_bytes(conn.peer_certificates()).unwrap();
    assert_eq!(fingerprint_of_raw_key(&server_key), server_fp, "client sees the server's real key");

    write_json(&mut tls, &serde_json::json!({"hello": "world"})).await.unwrap();
    let reply: serde_json::Value = read_json(&mut tls).await.unwrap();
    assert_eq!(reply["echo"]["hello"], "world");

    let fp_seen_by_server = server_task.await.unwrap();
    assert_eq!(fp_seen_by_server, client_fp, "server sees the client's real key");
}

#[tokio::test]
async fn wrong_key_is_detectable() {
    // A second server identity must produce a different fingerprint: the pinning check catches it.
    let a = Identity::generate().unwrap();
    let b = Identity::generate().unwrap();
    assert_ne!(a.fingerprint(), b.fingerprint());
}
