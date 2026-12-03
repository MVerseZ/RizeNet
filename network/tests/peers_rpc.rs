//! Сквозной тест RPC getPeers: список активных соединений узла.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/** Идентичность для сервернои стороны теста. */
fn test_identity() -> std::sync::Arc<rize_security::Identity> {
    std::sync::Arc::new(rize_security::Identity::generate())
}

const SERVER_ID: u64 = 0x5E55E7;
const CLIENT_ID: u64 = 0xC11E7;

fn free_addr() -> SocketAddr {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    addr
}

fn read_frame(stream: &mut TcpStream) -> Option<(u64, Vec<u8>)> {
    let mut header = [0u8; 20];
    stream.read_exact(&mut header).ok()?;
    let origin = u64::from_be_bytes(header[0..8].try_into().unwrap());
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    Some((origin, payload))
}

fn write_packet(stream: &mut TcpStream, seq: u64, kind: u8, data: &[u8]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&CLIENT_ID.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&((1 + data.len()) as u32).to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(data);
    stream.write_all(&buf).unwrap();
}

fn read_until_kind(stream: &mut TcpStream, want: u8) {
    for _ in 0..40 {
        let (_, payload) = read_frame(stream).expect("фрейм от сервера");
        if payload[0] == want {
            return;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

/// POST JSON-RPC и возвращает тело ответа.
fn rpc(http_addr: SocketAddr, body: &str) -> String {
    let mut s = TcpStream::connect(http_addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let request = format!(
        "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    s.read_to_string(&mut response).unwrap();
    response.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

#[test]
fn get_peers_lists_connected_client() {
    rize_core::state::init(1);
    rize_core::peers::init_peers("127.0.0.1:65002".parse().unwrap(), &[]);

    let p2p_addr = free_addr();
    let http_addr = free_addr();
    let stop = Arc::new(AtomicBool::new(false));
    let s1 = Arc::clone(&stop);
    std::thread::spawn(move || network::start_listener(p2p_addr, SERVER_ID, test_identity(), s1));
    std::thread::spawn(move || network::start_http_listener(http_addr, stop));
    std::thread::sleep(Duration::from_millis(200));

    // до подключения пиров нет
    let body = rpc(http_addr, r#"{"jsonrpc":"2.0","id":1,"method":"getPeers"}"#);
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["result"]["count"], 0);

    // клиент подключается и проходит рукопожатие до online
    let mut client = TcpStream::connect(p2p_addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    read_until_kind(&mut client, 0x01);
    write_packet(&mut client, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut client, 0x02);
    write_packet(&mut client, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut client, 0x03);
    write_packet(&mut client, 3, 0x03, &1u32.to_be_bytes());
    read_until_kind(&mut client, 0x04); // сервер в online

    let body = rpc(http_addr, r#"{"jsonrpc":"2.0","id":2,"method":"getPeers"}"#);
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["result"]["count"], 1);

    let peer = &resp["result"]["peers"][0];
    assert_eq!(peer["peer_id"], CLIENT_ID);
    assert_eq!(peer["outgoing"], false); // клиент подключился к нам
    assert_eq!(peer["status"], 4); // online
    assert!(peer["addr"].as_str().unwrap().starts_with("127.0.0.1:"));
}
