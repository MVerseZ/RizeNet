//! Сквозной тест JSON-RPC API: реальный listener + сырые HTTP-запросы.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Поднимает listener на свободном порту.
fn spawn_listener() -> SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    std::thread::spawn(move || {
        network::start_http_listener(addr, Arc::new(AtomicBool::new(false)))
    });
    std::thread::sleep(Duration::from_millis(200));
    addr
}

/// Шлёт JSON-RPC запрос как HTTP POST и возвращает (статус-строка, тело).
fn rpc_call(addr: SocketAddr, body: &str) -> (String, String) {
    let request = format!(
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();

    let status_line = response.lines().next().unwrap_or("").to_string();
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status_line, body)
}

#[test]
fn rpc_result_echoes_id_method_and_params() {
    let addr = spawn_listener();

    let (status, body) = rpc_call(
        addr,
        r#"{"jsonrpc":"2.0","id":42,"method":"status","params":{"node":1,"tags":["a","b"]}}"#,
    );
    assert!(status.starts_with("HTTP/1.1 200"), "статус: {status}");

    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 42);
    assert_eq!(resp["result"]["status"], "ok");
    assert_eq!(resp["result"]["method"], "status");
    assert_eq!(resp["result"]["params"]["node"], 1);
    assert_eq!(resp["result"]["params"]["tags"][1], "b");
}

#[test]
fn rpc_supports_string_id() {
    let addr = spawn_listener();

    let (_, body) = rpc_call(addr, r#"{"jsonrpc":"2.0","id":"req-7","method":"ping"}"#);
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["id"], "req-7");
    assert_eq!(resp["result"]["method"], "ping");
}

#[test]
fn rpc_parse_error() {
    let addr = spawn_listener();

    let (status, body) = rpc_call(addr, "это не json");
    assert!(status.starts_with("HTTP/1.1 200"), "статус: {status}");

    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["id"], serde_json::Value::Null);
    assert_eq!(resp["error"]["code"], -32700);
}

#[test]
fn rpc_invalid_request_without_method() {
    let addr = spawn_listener();

    let (_, body) = rpc_call(addr, r#"{"jsonrpc":"2.0","id":1}"#);
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["error"]["code"], -32600);
}
