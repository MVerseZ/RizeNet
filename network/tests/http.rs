//! Сквозной тест HTTP RPC-заглушки: на любой запрос — 200 OK.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Шлёт сырой HTTP-запрос и возвращает весь ответ как строку.
fn http_request(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn any_request_gets_200() {
    // берём свободный порт
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    std::thread::spawn(move || network::start_http_listener(addr));
    std::thread::sleep(Duration::from_millis(200));

    for request in [
        "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET /status HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n",
        "POST /rpc HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}",
    ] {
        let resp = http_request(addr, request);
        assert!(
            resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "запрос {request:?}, ответ: {resp}"
        );
        assert!(resp.contains("Content-Length: 0"), "ответ: {resp}");
        // тело пустое
        assert!(resp.ends_with("\r\n\r\n"), "ответ: {resp}");
    }
}
