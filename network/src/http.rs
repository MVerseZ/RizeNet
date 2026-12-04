//! Минимальный HTTP/1.1 listener: JSON-RPC 2.0 API узла.
//!
//! Запрос:  `{"jsonrpc":"2.0","id":<id>,"method":"<имя>","params":<любой JSON>}`
//! Ответ:   `{"jsonrpc":"2.0","id":<id>,"result":{...}}` — метод и params эхом;
//!          `{"jsonrpc":"2.0","id":<id|null>,"error":{...}}` — при ошибке.
//! HTTP-код всегда 200, исход запроса — в теле (JSON-RPC поверх HTTP).
//! Соединение закрывается после ответа (`Connection: close`).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::events::{self, NodeEvent};

/// Верхний предел заголовков запроса.
const MAX_HEADERS: usize = 8 * 1024;
/// Верхний предел тела запроса.
const MAX_BODY: usize = 1024 * 1024; // 1 MiB

/// Конверт JSON-RPC запроса. Поля опциональны — отсутствующие
/// обрабатываются как ошибки протокола, а не падение парсинга.
#[derive(Debug, Deserialize)]
struct RpcRequest {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: Option<String>,
    #[serde(default)]
    params: Value,
}

/// Принимает HTTP-соединения до флага stop.
pub fn start_http_listener(addr: SocketAddr, stop: Arc<AtomicBool>) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    events::emit(NodeEvent::HttpListening {
        addr: listener.local_addr()?.to_string(),
    });

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                thread::spawn(move || {
                    if let Err(e) = handle(s) {
                        eprintln!("http connection error: {e:?}");
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => eprintln!("http accept error: {e:?}"),
        }
    }
    Ok(())
}

fn handle(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let Some(request) = read_request(&mut stream)? else {
        return Ok(()); // клиент закрыл соединение, ничего не отправив
    };

    let response = rpc_dispatch(&request.body);
    write_response(&mut stream, &response)
}

struct HttpRequest {
    body: Vec<u8>,
}

/// Читает запрос: заголовки до `\r\n\r\n`, затем тело по Content-Length.
/// Возвращает `Ok(None)`, если клиент закрыл соединение, ничего не отправив.
fn read_request(stream: &mut TcpStream) -> io::Result<Option<HttpRequest>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];

    // заголовки
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("заголовки больше {} байт", MAX_HEADERS),
            ));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            break buf.len(); // EOF до конца заголовков — тела нет
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    // Content-Length
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let mut content_length = 0usize;
    for line in headers.lines() {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = value
                .trim()
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "битый Content-Length"))?;
        }
    }
    if content_length > MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("тело больше {} байт", MAX_BODY),
        ));
    }

    // тело
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("тело оборвалось: {} из {} байт", body.len(), content_length),
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(Some(HttpRequest { body }))
}

/// Разбирает JSON-RPC запрос и строит тело ответа.
fn rpc_dispatch(body: &[u8]) -> String {
    let request: RpcRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return rpc_error(Value::Null, -32700, "Parse error"),
    };

    // id эхом во все ответы на разобранный запрос
    let id = request.id.unwrap_or(Value::Null);

    if let Some(version) = &request.jsonrpc
        && version != "2.0"
    {
        return rpc_error(id, -32600, "Invalid Request");
    }

    match request.method {
        Some(method) if method == "sendMessage" => {
            // params: {"to": <node_id u64>, "text": "<текст>"}
            let to = request.params.get("to").and_then(Value::as_u64);
            let text = request.params.get("text").and_then(Value::as_str);
            match (to, text) {
                (Some(to), Some(text)) => {
                    let delivered = crate::send_message_to(to, text);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"delivered": delivered},
                    })
                    .to_string()
                }
                _ => rpc_error(id, -32602, "Invalid params: нужны to (u64) и text (string)"),
            }
        }
        Some(method) if method == "getHistory" => {
            // params: {"peer": <node_id u64>, "limit": <число, по умолчанию 50>}
            match request.params.get("peer").and_then(Value::as_u64) {
                Some(peer) => {
                    let limit = request
                        .params
                        .get("limit")
                        .and_then(Value::as_u64)
                        .unwrap_or(50) as usize;
                    let messages: Vec<Value> = crate::store::storage()
                        .map(|st| {
                            st.history(peer, limit, None)
                                .iter()
                                .map(record_json)
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"count": messages.len(), "messages": messages},
                    })
                    .to_string()
                }
                None => rpc_error(id, -32602, "Invalid params: нужен peer (u64)"),
            }
        }
        Some(method) if method == "getOutbox" => {
            let pending: Vec<Value> = crate::store::storage()
                .map(|st| st.pending().iter().map(record_json).collect())
                .unwrap_or_default();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"count": pending.len(), "pending": pending},
            })
            .to_string()
        }
        Some(method) if method == "addContact" => {
            // params: {"peer": <node_id u64>, "name": "<имя>"}
            let peer = request.params.get("peer").and_then(Value::as_u64);
            let name = request.params.get("name").and_then(Value::as_str);
            match (peer, name) {
                (Some(peer), Some(name)) => match crate::store::contacts() {
                    Some(contacts) => {
                        let verified = contacts.get(peer).is_some_and(|c| c.verified);
                        match contacts.upsert(peer, name, verified) {
                            Ok(c) => json!({
                                "jsonrpc": "2.0", "id": id,
                                "result": contact_json(&c),
                            })
                            .to_string(),
                            Err(e) => rpc_error(id, -32000, &format!("storage error: {e}")),
                        }
                    }
                    None => rpc_error(id, -32000, "хранилище выключено (storage_dir не задан)"),
                },
                _ => rpc_error(
                    id,
                    -32602,
                    "Invalid params: нужны peer (u64) и name (string)",
                ),
            }
        }
        Some(method) if method == "removeContact" => {
            match request.params.get("peer").and_then(Value::as_u64) {
                Some(peer) => {
                    let removed = crate::store::contacts()
                        .and_then(|c| c.remove(peer).ok())
                        .unwrap_or(false);
                    json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": {"removed": removed},
                    })
                    .to_string()
                }
                None => rpc_error(id, -32602, "Invalid params: нужен peer (u64)"),
            }
        }
        Some(method) if method == "getContacts" => {
            let list: Vec<Value> = crate::store::contacts()
                .map(|c| c.list().iter().map(contact_json).collect())
                .unwrap_or_default();
            json!({
                "jsonrpc": "2.0", "id": id,
                "result": {"count": list.len(), "contacts": list},
            })
            .to_string()
        }
        Some(method) if method == "markVerified" => {
            match request.params.get("peer").and_then(Value::as_u64) {
                Some(peer) => {
                    let marked = crate::store::contacts()
                        .and_then(|c| c.mark_verified(peer).ok())
                        .unwrap_or(false);
                    json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": {"marked": marked},
                    })
                    .to_string()
                }
                None => rpc_error(id, -32602, "Invalid params: нужен peer (u64)"),
            }
        }
        Some(method) if method == "getSafetyNumber" => {
            match request.params.get("peer").and_then(Value::as_u64) {
                Some(peer) => match crate::keystore::cached_key(peer) {
                    Some(keys) => json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": {"safety_number": rize_contacts::safety_number(&keys.dsa)},
                    })
                    .to_string(),
                    None => rpc_error(
                        id,
                        -32001,
                        "ключ пира неизвестен: не было полного handshake с этим узлом",
                    ),
                },
                None => rpc_error(id, -32602, "Invalid params: нужен peer (u64)"),
            }
        }
        Some(method) if method == "punchPeer" => {
            // params: {"to": <node_id u64>} — инициировать hole punching
            match request.params.get("to").and_then(Value::as_u64) {
                Some(to) => {
                    let sent = crate::punch_to(to);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"sent": sent},
                    })
                    .to_string()
                }
                None => rpc_error(id, -32602, "Invalid params: нужен to (u64)"),
            }
        }
        Some(method) if method == "getPeers" => {
            // список активных соединений узла
            let peers: Vec<Value> = crate::connected_peers()
                .iter()
                .map(|p| {
                    json!({
                        "peer_id": if p.peer_id == 0 { Value::Null } else { json!(p.peer_id) },
                        "addr": p.addr,
                        "outgoing": p.outgoing,
                        "status": p.status,
                    })
                })
                .collect();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"count": peers.len(), "peers": peers},
            })
            .to_string()
        }
        Some(method) => {
            let result = json!({
                "status": "ok",
                "method": method,
                "params": request.params,
            });
            json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
        }
        None => rpc_error(id, -32600, "Invalid Request"),
    }
}

fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    })
    .to_string()
}

/// JSON-представление контакта для RPC.
fn contact_json(c: &rize_contacts::Contact) -> Value {
    json!({
        "peer": c.node_id,
        "name": c.name,
        "verified": c.verified,
        "ts": c.ts,
    })
}

/// JSON-представление записи истории для RPC.
fn record_json(rec: &rize_storage::MessageRecord) -> Value {
    json!({
        "seq": rec.seq,
        "ts": rec.ts,
        "id": format!("{:032x}", rec.id),
        "peer": rec.peer,
        "from": rec.from,
        "outgoing": rec.direction == rize_storage::Direction::Out,
        "status": match rec.status {
            rize_storage::MsgStatus::Pending => "pending",
            rize_storage::MsgStatus::Delivered => "delivered",
            rize_storage::MsgStatus::Received => "received",
        },
        "text": rec.text,
    })
}

fn write_response(stream: &mut TcpStream, body: &str) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    stream.write_all(response.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn read_request_reads_body_by_content_length() {
        let (mut client, mut server) = tcp_pair();
        client
            .write_all(b"POST / HTTP/1.1\r\nContent-Length: 7\r\n\r\n{\"a\":1}XX")
            .unwrap();

        let req = read_request(&mut server).unwrap().unwrap();
        // ровно Content-Length байт, «хвост» не попадает в тело
        assert_eq!(req.body, b"{\"a\":1}");
    }

    #[test]
    fn read_request_none_on_clean_eof() {
        let (client, mut server) = tcp_pair();
        drop(client);
        assert!(read_request(&mut server).unwrap().is_none());
    }

    #[test]
    fn read_request_rejects_bad_content_length() {
        let (mut client, mut server) = tcp_pair();
        client
            .write_all(b"POST / HTTP/1.1\r\nContent-Length: xx\r\n\r\n")
            .unwrap();
        assert!(read_request(&mut server).is_err());
    }

    #[test]
    fn dispatch_echoes_method_and_params() {
        let body = br#"{"jsonrpc":"2.0","id":42,"method":"status","params":{"node":1}}"#;
        let resp: Value = serde_json::from_str(&rpc_dispatch(body)).unwrap();

        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 42);
        assert_eq!(resp["result"]["status"], "ok");
        assert_eq!(resp["result"]["method"], "status");
        assert_eq!(resp["result"]["params"]["node"], 1);
    }

    #[test]
    fn dispatch_supports_string_id_and_no_params() {
        let body = br#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#;
        let resp: Value = serde_json::from_str(&rpc_dispatch(body)).unwrap();

        assert_eq!(resp["id"], "abc");
        assert_eq!(resp["result"]["method"], "ping");
        assert_eq!(resp["result"]["params"], Value::Null);
    }

    #[test]
    fn dispatch_parse_error_has_null_id() {
        let resp: Value = serde_json::from_str(&rpc_dispatch(b"not json")).unwrap();

        assert_eq!(resp["id"], Value::Null);
        assert_eq!(resp["error"]["code"], -32700);
    }

    #[test]
    fn dispatch_rejects_missing_method_and_wrong_version() {
        let resp: Value = serde_json::from_str(&rpc_dispatch(br#"{"id":1}"#)).unwrap();
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["error"]["code"], -32600);

        let resp: Value =
            serde_json::from_str(&rpc_dispatch(br#"{"jsonrpc":"1.0","id":1,"method":"x"}"#))
                .unwrap();
        assert_eq!(resp["error"]["code"], -32600);
    }

    #[test]
    fn send_message_without_peers_delivers_zero() {
        let body =
            br#"{"jsonrpc":"2.0","id":5,"method":"sendMessage","params":{"to":42,"text":"hi"}}"#;
        let resp: Value = serde_json::from_str(&rpc_dispatch(body)).unwrap();

        assert_eq!(resp["id"], 5);
        assert_eq!(resp["result"]["delivered"], 0);
    }

    #[test]
    fn send_message_requires_to_and_text() {
        let body = br#"{"jsonrpc":"2.0","id":6,"method":"sendMessage","params":{"text":"hi"}}"#;
        let resp: Value = serde_json::from_str(&rpc_dispatch(body)).unwrap();
        assert_eq!(resp["error"]["code"], -32602);
    }

    #[test]
    fn get_peers_returns_peer_list() {
        let body = br#"{"jsonrpc":"2.0","id":7,"method":"getPeers"}"#;
        let resp: Value = serde_json::from_str(&rpc_dispatch(body)).unwrap();

        assert_eq!(resp["id"], 7);
        let peers = resp["result"]["peers"].as_array().unwrap();
        assert_eq!(resp["result"]["count"], peers.len());
        // сессии из параллельных тестов могут быть в реестре — важна структура
        for peer in peers {
            assert!(peer.get("peer_id").is_some());
            assert!(peer["addr"].is_string());
            assert!(peer["outgoing"].is_boolean());
            assert!(peer["status"].is_u64());
        }
    }
}
