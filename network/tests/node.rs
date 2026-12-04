//! Сквозной тест фасада Node: запуск, обслуживание P2P и HTTP,
//! события подписчику, остановка.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

use network::{Node, NodeConfig, NodeEvent};

const CLIENT_ID: u64 = 0xF00D;

fn free_addr() -> SocketAddr {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    addr
}

/// Читает один фрейм и возвращает kind первого пакета в нём.
fn read_packet_kind(stream: &mut TcpStream) -> Option<u8> {
    let mut header = [0u8; 20];
    stream.read_exact(&mut header).ok()?;
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    payload.first().copied()
}

/// Читает фреймы, пока не встретится пакет нужного типа.
fn read_until_kind(stream: &mut TcpStream, want: u8) {
    for _ in 0..20 {
        if read_packet_kind(stream) == Some(want) {
            return;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

/// Шлёт пакет `[kind][data]` внутри фрейма от имени клиента.
fn write_packet(stream: &mut TcpStream, seq: u64, kind: u8, data: &[u8]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&CLIENT_ID.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&((1 + data.len()) as u32).to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(data);
    stream.write_all(&buf).unwrap();
}

/// Ждёт событие, удовлетворяющее предикату, пропуская остальные.
fn wait_event(
    rx: &mpsc::Receiver<NodeEvent>,
    what: &str,
    pred: impl Fn(&NodeEvent) -> bool,
) -> NodeEvent {
    for _ in 0..20 {
        let event = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("не дождались события: {what}"));
        if pred(&event) {
            return event;
        }
    }
    panic!("не дождались события: {what}");
}

/// Короткое ожидание события — для проверки, что порт удалось занять.
fn try_wait_event(rx: &mpsc::Receiver<NodeEvent>, pred: impl Fn(&NodeEvent) -> bool) -> bool {
    for _ in 0..20 {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(event) if pred(&event) => return true,
            Ok(_) => continue,
            Err(_) => return false,
        }
    }
    false
}

/// Поднимает узел на свободных портах. Параллельные тестовые бинарники
/// могут перехватить порт между пробой и bind — тогда пробуем другие.
fn start_node() -> (
    std::sync::Arc<network::Node>,
    mpsc::Receiver<NodeEvent>,
    SocketAddr,
    SocketAddr,
) {
    for _ in 0..5 {
        let listen_addr = free_addr();
        let http_addr = free_addr();

        let node = Node::new(NodeConfig {
            chain_id: 1,
            listen_addr: listen_addr.to_string(),
            http_addr: http_addr.to_string(),
            seeds: vec![],
            require_encryption: false,
            storage_dir: String::new(),
        });
        let (tx, rx) = mpsc::channel();
        node.set_listener(Box::new(move |event: NodeEvent| {
            let _ = tx.send(event);
        }));
        node.start().unwrap();

        let p2p_ok = try_wait_event(&rx, |e| matches!(e, NodeEvent::Listening { .. }));
        let http_ok = try_wait_event(&rx, |e| matches!(e, NodeEvent::HttpListening { .. }));
        if p2p_ok && http_ok {
            return (node, rx, listen_addr, http_addr);
        }
        node.stop();
    }
    panic!("не удалось поднять узел: порты перехватываются параллельными тестами");
}

#[test]
fn node_starts_serves_and_stops() {
    let (node, rx, listen_addr, http_addr) = start_node();
    assert!(node.is_running());

    // P2P: клиент проходит рукопожатие до online
    let mut p2p = TcpStream::connect(listen_addr).unwrap();
    p2p.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    wait_event(&rx, "Connected", |e| {
        matches!(
            e,
            NodeEvent::Connected {
                outgoing: false,
                ..
            }
        )
    });

    read_until_kind(&mut p2p, 0x01);
    write_packet(&mut p2p, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut p2p, 0x02);
    write_packet(&mut p2p, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut p2p, 0x03);
    write_packet(&mut p2p, 3, 0x03, &1u32.to_be_bytes());

    let online = wait_event(&rx, "PeerOnline", |e| {
        matches!(e, NodeEvent::PeerOnline { .. })
    });
    assert!(matches!(online, NodeEvent::PeerOnline { peer_id, .. } if peer_id == CLIENT_ID));

    // отключение клиента -> Disconnected
    drop(p2p);
    wait_event(&rx, "Disconnected", |e| {
        matches!(e, NodeEvent::Disconnected { .. })
    });

    // HTTP API отвечает 200
    let mut http = TcpStream::connect(http_addr).unwrap();
    http.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    http.write_all(
        b"POST / HTTP/1.1\r\nContent-Length: 33\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}",
    )
    .unwrap();
    let mut response = String::new();
    http.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "ответ: {response}");

    // повторный start на работающем узле — ошибка
    assert!(node.start().is_err());

    node.stop();
    assert!(!node.is_running());

    // после stop оба порта закрыты
    assert!(TcpStream::connect(listen_addr).is_err());
    assert!(TcpStream::connect(http_addr).is_err());
}
