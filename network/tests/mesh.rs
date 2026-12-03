//! Сквозной тест самоорганизации mesh: узел знает только seed-адрес,
//! получает адрес второго пира пакетом Peers и подключается к нему сам.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

/** Идентичность для сервернои стороны теста. */
fn test_identity() -> std::sync::Arc<rize_security::Identity> {
    std::sync::Arc::new(rize_security::Identity::generate())
}

const NODE_ID: u64 = 0xD00D;
const MOCK_ID: u64 = 0xBEEF;

/// Читает один фрейм: [origin u64][seq u64][len u32][payload].
fn read_frame(stream: &mut TcpStream) -> Option<(u64, Vec<u8>)> {
    let mut header = [0u8; 20];
    stream.read_exact(&mut header).ok()?;
    let origin = u64::from_be_bytes(header[0..8].try_into().unwrap());
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    Some((origin, payload))
}

/// Шлёт пакет `[kind][data]` внутри фрейма от имени мок-пира.
fn write_packet(stream: &mut TcpStream, seq: u64, kind: u8, data: &[u8]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&MOCK_ID.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&((1 + data.len()) as u32).to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(data);
    stream.write_all(&buf).unwrap();
}

/// Читает фреймы, пока не встретится пакет нужного типа.
fn read_until_kind(stream: &mut TcpStream, want: u8) {
    for _ in 0..40 {
        let (origin, payload) = read_frame(stream).expect("фрейм от узла");
        assert_eq!(origin, NODE_ID);
        assert!(!payload.is_empty());
        if payload[0] == want {
            return;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

#[test]
fn node_discovers_peer_via_peers_packet() {
    rize_core::state::init(1);

    // два мок-пира: seed и тот, которого узел пока не знает
    let seed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_addr = seed_listener.local_addr().unwrap();
    let second_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_addr = second_listener.local_addr().unwrap();

    // self-адрес узла фиктивный, лишь бы не пересекался с моками
    let self_addr = SocketAddr::from(([127, 0, 0, 1], 1));
    rize_core::peers::init_peers(self_addr, &[seed_addr]);

    // второй мок-пир просто ждёт входящего соединения от узла
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = second_listener.accept() {
            let _ = tx.send(stream);
        }
    });

    std::thread::spawn(move || {
        network::gossip_loop(
            self_addr,
            NODE_ID,
            test_identity(),
            Arc::new(AtomicBool::new(false)),
        )
    });

    // seed-пир принимает узел и проходит с ним рукопожатие
    let (mut s, _) = seed_listener.accept().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();

    read_until_kind(&mut s, 0x01); // узел: prehandshake
    write_packet(&mut s, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut s, 0x02); // узел: handshake
    write_packet(&mut s, 2, 0x02, &1u32.to_be_bytes()); // chain_id = 1
    read_until_kind(&mut s, 0x03); // узел: sync
    write_packet(&mut s, 3, 0x03, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x06); // узел вышел в online и просит пиров

    // отвечаем списком, где есть только второй мок-пир
    let SocketAddr::V4(v4) = second_addr else {
        unreachable!()
    };
    let mut peers_data = vec![1u8]; // count
    peers_data.extend_from_slice(&v4.ip().octets());
    peers_data.extend_from_slice(&v4.port().to_be_bytes());
    write_packet(&mut s, 4, 0x07, &peers_data);

    // узел обязан сам подключиться к пиру, узнанному через Peers
    let discovered = rx.recv_timeout(Duration::from_secs(30));
    assert!(
        discovered.is_ok(),
        "узел не подключился к пиру, узнанному через Peers"
    );
}
