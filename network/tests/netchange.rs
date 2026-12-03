//! Сквозной тест network_changed: смена сети рвёт сессии и будит
//! gossip-цикл — переподключение за доли секунды, а не по таймаутам.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

/** Идентичность узла теста. */
fn test_identity() -> Arc<rize_security::Identity> {
    Arc::new(rize_security::Identity::generate())
}

const NODE_ID: u64 = 0xBE7;

fn read_frame(stream: &mut TcpStream) -> Option<(u64, Vec<u8>)> {
    let mut header = [0u8; 20];
    stream.read_exact(&mut header).ok()?;
    let origin = u64::from_be_bytes(header[0..8].try_into().unwrap());
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    Some((origin, payload))
}

fn write_packet(stream: &mut TcpStream, origin: u64, seq: u64, kind: u8, data: &[u8]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&origin.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&((1 + data.len()) as u32).to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(data);
    stream.write_all(&buf).unwrap();
}

fn read_until_kind(stream: &mut TcpStream, want: u8) {
    for _ in 0..40 {
        let (_, payload) = read_frame(stream).expect("фрейм от узла");
        if payload[0] == want {
            return;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

/// Мок-пир: принимает соединение узла и доводит его до online.
fn accept_and_handshake(listener: &TcpListener, mock_id: u64) -> TcpStream {
    let (mut s, _) = listener.accept().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    read_until_kind(&mut s, 0x01); // узел: prehandshake
    write_packet(&mut s, mock_id, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut s, 0x02); // узел: handshake
    write_packet(&mut s, mock_id, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x03); // узел: sync
    write_packet(&mut s, mock_id, 3, 0x03, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x04); // узел: online (ping)
    s
}

#[test]
fn network_change_triggers_immediate_redial() {
    const MOCK_ID: u64 = 0xC0C0;
    rize_core::state::init(1);

    // мок-пир — единственный seed узла
    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();

    rize_core::peers::init_peers("127.0.0.1:65006".parse().unwrap(), &[mock_addr]);

    let stop = Arc::new(AtomicBool::new(false));
    let self_addr = "127.0.0.1:65006".parse().unwrap();
    std::thread::spawn(move || network::gossip_loop(self_addr, NODE_ID, test_identity(), stop));

    // соединение 1: узел позвонил, дошли до online
    let mut conn1 = accept_and_handshake(&mock_listener, MOCK_ID);
    conn1
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // «сеть изменилась»: узел должен порвать сессию...
    network::network_changed();

    // ...старая сессия умерла (EOF на стороне мока)...
    let mut buf = [0u8; 64];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match conn1.read(&mut buf) {
            Ok(0) | Err(_) => break, // EOF/ошибка — сессия закрыта
            Ok(_) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "старая сессия не закрылась после network_changed"
                );
            }
        }
    }

    // ...а gossip-цикл проснулся мгновенно и передозвонился,
    // не дожидаясь 5-секундного интервала
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = mock_listener.accept() {
            let _ = tx.send(stream);
        }
    });
    let start = std::time::Instant::now();
    let redialed = rx.recv_timeout(Duration::from_secs(3));
    assert!(
        redialed.is_ok(),
        "узел не передозвонился после network_changed за 3 секунды"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "переподключение заняло слишком много времени"
    );
}
