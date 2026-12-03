//! Сквозной тест отсева дублей: узел и пир позвонили друг другу
//! одновременно — выживает соединение, открытое узлом с меньшим node_id.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/** Идентичность для сервернои стороны теста. */
fn test_identity() -> std::sync::Arc<rize_security::Identity> {
    std::sync::Arc::new(rize_security::Identity::generate())
}

/// Узел меньше мока: его исходящее соединение должно выжить.
const NODE_ID: u64 = 1;
const MOCK_ID: u64 = 2;

/// Читает один фрейм: [origin u64][seq u64][len u32][payload].
fn read_frame(stream: &mut TcpStream) -> Option<(u64, Vec<u8>)> {
    let mut header = [0u8; 20];
    stream.read_exact(&mut header).ok()?;
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    Some((
        u64::from_be_bytes(header[0..8].try_into().unwrap()),
        payload,
    ))
}

/// Шлёт prehandshake-пакет от имени мока.
fn write_prehandshake(stream: &mut TcpStream) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&MOCK_ID.to_be_bytes());
    buf.extend_from_slice(&1u64.to_be_bytes());
    buf.extend_from_slice(&9u32.to_be_bytes()); // kind + 8 байт data
    buf.push(0x01);
    buf.extend_from_slice(&0u64.to_be_bytes());
    stream.write_all(&buf).unwrap();
}

#[test]
fn simultaneous_dial_keeps_single_connection() {
    rize_core::state::init(1);

    // мок-пир, к которому позвонит узел
    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();

    // узел: listener + gossip к моку
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let node_addr = probe.local_addr().unwrap();
    drop(probe);

    rize_core::peers::init_peers(node_addr, &[mock_addr]);
    let stop = Arc::new(AtomicBool::new(false));
    let listener_stop = Arc::clone(&stop);
    std::thread::spawn(move || {
        network::start_listener(node_addr, NODE_ID, test_identity(), listener_stop)
    });
    std::thread::spawn(move || network::gossip_loop(node_addr, NODE_ID, test_identity(), stop));

    // соединение 1: узел позвонил моку; мок отвечает prehandshake,
    // чтобы сессия узла закрепилась за MOCK_ID
    let (mut conn1, _) = mock_listener.accept().unwrap();
    conn1
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write_prehandshake(&mut conn1);
    std::thread::sleep(Duration::from_millis(500));

    // соединение 2: мок звонит узлу — дубль к тому же node_id
    let mut conn2 = TcpStream::connect(node_addr).unwrap();
    conn2
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write_prehandshake(&mut conn2);

    // узел обязан закрыть дубль: соединение 2 умирает (EOF/ошибка)...
    let mut closed = false;
    for _ in 0..20 {
        if read_frame(&mut conn2).is_none() {
            closed = true;
            break;
        }
    }
    assert!(closed, "дубль-соединение не было закрыто");

    // ...а соединение 1 живо: узел продолжает слать пакеты
    // (после prehandshake мока его статус 0x2 — шлёт handshake)
    let alive = read_frame(&mut conn1);
    assert!(
        alive.is_some(),
        "основное соединение умерло вместе с дублем"
    );
    let (origin, payload) = alive.unwrap();
    assert_eq!(origin, NODE_ID);
    assert!(!payload.is_empty());
}
