//! Сквозной тест handshake: реальный listener + клиент по TCP.
//! Проверяет автомат статусов 0x1 -> 0x2 -> 0x3 -> 0x4 на стороне сервера
//! и что статус каждого соединения — свой.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::Once;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/** Идентичность для сервернои стороны теста. */
fn test_identity() -> std::sync::Arc<rize_security::Identity> {
    std::sync::Arc::new(rize_security::Identity::generate())
}

const SERVER_ID: u64 = 0xAAAA;
// У каждого теста свой id клиента: реестр сессий глобален на процесс,
// одинаковый id из параллельных тестов был бы отброшен как дубль.
const CLIENT_A: u64 = 0xBBBB;
const CLIENT_B: u64 = 0xCCCC;
const CLIENT_C: u64 = 0xDDDD;
const CLIENT_D: u64 = 0xEEEE;

/// Глобальные OnceLock на процесс: инициализируем один раз.
fn setup() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rize_core::state::init(1);
        rize_core::peers::init_peers(
            "127.0.0.1:65000".parse().unwrap(),
            &[
                "127.0.0.1:9091".parse().unwrap(),
                "10.0.0.1:8080".parse().unwrap(),
            ],
        );
    });
}

/// Поднимает listener на свободном порту.
fn spawn_listener() -> std::net::SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let stop = Arc::new(AtomicBool::new(false));
    std::thread::spawn(move || network::start_listener(addr, SERVER_ID, test_identity(), stop));
    std::thread::sleep(Duration::from_millis(200));
    addr
}

fn connect(addr: std::net::SocketAddr) -> TcpStream {
    let client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client
}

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

/// Шлёт пакет `[kind][data]` внутри фрейма от имени клиента `origin`.
fn write_packet(stream: &mut TcpStream, origin: u64, seq: u64, kind: u8, data: &[u8]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&origin.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&((1 + data.len()) as u32).to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(data);
    stream.write_all(&buf).unwrap();
}

/// Читает фреймы, пока не встретится пакет нужного типа, и возвращает его payload.
/// Пропускает возможные «хвосты» предыдущей стадии, уже ушедшие в сокет.
fn read_until_kind(stream: &mut TcpStream, want: u8) -> Vec<u8> {
    for _ in 0..20 {
        let (origin, payload) = read_frame(stream).expect("фрейм от сервера");
        assert_eq!(origin, SERVER_ID);
        assert!(!payload.is_empty());
        if payload[0] == want {
            return payload;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

#[test]
fn handshake_progresses_to_sync() {
    setup();
    let addr = spawn_listener();
    let mut client = connect(addr);

    // статус 0x1: сервер шлёт prehandshake
    read_until_kind(&mut client, 0x01);

    // отвечаем prehandshake -> статус 0x2, сервер шлёт handshake
    write_packet(&mut client, CLIENT_A, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut client, 0x02);

    // отвечаем handshake -> статус 0x3, сервер шлёт sync
    write_packet(&mut client, CLIENT_A, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut client, 0x03);

    // отвечаем sync -> статус 0x4 (online), сервер шлёт ping
    write_packet(&mut client, CLIENT_A, 3, 0x03, &1u32.to_be_bytes());
    let ping = read_until_kind(&mut client, 0x04);

    // ping несёт 8-байтовый nonce; отвечаем pong с тем же nonce
    let nonce = u64::from_be_bytes(ping[1..9].try_into().unwrap());
    write_packet(&mut client, CLIENT_A, 4, 0x05, &nonce.to_be_bytes());

    // запрашиваем пиров -> сервер отвечает списком
    write_packet(&mut client, CLIENT_A, 5, 0x06, &[]);
    let peers = read_until_kind(&mut client, 0x07);
    let count = peers[1] as usize;
    assert_eq!(peers.len(), 2 + count * 6);
    let entries: Vec<(String, u16)> = peers[2..]
        .as_chunks::<6>()
        .0
        .iter()
        .map(|c| {
            (
                format!("{}.{}.{}.{}", c[0], c[1], c[2], c[3]),
                u16::from_be_bytes([c[4], c[5]]),
            )
        })
        .collect();
    assert!(
        entries.contains(&("127.0.0.1".to_string(), 9091)),
        "в списке пиров нет 127.0.0.1:9091: {entries:?}"
    );
}

/// Первый клиент дошёл до online; второй подключается к тому же серверу
/// и обязан начать с prehandshake, а не с пакетов online-стадии.
#[test]
fn second_connection_starts_own_handshake() {
    setup();
    let addr = spawn_listener();

    // клиент A проходит весь автомат до online
    let mut a = connect(addr);
    read_until_kind(&mut a, 0x01);
    write_packet(&mut a, CLIENT_B, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut a, 0x02);
    write_packet(&mut a, CLIENT_B, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut a, 0x03);
    write_packet(&mut a, CLIENT_B, 3, 0x03, &1u32.to_be_bytes());
    read_until_kind(&mut a, 0x04);

    // клиент B подключается: сервер должен слать ему prehandshake (0x01),
    // а не ping (0x04) от чужой сессии
    let mut b = connect(addr);
    for _ in 0..3 {
        let (origin, payload) = read_frame(&mut b).expect("фрейм от сервера");
        assert_eq!(origin, SERVER_ID);
        assert_eq!(
            payload[0], 0x01,
            "сессия B получила пакет чужой стадии: kind=0x{:02x}",
            payload[0]
        );
    }
}

/// Пир с чужим chain_id: сервер обязан разорвать соединение,
/// не переходя к стадии sync.
#[test]
fn wrong_chain_id_closes_connection() {
    setup();
    let addr = spawn_listener();
    let mut client = connect(addr);

    // доходим до стадии handshake
    read_until_kind(&mut client, 0x01);
    write_packet(&mut client, CLIENT_C, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut client, 0x02);

    // шлём handshake с чужим chain_id (у сервера — 1)
    write_packet(&mut client, CLIENT_C, 2, 0x02, &999u32.to_be_bytes());

    // сервер закрывает соединение; sync (0x03) прийти не должен
    while let Some((_, payload)) = read_frame(&mut client) {
        assert_ne!(
            payload[0], 0x03,
            "сервер принял чужой chain_id и перешёл к sync"
        );
    }
    // EOF — соединение закрыто, ожидаемое поведение
}

/// Dead-пир сам подключается к нам и сообщает свой listen-порт
/// в prehandshake — сервер оживляет его в таблице пиров.
#[test]
fn inbound_connection_revives_dead_peer() {
    setup();
    let addr = spawn_listener();

    // «убиваем» пира 127.0.0.1:9091 (он есть в seed-списке setup)
    let dead_addr: std::net::SocketAddr = "127.0.0.1:9091".parse().unwrap();
    rize_core::peers::with_peers_mut(|t| {
        for _ in 0..rize_core::peers::MAX_DIAL_ATTEMPTS {
            t.dial_failed(&dead_addr);
        }
    });
    assert!(
        !rize_core::peers::with_peers(|t| t.candidates().contains(&dead_addr)),
        "пир должен быть Dead"
    );

    // пир подключается к нам и в prehandshake сообщает порт 9091
    let mut client = connect(addr);
    read_until_kind(&mut client, 0x01);
    let mut data = 0u64.to_be_bytes().to_vec(); // UNIX-time
    data.extend_from_slice(&9091u16.to_be_bytes()); // listen-порт
    write_packet(&mut client, CLIENT_D, 1, 0x01, &data);

    // сервер оживляет пира
    for _ in 0..20 {
        if rize_core::peers::with_peers(|t| t.candidates().contains(&dead_addr)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("Dead-пир не ожил после входящего prehandshake");
}
