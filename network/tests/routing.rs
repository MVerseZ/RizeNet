//! Сквозной тест маршрутизации mesh: адресная доставка прямым пирам,
//! доставка по анонсированному маршруту, флуд только для неизвестных.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/** Идентичность серверной стороны теста. */
fn test_identity() -> Arc<rize_security::Identity> {
    Arc::new(rize_security::Identity::generate())
}

const SERVER_ID: u64 = 0x5007E;
const CLIENT_A: u64 = 0xA001;
const CLIENT_B: u64 = 0xB002;
const CLIENT_M: u64 = 0x3003;
/// «Дальний» узел за M — никогда не подключается к серверу напрямую.
const FAR_ID: u64 = 0xFA7;
const UNKNOWN_ID: u64 = 0xDEAD;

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

/// Шлёт plaintext Message: [id u128][to u64][flags 0x00][text].
fn write_message(stream: &mut TcpStream, origin: u64, seq: u64, id: u128, to: u64, text: &str) {
    let mut data = Vec::new();
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(&to.to_be_bytes());
    data.push(0x00);
    data.extend_from_slice(text.as_bytes());
    write_packet(stream, origin, seq, 0x08, &data);
}

fn read_until_kind(stream: &mut TcpStream, want: u8) -> Vec<u8> {
    for _ in 0..60 {
        let (_, payload) = read_frame(stream).expect("фрейм от сервера");
        if payload[0] == want {
            return payload;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

/// Проверяет, что среди ближайших n фреймов нет Message (0x08).
fn assert_no_message(stream: &mut TcpStream, n: usize) {
    for _ in 0..n {
        if let Some((_, payload)) = read_frame(stream) {
            assert_ne!(payload[0], 0x08, "неожиданное сообщение: {payload:?}");
        }
    }
}

/// Текст из plaintext Message-payload: [kind][id 16][to 8][flags][text].
fn text_of(payload: &[u8]) -> String {
    String::from_utf8_lossy(&payload[26..]).to_string()
}

fn connect_online(addr: SocketAddr, id: u64) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    read_until_kind(&mut s, 0x01);
    write_packet(&mut s, id, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut s, 0x02);
    write_packet(&mut s, id, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x03);
    write_packet(&mut s, id, 3, 0x03, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x04); // сервер в online
    s
}

#[test]
fn targeted_routing_over_mesh() {
    rize_core::state::init(1);
    rize_core::peers::init_peers("127.0.0.1:65004".parse().unwrap(), &[]);

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::spawn(move || network::start_listener(addr, SERVER_ID, test_identity(), stop));
    std::thread::sleep(Duration::from_millis(200));

    let mut a = connect_online(addr, CLIENT_A);
    let mut b = connect_online(addr, CLIENT_B);
    let mut m = connect_online(addr, CLIENT_M);

    // 1. прямой пир: сообщение A -> B доставляется адресно,
    // третий пир (M) копию НЕ видит
    write_message(&mut a, CLIENT_A, 10, 1001, CLIENT_B, "привет, B");
    let payload = read_until_kind(&mut b, 0x08);
    assert_eq!(text_of(&payload), "привет, B");
    assert_no_message(&mut m, 3);

    // 2. маршрут: M анонсирует достижимость FAR_ID через себя,
    // сообщение к FAR_ID уходит только M, B не видит
    let mut route = 1u16.to_be_bytes().to_vec(); // count = 1
    route.extend_from_slice(&FAR_ID.to_be_bytes());
    route.push(1); // hops
    write_packet(&mut m, CLIENT_M, 20, 0x0A, &route);
    std::thread::sleep(Duration::from_millis(300)); // сервер обработал анонс

    write_message(&mut a, CLIENT_A, 11, 1002, FAR_ID, "привет, дальний");
    let payload = read_until_kind(&mut m, 0x08);
    assert_eq!(text_of(&payload), "привет, дальний");
    assert_no_message(&mut b, 3);

    // 3. неизвестный адресат: флуд — копию получают и B, и M
    write_message(&mut a, CLIENT_A, 12, 1003, UNKNOWN_ID, "кому-нибудь");
    let payload = read_until_kind(&mut b, 0x08);
    assert_eq!(text_of(&payload), "кому-нибудь");
    let payload = read_until_kind(&mut m, 0x08);
    assert_eq!(text_of(&payload), "кому-нибудь");
}
