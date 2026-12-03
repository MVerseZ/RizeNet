//! Сквозной тест адресных текстовых сообщений по mesh:
//! доставка получателю, транзит через промежуточный узел, дедупликация.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

use network::NodeEvent;

/** Идентичность для сервернои стороны теста. */
fn test_identity() -> std::sync::Arc<rize_security::Identity> {
    std::sync::Arc::new(rize_security::Identity::generate())
}

const SERVER_ID: u64 = 0x5E57E2;
const CLIENT_A: u64 = 0xAAA1;
const CLIENT_B: u64 = 0xBBB2;

/// Читает один фрейм: (origin, payload).
fn read_frame(stream: &mut TcpStream) -> Option<(u64, Vec<u8>)> {
    let mut header = [0u8; 20];
    stream.read_exact(&mut header).ok()?;
    let origin = u64::from_be_bytes(header[0..8].try_into().unwrap());
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    Some((origin, payload))
}

/// Шлёт пакет `[kind][data]` внутри фрейма.
fn write_packet(stream: &mut TcpStream, origin: u64, seq: u64, kind: u8, data: &[u8]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&origin.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&((1 + data.len()) as u32).to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(data);
    stream.write_all(&buf).unwrap();
}

/// Шлёт Message-пакет: [id u128][to u64][flags 0x00][text].
fn write_message(stream: &mut TcpStream, origin: u64, seq: u64, id: u128, to: u64, text: &str) {
    let mut data = Vec::new();
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(&to.to_be_bytes());
    data.push(0x00);
    data.extend_from_slice(text.as_bytes());
    write_packet(stream, origin, seq, 0x08, &data);
}

/// Читает фреймы, пока не встретится пакет нужного типа; возвращает payload.
fn read_until_kind(stream: &mut TcpStream, want: u8) -> Vec<u8> {
    for _ in 0..40 {
        let (_, payload) = read_frame(stream).expect("фрейм от сервера");
        assert!(!payload.is_empty());
        if payload[0] == want {
            return payload;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

/// Проверяет, что среди ближайших `n` фреймов нет пакетов Message (0x08).
fn assert_no_message(stream: &mut TcpStream, n: usize) {
    for _ in 0..n {
        if let Some((_, payload)) = read_frame(stream) {
            assert_ne!(payload[0], 0x08, "неожиданное сообщение: {payload:?}");
        }
    }
}

/// Подключается к серверу и проходит рукопожатие до online.
fn connect_online(addr: SocketAddr, id: u64) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    read_until_kind(&mut s, 0x01);
    write_packet(&mut s, id, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut s, 0x02);
    write_packet(&mut s, id, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x03);
    write_packet(&mut s, id, 3, 0x03, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x04); // сервер в online — шлёт ping
    s
}

#[test]
fn direct_messages_over_mesh() {
    rize_core::state::init(1);
    rize_core::peers::init_peers("127.0.0.1:65001".parse().unwrap(), &[]);

    let (tx, rx) = mpsc::channel();
    network::set_event_listener(Some(Arc::new(move |event: NodeEvent| {
        let _ = tx.send(event);
    })));

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::spawn(move || network::start_listener(addr, SERVER_ID, test_identity(), stop));
    std::thread::sleep(Duration::from_millis(200));

    let mut a = connect_online(addr, CLIENT_A);
    let mut b = connect_online(addr, CLIENT_B);

    // 1. сообщение САМОМУ серверу: событие MessageReceived, транзита нет
    write_message(&mut a, CLIENT_A, 10, 1001, SERVER_ID, "привет, сервер");
    let event = loop {
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(NodeEvent::MessageReceived { from, text }) => break (from, text),
            Ok(_) => continue,
            Err(_) => panic!("не дождались MessageReceived"),
        }
    };
    assert_eq!(event, (CLIENT_A, "привет, сервер".to_string()));
    // сервер — получатель: B ничего не получает
    assert_no_message(&mut b, 3);

    // 2. транзит: A -> B через сервер
    write_message(&mut a, CLIENT_A, 11, 2002, CLIENT_B, "привет, B!");
    let payload = read_until_kind(&mut b, 0x08);
    let to = u64::from_be_bytes(payload[17..25].try_into().unwrap());
    assert_eq!(to, CLIENT_B);
    assert_eq!(String::from_utf8_lossy(&payload[26..]), "привет, B!");
    // сервер не получатель — события MessageReceived быть не должно
    assert!(
        rx.recv_timeout(Duration::from_millis(500)).is_err(),
        "сервер не должен был забрать транзитное сообщение"
    );

    // 3. дедупликация: тот же id ещё раз — B не получает копию
    write_message(&mut a, CLIENT_A, 12, 2002, CLIENT_B, "привет, B!");
    assert_no_message(&mut b, 3);

    // 4. отправка с самого узла: B получает сообщение от сервера
    // (флуд идёт всем online-сессиям, но потребляет его только адресат)
    let delivered = network::send_message_to(CLIENT_B, "сообщение от узла");
    assert_eq!(delivered, 2);
    let payload = read_until_kind(&mut b, 0x08);
    assert_eq!(String::from_utf8_lossy(&payload[26..]), "сообщение от узла");
    // и A тоже видит флуд-копию, адресованную B
    let payload = read_until_kind(&mut a, 0x08);
    let to = u64::from_be_bytes(payload[17..25].try_into().unwrap());
    assert_eq!(to, CLIENT_B);
}
