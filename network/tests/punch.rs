//! Сквозной тест hole punching: узел получает Punch, отвечает своим
//! внешним адресом и звонит на адрес просящего; punch_to инициирует запрос.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

/** Идентичность серверной стороны теста. */
fn test_identity() -> Arc<rize_security::Identity> {
    Arc::new(rize_security::Identity::generate())
}

const SERVER_ID: u64 = 0x9E7;
const CLIENT_A: u64 = 0xA001;
const CLIENT_C: u64 = 0xC003;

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

/// MyAddr-пакет: [ip 4][port 2].
fn my_addr_data(addr: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(v4) = addr else { panic!() };
    let mut data = v4.ip().octets().to_vec();
    data.extend_from_slice(&v4.port().to_be_bytes());
    data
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

fn connect_online(addr: SocketAddr, id: u64) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    read_until_kind(&mut s, 0x01);
    write_packet(&mut s, id, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut s, 0x02);
    write_packet(&mut s, id, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x03);
    write_packet(&mut s, id, 3, 0x03, &1u32.to_be_bytes());
    read_until_kind(&mut s, 0x04); // сервер online
    s
}

#[test]
fn punch_request_and_reply() {
    rize_core::state::init(1);
    rize_core::peers::init_peers("127.0.0.1:65005".parse().unwrap(), &[]);

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::spawn(move || network::start_listener(addr, SERVER_ID, test_identity(), stop));
    std::thread::sleep(Duration::from_millis(200));

    let mut a = connect_online(addr, CLIENT_A);
    let mut c = connect_online(addr, CLIENT_C);

    // мок A сообщает серверу «свой внешний адрес» — на самом деле это
    // адрес отдельного listener'а, где мок ждёт пробития
    let punch_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let punch_addr = punch_listener.local_addr().unwrap();
    write_packet(&mut a, CLIENT_A, 10, 0x0B, &my_addr_data(punch_addr));
    // и C тоже сообщает свой адрес (для punch_to ниже)
    write_packet(
        &mut c,
        CLIENT_C,
        10,
        0x0B,
        &my_addr_data("127.0.0.1:1".parse().unwrap()),
    );
    std::thread::sleep(Duration::from_millis(200));

    // 1. «дальний» узел (без прямой сессии с сервером) просит пробитие:
    // сервер обязан ответить Punch своим адресом (флудом до FAR не добраться
    // напрямую, но копия дойдёт и до A) и позвонить на адрес из запроса
    const FAR_ID: u64 = 0xFA111;
    let mut punch = Vec::new();
    punch.extend_from_slice(&FAR_ID.to_be_bytes()); // from — дальний узел
    punch.extend_from_slice(&SERVER_ID.to_be_bytes()); // target
    punch.extend_from_slice(&my_addr_data(punch_addr));
    write_packet(&mut a, CLIENT_A, 11, 0x0C, &punch);

    // сервер позвонил на наш listener — пробитие с его стороны состоялось
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((_stream, from)) = punch_listener.accept() {
            let _ = tx.send(from);
        }
    });
    let incoming = rx.recv_timeout(Duration::from_secs(10));
    assert!(incoming.is_ok(), "сервер не позвонил на адрес из Punch");

    // и ответил Punch со своим внешним адресом
    let reply = read_until_kind(&mut a, 0x0C);
    let from = u64::from_be_bytes(reply[1..9].try_into().unwrap());
    let target = u64::from_be_bytes(reply[9..17].try_into().unwrap());
    assert_eq!(from, SERVER_ID);
    assert_eq!(target, FAR_ID);

    // 2. punch_to от самого сервера: C получает Punch с адресом сервера
    let sent = network::punch_to(CLIENT_C);
    assert!(sent >= 1, "punch_to не нашёл путь/адрес");
    // пропускаем возможные флуд-копии Punch из части 1 (target=FAR_ID)
    loop {
        let req = read_until_kind(&mut c, 0x0C);
        let target = u64::from_be_bytes(req[9..17].try_into().unwrap());
        if target == CLIENT_C {
            let from = u64::from_be_bytes(req[1..9].try_into().unwrap());
            assert_eq!(from, SERVER_ID);
            break;
        }
    }
}
