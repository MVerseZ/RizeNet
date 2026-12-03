//! Сквозные тесты шифрованных сессий и аутентификации handshake:
//! подписанный KEM-обмен, кэш DSA-ключей (короткий handshake),
//! NeedFullHandshake, отказ plaintext при require_encryption,
//! отказ на поддельную подпись.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

use network::NodeEvent;
use rize_security::{Identity, SessionCipher, kem_decapsulate, kem_encapsulate, kem_generate};

/** Идентичность для серверной стороны теста. */
fn test_identity() -> Arc<Identity> {
    Arc::new(Identity::generate())
}

const SERVER_ID: u64 = 0x5E55E7;

fn read_frame(stream: &mut TcpStream) -> Option<(u64, Vec<u8>)> {
    let mut header = [0u8; 20];
    stream.read_exact(&mut header).ok()?;
    let origin = u64::from_be_bytes(header[0..8].try_into().unwrap());
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    Some((origin, payload))
}

/// Шлёт фрейм с готовым payload (уже зашифрованным или открытым).
fn write_raw(stream: &mut TcpStream, origin: u64, seq: u64, payload: &[u8]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(&origin.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf).unwrap();
}

fn write_packet(stream: &mut TcpStream, origin: u64, seq: u64, kind: u8, data: &[u8]) {
    let mut payload = vec![kind];
    payload.extend_from_slice(data);
    write_raw(stream, origin, seq, &payload);
}

/// Читает фреймы, пока не встретится открытый пакет нужного типа.
fn read_plain_until_kind(stream: &mut TcpStream, want: u8) -> Vec<u8> {
    for _ in 0..40 {
        let (_, payload) = read_frame(stream).expect("фрейм от сервера");
        if payload[0] == want {
            return payload;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

/// Читает зашифрованные фреймы, пока не встретится пакет нужного типа.
fn read_encrypted_until_kind(stream: &mut TcpStream, cipher: &SessionCipher, want: u8) -> Vec<u8> {
    for _ in 0..40 {
        let (_, payload) = read_frame(stream).expect("фрейм от сервера");
        let plain = cipher
            .decrypt(&payload)
            .expect("пакет сервера не расшифровался");
        if plain[0] == want {
            return plain;
        }
    }
    panic!("не дождались зашифрованного пакета kind=0x{want:02x}");
}

/// Разбор handshake-пакета сервера: (dsa_pub или None, kem_pub, sig).
/// Раскладка: [kind][chain 4][mode][...].
fn parse_handshake(payload: &[u8]) -> (Option<Vec<u8>>, Vec<u8>, Vec<u8>) {
    let rest = &payload[5..]; // kind + chain_id
    match rest[0] {
        0x01 => {
            let dsa_len = u16::from_be_bytes(rest[1..3].try_into().unwrap()) as usize;
            let dsa_pub = rest[3..3 + dsa_len].to_vec();
            let rest = &rest[3 + dsa_len..];
            let kem_len = u16::from_be_bytes(rest[0..2].try_into().unwrap()) as usize;
            let kem_pub = rest[2..2 + kem_len].to_vec();
            let sig = rest[2 + kem_len..].to_vec();
            (Some(dsa_pub), kem_pub, sig)
        }
        0x02 => {
            let kem_len = u16::from_be_bytes(rest[1..3].try_into().unwrap()) as usize;
            let kem_pub = rest[3..3 + kem_len].to_vec();
            let sig = rest[3 + kem_len..].to_vec();
            (None, kem_pub, sig)
        }
        mode => panic!("неизвестный режим handshake: {mode:#x}"),
    }
}

/// Полный подписанный handshake от мока (mode 0x01).
fn full_handshake(identity: &Identity, kem_pub: &[u8]) -> Vec<u8> {
    let dsa_pub = identity.public_key();
    let sig = identity.sign(kem_pub);
    let mut data = 1u32.to_be_bytes().to_vec();
    data.push(0x01);
    data.extend_from_slice(&(dsa_pub.len() as u16).to_be_bytes());
    data.extend_from_slice(dsa_pub);
    data.extend_from_slice(&(kem_pub.len() as u16).to_be_bytes());
    data.extend_from_slice(kem_pub);
    data.extend_from_slice(&sig);
    data
}

/// Короткий handshake (mode 0x02) — без DSA-ключа.
fn cached_handshake(identity: &Identity, kem_pub: &[u8]) -> Vec<u8> {
    let sig = identity.sign(kem_pub);
    let mut data = 1u32.to_be_bytes().to_vec();
    data.push(0x02);
    data.extend_from_slice(&(kem_pub.len() as u16).to_be_bytes());
    data.extend_from_slice(kem_pub);
    data.extend_from_slice(&sig);
    data
}

fn spawn_server() -> std::net::SocketAddr {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        rize_core::state::init(1);
        rize_core::peers::init_peers("127.0.0.1:65003".parse().unwrap(), &[]);
    });

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    std::thread::spawn(move || {
        network::start_listener(
            addr,
            SERVER_ID,
            test_identity(),
            Arc::new(AtomicBool::new(false)),
        )
    });
    std::thread::sleep(Duration::from_millis(200));
    addr
}

fn connect(addr: std::net::SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

/// Проходит рукопожатие до конца, возвращает шифры направлений
/// и DSA-ключ сервера (для кэша мока).
fn do_handshake(
    s: &mut TcpStream,
    identity: &Identity,
    client_id: u64,
    use_cached: bool,
) -> (SessionCipher, SessionCipher, Vec<u8>) {
    let kem = kem_generate();

    read_plain_until_kind(s, 0x01);
    write_packet(s, client_id, 1, 0x01, &0u64.to_be_bytes());

    let handshake = read_plain_until_kind(s, 0x02);
    let (server_dsa, server_kem_pub, server_sig) = parse_handshake(&handshake);
    let server_dsa = server_dsa.expect("первый handshake сервера обязан быть полным");
    assert!(Identity::verify(&server_dsa, &server_kem_pub, &server_sig));

    let hs = if use_cached {
        cached_handshake(identity, &kem.public)
    } else {
        full_handshake(identity, &kem.public)
    };
    write_packet(s, client_id, 2, 0x02, &hs);

    let (capsule_tx, secret_tx) = kem_encapsulate(&server_kem_pub).unwrap();
    let mut sync = 1u32.to_be_bytes().to_vec();
    sync.extend_from_slice(&capsule_tx);
    write_packet(s, client_id, 3, 0x03, &sync);

    let server_sync = read_plain_until_kind(s, 0x03);
    let secret_rx = kem_decapsulate(&server_sync[5..], &kem.secret).unwrap();

    (
        SessionCipher::from_shared_secret(&secret_tx),
        SessionCipher::from_shared_secret(&secret_rx),
        server_dsa,
    )
}

#[test]
fn encrypted_session_with_signed_kem_handshake() {
    let addr = spawn_server();

    let (tx, rx) = mpsc::channel();
    network::set_event_listener(Some(Arc::new(move |event: NodeEvent| {
        let _ = tx.send(event);
    })));

    let mut s = connect(addr);
    let identity = Identity::generate();
    let client_id = identity.node_id();

    let (client_tx, client_rx, _) = do_handshake(&mut s, &identity, client_id, false);

    // после sync весь трафик зашифрован
    let ping = read_encrypted_until_kind(&mut s, &client_rx, 0x04);
    assert_eq!(ping[0], 0x04);

    // шлём зашифрованное сообщение серверу — ждём событие MessageReceived
    let mut msg = vec![0x08u8];
    msg.extend_from_slice(&777u128.to_be_bytes());
    msg.extend_from_slice(&SERVER_ID.to_be_bytes());
    msg.extend_from_slice("тайное послание".as_bytes());
    write_raw(&mut s, client_id, 4, &client_tx.encrypt(&msg));

    let event = loop {
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(NodeEvent::MessageReceived { from, text }) => break (from, text),
            Ok(_) => continue,
            Err(_) => panic!("не дождались MessageReceived по зашифрованному каналу"),
        }
    };
    assert_eq!(event, (client_id, "тайное послание".to_string()));
}

/// Кэш DSA-ключей: второе соединение идёт коротким handshake,
/// а незнакомый ключ по короткому handshake — повод попросить полный.
#[test]
fn cached_handshake_and_need_full_flow() {
    let addr = spawn_server();
    let identity = Identity::generate();
    let client_id = identity.node_id();

    // соединение 1: полный handshake, сервер кэширует наш ключ,
    // мы кэшируем ключ сервера
    let mut s1 = connect(addr);
    let (_, _, server_dsa) = do_handshake(&mut s1, &identity, client_id, false);
    drop(s1);

    // соединение 2: сервер уже знает наш ключ — его handshake короткий;
    // мы отвечаем тоже коротким — сервер проверяет по кэшу
    let mut s2 = connect(addr);
    read_plain_until_kind(&mut s2, 0x01);
    write_packet(&mut s2, client_id, 1, 0x01, &0u64.to_be_bytes());

    let handshake = read_plain_until_kind(&mut s2, 0x02);
    let (dsa, server_kem_pub, server_sig) = parse_handshake(&handshake);
    assert!(
        dsa.is_none(),
        "второй handshake сервера обязан быть коротким"
    );
    // проверяем подпись кэшированным ключом сервера
    assert!(Identity::verify(&server_dsa, &server_kem_pub, &server_sig));

    let kem = kem_generate();
    write_packet(
        &mut s2,
        client_id,
        2,
        0x02,
        &cached_handshake(&identity, &kem.public),
    );

    let (capsule, _) = kem_encapsulate(&server_kem_pub).unwrap();
    let mut sync = 1u32.to_be_bytes().to_vec();
    sync.extend_from_slice(&capsule);
    write_packet(&mut s2, client_id, 3, 0x03, &sync);
    read_plain_until_kind(&mut s2, 0x03); // sync сервера — мы online
    drop(s2);

    // соединение 3: НОВАЯ идентичность, но шлём короткий handshake —
    // сервер нашего ключа не знает и обязан попросить полный
    let stranger = Identity::generate();
    let stranger_id = stranger.node_id();
    let mut s3 = connect(addr);
    read_plain_until_kind(&mut s3, 0x01);
    write_packet(&mut s3, stranger_id, 1, 0x01, &0u64.to_be_bytes());
    read_plain_until_kind(&mut s3, 0x02);

    let kem3 = kem_generate();
    write_packet(
        &mut s3,
        stranger_id,
        2,
        0x02,
        &cached_handshake(&stranger, &kem3.public),
    );

    // сервер отвечает NeedFullHandshake (0x09), а не sync
    let need_full = read_plain_until_kind(&mut s3, 0x09);
    assert_eq!(need_full[0], 0x09);

    // отвечаем полным handshake — рукопожатие завершается
    write_packet(
        &mut s3,
        stranger_id,
        3,
        0x02,
        &full_handshake(&stranger, &kem3.public),
    );
    read_plain_until_kind(&mut s3, 0x03); // sync сервера — мы online
}

/// MITM-сценарий: KEM-ключ с чужой подписью — сервер рвёт соединение.
#[test]
fn forged_kem_signature_rejected() {
    let addr = spawn_server();

    let mut s = connect(addr);
    let identity = Identity::generate();
    let client_id = identity.node_id();
    let kem = kem_generate();

    read_plain_until_kind(&mut s, 0x01);
    write_packet(&mut s, client_id, 1, 0x01, &0u64.to_be_bytes());
    read_plain_until_kind(&mut s, 0x02);

    // «злоумышленник» подменил KEM-ключ, но подписать его не может:
    // подпись от ДРУГОГО ключа
    let forger = Identity::generate();
    let mut hs = full_handshake(&identity, &kem.public);
    let forged_sig = forger.sign(&kem.public);
    let sig_start = hs.len() - forged_sig.len();
    hs.truncate(sig_start);
    hs.extend_from_slice(&forged_sig);
    write_packet(&mut s, client_id, 2, 0x02, &hs);

    // сервер обязан закрыть соединение, не дойдя до sync
    while let Some((_, payload)) = read_frame(&mut s) {
        assert_ne!(payload[0], 0x03, "сервер принял поддельную подпись");
    }
}

/// Политика require_encryption: открытый handshake отклоняется.
#[test]
fn plaintext_rejected_when_encryption_required() {
    let addr = spawn_server();
    network::set_require_encryption(true);

    let mut s = connect(addr);
    let client_id = 0xBAD;
    read_plain_until_kind(&mut s, 0x01);
    write_packet(&mut s, client_id, 1, 0x01, &0u64.to_be_bytes());
    read_plain_until_kind(&mut s, 0x02);

    // handshake из 4 байт — без KEM (downgrade)
    write_packet(&mut s, client_id, 2, 0x02, &1u32.to_be_bytes());

    // сервер обязан закрыть соединение
    while let Some((_, payload)) = read_frame(&mut s) {
        assert_ne!(
            payload[0], 0x03,
            "сервер принял plaintext при require_encryption"
        );
    }

    network::set_require_encryption(false);
}
