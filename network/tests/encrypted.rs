//! Сквозные тесты шифрованных сессий и аутентификации handshake:
//! подписанный KEM-обмен, кэш DSA-ключей (короткий handshake),
//! NeedFullHandshake, отказ plaintext при require_encryption,
//! отказ на поддельную подпись.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use network::NodeEvent;
use rize_security::{Identity, SessionCipher, kem_decapsulate, kem_encapsulate, kem_generate};

/** Идентичность серверной стороны — одна на тестовый процесс,
 * чтобы совпадала с глобальной идентичностью для подписи E2E. */
fn test_identity() -> Arc<Identity> {
    static ID: std::sync::OnceLock<Arc<Identity>> = std::sync::OnceLock::new();
    ID.get_or_init(|| Arc::new(Identity::generate())).clone()
}

/// Подписчик событий один на процесс, а тестов несколько — рассылаем
/// события всем подписавшимся каналам, тесты фильтруют по своему client_id.
fn subscribe_events() -> mpsc::Receiver<NodeEvent> {
    static SUBSCRIBERS: std::sync::OnceLock<Mutex<Vec<mpsc::Sender<NodeEvent>>>> =
        std::sync::OnceLock::new();
    let subscribers = SUBSCRIBERS.get_or_init(|| {
        network::set_event_listener(Some(Arc::new(|event: NodeEvent| {
            let senders = SUBSCRIBERS.get().unwrap().lock().unwrap();
            for tx in senders.iter() {
                let _ = tx.send(event.clone());
            }
        })));
        Mutex::new(Vec::new())
    });
    let (tx, rx) = mpsc::channel();
    subscribers.lock().unwrap().push(tx);
    rx
}

/// Ждёт MessageReceived от конкретного автора, пропуская чужие события.
fn wait_message_from(rx: &mpsc::Receiver<NodeEvent>, want_from: u64) -> String {
    loop {
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(NodeEvent::MessageReceived { from, text }) if from == want_from => {
                return text;
            }
            Ok(_) => continue,
            Err(_) => panic!("не дождались MessageReceived от {want_from:016x}"),
        }
    }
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

/// Результат разбора handshake: (dsa_pub или None, kem_pub, lt_kem или None, sig).
type ParsedHandshake = (Option<Vec<u8>>, Vec<u8>, Option<Vec<u8>>, Vec<u8>);

/// Разбор handshake-пакета сервера.
/// Раскладка: [kind][chain 4][mode][...].
fn parse_handshake(payload: &[u8]) -> ParsedHandshake {
    let rest = &payload[5..]; // kind + chain_id
    match rest[0] {
        0x01 => {
            let dsa_len = u16::from_be_bytes(rest[1..3].try_into().unwrap()) as usize;
            let dsa_pub = rest[3..3 + dsa_len].to_vec();
            let rest = &rest[3 + dsa_len..];
            let kem_len = u16::from_be_bytes(rest[0..2].try_into().unwrap()) as usize;
            let kem_pub = rest[2..2 + kem_len].to_vec();
            let rest = &rest[2 + kem_len..];
            let lt_len = u16::from_be_bytes(rest[0..2].try_into().unwrap()) as usize;
            let lt_kem = rest[2..2 + lt_len].to_vec();
            let sig = rest[2 + lt_len..].to_vec();
            (Some(dsa_pub), kem_pub, Some(lt_kem), sig)
        }
        0x02 => {
            let kem_len = u16::from_be_bytes(rest[1..3].try_into().unwrap()) as usize;
            let kem_pub = rest[3..3 + kem_len].to_vec();
            let sig = rest[3 + kem_len..].to_vec();
            (None, kem_pub, None, sig)
        }
        mode => panic!("неизвестный режим handshake: {mode:#x}"),
    }
}

/// Полный подписанный handshake от мока (mode 0x01, с долгоживущим KEM).
fn full_handshake(identity: &Identity, kem_pub: &[u8]) -> Vec<u8> {
    let dsa_pub = identity.public_key();
    let lt_kem = identity.kem_public();
    let mut signed = kem_pub.to_vec();
    signed.extend_from_slice(lt_kem);
    let sig = identity.sign(&signed);
    let mut data = 1u32.to_be_bytes().to_vec();
    data.push(0x01);
    data.extend_from_slice(&(dsa_pub.len() as u16).to_be_bytes());
    data.extend_from_slice(dsa_pub);
    data.extend_from_slice(&(kem_pub.len() as u16).to_be_bytes());
    data.extend_from_slice(kem_pub);
    data.extend_from_slice(&(lt_kem.len() as u16).to_be_bytes());
    data.extend_from_slice(lt_kem);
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

/// Проходит рукопожатие до конца, возвращает шифры направлений,
/// DSA-ключ сервера и его долгоживущий KEM (для кэша мока и E2E).
fn do_handshake(
    s: &mut TcpStream,
    identity: &Identity,
    client_id: u64,
    use_cached: bool,
) -> (SessionCipher, SessionCipher, Vec<u8>, Vec<u8>) {
    let kem = kem_generate();

    read_plain_until_kind(s, 0x01);
    write_packet(s, client_id, 1, 0x01, &0u64.to_be_bytes());

    let handshake = read_plain_until_kind(s, 0x02);
    let (server_dsa, server_kem_pub, server_lt_kem, server_sig) = parse_handshake(&handshake);
    let server_dsa = server_dsa.expect("первый handshake сервера обязан быть полным");
    let server_lt_kem = server_lt_kem.expect("полный handshake без долгоживущего KEM");
    let mut signed = server_kem_pub.clone();
    signed.extend_from_slice(&server_lt_kem);
    assert!(Identity::verify(&server_dsa, &signed, &server_sig));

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
        server_lt_kem,
    )
}

#[test]
fn encrypted_session_with_signed_kem_handshake() {
    let addr = spawn_server();
    let rx = subscribe_events();

    let mut s = connect(addr);
    let identity = Identity::generate();
    let client_id = identity.node_id();

    let (client_tx, client_rx, _, _) = do_handshake(&mut s, &identity, client_id, false);

    // после sync весь трафик зашифрован
    let ping = read_encrypted_until_kind(&mut s, &client_rx, 0x04);
    assert_eq!(ping[0], 0x04);

    // шлём зашифрованное сообщение серверу — ждём событие MessageReceived
    let mut msg = vec![0x08u8];
    msg.extend_from_slice(&777u128.to_be_bytes());
    msg.extend_from_slice(&SERVER_ID.to_be_bytes());
    msg.push(0x00); // plaintext-флаги
    msg.extend_from_slice("тайное послание".as_bytes());
    write_raw(&mut s, client_id, 4, &client_tx.encrypt(&msg));

    assert_eq!(wait_message_from(&rx, client_id), "тайное послание");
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
    let (_, _, server_dsa, _) = do_handshake(&mut s1, &identity, client_id, false);
    drop(s1);

    // соединение 2: сервер уже знает наш ключ — его handshake короткий;
    // мы отвечаем тоже коротким — сервер проверяет по кэшу
    let mut s2 = connect(addr);
    read_plain_until_kind(&mut s2, 0x01);
    write_packet(&mut s2, client_id, 1, 0x01, &0u64.to_be_bytes());

    let handshake = read_plain_until_kind(&mut s2, 0x02);
    let (dsa, server_kem_pub, _, server_sig) = parse_handshake(&handshake);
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

/// E2E: тело сообщения зашифровано долгоживущим KEM-ключом получателя
/// и подписано автором — в обе стороны между узлом и моком.
#[test]
fn e2e_messages_between_node_and_mock() {
    let addr = spawn_server();
    let rx = subscribe_events();

    let mut s = connect(addr);
    let identity = Identity::generate();
    let client_id = identity.node_id();

    let (client_tx, client_rx, server_dsa, server_lt_kem) =
        do_handshake(&mut s, &identity, client_id, false);
    let server_id = test_identity().node_id();

    // --- узел -> мок: E2E, зашифровано ключом мока (сервер закэшировал
    // его из нашего полного handshake) ---
    let delivered = network::send_message_to(client_id, "e2e от узла");
    assert!(delivered >= 1);

    let plain = read_encrypted_until_kind(&mut s, &client_rx, 0x08);
    // [kind][id 16][to 8][flags 0x01][from 8][sig_len 2][sig][cap_len 2][capsule][ct]
    assert_eq!(plain[25], 0x01, "сообщение обязано быть E2E");
    let from = u64::from_be_bytes(plain[26..34].try_into().unwrap());
    assert_eq!(from, server_id, "автор — узел");
    let sig_len = u16::from_be_bytes(plain[34..36].try_into().unwrap()) as usize;
    let sig = &plain[36..36 + sig_len];
    let rest = &plain[36 + sig_len..];
    let cap_len = u16::from_be_bytes(rest[0..2].try_into().unwrap()) as usize;
    let capsule = &rest[2..2 + cap_len];
    let ciphertext = &rest[2 + cap_len..];
    // подпись сервера валидна, тело расшифровывается нашим ключом
    let mut signed = plain[1..17].to_vec(); // id
    signed.extend_from_slice(&plain[17..25]); // to
    signed.extend_from_slice(&plain[26..34]); // from
    signed.extend_from_slice(capsule);
    signed.extend_from_slice(ciphertext);
    assert!(Identity::verify(&server_dsa, &signed, sig));
    let text = identity.e2e_decrypt(capsule, ciphertext).unwrap();
    assert_eq!(text, "e2e от узла".as_bytes());

    // --- мок -> узел: E2E на долгоживущий ключ сервера ---
    // адресат — session node_id сервера (в тесте он не совпадает
    // с identity-derived id, в проде Node сводит их)
    let (capsule, ciphertext) =
        rize_security::e2e_encrypt(&server_lt_kem, "e2e от мока".as_bytes()).unwrap();
    let msg_id = 4242u128;
    let mut signed = msg_id.to_be_bytes().to_vec();
    signed.extend_from_slice(&SERVER_ID.to_be_bytes());
    signed.extend_from_slice(&client_id.to_be_bytes());
    signed.extend_from_slice(&capsule);
    signed.extend_from_slice(&ciphertext);
    let sig = identity.sign(&signed);

    let mut body = msg_id.to_be_bytes().to_vec();
    body.extend_from_slice(&SERVER_ID.to_be_bytes());
    body.push(0x01);
    body.extend_from_slice(&client_id.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(&sig);
    body.extend_from_slice(&(capsule.len() as u16).to_be_bytes());
    body.extend_from_slice(&capsule);
    body.extend_from_slice(&ciphertext);
    let mut payload = vec![0x08u8];
    payload.extend_from_slice(&body);
    write_raw(&mut s, client_id, 9, &client_tx.encrypt(&payload));

    assert_eq!(wait_message_from(&rx, client_id), "e2e от мока");
}
