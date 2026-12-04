//! Сквозной тест слоя контактов: адресная книга через фасад Node,
//! safety number появляется после полного handshake с пиром.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use network::{Node, NodeConfig};
use rize_security::{Identity, kem_generate};

const CLIENT_ID: u64 = 0xC0C7AC7;

fn free_addr() -> SocketAddr {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    addr
}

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

/// Полный подписанный handshake мока (mode 0x01, с долгоживущим KEM).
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

#[test]
fn contacts_book_and_safety_number() {
    let dir = std::env::temp_dir().join(format!("rize-contacts-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let listen_addr = free_addr();
    let node = Node::new(NodeConfig {
        chain_id: 1,
        listen_addr: listen_addr.to_string(),
        http_addr: free_addr().to_string(),
        seeds: vec![],
        require_encryption: false,
        storage_dir: dir.to_string_lossy().to_string(),
    });
    node.start().unwrap();
    std::thread::sleep(Duration::from_millis(300));

    // адресная книга: добавление, список, верификация
    let dto = node.add_contact(CLIENT_ID, "Алиса".to_string()).unwrap();
    assert_eq!(dto.name, "Алиса");
    assert!(!dto.verified);
    assert_eq!(node.contacts().len(), 1);

    assert!(node.mark_verified(CLIENT_ID));
    assert!(node.contacts()[0].verified);

    // safety number до handshake неизвестен
    assert!(node.safety_number(CLIENT_ID).is_none());

    // пир проходит полный подписанный handshake — ключи кэшируются
    let mut s = TcpStream::connect(listen_addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let identity = Identity::generate();
    let mock_id = identity.node_id();
    let kem = kem_generate();

    read_until_kind(&mut s, 0x01);
    write_packet(&mut s, mock_id, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut s, 0x02);
    write_packet(
        &mut s,
        mock_id,
        2,
        0x02,
        &full_handshake(&identity, &kem.public),
    );
    read_until_kind(&mut s, 0x03);

    // ждём кэширования ключа и проверяем safety number
    let mut number = None;
    for _ in 0..20 {
        number = node.safety_number(mock_id);
        if number.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let number = number.expect("safety number не появился после полного handshake");
    let groups: Vec<&str> = number.split(' ').collect();
    assert_eq!(groups.len(), 6);
    assert!(
        groups
            .iter()
            .all(|g| g.len() == 5 && g.chars().all(|c| c.is_ascii_digit()))
    );

    // и safety number стабилен
    assert_eq!(node.safety_number(mock_id).unwrap(), number);

    // удаление
    assert!(node.remove_contact(CLIENT_ID));
    assert_eq!(node.contacts().len(), 0);
    assert!(!node.remove_contact(CLIENT_ID));

    node.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
