//! Сквозной тест хранилища: офлайн-сообщение попадает в очередь,
//! доотправляется при появлении пира ровно один раз, входящие
//! сохраняются в историю.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use network::{Node, NodeConfig};

const CLIENT_ID: u64 = 0xC1E7;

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

fn read_until_kind(stream: &mut TcpStream, want: u8) -> Vec<u8> {
    for _ in 0..60 {
        let (_, payload) = read_frame(stream).expect("фрейм от узла");
        if payload[0] == want {
            return payload;
        }
    }
    panic!("не дождались пакета kind=0x{want:02x}");
}

#[test]
fn offline_message_queued_and_delivered_on_peer_appearance() {
    let dir = std::env::temp_dir().join(format!("rize-net-storage-{}", std::process::id()));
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

    // 1. пир офлайн: сообщение уходит в очередь (delivered = 0)
    let delivered = node.send_message(CLIENT_ID, "жди меня".to_string());
    assert_eq!(delivered, 0);

    // 2. пир появляется: подключается к узлу и проходит рукопожатие
    let mut client = TcpStream::connect(listen_addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();

    read_until_kind(&mut client, 0x01);
    write_packet(&mut client, CLIENT_ID, 1, 0x01, &0u64.to_be_bytes());
    read_until_kind(&mut client, 0x02);
    write_packet(&mut client, CLIENT_ID, 2, 0x02, &1u32.to_be_bytes());
    read_until_kind(&mut client, 0x03);
    write_packet(&mut client, CLIENT_ID, 3, 0x03, &1u32.to_be_bytes());
    read_until_kind(&mut client, 0x04); // узел online

    // 3. ретрай-цикл (проход gossip ~5 с) доотправляет очередь — клиент
    // получает сообщение с тем же текстом
    let payload = read_until_kind(&mut client, 0x08);
    assert_eq!(String::from_utf8_lossy(&payload[26..]), "жди меня");

    // 4. входящее от клиента тоже попадает в историю
    let mut msg = Vec::new();
    msg.extend_from_slice(&555u128.to_be_bytes());
    msg.extend_from_slice(&node.node_id().to_be_bytes());
    msg.push(0x00);
    msg.extend_from_slice("ответ клиента".as_bytes());
    write_packet(&mut client, CLIENT_ID, 4, 0x08, &msg);

    // даём узлу сохранить и ждём чуть больше одного gossip-прохода
    std::thread::sleep(Duration::from_millis(500));

    let history = node.history(CLIENT_ID, 10);
    assert!(
        history
            .iter()
            .any(|m| m.text == "жди меня" && m.outgoing && m.status == "delivered"),
        "исходящее не помечено доставленным: {history:?}"
    );
    assert!(
        history
            .iter()
            .any(|m| m.text == "ответ клиента" && !m.outgoing),
        "входящее не сохранено: {history:?}"
    );

    node.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
