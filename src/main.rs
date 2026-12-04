use std::io::{self};
use std::thread;

use network::{Node, NodeConfig};

/// Цепочка, к которой принадлежит этот узел.
const CHAIN_ID: u32 = 1;

/// Порт HTTP API по умолчанию.
const DEFAULT_HTTP_PORT: u16 = 8081;

/// Seed-узлы по умолчанию, если не задан флаг -peers.
const DEFAULT_PEERS: [&str; 2] = ["10.0.0.1:8080", "127.0.0.1:9091"];

/// Значение флага вида `-flag value` или `-flag=value`; без флага — None.
fn flag_value(flag: &str) -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(value) = arg.strip_prefix(&format!("{flag}=")) {
            return Some(value.to_string());
        }
        if arg == flag {
            return Some(args.next().expect("после флага нужно значение"));
        }
    }
    None
}

/// Парсит порт из флага; без флага — default.
fn parse_port(flag: &str, default: u16) -> u16 {
    flag_value(flag)
        .map(|v| v.parse().expect("некорректный порт"))
        .unwrap_or(default)
}

/// Seed-пиры из флага `-peers=ip:port,ip:port`; без флага — DEFAULT_PEERS.
/// Пустое значение (`-peers ""`) — без seed-пиров.
fn parse_peers() -> Vec<String> {
    match flag_value("-peers") {
        Some(raw) if raw.trim().is_empty() => Vec::new(),
        Some(raw) => raw.split(',').map(|s| s.trim().to_string()).collect(),
        None => DEFAULT_PEERS.iter().map(|s| s.to_string()).collect(),
    }
}

fn main() -> io::Result<()> {
    // адрес, на котором слушают оба listener'а (в контейнере — 0.0.0.0)
    let bind = flag_value("-bind").unwrap_or_else(|| "127.0.0.1".to_string());
    let config = NodeConfig {
        chain_id: CHAIN_ID,
        listen_addr: format!("{bind}:{}", parse_port("-p", 9091)),
        http_addr: format!("{bind}:{}", parse_port("-http", DEFAULT_HTTP_PORT)),
        seeds: parse_peers(),
        // -secure: принимать только шифрованные сессии
        require_encryption: std::env::args().any(|a| a == "-secure"),
        // -storage <папка>: зашифрованное хранилище сообщений
        // (по умолчанию ./storage; -storage "" — выключить)
        storage_dir: flag_value("-storage").unwrap_or_else(|| "storage".to_string()),
    };

    // постоянная идентичность из файла ключа (-key, по умолчанию node.key);
    // если ключ недоступен — эфемерная
    let key_path = flag_value("-key").unwrap_or_else(|| "node.key".to_string());
    let node = match Node::from_key_file(config.clone(), key_path.clone()) {
        Ok(node) => node,
        Err(e) => {
            eprintln!("[!] {e}; идентичность будет эфемерной");
            Node::new(config)
        }
    };
    node.set_listener(Box::new(|event| println!("[event] {event:?}")));
    // трассировка каждого пакета — только по флагу -debug
    if std::env::args().any(|a| a == "-debug") {
        network::set_packet_tracer(Some(std::sync::Arc::new(|t: network::PacketTrace| {
            let arrow = match t.direction {
                network::PacketDirection::Out => "->",
                network::PacketDirection::In => "<-",
            };
            println!(
                "[{arrow}] {} {} #{} ({} байт)",
                t.addr, t.kind, t.seq, t.len
            );
        })));
    }
    node.start()?;
    println!("[*] node {:016x} started", node.node_id());

    // главный поток просто ждёт рабочие потоки
    loop {
        thread::park();
    }
}
