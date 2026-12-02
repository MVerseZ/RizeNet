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
fn parse_peers() -> Vec<String> {
    flag_value("-peers")
        .map(|raw| raw.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_else(|| DEFAULT_PEERS.iter().map(|s| s.to_string()).collect())
}

fn main() -> io::Result<()> {
    let config = NodeConfig {
        chain_id: CHAIN_ID,
        listen_addr: format!("127.0.0.1:{}", parse_port("-p", 9091)),
        http_addr: format!("127.0.0.1:{}", parse_port("-http", DEFAULT_HTTP_PORT)),
        seeds: parse_peers(),
    };

    let node = Node::new(config);
    node.set_listener(Box::new(|event| println!("[event] {event:?}")));
    node.start()?;
    println!("[*] node {:016x} started", node.node_id());

    // главный поток просто ждёт рабочие потоки
    loop {
        thread::park();
    }
}
