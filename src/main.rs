use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{self};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use network::{gossip_loop, start_http_listener, start_listener};

/// Цепочка, к которой принадлежит этот узел.
const CHAIN_ID: u32 = 1;

/// Порт HTTP API по умолчанию.
const DEFAULT_HTTP_PORT: u16 = 8081;

/// Seed-узлы по умолчанию, если не задан флаг -peers.
const DEFAULT_PEERS: [&str; 2] = ["10.0.0.1:8080", "127.0.0.1:9091"];

fn gen_node_id() -> u64 {
    let mut h = RandomState::new().build_hasher();
    h.write_u64(std::process::id() as u64);
    h.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    );
    h.finish()
}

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
fn parse_peers() -> Vec<SocketAddr> {
    let raw = flag_value("-peers").unwrap_or_else(|| DEFAULT_PEERS.join(","));
    raw.split(',')
        .map(|s| s.trim().parse().expect("некорректный адрес пира в -peers"))
        .collect()
}

fn main() -> io::Result<()> {
    let node_id = gen_node_id();
    let port = parse_port("-p", 9091);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port);
    let http_port = parse_port("-http", DEFAULT_HTTP_PORT);
    let http_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), http_port);

    core::state::init(CHAIN_ID);
    core::peers::init_peers(addr, &parse_peers());

    thread::spawn(move || start_listener(addr, node_id));
    thread::spawn(move || gossip_loop(addr, node_id));
    thread::spawn(move || start_http_listener(http_addr));

    // главный поток просто ждёт рабочие потоки
    loop {
        thread::park();
    }
}
