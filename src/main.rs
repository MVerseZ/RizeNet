use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{self};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use network::{init_gossip, start_http_listener, start_listener};

/// Цепочка, к которой принадлежит этот узел.
const CHAIN_ID: u32 = 1;

/// Порт HTTP API по умолчанию.
const DEFAULT_HTTP_PORT: u16 = 8081;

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

/// Парсит порт из флага вида `-p 9091` или `-p=9091`; без флага — default.
fn parse_port(flag: &str, default: u16) -> u16 {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(port) = arg.strip_prefix(&format!("{flag}=")) {
            return port.parse().expect("некорректный порт");
        }
        if arg == flag {
            return args
                .next()
                .expect("после флага нужен номер порта")
                .parse()
                .expect("некорректный порт");
        }
    }
    default
}

fn main() -> io::Result<()> {
    let node_id = gen_node_id();
    let port = parse_port("-p", 9091);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port);
    let http_port = parse_port("-http", DEFAULT_HTTP_PORT);
    let http_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), http_port);

    core::state::init(CHAIN_ID);
    core::state::init_network_state(core::state::STATUS_PREHANDSHAKE);

    thread::spawn(move || start_listener(addr, node_id));
    thread::spawn(move || init_gossip(addr, node_id));
    thread::spawn(move || start_http_listener(http_addr));

    // главный поток просто ждёт рабочие потоки
    loop {
        thread::park();
    }
}
