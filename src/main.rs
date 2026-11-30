use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{self};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use network::{init_gossip, start_listener};

/// Цепочка, к которой принадлежит этот узел.
const CHAIN_ID: u32 = 1;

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

fn parse_port() -> u16 {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(port) = arg.strip_prefix("-p=") {
            return port.parse().expect("некорректный порт для -p");
        }
        if arg == "-p" {
            return args
                .next()
                .expect("после -p нужен номер порта")
                .parse()
                .expect("некорректный порт для -p");
        }
    }
    9091
}

fn main() -> io::Result<()> {
    let node_id = gen_node_id();
    let port = parse_port();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port);

    core::state::init(CHAIN_ID);
    core::state::init_network_state(core::state::STATUS_PREHANDSHAKE);

    thread::spawn(move || start_listener(addr, node_id));
    thread::spawn(move || init_gossip(addr, node_id));

    // главный поток просто ждёт рабочие потоки
    loop {
        thread::park();
    }
}
