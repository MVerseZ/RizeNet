use crate::data::{Frame, Packet, PacketKind};
use crate::protocol::{read_frame, write_frame};
use core::state::{self, STATUS_HANDSHAKE, STATUS_ONLINE, STATUS_PREHANDSHAKE, STATUS_SYNC, State};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

// Адреса соседних gossip-узлов.
const GOSSIP_PORT: u16 = 8080;

const GOSSIP_ENDPOINTS: [(Ipv4Addr, u16); 2] = [
    // (Ipv4Addr::new(192, 168, 1, 1), 9091),
    (Ipv4Addr::new(10, 0, 0, 1), GOSSIP_PORT),
    (Ipv4Addr::new(127, 0, 0, 1), 9091),
];

const CONNECT_ATTEMPTS: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Известные gossip-узлы как список адресов.
pub fn known_peers() -> Vec<SocketAddr> {
    GOSSIP_ENDPOINTS
        .iter()
        .map(|(ip, port)| SocketAddr::from((*ip, *port)))
        .collect()
}

/// Как часто шлём пакет, пока соединение живо.
const PACKET_INTERVAL: Duration = Duration::from_millis(500);

/// Пауза между проходами по списку узлов.
const RETRY_PAUSE: Duration = Duration::from_secs(1);

pub fn init_gossip(self_addr: SocketAddr, node_id: u64) {
    println!(
        "[*] init gossip with address {} and node id {}",
        self_addr, node_id
    );

    state::with_state(|st| {
        println!("[*] current state <chain_id:{}>", st.chain_id);
    });

    let mut last_err: Option<io::Error> = None;

    for (ip, port) in GOSSIP_ENDPOINTS {
        let addr = SocketAddr::from((ip, port));
        if addr == self_addr {
            continue;
        }

        for attempt in 1..=CONNECT_ATTEMPTS {
            match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    // сессия живёт, пока живо соединение
                    if let Err(e) = outgoing_session(stream, node_id, addr) {
                        eprintln!("[!] session with {}: {}", addr, e);
                    }
                    break;
                }
                Err(e) => {
                    eprintln!(
                        "[!] attempt {}/{} to {}: {}",
                        attempt, CONNECT_ATTEMPTS, addr, e
                    );
                    last_err = Some(e);
                    if attempt < CONNECT_ATTEMPTS {
                        thread::sleep(Duration::from_millis(500 * (1u64 << (attempt - 1))));
                    }
                }
            }
        }
    }

    if let Some(e) = last_err {
        eprintln!("[!] gossip: all nodes unreachable, last error: {}", e);
    }
    thread::sleep(RETRY_PAUSE);
}

/// Сторона, которая подключилась к пиру: сразу сессия, handshake — пакетами.
fn outgoing_session(stream: TcpStream, node_id: u64, remote: SocketAddr) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    println!("[+] gossip-connect to {}", remote);
    run_session(stream, node_id, remote)
}

/// Общая часть после подключения: писатель шлёт пакеты по таймеру,
/// читатель разбирает входящие и отвечает на запросы.
/// Писатель один на двоих (Arc<Mutex<..>>), чтобы фреймы не перемешивались
/// в сокете, и общий счётчик seq, чтобы номера не пересекались.
/// Живёт, пока живо соединение.
fn run_session(mut stream: TcpStream, node_id: u64, remote: SocketAddr) -> io::Result<()> {
    let writer = Arc::new(Mutex::new(stream.try_clone()?));
    let seq = Arc::new(AtomicU64::new(1));

    let w = Arc::clone(&writer);
    let s = Arc::clone(&seq);
    let writer_thread = thread::spawn(move || packet_loop(&w, &s, node_id));

    let result = session_reader(&mut stream, remote, node_id, &writer, &seq);

    println!("[-] {} disconnected", remote);
    drop(stream);
    let _ = writer_thread.join();
    result
}

/// Шлёт один пакет через общий writer.
fn send_packet(
    writer: &Arc<Mutex<TcpStream>>,
    node_id: u64,
    seq: &Arc<AtomicU64>,
    packet: &Packet,
) -> io::Result<()> {
    let n = seq.fetch_add(1, Ordering::Relaxed);
    let mut guard = writer.lock().unwrap();
    write_frame(&mut guard, &Frame::new(node_id, n, packet.encode()))
}

/// Читает пакеты, пока пир не закроет соединение.
/// Переходы статуса только вперёд:
/// prehandshake -> 0x2, handshake -> 0x3, sync -> 0x4 (online).
/// В online отвечает на ping (pong) и get_peers (peers).
fn session_reader(
    stream: &mut TcpStream,
    remote: SocketAddr,
    node_id: u64,
    writer: &Arc<Mutex<TcpStream>>,
    seq: &Arc<AtomicU64>,
) -> io::Result<()> {
    while let Some(frame) = read_frame(stream)? {
        let packet = Packet::decode(&frame.payload)?;
        match packet.kind {
            PacketKind::PreHandShake => {
                println!("[<] prehandshake from {:016x} ({})", frame.origin, remote);
                state::with_net_state_mut(|st| {
                    st.status = st.status.max(STATUS_HANDSHAKE);
                });
            }
            PacketKind::Handshake => {
                println!("[<] handshake from {:016x} ({})", frame.origin, remote);
                state::with_net_state_mut(|st| {
                    st.status = st.status.max(STATUS_SYNC);
                });
            }
            PacketKind::Sync => {
                println!(
                    "[<] sync from {:016x} ({}): {} bytes",
                    frame.origin,
                    remote,
                    packet.data.len()
                );
                state::with_net_state_mut(|st| {
                    st.status = st.status.max(STATUS_ONLINE);
                });
            }
            PacketKind::Ping => {
                let nonce = packet.nonce()?;
                println!("[<] ping from {:016x} ({})", frame.origin, remote);
                send_packet(writer, node_id, seq, &Packet::pong(nonce))?;
            }
            PacketKind::Pong => {
                println!(
                    "[<] pong from {:016x} ({}): nonce {}",
                    frame.origin,
                    remote,
                    packet.nonce()?
                );
            }
            PacketKind::GetPeers => {
                println!("[<] get_peers from {:016x} ({})", frame.origin, remote);
                send_packet(writer, node_id, seq, &Packet::peers(&known_peers()))?;
            }
            PacketKind::Peers => {
                let peers = packet.peer_list()?;
                println!(
                    "[<] peers from {:016x} ({}): {}",
                    frame.origin,
                    remote,
                    peers
                        .iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            PacketKind::NewBlock => {
                println!(
                    "[<] new block from {:016x} ({}): {} bytes",
                    frame.origin,
                    remote,
                    packet.data.len()
                );
            }
        }
    }
    Ok(())
}

/// Шлёт пакет по текущему статусу:
/// 0x1 prehandshake, 0x2 handshake, 0x3 sync, 0x4 ping.
/// Выходит с ошибкой, когда пир недоступен.
fn packet_loop(
    writer: &Arc<Mutex<TcpStream>>,
    seq: &Arc<AtomicU64>,
    node_id: u64,
) -> io::Result<()> {
    loop {
        let status = state::with_net_state(|st| st.status);

        let packet = match status {
            STATUS_PREHANDSHAKE => Some(Packet::pre_handshake()),
            STATUS_HANDSHAKE => {
                let st: State = state::with_state(|st| *st);
                Some(Packet::handshake(st))
            }
            STATUS_SYNC => {
                let st: State = state::with_state(|st| *st);
                Some(Packet::sync(st))
            }
            STATUS_ONLINE => Some(Packet::ping(seq.load(Ordering::Relaxed))),
            _ => None,
        };

        if let Some(p) = packet {
            send_packet(writer, node_id, seq, &p)?;
        }

        thread::sleep(PACKET_INTERVAL);
    }
}

pub fn start_listener(addr: SocketAddr, node_id: u64) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    println!("[*] i am {} and listen {}", node_id, listener.local_addr()?);

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, node_id) {
                        eprintln!("connection error: {e:?}");
                    }
                });
            }
            Err(e) => println!("accept error: {e:?}"),
        }
    }
    Ok(())
}

fn handle_connection(s: TcpStream, node_id: u64) -> io::Result<()> {
    let remote = s.peer_addr()?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.set_write_timeout(Some(Duration::from_secs(30)))?;

    run_session(s, node_id, remote)
}
