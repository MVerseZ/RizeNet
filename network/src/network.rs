use crate::data::{Frame, Packet, PacketKind};
use crate::protocol::{read_frame, write_frame};
use core::state::{self, STATUS_HANDSHAKE, STATUS_ONLINE, STATUS_PREHANDSHAKE, STATUS_SYNC, State};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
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

/// Статус автомата рукопожатия одного соединения. Переходы только вперёд.
struct Status(AtomicU8);

impl Status {
    fn new() -> Self {
        Self(AtomicU8::new(STATUS_PREHANDSHAKE))
    }

    fn get(&self) -> u8 {
        self.0.load(Ordering::Relaxed)
    }

    /// Продвигает статус до `to`, если `to` впереди текущего; откат игнорируется.
    fn advance(&self, to: u8) {
        self.0.fetch_max(to, Ordering::Relaxed);
    }
}

/// Состояние одного соединения с пиром. У каждой сессии свой статус
/// автомата, счётчик seq и writer — переходы одного пира не влияют
/// на других. Писатель один на два потока (Mutex), чтобы фреймы
/// не перемешивались в сокете.
struct Session {
    node_id: u64,
    status: Status,
    seq: AtomicU64,
    writer: Mutex<TcpStream>,
}

impl Session {
    fn new(node_id: u64, stream: TcpStream) -> io::Result<Self> {
        Ok(Self {
            node_id,
            status: Status::new(),
            seq: AtomicU64::new(1),
            writer: Mutex::new(stream),
        })
    }

    /// Шлёт один пакет через общий writer.
    fn send(&self, packet: &Packet) -> io::Result<()> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.writer.lock().unwrap();
        write_frame(&mut guard, &Frame::new(self.node_id, n, packet.encode()))
    }
}

/// Общая часть после подключения: писатель шлёт пакеты по таймеру,
/// читатель разбирает входящие и отвечает на запросы.
/// Живёт, пока живо соединение.
fn run_session(mut stream: TcpStream, node_id: u64, remote: SocketAddr) -> io::Result<()> {
    let session = Arc::new(Session::new(node_id, stream.try_clone()?)?);

    let s = Arc::clone(&session);
    let writer_thread = thread::spawn(move || packet_loop(&s));

    let result = session_reader(&mut stream, remote, &session);

    println!("[-] {} disconnected", remote);
    drop(stream);
    let _ = writer_thread.join();
    result
}

/// Читает пакеты, пока пир не закроет соединение.
/// Переходы статуса сессии только вперёд:
/// prehandshake -> 0x2, handshake -> 0x3, sync -> 0x4 (online).
/// В online отвечает на ping (pong) и get_peers (peers).
fn session_reader(
    stream: &mut TcpStream,
    remote: SocketAddr,
    session: &Arc<Session>,
) -> io::Result<()> {
    while let Some(frame) = read_frame(stream)? {
        let packet = Packet::decode(&frame.payload)?;
        match packet.kind {
            PacketKind::PreHandShake => {
                println!("[<] prehandshake from {:016x} ({})", frame.origin, remote);
                session.status.advance(STATUS_HANDSHAKE);
            }
            PacketKind::Handshake => {
                println!("[<] handshake from {:016x} ({})", frame.origin, remote);
                session.status.advance(STATUS_SYNC);
            }
            PacketKind::Sync => {
                println!(
                    "[<] sync from {:016x} ({}): {} bytes",
                    frame.origin,
                    remote,
                    packet.data.len()
                );
                session.status.advance(STATUS_ONLINE);
            }
            PacketKind::Ping => {
                let nonce = packet.nonce()?;
                println!("[<] ping from {:016x} ({})", frame.origin, remote);
                session.send(&Packet::pong(nonce))?;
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
                session.send(&Packet::peers(&known_peers()))?;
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
        }
    }
    Ok(())
}

/// Шлёт пакет по текущему статусу сессии:
/// 0x1 prehandshake, 0x2 handshake, 0x3 sync, 0x4 ping.
/// Выходит с ошибкой, когда пир недоступен.
fn packet_loop(session: &Arc<Session>) -> io::Result<()> {
    loop {
        let packet = match session.status.get() {
            STATUS_PREHANDSHAKE => Some(Packet::pre_handshake()),
            STATUS_HANDSHAKE => {
                let st: State = state::with_state(|st| *st);
                Some(Packet::handshake(st))
            }
            STATUS_SYNC => {
                let st: State = state::with_state(|st| *st);
                Some(Packet::sync(st))
            }
            STATUS_ONLINE => Some(Packet::ping(session.seq.load(Ordering::Relaxed))),
            _ => None,
        };

        if let Some(p) = packet {
            session.send(&p)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_starts_at_prehandshake() {
        assert_eq!(Status::new().get(), STATUS_PREHANDSHAKE);
    }

    #[test]
    fn status_only_moves_forward() {
        let status = Status::new();

        status.advance(STATUS_SYNC);
        assert_eq!(status.get(), STATUS_SYNC);

        // попытка отката игнорируется
        status.advance(STATUS_HANDSHAKE);
        assert_eq!(status.get(), STATUS_SYNC);

        status.advance(STATUS_ONLINE);
        assert_eq!(status.get(), STATUS_ONLINE);
    }

    #[test]
    fn statuses_are_independent_per_session() {
        let first = Status::new();
        let second = Status::new();

        first.advance(STATUS_ONLINE);
        assert_eq!(first.get(), STATUS_ONLINE);
        // второй «пир» остался на своём начальном статусе
        assert_eq!(second.get(), STATUS_PREHANDSHAKE);
    }
}
