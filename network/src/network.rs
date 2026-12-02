use crate::data::{Frame, Packet, PacketKind};
use crate::protocol::{read_frame, write_frame};
use core::peers::{self, PeerState};
use core::state::{self, STATUS_HANDSHAKE, STATUS_ONLINE, STATUS_PREHANDSHAKE, STATUS_SYNC, State};
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Пауза между проходами gossip-цикла по таблице пиров.
const GOSSIP_INTERVAL: Duration = Duration::from_secs(5);

/// Максимум одновременных исходящих соединений.
const MAX_OUTBOUND: usize = 8;

/// Сколько адресов отдаём в ответе на GetPeers.
const PEERS_RESPONSE_LIMIT: usize = 16;

/// Известные узлы из таблицы пиров (для ответа на GetPeers).
pub fn known_peers() -> Vec<SocketAddr> {
    peers::with_peers(|t| t.snapshot(PEERS_RESPONSE_LIMIT))
}

/// Как часто шлём пакет, пока соединение живо.
const PACKET_INTERVAL: Duration = Duration::from_millis(500);

/// Бесконечный цикл: подключается ко всем Known-пирам из таблицы,
/// каждое соединение — в своём потоке. После разрыва пир возвращается
/// в ротацию и будет переподключён на следующем проходе.
pub fn gossip_loop(self_addr: SocketAddr, node_id: u64) {
    println!("[*] gossip loop started, self {}", self_addr);

    loop {
        let free_slots = peers::with_peers(|t| MAX_OUTBOUND.saturating_sub(t.outbound_count()));
        if free_slots > 0 {
            let candidates = peers::with_peers(|t| t.candidates());
            for addr in candidates.into_iter().take(free_slots) {
                peers::with_peers_mut(|t| t.mark(&addr, PeerState::Connecting));
                thread::spawn(move || {
                    if let Err(e) = dial(addr, node_id) {
                        eprintln!("[!] dial {}: {}", addr, e);
                    }
                    // сессия завершилась (или не началась) — пир снова кандидат
                    peers::with_peers_mut(|t| t.release(&addr));
                });
            }
        }
        thread::sleep(GOSSIP_INTERVAL);
    }
}

/// Исходящее подключение: dial -> сессия, живущая, пока живо соединение.
fn dial(addr: SocketAddr, node_id: u64) -> io::Result<()> {
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    peers::with_peers_mut(|t| t.mark(&addr, PeerState::Connected));
    println!("[+] gossip-connect to {}", addr);
    run_session(stream, node_id, addr)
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
    /// Возвращает true, только если статус реально изменился.
    fn advance(&self, to: u8) -> bool {
        let prev = self.0.fetch_max(to, Ordering::Relaxed);
        prev < to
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
    // закрываем сокет для всех клонов, иначе writer-поток продолжит
    // слать в ещё живое соединение и join зависнет
    let _ = stream.shutdown(Shutdown::Both);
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
                let peer_chain = packet.chain_id()?;
                let own_chain = state::with_state(|st| st.chain_id);
                if peer_chain != own_chain {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("чужая сеть: chain_id пира {peer_chain}, наш {own_chain}"),
                    ));
                }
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
                if session.status.advance(STATUS_ONLINE) {
                    // только что вышли в online — запросим у пира его узлы
                    session.send(&Packet::get_peers())?;
                }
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
                let list = packet.peer_list()?;
                println!(
                    "[<] peers from {:016x} ({}): {}",
                    frame.origin,
                    remote,
                    list.iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                // новые адреса — кандидаты на подключение;
                // таблица сама отфильтрует дубли и наш собственный адрес
                peers::with_peers_mut(|t| {
                    for addr in list {
                        t.add(addr);
                    }
                });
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

        assert!(status.advance(STATUS_SYNC));
        assert_eq!(status.get(), STATUS_SYNC);

        // попытка отката игнорируется
        assert!(!status.advance(STATUS_HANDSHAKE));
        assert_eq!(status.get(), STATUS_SYNC);

        assert!(status.advance(STATUS_ONLINE));
        assert_eq!(status.get(), STATUS_ONLINE);
        // повторный переход в тот же статус — не изменение
        assert!(!status.advance(STATUS_ONLINE));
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
