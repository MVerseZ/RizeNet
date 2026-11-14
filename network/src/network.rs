use crate::data::{Frame, Packet, PacketKind};
use crate::protocol::{read_frame, write_frame};
use core::state::{self, State};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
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

/// Общая часть после handshake: писатель шлёт пакеты, читатель их разбирает.
/// Живёт, пока живо соединение.
fn run_session(mut stream: TcpStream, node_id: u64, remote: SocketAddr) -> io::Result<()> {
    let mut writer = stream.try_clone()?;
    let writer_thread = thread::spawn(move || packet_loop(&mut writer, node_id));

    let result = session_reader(&mut stream, remote);

    println!("[-] {} disconnected", remote);
    drop(stream);
    let _ = writer_thread.join();
    result
}

/// Читает пакеты, пока пир не закроет соединение.
/// Порядок: prehandshake -> handshake -> sync; статус 0x1 -> 0x2 -> 0x3.
fn session_reader(stream: &mut TcpStream, remote: SocketAddr) -> io::Result<()> {
    while let Some(frame) = read_frame(stream)? {
        let packet = Packet::decode(&frame.payload)?;
        match packet.kind {
            PacketKind::PreHandShake => {
                println!("[<] prehandshake from {:016x} ({})", frame.origin, remote);
                state::with_net_state_mut(|st| st.status = 0x2);
            }
            PacketKind::Handshake => {
                println!("[<] handshake from {:016x} ({})", frame.origin, remote);
                state::with_net_state_mut(|st| st.status = 0x3);
            }
            PacketKind::Sync => {
                println!(
                    "[<] sync from {:016x} ({}): {} bytes",
                    frame.origin,
                    remote,
                    packet.data.len()
                );
            }
        }
    }
    Ok(())
}

/// Шлёт пакет по текущему статусу: 0x1 prehandshake, 0x2 handshake, 0x3 sync.
/// Выходит с ошибкой, когда пир недоступен.
fn packet_loop(stream: &mut TcpStream, node_id: u64) -> io::Result<()> {
    let mut seq = 1;
    loop {
        let status = state::with_net_state(|st| st.status);

        match status {
            0x1 => {
                let packet = Packet::pre_handshake();
                write_frame(stream, &Frame::new(node_id, seq, packet.encode()))?;
                seq += 1;
            }
            0x2 => {
                let st: State = state::with_state(|st| *st);
                let packet = Packet::handshake(st);
                write_frame(stream, &Frame::new(node_id, seq, packet.encode()))?;
                seq += 1;
            }
            0x3 => {
                let st: State = state::with_state(|st| *st);
                let packet = Packet::sync(st);
                write_frame(stream, &Frame::new(node_id, seq, packet.encode()))?;
                seq += 1;
            }
            _ => {}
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
