//! Gossip-цикл: обход таблицы пиров и исходящие подключения,
//! сигнал смены сети.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use rize_core::peers::{self, PeerState};

use crate::CONNECT_TIMEOUT;
use crate::keystore::ensure_node_identity;
use crate::messages::flush_outbox;
use crate::registry::shutdown_all_sessions;
use crate::session::{SessionEnd, run_session};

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

/// Сигнал gossip-циклу «проснись немедленно» (смена сети).
static GOSSIP_KICK: AtomicBool = AtomicBool::new(false);

/// Смена сети (Wi-Fi <-> LTE, пробуждение): все TCP-сессии мертвы.
/// Рвём их сразу и будим gossip-цикл — переподключение за доли секунды
/// вместо ожидания таймаутов чтения (60 с) и интервала цикла (5 с).
/// Мобильное приложение вызывает это из callback'а изменения связности.
pub fn network_changed() {
    shutdown_all_sessions();
    peers::with_peers_mut(|t| t.release_all());
    GOSSIP_KICK.store(true, Ordering::Relaxed);
}

/// Цикл до флага stop: подключается ко всем Known-пирам из таблицы,
/// каждое соединение — в своём потоке. После разрыва пир возвращается
/// в ротацию и будет переподключён на следующем проходе.
pub fn gossip_loop(
    self_addr: SocketAddr,
    node_id: u64,
    identity: Arc<rize_security::Identity>,
    stop: Arc<AtomicBool>,
) {
    ensure_node_identity(&identity);
    while !stop.load(Ordering::Relaxed) {
        // очередь исходящих: доотправляем то, что не ушло раньше
        flush_outbox();

        let free_slots = peers::with_peers(|t| MAX_OUTBOUND.saturating_sub(t.outbound_count()));
        if free_slots > 0 {
            let candidates = peers::with_peers(|t| t.candidates());
            for addr in candidates.into_iter().take(free_slots) {
                peers::with_peers_mut(|t| t.mark(&addr, PeerState::Connecting));
                let identity = Arc::clone(&identity);
                thread::spawn(
                    move || match dial(addr, node_id, identity, self_addr.port()) {
                        // дубль: к пиру уже есть живое соединение (входящее) —
                        // не передозваниваемся, иначе крутились бы по кругу
                        Ok(SessionEnd::Duplicate) => {
                            peers::with_peers_mut(|t| t.mark(&addr, PeerState::Connected));
                        }
                        Ok(SessionEnd::Closed) => {
                            peers::with_peers_mut(|t| t.release(&addr));
                        }
                        Err(e) => {
                            eprintln!("[!] dial {}: {}", addr, e);
                            // после MAX_DIAL_ATTEMPTS неудач подряд пир
                            // помечается Dead и больше не дозванивается
                            if peers::with_peers_mut(|t| t.dial_failed(&addr)) {
                                eprintln!(
                                    "[!] {} unreachable after {} attempts, giving up",
                                    addr,
                                    peers::MAX_DIAL_ATTEMPTS
                                );
                            }
                        }
                    },
                );
            }
        }
        // спим до следующего прохода, но просыпаемся мгновенно
        // по сигналу смены сети (network_changed)
        let mut slept = Duration::ZERO;
        while slept < GOSSIP_INTERVAL {
            if stop.load(Ordering::Relaxed) || GOSSIP_KICK.swap(false, Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
            slept += Duration::from_millis(100);
        }
    }
}

/// Исходящее подключение: dial -> сессия, живущая, пока живо соединение.
fn dial(
    addr: SocketAddr,
    node_id: u64,
    identity: Arc<rize_security::Identity>,
    listen_port: u16,
) -> io::Result<SessionEnd> {
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    peers::with_peers_mut(|t| t.mark(&addr, PeerState::Connected));
    run_session(stream, node_id, identity, addr, true, listen_port)
}
