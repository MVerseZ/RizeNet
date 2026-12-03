//! Таблица известных пиров узла.
//!
//! Источники адресов: seed-узлы из конфигурации и пакеты Peers от пиров.
//! Gossip-цикл берёт отсюда кандидатов на исходящее подключение,
//! а ответ на GetPeers — снимок известных адресов.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{OnceLock, RwLock};

/// Максимум записей в таблице — защита от раздувания чужими Peers-списками.
const MAX_PEERS: usize = 1024;

/// Сколько неудачных попыток подключения подряд делаем к пиру,
/// прежде чем перестать к нему стучаться.
pub const MAX_DIAL_ATTEMPTS: u32 = 10;

/// Состояние пира в таблице.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    /// известен, можно подключаться
    Known,
    /// идёт попытка исходящего подключения
    Connecting,
    /// исходящее соединение установлено
    Connected,
    /// MAX_DIAL_ATTEMPTS неудач подряд — больше не дозваниваемся
    Dead,
}

#[derive(Debug)]
struct PeerEntry {
    state: PeerState,
    /// неудачные попытки подключения подряд (сбрасывается при успехе)
    failed_attempts: u32,
}

pub struct PeerTable {
    self_addr: SocketAddr,
    peers: HashMap<SocketAddr, PeerEntry>,
}

impl PeerTable {
    pub fn new(self_addr: SocketAddr) -> Self {
        Self {
            self_addr,
            peers: HashMap::new(),
        }
    }

    /// Добавляет адрес, если его ещё нет. Свой адрес и переполнение
    /// таблицы молча игнорируются. Уже известный адрес не меняется:
    /// Dead-пир не воскресает от чужого Peers-списка.
    pub fn add(&mut self, addr: SocketAddr) {
        if addr == self.self_addr || self.peers.contains_key(&addr) || self.peers.len() >= MAX_PEERS
        {
            return;
        }
        self.peers.insert(
            addr,
            PeerEntry {
                state: PeerState::Known,
                failed_attempts: 0,
            },
        );
    }

    /// Успешное подключение (Connected) сбрасывает счётчик неудач.
    pub fn mark(&mut self, addr: &SocketAddr, state: PeerState) {
        if let Some(entry) = self.peers.get_mut(addr) {
            entry.state = state;
            if state == PeerState::Connected {
                entry.failed_attempts = 0;
            }
        }
    }

    /// Неудачная попытка подключения. После MAX_DIAL_ATTEMPTS подряд
    /// пир помечается Dead и больше не дозванивается.
    /// Возвращает true, если пир только что стал Dead.
    pub fn dial_failed(&mut self, addr: &SocketAddr) -> bool {
        let Some(entry) = self.peers.get_mut(addr) else {
            return false;
        };
        entry.failed_attempts += 1;
        if entry.failed_attempts >= MAX_DIAL_ATTEMPTS {
            entry.state = PeerState::Dead;
            true
        } else {
            entry.state = PeerState::Known;
            false
        }
    }

    /// Возвращает пира в ротацию кандидатов (после разрыва сессии).
    pub fn release(&mut self, addr: &SocketAddr) {
        self.mark(addr, PeerState::Known);
    }

    /// Возвращает в ротацию всех Connecting/Connected (смена сети:
    /// все соединения мертвы, дозваниваемся заново). Dead не трогаем.
    pub fn release_all(&mut self) {
        for entry in self.peers.values_mut() {
            if entry.state == PeerState::Connecting || entry.state == PeerState::Connected {
                entry.state = PeerState::Known;
            }
        }
    }

    /// Оживляет Dead-пира: например, он сам подключился к нам.
    /// Возвращает true, если пир был Dead и стал Known.
    pub fn revive(&mut self, addr: &SocketAddr) -> bool {
        match self.peers.get_mut(addr) {
            Some(entry) if entry.state == PeerState::Dead => {
                entry.state = PeerState::Known;
                entry.failed_attempts = 0;
                true
            }
            _ => false,
        }
    }

    /// Кандидаты на исходящее подключение (Dead не дозваниваем).
    pub fn candidates(&self) -> Vec<SocketAddr> {
        self.peers
            .iter()
            .filter(|(_, e)| e.state == PeerState::Known)
            .map(|(a, _)| *a)
            .collect()
    }

    /// Снимок известных адресов для ответа на GetPeers.
    pub fn snapshot(&self, limit: usize) -> Vec<SocketAddr> {
        self.peers.keys().take(limit).copied().collect()
    }

    /// Сколько исходящих соединений сейчас занято (Connecting + Connected).
    pub fn outbound_count(&self) -> usize {
        self.peers
            .values()
            .filter(|e| e.state == PeerState::Connecting || e.state == PeerState::Connected)
            .count()
    }
}

static PEERS: OnceLock<RwLock<PeerTable>> = OnceLock::new();

pub fn init_peers(self_addr: SocketAddr, seeds: &[SocketAddr]) {
    let mut table = PeerTable::new(self_addr);
    for &seed in seeds {
        table.add(seed);
    }
    PEERS
        .set(RwLock::new(table))
        .ok()
        .expect("peers table was initialized");
}

/// Чтение: много читателей одновременно
pub fn with_peers<R>(f: impl FnOnce(&PeerTable) -> R) -> R {
    let guard = PEERS.get().expect("peers table is null").read().unwrap();
    f(&guard)
}

/// Мутация: эксклюзивный доступ
pub fn with_peers_mut<R>(f: impl FnOnce(&mut PeerTable) -> R) -> R {
    let mut guard = PEERS.get().expect("peers table is null").write().unwrap();
    f(&mut guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn add_deduplicates() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));
        t.add(addr(2));
        assert_eq!(t.candidates(), vec![addr(2)]);
    }

    #[test]
    fn self_addr_is_never_added() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(1));
        assert!(t.candidates().is_empty());
    }

    #[test]
    fn candidates_only_known() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));
        t.add(addr(3));
        t.mark(&addr(2), PeerState::Connected);

        assert_eq!(t.candidates(), vec![addr(3)]);
        assert_eq!(t.outbound_count(), 1);
    }

    #[test]
    fn release_returns_peer_to_rotation() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));
        t.mark(&addr(2), PeerState::Connected);
        assert!(t.candidates().is_empty());

        t.release(&addr(2));
        assert_eq!(t.candidates(), vec![addr(2)]);
        assert_eq!(t.outbound_count(), 0);
    }

    #[test]
    fn mark_unknown_peer_is_noop() {
        let mut t = PeerTable::new(addr(1));
        t.mark(&addr(9), PeerState::Connected);
        assert_eq!(t.outbound_count(), 0);
    }

    #[test]
    fn peer_dies_after_max_dial_attempts() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));

        // первые 9 неудач — пир остаётся кандидатом
        for i in 1..MAX_DIAL_ATTEMPTS {
            assert!(!t.dial_failed(&addr(2)), "попытка {i}");
            assert_eq!(t.candidates(), vec![addr(2)]);
        }

        // десятая — Dead, из кандидатов пропадает
        assert!(t.dial_failed(&addr(2)));
        assert!(t.candidates().is_empty());
        // и повторные неудачи не воскрешают
        assert!(t.dial_failed(&addr(2)));
        assert!(t.candidates().is_empty());
    }

    #[test]
    fn successful_connect_resets_attempts() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));

        for _ in 0..MAX_DIAL_ATTEMPTS - 1 {
            t.dial_failed(&addr(2));
        }
        // успешное подключение сбрасывает счётчик
        t.mark(&addr(2), PeerState::Connected);

        t.release(&addr(2));
        // снова есть полный запас попыток
        for i in 1..MAX_DIAL_ATTEMPTS {
            assert!(!t.dial_failed(&addr(2)), "попытка {i}");
        }
    }

    #[test]
    fn dead_peer_not_counted_as_outbound() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));
        for _ in 0..MAX_DIAL_ATTEMPTS {
            t.dial_failed(&addr(2));
        }
        assert_eq!(t.outbound_count(), 0);
    }

    #[test]
    fn dead_peer_does_not_revive_from_add() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));
        for _ in 0..MAX_DIAL_ATTEMPTS {
            t.dial_failed(&addr(2));
        }
        // чужой Peers-список с тем же адресом не воскрешает пира
        t.add(addr(2));
        assert!(t.candidates().is_empty());
    }

    #[test]
    fn release_all_returns_connected_to_rotation() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));
        t.add(addr(3));
        t.add(addr(4));
        t.mark(&addr(2), PeerState::Connected);
        t.mark(&addr(3), PeerState::Connecting);
        for _ in 0..MAX_DIAL_ATTEMPTS {
            t.dial_failed(&addr(4));
        }

        t.release_all();
        // живые вернулись в ротацию, Dead остался мёртвым
        let mut candidates = t.candidates();
        candidates.sort();
        assert_eq!(candidates, vec![addr(2), addr(3)]);
        assert_eq!(t.outbound_count(), 0);
    }

    #[test]
    fn revive_brings_dead_peer_back() {
        let mut t = PeerTable::new(addr(1));
        t.add(addr(2));
        for _ in 0..MAX_DIAL_ATTEMPTS {
            t.dial_failed(&addr(2));
        }
        assert!(t.candidates().is_empty());

        // пир сам подключился — оживает со свежим счётчиком
        assert!(t.revive(&addr(2)));
        assert_eq!(t.candidates(), vec![addr(2)]);
        for i in 1..MAX_DIAL_ATTEMPTS {
            assert!(!t.dial_failed(&addr(2)), "попытка {i}");
        }

        // живой пир revive не трогает
        assert!(!t.revive(&addr(2)));
        // неизвестный адрес — тоже
        assert!(!t.revive(&addr(9)));
    }

    #[test]
    fn table_overflow_is_ignored() {
        let mut t = PeerTable::new(addr(1));
        for port in 2..(2 + MAX_PEERS as u16 + 10) {
            t.add(addr(port));
        }
        assert_eq!(t.snapshot(usize::MAX).len(), MAX_PEERS);
    }

    #[test]
    fn snapshot_respects_limit() {
        let mut t = PeerTable::new(addr(1));
        for port in 2..12 {
            t.add(addr(port));
        }
        assert_eq!(t.snapshot(3).len(), 3);
    }
}
