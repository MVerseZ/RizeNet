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

/// Состояние пира в таблице.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    /// известен, можно подключаться
    Known,
    /// идёт попытка исходящего подключения
    Connecting,
    /// исходящее соединение установлено
    Connected,
}

#[derive(Debug)]
struct PeerEntry {
    state: PeerState,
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
    /// таблицы молча игнорируются.
    pub fn add(&mut self, addr: SocketAddr) {
        if addr == self.self_addr || self.peers.contains_key(&addr) || self.peers.len() >= MAX_PEERS
        {
            return;
        }
        self.peers.insert(
            addr,
            PeerEntry {
                state: PeerState::Known,
            },
        );
    }

    pub fn mark(&mut self, addr: &SocketAddr, state: PeerState) {
        if let Some(entry) = self.peers.get_mut(addr) {
            entry.state = state;
        }
    }

    /// Возвращает пира в ротацию кандидатов (после разрыва или неудачи).
    pub fn release(&mut self, addr: &SocketAddr) {
        self.mark(addr, PeerState::Known);
    }

    /// Кандидаты на исходящее подключение.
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
            .filter(|e| e.state != PeerState::Known)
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
