//! Реестр активных сессий: отсев дублей по node_id пира, рассылка
//! сообщений и принудительное закрытие сокетов при остановке узла.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};

use rize_core::state::STATUS_ONLINE;

use crate::data::Packet;
use crate::session::Session;

#[derive(Default)]
pub(crate) struct Registry {
    /// peer_id -> session_id: какая сессия обслуживает пира
    pub(crate) by_peer: HashMap<u64, u64>,
    /// session_id -> сессия
    pub(crate) sessions: HashMap<u64, Arc<Session>>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

pub(crate) fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

/// Закрывает сокеты всех активных сессий (остановка узла).
pub(crate) fn shutdown_all_sessions() {
    let registry = registry().lock().unwrap();
    for session in registry.sessions.values() {
        session.shutdown_socket();
    }
}

/// Шлёт пакет всем online-сессиям (кроме `exclude_session`).
/// Возвращает число сессий, которым отправлено.
pub(crate) fn send_to_online_sessions(packet: &Packet, exclude_session: Option<u64>) -> usize {
    let sessions: Vec<Arc<Session>> = registry()
        .lock()
        .unwrap()
        .sessions
        .values()
        .cloned()
        .collect();
    sessions
        .iter()
        .filter(|s| Some(s.session_id) != exclude_session)
        .filter(|s| s.status.get() == STATUS_ONLINE)
        .filter(|s| s.send(packet).is_ok())
        .count()
}

/// Есть ли уже прямое online-соединение с узлом.
pub(crate) fn has_direct_session(node_id: u64) -> bool {
    let registry = registry().lock().unwrap();
    registry
        .by_peer
        .get(&node_id)
        .and_then(|sid| registry.sessions.get(sid))
        .is_some_and(|s| s.status.get() == STATUS_ONLINE)
}

/// Информация об активном соединении с пиром.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PeerInfo {
    /// node_id пира (0 — рукопожатие ещё не началось)
    pub peer_id: u64,
    /// адрес пира на другом конце соединения
    pub addr: String,
    /// true — соединение исходящее (мы позвонили)
    pub outgoing: bool,
    /// стадия автомата сессии (1..4, 4 = online)
    pub status: u8,
}

/// Список активных соединений узла.
pub fn connected_peers() -> Vec<PeerInfo> {
    registry()
        .lock()
        .unwrap()
        .sessions
        .values()
        .map(|s| PeerInfo {
            peer_id: s.peer_id.load(Ordering::Relaxed),
            addr: s.remote.to_string(),
            outgoing: s.outgoing,
            status: s.status.get(),
        })
        .collect()
}
