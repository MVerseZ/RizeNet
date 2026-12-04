//! NAT: hole punching — внешние адреса и координация пробития.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rize_core::state::STATUS_ONLINE;

use crate::data::Packet;
use crate::keystore::node_identity;
use crate::registry::{registry, send_to_online_sessions};
use crate::routing::forward_towards;
use crate::session::Session;

/// Журнал недавних пробитий: защита от пинг-понга Punch-ответов
/// (A просит B, B отвечает A, A не должен отвечать на ответ).
static PUNCH_LOG: OnceLock<Mutex<HashMap<u64, Instant>>> = OnceLock::new();

fn punch_log() -> &'static Mutex<HashMap<u64, Instant>> {
    PUNCH_LOG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn punch_recent(node_id: u64) -> bool {
    punch_log()
        .lock()
        .unwrap()
        .get(&node_id)
        .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
}

pub(crate) fn punch_mark(node_id: u64) {
    punch_log().lock().unwrap().insert(node_id, Instant::now());
}

/// Наш внешний адрес, каким его видят пиры (из любой online-сессии,
/// получившей MyAddr). Нужен для hole punching.
pub(crate) fn my_external_addr() -> Option<SocketAddr> {
    let sessions: Vec<Arc<Session>> = registry()
        .lock()
        .unwrap()
        .sessions
        .values()
        .cloned()
        .collect();
    sessions
        .iter()
        .filter(|s| s.status.get() == STATUS_ONLINE)
        .find_map(|s| *s.external_addr.lock().unwrap())
}

/// Инициирует hole punching к узлу `target`: шлёт ему Punch со своим
/// внешним адресом (адресно по маршруту или флудом). Получатель ответит
/// своим адресом и позвонит; обе стороны попробуют прямое соединение.
/// Возвращает число сессий, которым ушёл запрос (0 — нет пути/адреса).
pub fn punch_to(target: u64) -> usize {
    let Some(addr) = my_external_addr() else {
        return 0;
    };
    // наш id глазами пиров — из online-сессии (в проде совпадает
    // с identity.node_id()); fallback — идентичность
    let node_id = {
        let registry = registry().lock().unwrap();
        registry
            .sessions
            .values()
            .find(|s| s.status.get() == STATUS_ONLINE)
            .map(|s| s.node_id)
    }
    .or_else(|| node_identity().map(|i| i.node_id()));
    let Some(node_id) = node_id else {
        return 0;
    };
    punch_mark(target);
    let packet = Packet::punch(node_id, target, &addr);
    if forward_towards(target, None, &packet) {
        1
    } else {
        send_to_online_sessions(&packet, None)
    }
}
