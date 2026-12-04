//! Маршрутизация mesh: таблица «node_id -> следующий хоп»,
//! анонсы достижимости и адресная доставка пакетов.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use rize_core::state::STATUS_ONLINE;

use crate::data::Packet;
use crate::registry::{registry, send_to_online_sessions};

/// Маршрут к узлу: через какую сессию отправлять и сколько хопов.
#[derive(Clone, Copy)]
pub(crate) struct Route {
    pub(crate) session_id: u64,
    pub(crate) hops: u8,
}

/// Максимальная длина маршрута — защита от разрастания таблицы
/// и петлей анонсов в больших mesh.
pub(crate) const MAX_ROUTE_HOPS: u8 = 4;

/// Сколько записей отдаём в анонсе достижимости.
const MAX_ROUTE_ANNOUNCE: usize = 64;

/// Таблица маршрутов: node_id получателя -> следующий хоп.
/// Прямые пиры в таблицу не входят — они и так в реестре сессий.
static ROUTES: OnceLock<Mutex<HashMap<u64, Route>>> = OnceLock::new();

pub(crate) fn routes() -> &'static Mutex<HashMap<u64, Route>> {
    ROUTES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Анонс достижимости: прямые online-пиры (1 хоп) + известные маршруты.
pub(crate) fn build_route_announcement(node_id: u64) -> Vec<(u64, u8)> {
    let mut entries: Vec<(u64, u8)> = Vec::new();
    {
        let registry = registry().lock().unwrap();
        for (peer_id, session_id) in &registry.by_peer {
            if let Some(s) = registry.sessions.get(session_id)
                && s.status.get() == STATUS_ONLINE
                && s.node_id == node_id
                && *peer_id != node_id
            {
                entries.push((*peer_id, 1));
            }
        }
    }
    {
        let routes = routes().lock().unwrap();
        for (id, route) in routes.iter() {
            if *id != node_id && !entries.iter().any(|(e, _)| e == id) {
                entries.push((*id, route.hops));
            }
        }
    }
    entries.sort_by_key(|(_, hops)| *hops);
    entries.truncate(MAX_ROUTE_ANNOUNCE);
    entries
}

/// Рассылает анонс достижимости всем online-сессиям узла.
pub(crate) fn announce_routes(node_id: u64) {
    let packet = Packet::route(&build_route_announcement(node_id));
    send_to_online_sessions(&packet, None);
}

/// Адресная доставка: прямой пир или маршрут из таблицы.
/// Возвращает true, если пакет ушёл адресно (флуд не нужен).
pub(crate) fn forward_towards(to: u64, exclude_session: Option<u64>, packet: &Packet) -> bool {
    // 1. прямой пир
    let direct_session = registry().lock().unwrap().by_peer.get(&to).copied();
    if let Some(session_id) = direct_session
        && Some(session_id) != exclude_session
    {
        let session = registry()
            .lock()
            .unwrap()
            .sessions
            .get(&session_id)
            .cloned();
        if let Some(s) = session
            && s.status.get() == STATUS_ONLINE
            && s.send(packet).is_ok()
        {
            return true;
        }
    }

    // 2. маршрут из таблицы
    let route = routes().lock().unwrap().get(&to).copied();
    if let Some(route) = route {
        if Some(route.session_id) == exclude_session {
            // маршрут ведёт обратно к отправителю — это петля
            return false;
        }
        let session = registry()
            .lock()
            .unwrap()
            .sessions
            .get(&route.session_id)
            .cloned();
        match session {
            Some(s) if s.status.get() == STATUS_ONLINE && s.send(packet).is_ok() => return true,
            _ => {
                // маршрут протух — убираем, уйдём в флуд
                routes().lock().unwrap().remove(&to);
            }
        }
    }
    false
}
