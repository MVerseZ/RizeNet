//! Текстовые сообщения: дедупликация ретрансляций и отправка
//! (E2E-шифрование, если ключ получателя известен).

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::data::Packet;
use crate::keystore::{cached_key, node_identity};
use crate::registry::send_to_online_sessions;
use crate::routing::forward_towards;
use crate::store;
use rize_storage::{Direction, MsgStatus};

/// Кэш id уже виденных сообщений — дедупликация при ретрансляции по mesh.
/// Хранит последние SEEN_MESSAGES_CAP идентификаторов.
const SEEN_MESSAGES_CAP: usize = 4096;

#[derive(Default)]
struct SeenMessages {
    set: HashSet<u128>,
    order: VecDeque<u128>,
}

static SEEN_MESSAGES: OnceLock<Mutex<SeenMessages>> = OnceLock::new();

fn seen_messages() -> &'static Mutex<SeenMessages> {
    SEEN_MESSAGES.get_or_init(|| Mutex::new(SeenMessages::default()))
}

/// true, если сообщение новое; id запоминается.
pub(crate) fn mark_message_seen(id: u128) -> bool {
    let mut seen = seen_messages().lock().unwrap();
    if !seen.set.insert(id) {
        return false;
    }
    seen.order.push_back(id);
    if seen.order.len() > SEEN_MESSAGES_CAP
        && let Some(old) = seen.order.pop_front()
    {
        seen.set.remove(&old);
    }
    true
}

fn gen_message_id() -> u128 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    (nanos << 32) ^ COUNTER.fetch_add(1, Ordering::Relaxed) as u128
}

/// Байты, которые автор подписывает в E2E-сообщении.
pub(crate) fn e2e_signed_bytes(
    id: u128,
    to: u64,
    from: u64,
    capsule: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&to.to_be_bytes());
    buf.extend_from_slice(&from.to_be_bytes());
    buf.extend_from_slice(capsule);
    buf.extend_from_slice(ciphertext);
    buf
}

/// Строит Message-пакет с заданным id: E2E, если ключ получателя
/// известен, иначе plaintext. Общий путь отправки и ретрая из очереди.
pub(crate) fn build_message_packet(id: u128, to: u64, text: &str) -> Packet {
    match (node_identity(), cached_key(to)) {
        (Some(identity), Some(keys)) => {
            match rize_security::e2e_encrypt(&keys.lt_kem, text.as_bytes()) {
                Some((capsule, ciphertext)) => {
                    let from = identity.node_id();
                    let signature =
                        identity.sign(&e2e_signed_bytes(id, to, from, &capsule, &ciphertext));
                    Packet::message_e2e(id, to, from, &signature, &capsule, &ciphertext)
                }
                None => Packet::message(id, to, text),
            }
        }
        _ => Packet::message(id, to, text),
    }
}

/// Отправляет текстовое сообщение пиру с node_id `to`.
/// Если долгоживущий KEM-ключ получателя известен (из полного handshake),
/// тело шифруется E2E и подписывается — ретрансляторы видят только `to`.
/// Иначе — открытый текст (совместимость).
/// Сообщение сохраняется в хранилище: доставленное — как Delivered,
/// недоставленное — как Pending (очередь, доотправится позже).
/// Возвращает число сессий, которым сообщение ушло с этого узла.
pub fn send_message_to(to: u64, text: &str) -> usize {
    let id = gen_message_id();
    mark_message_seen(id);

    let packet = build_message_packet(id, to, text);
    // адресно, если знаем путь; иначе флуд по mesh
    let delivered = if forward_towards(to, None, &packet) {
        1
    } else {
        send_to_online_sessions(&packet, None)
    };

    if let Some(storage) = store::storage() {
        let from = node_identity().map(|i| i.node_id()).unwrap_or(0);
        let status = if delivered > 0 {
            MsgStatus::Delivered
        } else {
            MsgStatus::Pending
        };
        let _ = storage.append(id, to, from, Direction::Out, status, text);
    }
    delivered
}

/// Доотправка очереди: pending-сообщения из хранилища уходят тем же id
/// (дедуп на стороне получателя защитит от дублей). Вызывается
/// gossip-циклом на каждом проходе.
pub(crate) fn flush_outbox() {
    let Some(storage) = store::storage() else {
        return;
    };
    for rec in storage.pending() {
        mark_message_seen(rec.id);
        let packet = build_message_packet(rec.id, rec.peer, &rec.text);
        let sent = if forward_towards(rec.peer, None, &packet) {
            1
        } else {
            send_to_online_sessions(&packet, None)
        };
        if sent > 0 {
            let _ = storage.mark_delivered(rec.id);
        }
    }
}
