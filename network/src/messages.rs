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

/// Отправляет текстовое сообщение пиру с node_id `to`.
/// Если долгоживущий KEM-ключ получателя известен (из полного handshake),
/// тело шифруется E2E и подписывается — ретрансляторы видят только `to`.
/// Иначе — открытый текст (совместимость).
/// Возвращает число сессий, которым сообщение ушло с этого узла.
pub fn send_message_to(to: u64, text: &str) -> usize {
    let id = gen_message_id();
    mark_message_seen(id);

    let packet = match (node_identity(), cached_key(to)) {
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
    };
    // адресно, если знаем путь; иначе флуд по mesh
    if forward_towards(to, None, &packet) {
        1
    } else {
        send_to_online_sessions(&packet, None)
    }
}
