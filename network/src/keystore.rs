//! Кэш проверенных ключей пиров и узловые крипто-настройки.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// Проверенные ключи пира из полного handshake.
#[derive(Clone)]
pub(crate) struct PeerKeys {
    /// ML-DSA — проверка подписей
    pub(crate) dsa: Vec<u8>,
    /// долгоживущий ML-KEM — шифрование E2E-сообщений пиру
    pub(crate) lt_kem: Vec<u8>,
}

/// Кэш проверенных ключей пиров по их node_id.
/// Привязка ключ <-> node_id неизменна (node_id — хэш DSA-ключа),
/// поэтому инвалидация не нужна: ротация ключа = новый node_id.
static KEY_CACHE: OnceLock<Mutex<HashMap<u64, PeerKeys>>> = OnceLock::new();

fn key_cache() -> &'static Mutex<HashMap<u64, PeerKeys>> {
    KEY_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn cached_key(node_id: u64) -> Option<PeerKeys> {
    key_cache().lock().unwrap().get(&node_id).cloned()
}

pub(crate) fn cache_key(node_id: u64, dsa: &[u8], lt_kem: &[u8]) {
    key_cache().lock().unwrap().insert(
        node_id,
        PeerKeys {
            dsa: dsa.to_vec(),
            lt_kem: lt_kem.to_vec(),
        },
    );
}

/// Идентичность узла для операций вне сессий (подпись E2E-сообщений).
/// Устанавливается при старте listener'а/gossip — первый вызов wins.
static NODE_IDENTITY: OnceLock<Arc<rize_security::Identity>> = OnceLock::new();

pub(crate) fn ensure_node_identity(identity: &Arc<rize_security::Identity>) {
    let _ = NODE_IDENTITY.set(Arc::clone(identity));
}

pub(crate) fn node_identity() -> Option<&'static Arc<rize_security::Identity>> {
    NODE_IDENTITY.get()
}

/// Политика «только шифрованные сессии»: handshake без KEM-ключа
/// отклоняется. Закрывает downgrade-атаку, при которой MITM вырезает
/// KEM-поля из рукопожатия и стороны соглашаются на plaintext.
static REQUIRE_ENCRYPTION: AtomicBool = AtomicBool::new(false);

/// Включает/выключает политику «только шифрованные сессии».
pub fn set_require_encryption(required: bool) {
    REQUIRE_ENCRYPTION.store(required, Ordering::Relaxed);
}

pub(crate) fn require_encryption() -> bool {
    REQUIRE_ENCRYPTION.load(Ordering::Relaxed)
}
