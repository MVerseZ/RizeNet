//! События узла для внешних подписчиков.
//!
//! Внутренности сетевого слоя не печатают логи сами — они испускают
//! события, а формат вывода выбирает подписчик: CLI печатает их в консоль,
//! мобильные привязки (UniFFI) пробросят в приложение коллбеком.
//! Адреса — строки (`"127.0.0.1:9091"`): тип FFI-совместим и удобен снаружи.

use std::sync::{Arc, OnceLock, RwLock};

/// Событие жизненного цикла узла.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum NodeEvent {
    /// P2P listener поднялся
    Listening { addr: String },
    /// HTTP JSON-RPC listener поднялся
    HttpListening { addr: String },
    /// соединение установлено (outgoing = мы позвонили пиру)
    Connected { addr: String, outgoing: bool },
    /// пир прошёл рукопожатие и вышел в online
    PeerOnline { peer_id: u64, addr: String },
    /// соединение закрыто
    Disconnected { addr: String },
    /// соединение закрыто как дубль к уже активному пиру
    DuplicateDropped { peer_id: u64, addr: String },
    /// пир отклонён: чужой chain_id
    ChainIdMismatch { addr: String, peer_chain: u32 },
    /// от пира получен список узлов
    PeersDiscovered { from: u64, addrs: Vec<String> },
    /// получено текстовое сообщение (from — node_id отправителя)
    MessageReceived { from: u64, text: String },
    /// Dead-пир сам подключился к нам и ожил в таблице
    PeerRevived { addr: String },
}

/// Обработчик событий узла. На стороне Rust реализуется автоматически
/// для любого `Fn(NodeEvent)`; снаружи (Kotlin/Swift) — интерфейс с коллбеком.
#[uniffi::export(callback_interface)]
pub trait NodeEventListener: Send + Sync {
    fn on_event(&self, event: NodeEvent);
}

impl<F> NodeEventListener for F
where
    F: Fn(NodeEvent) + Send + Sync,
{
    fn on_event(&self, event: NodeEvent) {
        self(event);
    }
}

type Listener = Arc<dyn NodeEventListener>;

static LISTENER: OnceLock<RwLock<Option<Listener>>> = OnceLock::new();

fn slot() -> &'static RwLock<Option<Listener>> {
    LISTENER.get_or_init(|| RwLock::new(None))
}

/// Подписывает обработчик событий узла; `None` — отписаться.
/// Обработчик один на процесс: повторная подписка заменяет предыдущую.
pub fn set_event_listener(listener: Option<Listener>) {
    *slot().write().unwrap() = listener;
}

/// Испускает событие подписчику, если он есть.
/// Arc клонируется до вызова, чтобы обработчик мог сам менять подписку.
pub(crate) fn emit(event: NodeEvent) {
    let listener = slot().read().unwrap().clone();
    if let Some(listener) = listener {
        listener.on_event(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn listener_receives_emitted_events() {
        let (tx, rx) = mpsc::channel();
        set_event_listener(Some(Arc::new(move |event: NodeEvent| {
            let _ = tx.send(event);
        })));

        emit(NodeEvent::Connected {
            addr: "127.0.0.1:1".to_string(),
            outgoing: true,
        });

        let event = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(event, NodeEvent::Connected { outgoing: true, .. }));

        // отписка: события больше не приходят
        set_event_listener(None);
        emit(NodeEvent::Disconnected {
            addr: "127.0.0.1:1".to_string(),
        });
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    }
}
