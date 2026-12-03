//! Фасад узла: конфигурация, запуск и остановка.
//! Точка входа для встраивания — её использует CLI (src/main.rs)
//! и внешние привязки, генерируемые UniFFI (Kotlin/Swift и т.д.).
//! Типы фасада FFI-совместимы: адреса — строки вида "127.0.0.1:9091".

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::{self, JoinHandle};

use crate::events::{self, NodeEventListener};
use crate::network::shutdown_all_sessions;
use crate::{gossip_loop, start_http_listener, start_listener};

/// Конфигурация узла. Адреса — строки `"ip:port"`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct NodeConfig {
    /// цепочка, к которой принадлежит узел
    pub chain_id: u32,
    /// адрес P2P listener'а
    pub listen_addr: String,
    /// адрес HTTP JSON-RPC listener'а
    pub http_addr: String,
    /// начальные пиры для gossip
    pub seeds: Vec<String>,
    /// политика «только шифрованные сессии»: пиры без KEM-ключа
    /// в handshake отклоняются (защита от downgrade-атаки)
    pub require_encryption: bool,
}

/// Ошибка запуска узла.
#[derive(Debug, uniffi::Error)]
pub enum NodeError {
    /// узел уже запущен
    AlreadyRunning,
    /// некорректный адрес в конфигурации
    InvalidConfig(String),
    /// не удалось загрузить/создать файл ключа
    KeyFile(String),
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeError::AlreadyRunning => write!(f, "узел уже запущен"),
            NodeError::InvalidConfig(addr) => write!(f, "некорректный адрес: {addr}"),
            NodeError::KeyFile(e) => write!(f, "файл ключа: {e}"),
        }
    }
}

impl std::error::Error for NodeError {}

/// Узел сети. `start` поднимает P2P listener, gossip-цикл и HTTP API
/// в отдельных потоках; `stop` закрывает все сессии и ждёт завершения.
#[derive(uniffi::Object)]
pub struct Node {
    config: NodeConfig,
    identity: Arc<rize_security::Identity>,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

#[uniffi::export]
impl Node {
    /// Узел с эфемерной идентичностью (новые ключи на каждый запуск).
    #[uniffi::constructor]
    pub fn new(config: NodeConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            identity: Arc::new(rize_security::Identity::generate()),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Mutex::new(Vec::new()),
        })
    }

    /// Узел с постоянной идентичностью из файла ключа: node_id
    /// переживает перезапуск, KEM-ключи в handshake подписываются им.
    #[uniffi::constructor]
    pub fn from_key_file(config: NodeConfig, key_path: String) -> Result<Arc<Self>, NodeError> {
        let identity = rize_security::Identity::load_or_generate(&key_path)
            .map_err(|e| NodeError::KeyFile(e.to_string()))?;
        Ok(Arc::new(Self {
            config,
            identity: Arc::new(identity),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Mutex::new(Vec::new()),
        }))
    }

    pub fn node_id(&self) -> u64 {
        self.identity.node_id()
    }

    pub fn is_running(&self) -> bool {
        !self.threads.lock().unwrap().is_empty()
    }

    /// Подписывает обработчик событий узла (соединения, online-пиры,
    /// обнаруженные узлы и т.д.). Подписчик один: повторный вызов
    /// заменяет предыдущий обработчик.
    pub fn set_listener(&self, listener: Box<dyn NodeEventListener>) {
        events::set_event_listener(Some(Arc::from(listener)));
    }

    /// Отправляет текстовое сообщение пиру с node_id `to`.
    /// Сообщение идёт через mesh (ретрансляция промежуточными узлами).
    /// Возвращает число сессий, которым сообщение ушло с этого узла
    /// (0 — нет online-пиров).
    pub fn send_message(&self, to: u64, text: String) -> u32 {
        crate::network::send_message_to(to, &text) as u32
    }

    /// Список активных соединений узла.
    pub fn connected_peers(&self) -> Vec<crate::network::PeerInfo> {
        crate::network::connected_peers()
    }

    /// Поднимает потоки узла. Глобальное состояние (chain_id, таблица
    /// пиров) инициализируется при первом запуске в процессе; повторный
    /// start после stop поднимает потоки заново на том же состоянии
    /// (конфиг при этом берётся первый).
    pub fn start(&self) -> Result<(), NodeError> {
        let mut threads = self.threads.lock().unwrap();
        if !threads.is_empty() {
            return Err(NodeError::AlreadyRunning);
        }

        let listen_addr = parse_addr(&self.config.listen_addr)?;
        let http_addr = parse_addr(&self.config.http_addr)?;
        let seeds: Vec<SocketAddr> = self
            .config
            .seeds
            .iter()
            .map(|s| parse_addr(s))
            .collect::<Result<_, _>>()?;

        static INIT: Once = Once::new();
        let chain_id = self.config.chain_id;
        INIT.call_once(move || {
            rize_core::state::init(chain_id);
            rize_core::peers::init_peers(listen_addr, &seeds);
        });

        self.stop.store(false, Ordering::Relaxed);
        let node_id = self.identity.node_id();
        crate::network::set_require_encryption(self.config.require_encryption);

        let stop = Arc::clone(&self.stop);
        let identity = Arc::clone(&self.identity);
        threads.push(thread::spawn(move || {
            if let Err(e) = start_listener(listen_addr, node_id, identity, stop) {
                eprintln!("[!] p2p listener: {e}");
            }
        }));

        let stop = Arc::clone(&self.stop);
        let identity = Arc::clone(&self.identity);
        threads.push(thread::spawn(move || {
            gossip_loop(listen_addr, node_id, identity, stop)
        }));

        let stop = Arc::clone(&self.stop);
        threads.push(thread::spawn(move || {
            if let Err(e) = start_http_listener(http_addr, stop) {
                eprintln!("[!] http listener: {e}");
            }
        }));

        Ok(())
    }

    /// Смена сети (Wi-Fi <-> LTE, пробуждение из сна): рвёт мёртвые
    /// сессии и немедленно переподключается к пирам. Мобильное
    /// приложение вызывает это из callback'а изменения связности.
    pub fn network_changed(&self) {
        crate::network::network_changed();
    }

    /// Останавливает узел: закрывает все сессии и ждёт потоки.
    /// Идемпотентно: повторный вызов ничего не делает.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        shutdown_all_sessions();
        for handle in self.threads.lock().unwrap().drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

fn parse_addr(raw: &str) -> Result<SocketAddr, NodeError> {
    raw.parse()
        .map_err(|_| NodeError::InvalidConfig(raw.to_string()))
}

// io::Error нужен только внутренним потребителям (main.rs)
impl From<NodeError> for io::Error {
    fn from(e: NodeError) -> Self {
        io::Error::other(e)
    }
}
