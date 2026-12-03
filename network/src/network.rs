use crate::data::{Frame, HandshakeAuth, MessageBody, Packet, PacketKind};
use crate::events::{self, NodeEvent, PacketDirection, PacketTrace};
use crate::protocol::{read_frame, write_frame};
use rize_core::peers::{self, PeerState};
use rize_core::state::{
    self, STATUS_HANDSHAKE, STATUS_ONLINE, STATUS_PREHANDSHAKE, STATUS_SYNC, State,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Пауза между проходами gossip-цикла по таблице пиров.
const GOSSIP_INTERVAL: Duration = Duration::from_secs(5);

/// Максимум одновременных исходящих соединений.
const MAX_OUTBOUND: usize = 8;

/// Сколько адресов отдаём в ответе на GetPeers.
const PEERS_RESPONSE_LIMIT: usize = 16;

/// Известные узлы из таблицы пиров (для ответа на GetPeers).
pub fn known_peers() -> Vec<SocketAddr> {
    peers::with_peers(|t| t.snapshot(PEERS_RESPONSE_LIMIT))
}

/// Как часто шлём пакет, пока соединение живо.
const PACKET_INTERVAL: Duration = Duration::from_millis(500);

/// Цикл до флага stop: подключается ко всем Known-пирам из таблицы,
/// каждое соединение — в своём потоке. После разрыва пир возвращается
/// в ротацию и будет переподключён на следующем проходе.
pub fn gossip_loop(
    self_addr: SocketAddr,
    node_id: u64,
    identity: Arc<rize_security::Identity>,
    stop: Arc<AtomicBool>,
) {
    ensure_node_identity(&identity);
    while !stop.load(Ordering::Relaxed) {
        let free_slots = peers::with_peers(|t| MAX_OUTBOUND.saturating_sub(t.outbound_count()));
        if free_slots > 0 {
            let candidates = peers::with_peers(|t| t.candidates());
            for addr in candidates.into_iter().take(free_slots) {
                peers::with_peers_mut(|t| t.mark(&addr, PeerState::Connecting));
                let identity = Arc::clone(&identity);
                thread::spawn(
                    move || match dial(addr, node_id, identity, self_addr.port()) {
                        // дубль: к пиру уже есть живое соединение (входящее) —
                        // не передозваниваемся, иначе крутились бы по кругу
                        Ok(SessionEnd::Duplicate) => {
                            peers::with_peers_mut(|t| t.mark(&addr, PeerState::Connected));
                        }
                        Ok(SessionEnd::Closed) => {
                            peers::with_peers_mut(|t| t.release(&addr));
                        }
                        Err(e) => {
                            eprintln!("[!] dial {}: {}", addr, e);
                            // после MAX_DIAL_ATTEMPTS неудач подряд пир
                            // помечается Dead и больше не дозванивается
                            if peers::with_peers_mut(|t| t.dial_failed(&addr)) {
                                eprintln!(
                                    "[!] {} unreachable after {} attempts, giving up",
                                    addr,
                                    peers::MAX_DIAL_ATTEMPTS
                                );
                            }
                        }
                    },
                );
            }
        }
        // спим до следующего прохода, но просыпаемся мгновенно
        // по сигналу смены сети (network_changed)
        let mut slept = Duration::ZERO;
        while slept < GOSSIP_INTERVAL {
            if stop.load(Ordering::Relaxed) || GOSSIP_KICK.swap(false, Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
            slept += Duration::from_millis(100);
        }
    }
}

/// Исходящее подключение: dial -> сессия, живущая, пока живо соединение.
fn dial(
    addr: SocketAddr,
    node_id: u64,
    identity: Arc<rize_security::Identity>,
    listen_port: u16,
) -> io::Result<SessionEnd> {
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    peers::with_peers_mut(|t| t.mark(&addr, PeerState::Connected));
    run_session(stream, node_id, identity, addr, true, listen_port)
}

/// Статус автомата рукопожатия одного соединения. Переходы только вперёд.
struct Status(AtomicU8);

impl Status {
    fn new() -> Self {
        Self(AtomicU8::new(STATUS_PREHANDSHAKE))
    }

    fn get(&self) -> u8 {
        self.0.load(Ordering::Relaxed)
    }

    /// Продвигает статус до `to`, если `to` впереди текущего; откат игнорируется.
    /// Возвращает true, только если статус реально изменился.
    fn advance(&self, to: u8) -> bool {
        let prev = self.0.fetch_max(to, Ordering::Relaxed);
        prev < to
    }
}

/// Криптография сессии: KEM-ключи и шифры направлений.
/// Шифрование оппортунистическое: если пир прислал KEM-ключ в handshake,
/// трафик после sync идёт через AES-256-GCM; иначе — открытым текстом.
struct Crypto {
    /// наша сессионная пара ML-KEM
    kem: rize_security::KemKeyPair,
    /// капсула для пира — шлём в своём sync
    capsule_to_send: Option<Vec<u8>>,
    /// шифр исходящего трафика (секрет из нашей инкапсуляции пиру)
    tx: Option<rize_security::SessionCipher>,
    /// шифр входящего трафика (секрет из капсулы пира)
    rx: Option<rize_security::SessionCipher>,
}

/// Состояние одного соединения с пиром. У каждой сессии свой статус
/// автомата, счётчик seq и writer — переходы одного пира не влияют
/// на других. Писатель один на два потока (Mutex), чтобы фреймы
/// не перемешивались в сокете.
struct Session {
    node_id: u64,
    session_id: u64,
    /// идентичность узла — подпись KEM-ключа в handshake
    identity: Arc<rize_security::Identity>,
    /// true, если это исходящее соединение (мы позвонили пиру)
    outgoing: bool,
    /// адрес пира на другом конце
    remote: SocketAddr,
    /// наш listen-порт — сообщаем пиру в prehandshake
    listen_port: u16,
    /// node_id пира, за которым закреплена сессия (0 — ещё не известен)
    peer_id: AtomicU64,
    status: Status,
    seq: AtomicU64,
    /// handshake/sync отправлены (гарантия «ровно один раз» на сессию:
    /// автомат может перескакивать стадии на быстрых соединениях)
    hs_sent: AtomicBool,
    sync_sent: AtomicBool,
    writer: Mutex<TcpStream>,
    crypto: Mutex<Crypto>,
    /// наш внешний адрес, как его видит этот пир (из пакета MyAddr)
    external_addr: Mutex<Option<SocketAddr>>,
    /// момент последнего входящего фрейма — для адаптивного keepalive:
    /// если пир сам шлёт трафик, наш пинг можно пропустить
    last_recv: Mutex<std::time::Instant>,
}

/// Реестр активных сессий: отсев дублей по node_id пира, рассылка
/// сообщений и принудительное закрытие сокетов при остановке узла.
#[derive(Default)]
struct Registry {
    /// peer_id -> session_id: какая сессия обслуживает пира
    by_peer: HashMap<u64, u64>,
    /// session_id -> сессия
    sessions: HashMap<u64, Arc<Session>>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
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
fn send_to_online_sessions(packet: &Packet, exclude_session: Option<u64>) -> usize {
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
fn mark_message_seen(id: u128) -> bool {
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

/// Проверенные ключи пира из полного handshake.
#[derive(Clone)]
struct PeerKeys {
    /// ML-DSA — проверка подписей
    dsa: Vec<u8>,
    /// долгоживущий ML-KEM — шифрование E2E-сообщений пиру
    lt_kem: Vec<u8>,
}

/// Кэш проверенных ключей пиров по их node_id.
/// Привязка ключ <-> node_id неизменна (node_id — хэш DSA-ключа),
/// поэтому инвалидация не нужна: ротация ключа = новый node_id.
static KEY_CACHE: OnceLock<Mutex<HashMap<u64, PeerKeys>>> = OnceLock::new();

fn key_cache() -> &'static Mutex<HashMap<u64, PeerKeys>> {
    KEY_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached_key(node_id: u64) -> Option<PeerKeys> {
    key_cache().lock().unwrap().get(&node_id).cloned()
}

fn cache_key(node_id: u64, dsa: &[u8], lt_kem: &[u8]) {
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

fn node_identity() -> Option<&'static Arc<rize_security::Identity>> {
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

fn require_encryption() -> bool {
    REQUIRE_ENCRYPTION.load(Ordering::Relaxed)
}

/// Маршрут к узлу: через какую сессию отправлять и сколько хопов.
#[derive(Clone, Copy)]
struct Route {
    session_id: u64,
    hops: u8,
}

/// Максимальная длина маршрута — защита от разрастания таблицы
/// и петлей анонсов в больших mesh.
const MAX_ROUTE_HOPS: u8 = 4;

/// Сколько записей отдаём в анонсе достижимости.
const MAX_ROUTE_ANNOUNCE: usize = 64;

/// Таблица маршрутов: node_id получателя -> следующий хоп.
/// Прямые пиры в таблицу не входят — они и так в реестре сессий.
static ROUTES: OnceLock<Mutex<HashMap<u64, Route>>> = OnceLock::new();

fn routes() -> &'static Mutex<HashMap<u64, Route>> {
    ROUTES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Анонс достижимости: прямые online-пиры (1 хоп) + известные маршруты.
fn build_route_announcement(node_id: u64) -> Vec<(u64, u8)> {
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
fn announce_routes(node_id: u64) {
    let packet = Packet::route(&build_route_announcement(node_id));
    send_to_online_sessions(&packet, None);
}

/// Адресная доставка: прямой пир или маршрут из таблицы.
/// Возвращает true, если сообщение ушло адресно (флуд не нужен).
fn forward_towards(to: u64, exclude_session: Option<u64>, packet: &Packet) -> bool {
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

/// Журнал недавних пробитий: защита от пинг-понга Punch-ответов
/// (A просит B, B отвечает A, A не должен отвечать на ответ).
static PUNCH_LOG: OnceLock<Mutex<HashMap<u64, std::time::Instant>>> = OnceLock::new();

fn punch_log() -> &'static Mutex<HashMap<u64, std::time::Instant>> {
    PUNCH_LOG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn punch_recent(node_id: u64) -> bool {
    punch_log()
        .lock()
        .unwrap()
        .get(&node_id)
        .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
}

fn punch_mark(node_id: u64) {
    punch_log()
        .lock()
        .unwrap()
        .insert(node_id, std::time::Instant::now());
}

/// Есть ли уже прямое online-соединение с узлом.
fn has_direct_session(node_id: u64) -> bool {
    let registry = registry().lock().unwrap();
    registry
        .by_peer
        .get(&node_id)
        .and_then(|sid| registry.sessions.get(sid))
        .is_some_and(|s| s.status.get() == STATUS_ONLINE)
}

/// Наш внешний адрес, каким его видят пиры (из любой online-сессии,
/// получившей MyAddr). Нужен для hole punching.
fn my_external_addr() -> Option<SocketAddr> {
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

/// Байты, которые автор подписывает в E2E-сообщении.
fn e2e_signed_bytes(id: u128, to: u64, from: u64, capsule: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&to.to_be_bytes());
    buf.extend_from_slice(&from.to_be_bytes());
    buf.extend_from_slice(capsule);
    buf.extend_from_slice(ciphertext);
    buf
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

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

impl Session {
    fn new(
        node_id: u64,
        identity: Arc<rize_security::Identity>,
        outgoing: bool,
        remote: SocketAddr,
        listen_port: u16,
        stream: TcpStream,
    ) -> io::Result<Self> {
        Ok(Self {
            node_id,
            session_id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            identity,
            outgoing,
            remote,
            listen_port,
            peer_id: AtomicU64::new(0),
            status: Status::new(),
            seq: AtomicU64::new(1),
            hs_sent: AtomicBool::new(false),
            sync_sent: AtomicBool::new(false),
            writer: Mutex::new(stream),
            crypto: Mutex::new(Crypto {
                kem: rize_security::kem_generate(),
                capsule_to_send: None,
                tx: None,
                rx: None,
            }),
            external_addr: Mutex::new(None),
            last_recv: Mutex::new(std::time::Instant::now()),
        })
    }

    /// Шлёт один пакет через общий writer. После установки шифра
    /// (статус online) пакеты уходят зашифрованными.
    fn send(&self, packet: &Packet) -> io::Result<()> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let payload = {
            let crypto = self.crypto.lock().unwrap();
            let plain = packet.encode();
            match &crypto.tx {
                Some(cipher) if self.status.get() == STATUS_ONLINE => cipher.encrypt(&plain),
                _ => plain,
            }
        };
        let mut guard = self.writer.lock().unwrap();
        write_frame(&mut guard, &Frame::new(self.node_id, n, payload))?;
        events::trace(PacketTrace {
            direction: PacketDirection::Out,
            addr: self.remote.to_string(),
            kind: packet.kind.name(),
            seq: n,
            len: packet.data.len(),
        });
        Ok(())
    }

    /// Принудительно закрывает сокет (остановка узла, вытеснение дубля).
    fn shutdown_socket(&self) {
        let _ = self.writer.lock().unwrap().shutdown(Shutdown::Both);
    }

    /// Строит handshake: полный (с DSA и долгоживущим KEM) или короткий —
    /// если ключи пира уже в кэше, они опускаются (~2,6 КБ экономии).
    /// Подпись покрывает эфемерный и долгоживущий KEM-ключи.
    fn build_handshake(&self, full: bool) -> Packet {
        let st: State = state::with_state(|st| *st);
        let crypto = self.crypto.lock().unwrap();
        if full {
            // полный: подпись покрывает эфемерный и долгоживущий KEM
            let mut signed = crypto.kem.public.clone();
            signed.extend_from_slice(self.identity.kem_public());
            let signature = self.identity.sign(&signed);
            Packet::handshake_full(
                st,
                self.identity.public_key(),
                &crypto.kem.public,
                self.identity.kem_public(),
                &signature,
            )
        } else {
            // короткий: в пакете только эфемерный KEM, его и подписываем
            let signature = self.identity.sign(&crypto.kem.public);
            Packet::handshake_cached(st, &crypto.kem.public, &signature)
        }
    }

    /// Отправляет handshake (подписанный KEM-ключ) ровно один раз за сессию.
    fn ensure_handshake_sent(&self) -> io::Result<()> {
        if self.hs_sent.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        let peer_id = self.peer_id.load(Ordering::Relaxed);
        let full = peer_id == 0 || cached_key(peer_id).is_none();
        self.send(&self.build_handshake(full))
    }

    /// Отправляет sync (с KEM-капсулой, если пир прислал ключ) ровно один раз.
    fn ensure_sync_sent(&self) -> io::Result<()> {
        if self.sync_sent.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        let st: State = state::with_state(|st| *st);
        let packet = {
            let crypto = self.crypto.lock().unwrap();
            match &crypto.capsule_to_send {
                Some(capsule) => Packet::sync_capsule(st, capsule),
                None => Packet::sync(st),
            }
        };
        self.send(&packet)
    }

    /// Закрепляет сессию за пиром. Если с этим пиром уже есть активная
    /// сессия — дубль: выживает соединение, открытое узлом с меньшим
    /// node_id (обе стороны вычисляют это одинаково). Возвращает false,
    /// если текущая сессия проиграла и должна закрыться.
    fn claim_peer(self: &Arc<Self>, peer_id: u64) -> io::Result<bool> {
        let mut registry = registry().lock().unwrap();
        if let Some(&old_session) = registry.by_peer.get(&peer_id) {
            let keep = if self.outgoing {
                self.node_id < peer_id
            } else {
                peer_id < self.node_id
            };
            if !keep {
                return Ok(false);
            }
            // выживаем мы — закрываем старую сессию с этим пиром
            if let Some(old) = registry.sessions.get(&old_session) {
                old.shutdown_socket();
            }
        }
        registry
            .sessions
            .entry(self.session_id)
            .or_insert_with(|| Arc::clone(self));
        registry.by_peer.insert(peer_id, self.session_id);
        self.peer_id.store(peer_id, Ordering::Relaxed);
        Ok(true)
    }

    /// Регистрирует сессию, чтобы её можно было закрыть при stop
    /// и слать ей сообщения.
    fn register(self: &Arc<Self>) {
        registry()
            .lock()
            .unwrap()
            .sessions
            .insert(self.session_id, Arc::clone(self));
    }

    /// Снимает регистрацию сессии: слот пира, если он всё ещё наш
    /// (дубль-победитель мог уже занять его — тогда не трогаем),
    /// и маршруты, ведшие через эту сессию.
    fn release(&self) {
        let mut registry = registry().lock().unwrap();
        registry.sessions.remove(&self.session_id);

        let peer_id = self.peer_id.load(Ordering::Relaxed);
        if peer_id != 0 && registry.by_peer.get(&peer_id) == Some(&self.session_id) {
            registry.by_peer.remove(&peer_id);
        }
        drop(registry);

        routes()
            .lock()
            .unwrap()
            .retain(|_, route| route.session_id != self.session_id);
    }
}

/// Чем закончилась сессия — от этого зависит, вернуть ли пира
/// в ротацию кандидатов на переподключение.
enum SessionEnd {
    /// пир отключился или ошибка — пир снова кандидат
    Closed,
    /// соединение закрыто как дубль: живое соединение к пиру уже есть
    Duplicate,
}

/// Общая часть после подключения: писатель шлёт пакеты по таймеру,
/// читатель разбирает входящие и отвечает на запросы.
/// Живёт, пока живо соединение.
fn run_session(
    mut stream: TcpStream,
    node_id: u64,
    identity: Arc<rize_security::Identity>,
    remote: SocketAddr,
    outgoing: bool,
    listen_port: u16,
) -> io::Result<SessionEnd> {
    let session = Arc::new(Session::new(
        node_id,
        identity,
        outgoing,
        remote,
        listen_port,
        stream.try_clone()?,
    )?);
    session.register();
    events::emit(NodeEvent::Connected {
        addr: remote.to_string(),
        outgoing,
    });

    let s = Arc::clone(&session);
    let writer_thread = thread::spawn(move || packet_loop(&s));

    let result = session_reader(&mut stream, remote, &session);

    session.release();
    events::emit(NodeEvent::Disconnected {
        addr: remote.to_string(),
    });
    // закрываем сокет для всех клонов, иначе writer-поток продолжит
    // слать в ещё живое соединение и join зависнет
    let _ = stream.shutdown(Shutdown::Both);
    drop(stream);
    let _ = writer_thread.join();
    result
}

/// Читает пакеты, пока пир не закроет соединение.
/// По первому фрейму узнаёт node_id пира и закрепляет сессию за ним;
/// дубль к уже активному пиру закрывается (SessionEnd::Duplicate).
/// Переходы статуса сессии только вперёд:
/// prehandshake -> 0x2, handshake -> 0x3, sync -> 0x4 (online).
/// В online отвечает на ping (pong) и get_peers (peers).
fn session_reader(
    stream: &mut TcpStream,
    remote: SocketAddr,
    session: &Arc<Session>,
) -> io::Result<SessionEnd> {
    while let Some(frame) = read_frame(stream)? {
        *session.last_recv.lock().unwrap() = std::time::Instant::now();
        // первый фрейм выдаёт node_id пира — проверяем на дубль
        if session.peer_id.load(Ordering::Relaxed) == 0 && !session.claim_peer(frame.origin)? {
            events::emit(NodeEvent::DuplicateDropped {
                peer_id: frame.origin,
                addr: remote.to_string(),
            });
            return Ok(SessionEnd::Duplicate);
        }

        let packet = {
            let crypto = session.crypto.lock().unwrap();
            match &crypto.rx {
                Some(cipher) => {
                    match cipher
                        .decrypt(&frame.payload)
                        .and_then(|plain| Packet::decode(&plain).ok())
                    {
                        Some(p) => p,
                        // дубликат sync мог уйти открытым текстом до того,
                        // как у пира появился наш ключ, — принимаем только его
                        None => match Packet::decode(&frame.payload) {
                            Ok(p) if p.kind == PacketKind::Sync => p,
                            _ => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "пакет не расшифровался: seq {} len {} origin {:016x}",
                                        frame.seq,
                                        frame.payload.len(),
                                        frame.origin
                                    ),
                                ));
                            }
                        },
                    }
                }
                None => Packet::decode(&frame.payload)?,
            }
        };
        events::trace(PacketTrace {
            direction: PacketDirection::In,
            addr: remote.to_string(),
            kind: packet.kind.name(),
            seq: frame.seq,
            len: packet.data.len(),
        });
        match packet.kind {
            PacketKind::PreHandShake => {
                // пир сообщил свой listen-порт: если он у нас Dead —
                // оживляем, раз он сам до нас достучался
                if let Some(port) = packet.listen_port() {
                    let peer_listen = SocketAddr::new(remote.ip(), port);
                    if peers::with_peers_mut(|t| t.revive(&peer_listen)) {
                        events::emit(NodeEvent::PeerRevived {
                            addr: peer_listen.to_string(),
                        });
                    }
                }
                session.status.advance(STATUS_HANDSHAKE);
                // отвечаем handshake сразу — иначе на быстром соединении
                // тик packet_loop может не успеть, и пир останется без
                // нашего KEM-ключа
                session.ensure_handshake_sent()?;
            }
            PacketKind::Handshake => {
                let peer_chain = packet.chain_id()?;
                let own_chain = state::with_state(|st| st.chain_id);
                if peer_chain != own_chain {
                    events::emit(NodeEvent::ChainIdMismatch {
                        addr: remote.to_string(),
                        peer_chain,
                    });
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("чужая сеть: chain_id пира {peer_chain}, наш {own_chain}"),
                    ));
                }
                // пир прислал KEM-ключ — проверяем подпись идентичности:
                // подпись покрывает kem_pub, а из dsa_pub выводится node_id,
                // который обязан совпадать с origin фрейма. Без этого
                // возможен MITM с подменой KEM-ключа.
                if packet.data.len() > 4 {
                    match packet.handshake_auth() {
                        Some(HandshakeAuth::Full {
                            dsa_pub,
                            kem_pub,
                            lt_kem_pub,
                            signature,
                        }) => {
                            let mut signed = kem_pub.to_vec();
                            signed.extend_from_slice(lt_kem_pub);
                            if !rize_security::Identity::verify(dsa_pub, &signed, signature) {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "неверная подпись KEM-ключей в handshake",
                                ));
                            }
                            if rize_security::node_id_of(dsa_pub) != frame.origin {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "публичный ключ не соответствует node_id пира",
                                ));
                            }
                            // ключи проверены — кэшируем: DSA для подписей,
                            // долгоживущий KEM для E2E-сообщений пиру
                            cache_key(frame.origin, dsa_pub, lt_kem_pub);
                            let mut crypto = session.crypto.lock().unwrap();
                            if crypto.tx.is_none()
                                && let Some((capsule, secret)) =
                                    rize_security::kem_encapsulate(kem_pub)
                            {
                                crypto.tx =
                                    Some(rize_security::SessionCipher::from_shared_secret(&secret));
                                crypto.capsule_to_send = Some(capsule);
                            }
                        }
                        Some(HandshakeAuth::Cached { kem_pub, signature }) => {
                            let Some(keys) = cached_key(frame.origin) else {
                                // ключей пира у нас нет — просим полный
                                // handshake, статус не двигаем
                                session.send(&Packet::new(
                                    PacketKind::NeedFullHandshake,
                                    Vec::new(),
                                ))?;
                                continue;
                            };
                            if !rize_security::Identity::verify(&keys.dsa, kem_pub, signature) {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "неверная подпись KEM-ключа (кэшированный ключ)",
                                ));
                            }
                            let mut crypto = session.crypto.lock().unwrap();
                            if crypto.tx.is_none()
                                && let Some((capsule, secret)) =
                                    rize_security::kem_encapsulate(kem_pub)
                            {
                                crypto.tx =
                                    Some(rize_security::SessionCipher::from_shared_secret(&secret));
                                crypto.capsule_to_send = Some(capsule);
                            }
                        }
                        None => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "handshake с KEM-ключом без валидной структуры подписи",
                            ));
                        }
                    }
                } else if require_encryption() {
                    // политика «только шифрованные сессии»: открытый
                    // handshake (downgrade) отклоняем
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "пир без шифрования, а узел требует encrypted-сессии",
                    ));
                }
                session.status.advance(STATUS_SYNC);
                // handshake обязан уйти до sync (пир ждёт наш KEM-ключ),
                // sync — сразу, не дожидаясь тика packet_loop
                session.ensure_handshake_sent()?;
                session.ensure_sync_sent()?;
            }
            PacketKind::Sync => {
                // капсула от пира — восстанавливаем секрет его направления,
                // им будет шифроваться входящий трафик
                if let Some(capsule) = packet.kem_capsule() {
                    let mut crypto = session.crypto.lock().unwrap();
                    if crypto.rx.is_none()
                        && let Some(secret) =
                            rize_security::kem_decapsulate(capsule, &crypto.kem.secret)
                    {
                        crypto.rx = Some(rize_security::SessionCipher::from_shared_secret(&secret));
                    }
                }
                if session.status.advance(STATUS_ONLINE) {
                    events::emit(NodeEvent::PeerOnline {
                        peer_id: frame.origin,
                        addr: remote.to_string(),
                    });
                    // только что вышли в online — запросим у пира его узлы
                    session.send(&Packet::get_peers())?;
                    // и сообщим пиру его внешний адрес, каким видим его мы —
                    // пригодится для hole punching
                    session.send(&Packet::my_addr(&remote))?;
                    // топология изменилась — сообщим соседям, кого теперь достижим
                    announce_routes(session.node_id);
                }
            }
            PacketKind::Ping => {
                let nonce = packet.nonce()?;
                session.send(&Packet::pong(nonce))?;
            }
            PacketKind::Pong => {}
            PacketKind::GetPeers => {
                session.send(&Packet::peers(&known_peers()))?;
            }
            PacketKind::Peers => {
                let list = packet.peer_list()?;
                events::emit(NodeEvent::PeersDiscovered {
                    from: frame.origin,
                    addrs: list.iter().map(|a| a.to_string()).collect(),
                });
                // новые адреса — кандидаты на подключение;
                // таблица сама отфильтрует дубли и наш собственный адрес
                peers::with_peers_mut(|t| {
                    for addr in list {
                        t.add(addr);
                    }
                });
            }
            PacketKind::Message => {
                let (id, to, body) = packet.message_parts()?;
                // уже видели это сообщение — дубль ретрансляции, игнорируем
                if !mark_message_seen(id) {
                    continue;
                }
                if to == session.node_id {
                    // сообщение нам — забираем, дальше не пересылаем
                    match body {
                        MessageBody::Plain(text) => {
                            events::emit(NodeEvent::MessageReceived {
                                from: frame.origin,
                                text: text.to_string(),
                            });
                        }
                        MessageBody::E2e {
                            from,
                            signature,
                            capsule,
                            ciphertext,
                        } => {
                            // подпись автора проверяем по кэшированному DSA
                            let signed = e2e_signed_bytes(id, to, from, capsule, ciphertext);
                            let verified = cached_key(from).is_some_and(|keys| {
                                rize_security::Identity::verify(&keys.dsa, &signed, signature)
                            });
                            if !verified {
                                eprintln!(
                                    "[!] E2E-сообщение от {:016x} без валидной подписи — отброшено",
                                    from
                                );
                                continue;
                            }
                            match session.identity.e2e_decrypt(capsule, ciphertext) {
                                Some(plain) => match String::from_utf8(plain) {
                                    Ok(text) => {
                                        events::emit(NodeEvent::MessageReceived { from, text })
                                    }
                                    Err(_) => eprintln!("[!] E2E-сообщение не в UTF-8 — отброшено"),
                                },
                                None => {
                                    eprintln!("[!] E2E-сообщение не расшифровалось — отброшено")
                                }
                            }
                        }
                    }
                } else {
                    // адресная доставка по маршруту; флуд — только если
                    // путь к получателю неизвестен
                    if !forward_towards(to, Some(session.session_id), &packet) {
                        send_to_online_sessions(&packet, Some(session.session_id));
                    }
                }
            }
            PacketKind::Route => {
                // анонс достижимости от соседа: запоминаем, через какую
                // сессию какие узлы достижимы (предпочитаем короткие пути)
                for (id, hops) in packet.route_entries()? {
                    if id == session.node_id {
                        continue;
                    }
                    let new_hops = hops.saturating_add(1);
                    if new_hops > MAX_ROUTE_HOPS {
                        continue;
                    }
                    let mut routes = routes().lock().unwrap();
                    let better = match routes.get(&id) {
                        Some(existing) => {
                            existing.session_id == session.session_id || new_hops < existing.hops
                        }
                        None => true,
                    };
                    if better {
                        routes.insert(
                            id,
                            Route {
                                session_id: session.session_id,
                                hops: new_hops,
                            },
                        );
                    }
                }
            }
            PacketKind::NeedFullHandshake => {
                // пир не знает наш DSA-ключ (короткий handshake не прошёл) —
                // отправляем полный повторно
                session.send(&session.build_handshake(true))?;
            }
            PacketKind::MyAddr => {
                // пир сообщил наш внешний адрес, каким видит его он
                let addr = packet.addr_parts()?;
                *session.external_addr.lock().unwrap() = Some(addr);
            }
            PacketKind::Punch => {
                let (from, target, punch_addr) = packet.punch_parts()?;
                if target == session.node_id {
                    // пробитие просят у нас
                    // 1. отвечаем своим внешним адресом — но только если
                    //    недавно сами не писали этому узлу (анти-пинг-понг)
                    if !punch_recent(from)
                        && let Some(ours) = my_external_addr()
                    {
                        punch_mark(from);
                        let reply = Packet::punch(session.node_id, from, &ours);
                        // ответ должен уйти именно запросившему — в том числе
                        // через ту же сессию, по которой пришёл запрос
                        if !forward_towards(from, None, &reply) {
                            send_to_online_sessions(&reply, None);
                        }
                    }
                    // 2. звоним на адрес просящего, если прямого соединения
                    // с ним ещё нет; успех — прямой путь, неудача — остаётся
                    // маршрут через mesh
                    if !has_direct_session(from) {
                        let node_id = session.node_id;
                        let identity = Arc::clone(&session.identity);
                        let listen_port = session.listen_port;
                        thread::spawn(move || {
                            if let Ok(stream) =
                                TcpStream::connect_timeout(&punch_addr, CONNECT_TIMEOUT)
                            {
                                let _ = stream.set_nodelay(true);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                                let _ = run_session(
                                    stream,
                                    node_id,
                                    identity,
                                    punch_addr,
                                    true,
                                    listen_port,
                                );
                            }
                        });
                    }
                } else {
                    // транзит: доставим адресно или флудом
                    if !forward_towards(target, Some(session.session_id), &packet) {
                        send_to_online_sessions(&packet, Some(session.session_id));
                    }
                }
            }
        }
    }
    Ok(SessionEnd::Closed)
}

/// Сигнал gossip-циклу «проснись немедленно» (смена сети).
static GOSSIP_KICK: AtomicBool = AtomicBool::new(false);

/// Смена сети (Wi-Fi <-> LTE, пробуждение): все TCP-сессии мертвы.
/// Рвём их сразу и будим gossip-цикл — переподключение за доли секунды
/// вместо ожидания таймаутов чтения (60 с) и интервала цикла (5 с).
/// Мобильное приложение вызывает это из callback'а изменения связности.
pub fn network_changed() {
    shutdown_all_sessions();
    peers::with_peers_mut(|t| t.release_all());
    GOSSIP_KICK.store(true, Ordering::Relaxed);
}

/// Интервал keepalive по возрасту сессии: свежие сессии пингуются
/// часто (отзывчивость), устоявшиеся — редко (батарея мобильных;
/// TCP-маппинг NAT живёт долго и без частых пакетов).
fn ping_interval(session_age: Duration) -> Duration {
    if session_age < Duration::from_secs(10) {
        PACKET_INTERVAL // 500 мс
    } else if session_age < Duration::from_secs(60) {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(25)
    }
}

/// Как часто освежаем анонсы маршрутизации.
const ROUTE_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(30);

/// Шлёт пакеты по текущему статусу сессии:
/// 0x1 prehandshake, 0x2/0x3 подстраховка handshake/sync, 0x4 ping.
/// Пинг адаптивный: интервал растёт с возрастом сессии, а при живом
/// входящем трафике пинг пропускается (пакеты пира уже держат NAT).
/// Выходит с ошибкой, когда пир недоступен.
fn packet_loop(session: &Arc<Session>) -> io::Result<()> {
    let created = std::time::Instant::now();
    let mut last_ping = std::time::Instant::now() - PACKET_INTERVAL;
    let mut last_announce = std::time::Instant::now();

    loop {
        let mut sleep = PACKET_INTERVAL;
        match session.status.get() {
            STATUS_PREHANDSHAKE => session.send(&Packet::pre_handshake(session.listen_port))?,
            // handshake/sync шлются по факту (ensure_*), тик лишь подстраховывает
            STATUS_HANDSHAKE => session.ensure_handshake_sent()?,
            STATUS_SYNC => session.ensure_sync_sent()?,
            STATUS_ONLINE => {
                sleep = Duration::from_millis(100); // гранулярность планировщика
                let interval = ping_interval(created.elapsed());

                if last_announce.elapsed() >= ROUTE_ANNOUNCE_INTERVAL {
                    let entries = build_route_announcement(session.node_id);
                    session.send(&Packet::route(&entries))?;
                    last_announce = std::time::Instant::now();
                }

                if last_ping.elapsed() >= interval {
                    // пир молчит дольше интервала? только тогда пингуем сами
                    let idle = session.last_recv.lock().unwrap().elapsed() >= interval;
                    if idle {
                        session.send(&Packet::ping(session.seq.load(Ordering::Relaxed)))?;
                    }
                    last_ping = std::time::Instant::now();
                }
            }
            _ => {}
        }
        thread::sleep(sleep);
    }
}

/// Принимает входящие соединения до флага stop.
pub fn start_listener(
    addr: SocketAddr,
    node_id: u64,
    identity: Arc<rize_security::Identity>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let listen_port = listener.local_addr()?.port();
    ensure_node_identity(&identity);
    events::emit(NodeEvent::Listening {
        addr: listener.local_addr()?.to_string(),
    });

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                let identity = Arc::clone(&identity);
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, node_id, identity, listen_port) {
                        eprintln!("connection error: {e:?}");
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => eprintln!("accept error: {e:?}"),
        }
    }
    Ok(())
}

fn handle_connection(
    s: TcpStream,
    node_id: u64,
    identity: Arc<rize_security::Identity>,
    listen_port: u16,
) -> io::Result<()> {
    let remote = s.peer_addr()?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.set_write_timeout(Some(Duration::from_secs(30)))?;

    run_session(s, node_id, identity, remote, false, listen_port)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::net::TcpListener;

    /// Пара соединённых сокетов на loopback.
    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn session(node_id: u64, outgoing: bool) -> (Arc<Session>, TcpStream) {
        let (client, peer_end) = tcp_pair();
        let remote = peer_end.peer_addr().unwrap();
        let identity = Arc::new(rize_security::Identity::generate());
        (
            Arc::new(Session::new(node_id, identity, outgoing, remote, 0, client).unwrap()),
            peer_end,
        )
    }

    #[test]
    fn ping_interval_grows_with_session_age() {
        assert_eq!(ping_interval(Duration::from_secs(0)), PACKET_INTERVAL);
        assert_eq!(ping_interval(Duration::from_secs(9)), PACKET_INTERVAL);
        assert_eq!(
            ping_interval(Duration::from_secs(10)),
            Duration::from_secs(5)
        );
        assert_eq!(
            ping_interval(Duration::from_secs(59)),
            Duration::from_secs(5)
        );
        assert_eq!(
            ping_interval(Duration::from_secs(60)),
            Duration::from_secs(25)
        );
        assert_eq!(
            ping_interval(Duration::from_secs(3600)),
            Duration::from_secs(25)
        );
    }

    #[test]
    fn status_starts_at_prehandshake() {
        assert_eq!(Status::new().get(), STATUS_PREHANDSHAKE);
    }

    #[test]
    fn status_only_moves_forward() {
        let status = Status::new();

        assert!(status.advance(STATUS_SYNC));
        assert_eq!(status.get(), STATUS_SYNC);

        // попытка отката игнорируется
        assert!(!status.advance(STATUS_HANDSHAKE));
        assert_eq!(status.get(), STATUS_SYNC);

        assert!(status.advance(STATUS_ONLINE));
        assert_eq!(status.get(), STATUS_ONLINE);
        // повторный переход в тот же статус — не изменение
        assert!(!status.advance(STATUS_ONLINE));
    }

    #[test]
    fn statuses_are_independent_per_session() {
        let first = Status::new();
        let second = Status::new();

        first.advance(STATUS_ONLINE);
        assert_eq!(first.get(), STATUS_ONLINE);
        // второй «пир» остался на своём начальном статусе
        assert_eq!(second.get(), STATUS_PREHANDSHAKE);
    }

    // Тесты claim_peer делят глобальный реестр на процесс —
    // каждый использует свой peer_id.

    #[test]
    fn claim_and_release_frees_slot() {
        let (s, _peer) = session(1, true);
        assert!(s.claim_peer(0x1001).unwrap());
        s.release();

        assert!(!registry().lock().unwrap().by_peer.contains_key(&0x1001));
    }

    #[test]
    fn duplicate_we_are_smaller_outgoing_wins() {
        // наш id меньше пира: выживает исходящее соединение
        let (incoming, _p1) = session(1, false);
        assert!(incoming.claim_peer(0x2002).unwrap());

        // исходящее вытесняет входящее
        let (outgoing, _p2) = session(1, true);
        assert!(outgoing.claim_peer(0x2002).unwrap());

        // а новое входящее — проигрывает
        let (incoming2, _p3) = session(1, false);
        assert!(!incoming2.claim_peer(0x2002).unwrap());
    }

    #[test]
    fn duplicate_peer_is_smaller_incoming_wins() {
        // пир меньше нас (0x3003 < 0x9999): выживает соединение,
        // открытое пиром (наше входящее)
        let (outgoing, _p1) = session(0x9999, true);
        assert!(outgoing.claim_peer(0x3003).unwrap());

        let (incoming, _p2) = session(0x9999, false);
        assert!(incoming.claim_peer(0x3003).unwrap());

        let (outgoing2, _p3) = session(0x9999, true);
        assert!(!outgoing2.claim_peer(0x3003).unwrap());
    }

    #[test]
    fn evicted_duplicate_socket_is_closed() {
        let (first, mut first_peer_end) = session(1, false);
        assert!(first.claim_peer(0x4004).unwrap());

        // исходящая сессия вытесняет первую (наш id меньше пира)
        let (second, _p) = session(1, true);
        assert!(second.claim_peer(0x4004).unwrap());

        // сокет вытесненной сессии закрыт: дальний конец видит EOF/ошибку
        first_peer_end
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 1];
        match first_peer_end.read(&mut buf) {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("ожидался EOF, прочитано {n} байт"),
        }
    }
}
