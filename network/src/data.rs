//! Структуры данных протокола rizeNet.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{SystemTime, UNIX_EPOCH};

use rize_core::state::State;

/// Кадр — единица обмена по сети.
/// Заголовок на wire: `[origin u64][seq u64][payload_len u32]`, далее payload.
#[derive(Debug, Clone)]
pub struct Frame {
    /// id узла-отправителя
    pub origin: u64,
    /// номер сообщения у отправителя
    pub seq: u64,
    /// тело кадра
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(origin: u64, seq: u64, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            origin,
            seq,
            payload: payload.into(),
        }
    }
}

/// Request — кадр с запросом или данными от пира.
/// Вернётся в игру при синхронизации State.
#[allow(dead_code)]
#[derive(Debug)]
pub struct Request {
    pub node_id: u64,
    pub seq: u64,
    #[allow(dead_code)]
    pub checksum: [u8; 32],
    pub payload: Vec<u8>,
}

/// Response — ответ на запрос: тот же seq, payload отвечающего узла.
/// На wire не отличим от Request — тип определяется контекстом обмена.
#[derive(Debug)]
pub struct Response {
    pub node_id: u64,
    pub seq: u64,
    #[allow(dead_code)]
    pub checksum: [u8; 32],
    pub payload: Vec<u8>,
}

impl TryFrom<Frame> for Request {
    type Error = io::Error;

    fn try_from(frame: Frame) -> Result<Self, Self::Error> {
        Ok(Self {
            node_id: frame.origin,
            seq: frame.seq,
            checksum: [0; 32],
            payload: frame.payload,
        })
    }
}

impl From<Request> for Frame {
    fn from(r: Request) -> Self {
        Frame::new(r.node_id, r.seq, r.payload)
    }
}

impl Response {
    /// Построить ответ на запрос: seq сохраняем, node_id и payload — свои.
    /// Пригодится, когда появится логика ответов.
    #[allow(dead_code)]
    pub fn to(req: &Request, node_id: u64, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            node_id,
            seq: req.seq,
            checksum: [0; 32],
            payload: payload.into(),
        }
    }
}

impl From<Response> for Frame {
    fn from(r: Response) -> Self {
        Frame::new(r.node_id, r.seq, r.payload)
    }
}

/// Packet — полезная нагрузка кадра после handshake.
/// На wire: `[kind: u8][data]`.
#[derive(Debug, Clone)]
pub struct Packet {
    pub kind: PacketKind,
    pub data: Vec<u8>,
}

/// Аутентификация handshake: полная (с DSA-ключом) или короткая
/// (ключ пира берётся из кэша по его node_id).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeAuth<'a> {
    /// [dsa_pub][kem_pub][lt_kem_pub][signature]
    Full {
        dsa_pub: &'a [u8],
        kem_pub: &'a [u8],
        /// долгоживущий KEM-ключ — на него шифруются E2E-сообщения
        lt_kem_pub: &'a [u8],
        signature: &'a [u8],
    },
    /// [kem_pub][signature] — DSA и lt-KEM ключи из кэша
    Cached {
        kem_pub: &'a [u8],
        signature: &'a [u8],
    },
}

/// Тело сообщения: открытый текст или E2E-шифрованный блок.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageBody<'a> {
    /// flags 0x00 — открытый текст
    Plain(&'a str),
    /// flags 0x01 — зашифровано получателю, подписано автором
    E2e {
        /// автор (его node_id); у транзитных сообщений origin фрейма — ретранслятор
        from: u64,
        /// подпись автора над (id || to || from || capsule || ciphertext)
        signature: &'a [u8],
        /// KEM-капсула под долгоживущий ключ получателя
        capsule: &'a [u8],
        /// nonce + шифротекст
        ciphertext: &'a [u8],
    },
}

/// Тип пакета.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketKind {
    /// keep-alive, чтобы соединение не разрывалось; data = UNIX-time (u64 BE)
    PreHandShake = 0x01,
    Handshake = 0x02,
    Sync = 0x03,
    /// проверка живости; data = nonce (u64 BE)
    Ping = 0x04,
    /// ответ на ping; data = тот же nonce (u64 BE)
    Pong = 0x05,
    /// запрос списка известных пиров; data пустой
    GetPeers = 0x06,
    /// список пиров: [count u8] + count * ([ip: 4 байта][port: u16 BE])
    Peers = 0x07,
    /// Текстовое сообщение: [id: u128 BE][to: u64 BE][text utf8]
    Message = 0x08,
    /// Просьба прислать полный handshake (с DSA-ключом): у нас нет
    /// ключа пира в кэше для проверки короткого handshake
    NeedFullHandshake = 0x09,
    /// Анонс достижимости для маршрутизации: [count u16 BE] +
    /// count * ([node_id u64 BE][hops u8]) — «я могу доставить этим узлам»
    Route = 0x0A,
    /// Внешний адрес пира, как его видим мы: [ip 4][port u16 BE].
    /// Шлётся при выходе в online — основа hole punching.
    MyAddr = 0x0B,
    /// Запрос на пробитие NAT: [from u64][target u64][ip 4][port u16 BE].
    /// Маршрутизируется к target; получатель отвечает таким же пакетом
    /// и одновременно звонит на указанный адрес.
    Punch = 0x0C,
}

impl PacketKind {
    /// Человекочитаемое имя для логов и трассировки.
    pub fn name(self) -> &'static str {
        match self {
            PacketKind::PreHandShake => "prehandshake",
            PacketKind::Handshake => "handshake",
            PacketKind::Sync => "sync",
            PacketKind::Ping => "ping",
            PacketKind::Pong => "pong",
            PacketKind::GetPeers => "get_peers",
            PacketKind::Peers => "peers",
            PacketKind::Message => "message",
            PacketKind::NeedFullHandshake => "need_full_handshake",
            PacketKind::Route => "route",
            PacketKind::MyAddr => "my_addr",
            PacketKind::Punch => "punch",
        }
    }
}

impl Packet {
    pub fn new(kind: PacketKind, data: impl Into<Vec<u8>>) -> Self {
        Self {
            kind,
            data: data.into(),
        }
    }

    pub fn pre_handshake(listen_port: u16) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut data = Vec::with_capacity(10);
        data.extend_from_slice(&ts.to_be_bytes());
        // свой listen-порт: пир сможет сопоставить входящее соединение
        // с записью в таблице (и оживить её, если пир был Dead)
        data.extend_from_slice(&listen_port.to_be_bytes());
        Self::new(PacketKind::PreHandShake, data)
    }

    /// Listen-порт из пакета PreHandShake; None — пир его не сообщил
    /// (короткий пакет из 8 байт: только UNIX-time).
    pub fn listen_port(&self) -> Option<u16> {
        if self.kind != PacketKind::PreHandShake || self.data.len() < 10 {
            return None;
        }
        Some(u16::from_be_bytes(self.data[8..10].try_into().unwrap()))
    }

    pub fn handshake(st: State) -> Self {
        Self::new(PacketKind::Handshake, st.to_vec())
    }

    /// Полный подписанный handshake:
    /// [chain_id u32][0x01][dsa_len u16 BE][dsa_pub][kem_len u16 BE][kem_pub]
    /// [lt_kem_len u16 BE][lt_kem_pub][signature].
    /// Подпись ML-DSA покрывает kem_pub || lt_kem_pub.
    pub fn handshake_full(
        st: State,
        dsa_pub: &[u8],
        kem_pub: &[u8],
        lt_kem_pub: &[u8],
        signature: &[u8],
    ) -> Self {
        let mut data = st.to_vec();
        data.push(0x01);
        data.extend_from_slice(&(dsa_pub.len() as u16).to_be_bytes());
        data.extend_from_slice(dsa_pub);
        data.extend_from_slice(&(kem_pub.len() as u16).to_be_bytes());
        data.extend_from_slice(kem_pub);
        data.extend_from_slice(&(lt_kem_pub.len() as u16).to_be_bytes());
        data.extend_from_slice(lt_kem_pub);
        data.extend_from_slice(signature);
        Self::new(PacketKind::Handshake, data)
    }

    /// Короткий handshake для пира, у которого наш DSA-ключ уже в кэше:
    /// [chain_id u32][0x02][kem_len u16 BE][kem_pub][signature].
    /// Экономит ~2,6 КБ на рукопожатие.
    pub fn handshake_cached(st: State, kem_pub: &[u8], signature: &[u8]) -> Self {
        let mut data = st.to_vec();
        data.push(0x02);
        data.extend_from_slice(&(kem_pub.len() as u16).to_be_bytes());
        data.extend_from_slice(kem_pub);
        data.extend_from_slice(signature);
        Self::new(PacketKind::Handshake, data)
    }

    /// Разбор подписанного handshake. None — handshake без
    /// аутентификации (только chain_id) или битая раскладка.
    pub fn handshake_auth(&self) -> Option<HandshakeAuth<'_>> {
        if self.kind != PacketKind::Handshake {
            return None;
        }
        let (&mode, rest) = self.data.get(4..)?.split_first()?;
        match mode {
            0x01 => {
                let (dsa_len_bytes, rest) = rest.split_first_chunk::<2>()?;
                let dsa_len = u16::from_be_bytes(*dsa_len_bytes) as usize;
                let (dsa_pub, rest) = rest.split_at_checked(dsa_len)?;
                let (kem_len_bytes, rest) = rest.split_first_chunk::<2>()?;
                let kem_len = u16::from_be_bytes(*kem_len_bytes) as usize;
                let (kem_pub, rest) = rest.split_at_checked(kem_len)?;
                let (lt_len_bytes, rest) = rest.split_first_chunk::<2>()?;
                let lt_len = u16::from_be_bytes(*lt_len_bytes) as usize;
                let (lt_kem_pub, signature) = rest.split_at_checked(lt_len)?;
                if signature.is_empty() {
                    return None;
                }
                Some(HandshakeAuth::Full {
                    dsa_pub,
                    kem_pub,
                    lt_kem_pub,
                    signature,
                })
            }
            0x02 => {
                let (kem_len_bytes, rest) = rest.split_first_chunk::<2>()?;
                let kem_len = u16::from_be_bytes(*kem_len_bytes) as usize;
                let (kem_pub, signature) = rest.split_at_checked(kem_len)?;
                if signature.is_empty() {
                    return None;
                }
                Some(HandshakeAuth::Cached { kem_pub, signature })
            }
            _ => None,
        }
    }

    pub fn sync(st: State) -> Self {
        Self::new(PacketKind::Sync, st.to_vec())
    }

    /// Sync с KEM-капсулой: [chain_id u32][capsule] — общий секрет,
    /// зашифрованный публичным ключом пира.
    pub fn sync_capsule(st: State, capsule: &[u8]) -> Self {
        let mut data = st.to_vec();
        data.extend_from_slice(capsule);
        Self::new(PacketKind::Sync, data)
    }

    /// KEM-капсула из пакета Sync; None — пир без шифрования.
    pub fn kem_capsule(&self) -> Option<&[u8]> {
        if self.kind == PacketKind::Sync && self.data.len() > 4 {
            Some(&self.data[4..])
        } else {
            None
        }
    }

    pub fn ping(nonce: u64) -> Self {
        Self::new(PacketKind::Ping, nonce.to_be_bytes().to_vec())
    }

    pub fn pong(nonce: u64) -> Self {
        Self::new(PacketKind::Pong, nonce.to_be_bytes().to_vec())
    }

    pub fn get_peers() -> Self {
        Self::new(PacketKind::GetPeers, Vec::new())
    }

    /// Список пиров; в кадр попадают только IPv4-адреса.
    pub fn peers(addrs: &[SocketAddr]) -> Self {
        let mut data = Vec::new();
        let mut count = 0u8;
        for addr in addrs {
            if let SocketAddr::V4(a) = addr {
                data.extend_from_slice(&a.ip().octets());
                data.extend_from_slice(&a.port().to_be_bytes());
                count += 1;
            }
        }
        let mut buf = Vec::with_capacity(1 + data.len());
        buf.push(count);
        buf.extend_from_slice(&data);
        Self::new(PacketKind::Peers, buf)
    }

    /// Разбор data пакета Peers обратно в список адресов.
    pub fn peer_list(&self) -> io::Result<Vec<SocketAddr>> {
        if self.kind != PacketKind::Peers {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer_list вызван не для пакета Peers",
            ));
        }
        let (&count, rest) = self.data.split_first().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "пустой data пакета Peers")
        })?;
        if rest.len() != count as usize * 6 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Peers: {} записей, но {} байт данных", count, rest.len()),
            ));
        }
        Ok(rest
            .as_chunks::<6>()
            .0
            .iter()
            .map(|c| {
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(c[0], c[1], c[2], c[3]),
                    u16::from_be_bytes([c[4], c[5]]),
                ))
            })
            .collect())
    }

    /// Nonce из пакета Ping/Pong.
    pub fn nonce(&self) -> io::Result<u64> {
        if self.kind != PacketKind::Ping && self.kind != PacketKind::Pong {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "nonce вызван не для пакета Ping/Pong",
            ));
        }
        let bytes: [u8; 8] = self.data.as_slice().try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Ping/Pong: ожидается 8 байт nonce, получено {}",
                    self.data.len()
                ),
            )
        })?;
        Ok(u64::from_be_bytes(bytes))
    }

    /// Внешний адрес пира, как его видим мы (для hole punching).
    pub fn my_addr(addr: &SocketAddr) -> Self {
        let SocketAddr::V4(v4) = addr else {
            return Self::new(PacketKind::MyAddr, Vec::new());
        };
        let mut data = Vec::with_capacity(6);
        data.extend_from_slice(&v4.ip().octets());
        data.extend_from_slice(&v4.port().to_be_bytes());
        Self::new(PacketKind::MyAddr, data)
    }

    /// Разбор MyAddr: внешний адрес.
    pub fn addr_parts(&self) -> io::Result<SocketAddr> {
        if self.kind != PacketKind::MyAddr || self.data.len() != 6 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "addr_parts: ожидается MyAddr с 6 байтами",
            ));
        }
        Ok(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(self.data[0], self.data[1], self.data[2], self.data[3]),
            u16::from_be_bytes([self.data[4], self.data[5]]),
        )))
    }

    /// Запрос на пробитие NAT: кто просит, к кому, и внешний адрес
    /// просящего, на который нужно звонить.
    /// Формат: [from u64][target u64][ip 4][port u16 BE] = 22 байта.
    pub fn punch(from: u64, target: u64, addr: &SocketAddr) -> Self {
        let SocketAddr::V4(v4) = addr else {
            return Self::new(PacketKind::Punch, Vec::new());
        };
        let mut data = Vec::with_capacity(22);
        data.extend_from_slice(&from.to_be_bytes());
        data.extend_from_slice(&target.to_be_bytes());
        data.extend_from_slice(&v4.ip().octets());
        data.extend_from_slice(&v4.port().to_be_bytes());
        Self::new(PacketKind::Punch, data)
    }

    /// Разбор Punch: (кто просит, к кому, внешний адрес просящего).
    pub fn punch_parts(&self) -> io::Result<(u64, u64, SocketAddr)> {
        if self.kind != PacketKind::Punch || self.data.len() != 22 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "punch_parts: ожидается Punch с 22 байтами",
            ));
        }
        let from = u64::from_be_bytes(self.data[..8].try_into().unwrap());
        let target = u64::from_be_bytes(self.data[8..16].try_into().unwrap());
        let addr = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(self.data[16], self.data[17], self.data[18], self.data[19]),
            u16::from_be_bytes([self.data[20], self.data[21]]),
        ));
        Ok((from, target, addr))
    }

    /// Анонс достижимости: список (node_id, hops) — «этим узлам я
    /// могу доставить за hops хопов». Основа маршрутизации mesh.
    pub fn route(entries: &[(u64, u8)]) -> Self {
        let mut data = Vec::with_capacity(2 + entries.len() * 9);
        data.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        for (node_id, hops) in entries {
            data.extend_from_slice(&node_id.to_be_bytes());
            data.push(*hops);
        }
        Self::new(PacketKind::Route, data)
    }

    /// Разбор анонса достижимости: список (node_id, hops).
    pub fn route_entries(&self) -> io::Result<Vec<(u64, u8)>> {
        if self.kind != PacketKind::Route {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "route_entries вызван не для пакета Route",
            ));
        }
        let (count_bytes, rest) = self
            .data
            .split_first_chunk::<2>()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Route: нет count"))?;
        let count = u16::from_be_bytes(*count_bytes) as usize;
        if rest.len() != count * 9 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Route: {count} записей, но {} байт данных", rest.len()),
            ));
        }
        Ok(rest
            .as_chunks::<9>()
            .0
            .iter()
            .map(|c| (u64::from_be_bytes(c[..8].try_into().unwrap()), c[8]))
            .collect())
    }

    /// Текстовое сообщение конкретному пиру (`to` — его node_id).
    /// id уникален — для дедупликации при ретрансляции по mesh.
    /// Формат: [id u128][to u64][flags 0x00][текст utf8].
    pub fn message(id: u128, to: u64, text: &str) -> Self {
        let mut data = Vec::with_capacity(25 + text.len());
        data.extend_from_slice(&id.to_be_bytes());
        data.extend_from_slice(&to.to_be_bytes());
        data.push(0x00);
        data.extend_from_slice(text.as_bytes());
        Self::new(PacketKind::Message, data)
    }

    /// E2E-сообщение: тело зашифровано долгоживущим KEM-ключом
    /// получателя и подписано автором; ретрансляторы видят только `to`.
    /// Формат: [id u128][to u64][0x01][from u64][sig_len u16][sig]
    /// [capsule_len u16][capsule][nonce+шифротекст].
    pub fn message_e2e(
        id: u128,
        to: u64,
        from: u64,
        signature: &[u8],
        capsule: &[u8],
        ciphertext: &[u8],
    ) -> Self {
        let mut data = Vec::new();
        data.extend_from_slice(&id.to_be_bytes());
        data.extend_from_slice(&to.to_be_bytes());
        data.push(0x01);
        data.extend_from_slice(&from.to_be_bytes());
        data.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        data.extend_from_slice(signature);
        data.extend_from_slice(&(capsule.len() as u16).to_be_bytes());
        data.extend_from_slice(capsule);
        data.extend_from_slice(ciphertext);
        Self::new(PacketKind::Message, data)
    }

    /// Разбор пакета Message.
    pub fn message_parts(&self) -> io::Result<(u128, u64, MessageBody<'_>)> {
        if self.kind != PacketKind::Message {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message_parts вызван не для пакета Message",
            ));
        }
        if self.data.len() < 25 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Message: ожидается минимум 25 байт (id + to + flags), получено {}",
                    self.data.len()
                ),
            ));
        }
        let id = u128::from_be_bytes(self.data[..16].try_into().unwrap());
        let to = u64::from_be_bytes(self.data[16..24].try_into().unwrap());
        let rest = &self.data[25..];
        let body = match self.data[24] {
            0x00 => MessageBody::Plain(std::str::from_utf8(rest).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Message: текст не в UTF-8")
            })?),
            0x01 => {
                let bad = |what: &str| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("E2E Message: {what}"))
                };
                if rest.len() < 8 {
                    return Err(bad("нет from"));
                }
                let from = u64::from_be_bytes(rest[..8].try_into().unwrap());
                let rest = &rest[8..];
                let (sig_len_bytes, rest) = rest
                    .split_first_chunk::<2>()
                    .ok_or_else(|| bad("нет sig_len"))?;
                let sig_len = u16::from_be_bytes(*sig_len_bytes) as usize;
                let (signature, rest) = rest
                    .split_at_checked(sig_len)
                    .ok_or_else(|| bad("битая подпись"))?;
                let (cap_len_bytes, rest) = rest
                    .split_first_chunk::<2>()
                    .ok_or_else(|| bad("нет capsule_len"))?;
                let cap_len = u16::from_be_bytes(*cap_len_bytes) as usize;
                let (capsule, ciphertext) = rest
                    .split_at_checked(cap_len)
                    .ok_or_else(|| bad("битая капсула"))?;
                MessageBody::E2e {
                    from,
                    signature,
                    capsule,
                    ciphertext,
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Message: неизвестные flags {other:#x}"),
                ));
            }
        };
        Ok((id, to, body))
    }

    /// chain_id из пакета Handshake (первые 4 байта; дальше может идти
    /// KEM-ключ — см. kem_public_key).
    pub fn chain_id(&self) -> io::Result<u32> {
        if self.kind != PacketKind::Handshake {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chain_id вызван не для пакета Handshake",
            ));
        }
        if self.data.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Handshake: ожидается минимум 4 байта chain_id, получено {}",
                    self.data.len()
                ),
            ));
        }
        Ok(u32::from_be_bytes(self.data[..4].try_into().unwrap()))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1 + self.data.len());
        buf.push(self.kind as u8);
        buf.extend_from_slice(&self.data);
        buf
    }

    pub fn decode(payload: &[u8]) -> io::Result<Self> {
        let (&kind_byte, data) = payload
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "пустой payload пакета"))?;
        let kind = match kind_byte {
            0x01 => PacketKind::PreHandShake,
            0x02 => PacketKind::Handshake,
            0x03 => PacketKind::Sync,
            0x04 => PacketKind::Ping,
            0x05 => PacketKind::Pong,
            0x06 => PacketKind::GetPeers,
            0x07 => PacketKind::Peers,
            0x08 => PacketKind::Message,
            0x09 => PacketKind::NeedFullHandshake,
            0x0A => PacketKind::Route,
            0x0B => PacketKind::MyAddr,
            0x0C => PacketKind::Punch,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("неизвестный тип пакета: 0x{other:02x}"),
                ));
            }
        };
        Ok(Self {
            kind,
            data: data.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrip_all_kinds() {
        for kind in [
            PacketKind::PreHandShake,
            PacketKind::Handshake,
            PacketKind::Sync,
            PacketKind::Ping,
            PacketKind::Pong,
            PacketKind::GetPeers,
            PacketKind::Peers,
            PacketKind::Message,
            PacketKind::NeedFullHandshake,
            PacketKind::Route,
            PacketKind::MyAddr,
            PacketKind::Punch,
        ] {
            let packet = Packet::new(kind, vec![1, 2, 3]);
            let decoded = Packet::decode(&packet.encode()).unwrap();
            assert_eq!(decoded.kind, kind);
            assert_eq!(decoded.data, vec![1, 2, 3]);
        }
    }

    #[test]
    fn decode_empty_payload_is_error() {
        assert!(Packet::decode(&[]).is_err());
    }

    #[test]
    fn decode_unknown_kind_is_error() {
        let err = Packet::decode(&[0x7f]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn pre_handshake_carries_unix_time_and_port() {
        let packet = Packet::pre_handshake(9091);
        assert_eq!(packet.kind, PacketKind::PreHandShake);
        assert_eq!(packet.data.len(), 10);

        let ts = u64::from_be_bytes(packet.data[..8].try_into().unwrap());
        // метка должна быть позже 2020-01-01
        assert!(ts > 1_577_836_800);
        assert_eq!(packet.listen_port(), Some(9091));
    }

    #[test]
    fn listen_port_none_for_legacy_packet() {
        // старый 8-байтовый prehandshake без порта
        let packet = Packet::new(PacketKind::PreHandShake, 0u64.to_be_bytes().to_vec());
        assert_eq!(packet.listen_port(), None);
        // не тот kind
        assert_eq!(Packet::get_peers().listen_port(), None);
    }

    #[test]
    fn handshake_and_sync_carry_state() {
        let st = State { chain_id: 42 };

        let handshake = Packet::handshake(st);
        assert_eq!(handshake.kind, PacketKind::Handshake);
        assert_eq!(handshake.data, 42u32.to_be_bytes());
        assert_eq!(handshake.chain_id().unwrap(), 42);

        let sync = Packet::sync(st);
        assert_eq!(sync.kind, PacketKind::Sync);
        assert_eq!(sync.data, 42u32.to_be_bytes());
    }

    #[test]
    fn chain_id_rejects_wrong_kind_and_length() {
        assert!(Packet::sync(State { chain_id: 1 }).chain_id().is_err());
        assert!(
            Packet::new(PacketKind::Handshake, vec![1, 2])
                .chain_id()
                .is_err()
        );
        // подписанный handshake: chain_id читается из первых 4 байт
        let packet = Packet::handshake_full(State { chain_id: 7 }, b"dsa", b"kem", b"lt", b"sig");
        assert_eq!(packet.chain_id().unwrap(), 7);
    }

    #[test]
    fn handshake_auth_roundtrip() {
        // полный формат
        let packet = Packet::handshake_full(
            State { chain_id: 1 },
            b"pub-key",
            b"kem-key",
            b"lt-kem-key",
            b"signature",
        );
        match packet.handshake_auth() {
            Some(HandshakeAuth::Full {
                dsa_pub,
                kem_pub,
                lt_kem_pub,
                signature,
            }) => {
                assert_eq!(dsa_pub, b"pub-key");
                assert_eq!(kem_pub, b"kem-key");
                assert_eq!(lt_kem_pub, b"lt-kem-key");
                assert_eq!(signature, b"signature");
            }
            other => panic!("ожидался Full, получено {other:?}"),
        }

        // короткий формат
        let packet = Packet::handshake_cached(State { chain_id: 1 }, b"kem-key", b"sig");
        match packet.handshake_auth() {
            Some(HandshakeAuth::Cached { kem_pub, signature }) => {
                assert_eq!(kem_pub, b"kem-key");
                assert_eq!(signature, b"sig");
            }
            other => panic!("ожидался Cached, получено {other:?}"),
        }

        // handshake без аутентификации
        assert!(
            Packet::handshake(State { chain_id: 1 })
                .handshake_auth()
                .is_none()
        );
        // битая раскладка: длина dsa больше данных
        let mut bad = 1u32.to_be_bytes().to_vec();
        bad.push(0x01);
        bad.extend_from_slice(&999u16.to_be_bytes());
        bad.extend_from_slice(b"short");
        assert!(
            Packet::new(PacketKind::Handshake, bad)
                .handshake_auth()
                .is_none()
        );
        // неизвестный режим
        let mut unknown = 1u32.to_be_bytes().to_vec();
        unknown.push(0x7F);
        assert!(
            Packet::new(PacketKind::Handshake, unknown)
                .handshake_auth()
                .is_none()
        );
        // не тот kind
        assert!(Packet::get_peers().handshake_auth().is_none());
    }

    #[test]
    fn request_frame_roundtrip() {
        let frame = Frame::new(7, 9, vec![1, 2]);
        let req = Request::try_from(frame).unwrap();
        assert_eq!(req.node_id, 7);
        assert_eq!(req.seq, 9);
        assert_eq!(req.payload, vec![1, 2]);

        let frame = Frame::from(req);
        assert_eq!(frame.origin, 7);
        assert_eq!(frame.seq, 9);
        assert_eq!(frame.payload, vec![1, 2]);
    }

    #[test]
    fn response_to_echoes_seq_with_own_identity() {
        let req = Request {
            node_id: 1,
            seq: 5,
            checksum: [0; 32],
            payload: vec![],
        };
        let resp = Response::to(&req, 2, vec![9]);
        assert_eq!(resp.seq, 5); // seq запроса сохраняется
        assert_eq!(resp.node_id, 2); // node_id — отвечающего
        assert_eq!(resp.payload, vec![9]);
    }

    #[test]
    fn ping_pong_nonce_roundtrip() {
        let ping = Packet::ping(0xDEAD_BEEF);
        assert_eq!(ping.kind, PacketKind::Ping);
        assert_eq!(ping.nonce().unwrap(), 0xDEAD_BEEF);

        let pong = Packet::pong(42);
        assert_eq!(pong.kind, PacketKind::Pong);
        assert_eq!(pong.nonce().unwrap(), 42);
    }

    #[test]
    fn nonce_rejects_wrong_kind_and_length() {
        assert!(Packet::sync(State { chain_id: 1 }).nonce().is_err());
        assert!(Packet::new(PacketKind::Ping, vec![1, 2]).nonce().is_err());
    }

    #[test]
    fn peers_roundtrip() {
        let addrs: Vec<SocketAddr> = vec![
            "127.0.0.1:9091".parse().unwrap(),
            "10.0.0.1:8080".parse().unwrap(),
        ];
        let packet = Packet::peers(&addrs);
        assert_eq!(packet.kind, PacketKind::Peers);
        assert_eq!(packet.data[0], 2); // count
        assert_eq!(packet.peer_list().unwrap(), addrs);
    }

    #[test]
    fn peers_skips_ipv6() {
        let addrs: Vec<SocketAddr> = vec![
            "127.0.0.1:9091".parse().unwrap(),
            "[::1]:9091".parse().unwrap(),
        ];
        let packet = Packet::peers(&addrs);
        assert_eq!(packet.peer_list().unwrap().len(), 1);
    }

    #[test]
    fn peer_list_rejects_bad_data() {
        // count говорит 2, а байт только на одну запись
        let packet = Packet::new(PacketKind::Peers, vec![2, 127, 0, 0, 1, 0x23, 0x83]);
        assert!(packet.peer_list().is_err());
        // пустой data
        assert!(
            Packet::new(PacketKind::Peers, Vec::new())
                .peer_list()
                .is_err()
        );
        // не тот kind
        assert!(Packet::get_peers().peer_list().is_err());
    }

    #[test]
    fn get_peers_has_empty_data() {
        let packet = Packet::get_peers();
        assert_eq!(packet.kind, PacketKind::GetPeers);
        assert!(packet.data.is_empty());
    }

    #[test]
    fn my_addr_and_punch_roundtrip() {
        let addr: SocketAddr = "203.0.113.7:4567".parse().unwrap();

        let packet = Packet::my_addr(&addr);
        assert_eq!(packet.addr_parts().unwrap(), addr);

        let packet = Packet::punch(0xAAA, 0xBBB, &addr);
        let (from, target, got_addr) = packet.punch_parts().unwrap();
        assert_eq!((from, target), (0xAAA, 0xBBB));
        assert_eq!(got_addr, addr);

        // битые длины
        assert!(
            Packet::new(PacketKind::MyAddr, vec![1, 2])
                .addr_parts()
                .is_err()
        );
        assert!(
            Packet::new(PacketKind::Punch, vec![1; 10])
                .punch_parts()
                .is_err()
        );
    }

    #[test]
    fn route_roundtrip() {
        let packet = Packet::route(&[(0xAA, 1), (0xBB, 3)]);
        let entries = packet.route_entries().unwrap();
        assert_eq!(entries, vec![(0xAA, 1), (0xBB, 3)]);

        // пустой анонс валиден
        assert!(Packet::route(&[]).route_entries().unwrap().is_empty());
        // битая длина
        assert!(
            Packet::new(PacketKind::Route, vec![0, 2, 1, 2, 3])
                .route_entries()
                .is_err()
        );
        // не тот kind
        assert!(Packet::get_peers().route_entries().is_err());
    }

    #[test]
    fn message_roundtrip() {
        let packet = Packet::message(0xDEAD_BEEF_CAFE, 0xABCD, "привет, mesh!");
        assert_eq!(packet.kind, PacketKind::Message);

        let (id, to, body) = packet.message_parts().unwrap();
        assert_eq!(id, 0xDEAD_BEEF_CAFE);
        assert_eq!(to, 0xABCD);
        assert_eq!(body, MessageBody::Plain("привет, mesh!"));
    }

    #[test]
    fn message_e2e_roundtrip() {
        let packet = Packet::message_e2e(7, 8, 9, b"sig", b"capsule", b"ciphertext");
        let (id, to, body) = packet.message_parts().unwrap();
        assert_eq!((id, to), (7, 8));
        match body {
            MessageBody::E2e {
                from,
                signature,
                capsule,
                ciphertext,
            } => {
                assert_eq!(from, 9);
                assert_eq!(signature, b"sig");
                assert_eq!(capsule, b"capsule");
                assert_eq!(ciphertext, b"ciphertext");
            }
            other => panic!("ожидался E2e, получено {other:?}"),
        }
    }

    #[test]
    fn message_parts_rejects_bad_data() {
        // не тот kind
        assert!(Packet::get_peers().message_parts().is_err());
        // короче 25 байт (id + to + flags)
        assert!(
            Packet::new(PacketKind::Message, vec![1, 2, 3])
                .message_parts()
                .is_err()
        );
        // plaintext не в UTF-8
        let mut data = 1u128.to_be_bytes().to_vec();
        data.extend_from_slice(&2u64.to_be_bytes());
        data.push(0x00);
        data.push(0xFF);
        assert!(
            Packet::new(PacketKind::Message, data.clone())
                .message_parts()
                .is_err()
        );
        // неизвестные flags
        let mut unknown = 1u128.to_be_bytes().to_vec();
        unknown.extend_from_slice(&2u64.to_be_bytes());
        unknown.push(0x7F);
        unknown.extend_from_slice(b"body");
        assert!(
            Packet::new(PacketKind::Message, unknown)
                .message_parts()
                .is_err()
        );
        // E2E с битой раскладкой
        let mut e2e = 1u128.to_be_bytes().to_vec();
        e2e.extend_from_slice(&2u64.to_be_bytes());
        e2e.push(0x01);
        e2e.extend_from_slice(&3u64.to_be_bytes());
        e2e.extend_from_slice(&999u16.to_be_bytes()); // sig_len больше данных
        assert!(
            Packet::new(PacketKind::Message, e2e)
                .message_parts()
                .is_err()
        );
    }
}
