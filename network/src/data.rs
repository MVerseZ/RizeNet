//! Структуры данных протокола rizeNet.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use core::state::State;

/// Маркер первого кадра соединения.
pub const HELLO: &[u8] = b"HELLO";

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

    /// Первый кадр нового соединения: представляемся пиру.
    pub fn handshake(node_id: u64) -> Self {
        Self::new(node_id, 0, HELLO.to_vec())
    }

    pub fn is_handshake(&self) -> bool {
        self.payload == HELLO
    }
}

/// Handshake — первое сообщение новому пиру.
#[derive(Debug)]
pub struct Handshake {
    pub node_id: u64,
    pub seq: u64,
    /// резерв под SHA-256; пока не считается
    #[allow(dead_code)]
    pub checksum: [u8; 32],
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

impl TryFrom<Frame> for Handshake {
    type Error = io::Error;

    fn try_from(frame: Frame) -> Result<Self, Self::Error> {
        if !frame.is_handshake() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "кадр не является handshake",
            ));
        }
        Ok(Self {
            node_id: frame.origin,
            seq: frame.seq,
            checksum: [0; 32],
        })
    }
}

impl From<Handshake> for Frame {
    fn from(h: Handshake) -> Self {
        Frame::new(h.node_id, h.seq, HELLO.to_vec())
    }
}

impl TryFrom<Frame> for Request {
    type Error = io::Error;

    fn try_from(frame: Frame) -> Result<Self, Self::Error> {
        if frame.is_handshake() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ожидался запрос, получен handshake",
            ));
        }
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

/// Тип пакета.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketKind {
    /// keep-alive, чтобы соединение не разрывалось; data = UNIX-time (u64 BE)
    PreHandShake = 0x01,
    Handshake = 0x02,
    Sync = 0x03,
}

impl Packet {
    pub fn new(kind: PacketKind, data: impl Into<Vec<u8>>) -> Self {
        Self {
            kind,
            data: data.into(),
        }
    }

    pub fn pre_handshake() -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self::new(PacketKind::PreHandShake, ts.to_be_bytes().to_vec())
    }

    pub fn handshake(st: State) -> Self {
        Self::new(PacketKind::Handshake, st.to_vec())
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
