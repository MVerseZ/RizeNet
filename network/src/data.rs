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

    pub fn sync(st: State) -> Self {
        Self::new(PacketKind::Sync, st.to_vec())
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

    /// chain_id из пакета Handshake.
    pub fn chain_id(&self) -> io::Result<u32> {
        if self.kind != PacketKind::Handshake {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chain_id вызван не для пакета Handshake",
            ));
        }
        let bytes: [u8; 4] = self.data.as_slice().try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Handshake: ожидается 4 байта chain_id, получено {}",
                    self.data.len()
                ),
            )
        })?;
        Ok(u32::from_be_bytes(bytes))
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
    fn pre_handshake_carries_unix_time() {
        let packet = Packet::pre_handshake();
        assert_eq!(packet.kind, PacketKind::PreHandShake);
        assert_eq!(packet.data.len(), 8);

        let ts = u64::from_be_bytes(packet.data[..].try_into().unwrap());
        // метка должна быть позже 2020-01-01
        assert!(ts > 1_577_836_800);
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
}
