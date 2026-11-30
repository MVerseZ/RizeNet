use std::sync::{OnceLock, RwLock};

#[derive(Clone, Copy)]
pub struct State {
    pub chain_id: u32,
}

impl State {
    pub fn to_vec(self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4);
        buf.extend_from_slice(&self.chain_id.to_be_bytes());
        buf
    }
}

pub struct NetState {
    pub status: u8,
}

/// Статусы сетевого автомата. Переходы только вперёд:
/// PREHANDSHAKE -> HANDSHAKE -> SYNC -> ONLINE.
pub const STATUS_PREHANDSHAKE: u8 = 0x1;
pub const STATUS_HANDSHAKE: u8 = 0x2;
pub const STATUS_SYNC: u8 = 0x3;
pub const STATUS_ONLINE: u8 = 0x4;

// порядок статусов проверяется на этапе компиляции
const _: () = {
    assert!(STATUS_PREHANDSHAKE < STATUS_HANDSHAKE);
    assert!(STATUS_HANDSHAKE < STATUS_SYNC);
    assert!(STATUS_SYNC < STATUS_ONLINE);
};

static STATE: OnceLock<RwLock<State>> = OnceLock::new();

pub fn init(chain: u32) {
    STATE
        .set(RwLock::new(State { chain_id: chain }))
        .ok()
        .expect("state was initialized");
}

/// Чтение: много читателей одновременно
pub fn with_state<R>(f: impl FnOnce(&State) -> R) -> R {
    let guard = STATE.get().expect("State is nul").read().unwrap();
    f(&guard)
}

// Мутация: эксклюзивный доступ
// pub fn with_state_mut<R>(f: impl FnOnce(&mut State) -> R) -> R {
//     let mut guard = STATE.get().expect("State is nul").write().unwrap();
//     f(&mut guard)
// }

static NETWORK_STATE: OnceLock<RwLock<NetState>> = OnceLock::new();

pub fn init_network_state(s: u8) {
    NETWORK_STATE
        .set(RwLock::new(NetState { status: s }))
        .ok()
        .expect("Network state was initialized");
}

/// Чтение: много читателей одновременно
pub fn with_net_state<R>(f: impl FnOnce(&NetState) -> R) -> R {
    let guard = NETWORK_STATE
        .get()
        .expect("Network state is nul")
        .read()
        .unwrap();
    f(&guard)
}

/// Мутация: эксклюзивный доступ
pub fn with_net_state_mut<R>(f: impl FnOnce(&mut NetState) -> R) -> R {
    let mut guard = NETWORK_STATE
        .get()
        .expect("Network state is nul")
        .write()
        .unwrap();
    f(&mut guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Глобальные OnceLock живут на весь тестовый процесс, поэтому
    // каждый статик инициализируется ровно в одном тесте.

    #[test]
    fn state_init_and_read() {
        init(7);
        assert_eq!(with_state(|st| st.chain_id), 7);
    }

    #[test]
    fn state_to_vec_is_big_endian_chain_id() {
        let st = State {
            chain_id: 0x0102_0304,
        };
        assert_eq!(st.to_vec(), vec![0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn net_state_read_and_mutate() {
        init_network_state(0x1);
        assert_eq!(with_net_state(|st| st.status), 0x1);

        with_net_state_mut(|st| st.status = 0x3);
        assert_eq!(with_net_state(|st| st.status), 0x3);
    }
}
