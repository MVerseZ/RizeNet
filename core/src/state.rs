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
