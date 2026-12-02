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

/// Статусы сетевого автомата. Переходы только вперёд:
/// PREHANDSHAKE -> HANDSHAKE -> SYNC -> ONLINE.
/// Живут в сессии соединения (крейт network), а не глобально.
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

#[cfg(test)]
mod tests {
    use super::*;

    // Глобальный OnceLock живёт на весь тестовый процесс, поэтому
    // инициализируется ровно в одном тесте.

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
}
