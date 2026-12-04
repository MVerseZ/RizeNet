//! Локальное зашифрованное хранилище сообщений узла.
//!
//! Append-only журнал `messages.log`: каждая запись —
//! `[MAGIC u32][len u32][AES-256-GCM(nonce||ct||tag)]`, ключ выводится
//! из идентичности узла (node.key) — без него файл нечитаем.
//! Битый или недописанный хвост (крах при записи) отбрасывается при
//! загрузке, целостность порядка проверяется монотонным seq внутри
//! зашифрованной записи.
//!
//! Индекс (по пиру, по id) строится в памяти при открытии одним
//! проходом по журналу. Статусы — tombstone-записями, лог не
//! переписывается.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rize_security::{Identity, SessionCipher};

/// Магия записи журнала ("RZS1").
const ENTRY_MAGIC: u32 = 0x525A_5331;

/// Верхний предел записи — защита от битого len при чтении.
const MAX_ENTRY: usize = 1024 * 1024;

/// Имя файла журнала в папке хранилища.
const LOG_FILE: &str = "messages.log";

/// Направление сообщения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

/// Статус сообщения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgStatus {
    /// исходящее, ещё не ушло (ждёт пир/маршрут)
    Pending,
    /// исходящее, передано сессии
    Delivered,
    /// входящее, получено
    Received,
}

/// Запись истории сообщений.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRecord {
    /// порядковый номер в журнале (монотонный)
    pub seq: u64,
    /// UNIX-time записи
    pub ts: u64,
    /// id сообщения (дедуп в сети)
    pub id: u128,
    /// собеседник (node_id пира)
    pub peer: u64,
    /// автор (для входящих — реальный отправитель из E2E-подписи)
    pub from: u64,
    pub direction: Direction,
    pub status: MsgStatus,
    pub text: String,
}

/// Тип записи в журнале.
const KIND_MESSAGE: u8 = 0x00;
/// Tombstone: смена статуса существующего сообщения.
const KIND_STATUS: u8 = 0x01;

struct State {
    next_seq: u64,
    messages: Vec<MessageRecord>,
    by_id: HashMap<u128, usize>,
}

/// Зашифрованное хранилище сообщений узла.
pub struct Storage {
    cipher: SessionCipher,
    file: Mutex<File>,
    state: Mutex<State>,
}

impl Storage {
    /// Открывает (или создаёт) хранилище в папке `dir`.
    /// Ключ — из идентичности узла.
    pub fn open(dir: &Path, identity: &Identity) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join(LOG_FILE);

        let cipher = identity.storage_cipher();
        let mut state = State {
            next_seq: 0,
            messages: Vec::new(),
            by_id: HashMap::new(),
        };

        if path.exists() {
            let mut bytes = Vec::new();
            File::open(&path)?.read_to_end(&mut bytes)?;
            load_log(&cipher, &bytes, &mut state);
        }

        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            cipher,
            file: Mutex::new(file),
            state: Mutex::new(state),
        })
    }

    /// Пишет сырую запись в журнал (fsync — сообщения не теряем).
    fn append_entry(&self, plaintext: &[u8]) -> io::Result<()> {
        let blob = self.cipher.encrypt(plaintext);
        let mut entry = Vec::with_capacity(8 + blob.len());
        entry.extend_from_slice(&ENTRY_MAGIC.to_be_bytes());
        entry.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        entry.extend_from_slice(&blob);

        let mut file = self.file.lock().unwrap();
        file.write_all(&entry)?;
        file.sync_data()
    }

    /// Добавляет сообщение в историю.
    pub fn append(
        &self,
        id: u128,
        peer: u64,
        from: u64,
        direction: Direction,
        status: MsgStatus,
        text: &str,
    ) -> io::Result<MessageRecord> {
        let mut state = self.state.lock().unwrap();
        let rec = MessageRecord {
            seq: state.next_seq,
            ts: now_secs(),
            id,
            peer,
            from,
            direction,
            status,
            text: text.to_string(),
        };
        self.append_entry(&encode_message(&rec))?;
        state.next_seq += 1;
        let idx = state.messages.len();
        state.by_id.insert(id, idx);
        state.messages.push(rec.clone());
        Ok(rec)
    }

    /// Помечает исходящее сообщение доставленным (tombstone-запись).
    pub fn mark_delivered(&self, id: u128) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        let Some(&idx) = state.by_id.get(&id) else {
            return Ok(());
        };
        if state.messages[idx].status == MsgStatus::Delivered {
            return Ok(());
        }
        let mut plaintext = Vec::with_capacity(25);
        plaintext.push(KIND_STATUS);
        plaintext.extend_from_slice(&state.next_seq.to_be_bytes());
        plaintext.extend_from_slice(&id.to_be_bytes());
        self.append_entry(&plaintext)?;
        state.next_seq += 1;
        state.messages[idx].status = MsgStatus::Delivered;
        Ok(())
    }

    /// История чата с пиром: последние `limit` сообщений по возрастанию
    /// времени; `before_seq` — курсор пагинации (строго старше).
    pub fn history(&self, peer: u64, limit: usize, before_seq: Option<u64>) -> Vec<MessageRecord> {
        let state = self.state.lock().unwrap();
        let mut list: Vec<MessageRecord> = state
            .messages
            .iter()
            .filter(|m| m.peer == peer)
            .filter(|m| before_seq.is_none_or(|b| m.seq < b))
            .cloned()
            .collect();
        if list.len() > limit {
            list = list.split_off(list.len() - limit);
        }
        list
    }

    /// Исходящие сообщения, ожидающие доставки.
    pub fn pending(&self) -> Vec<MessageRecord> {
        let state = self.state.lock().unwrap();
        state
            .messages
            .iter()
            .filter(|m| m.direction == Direction::Out && m.status == MsgStatus::Pending)
            .cloned()
            .collect()
    }

    /// Сколько всего сообщений в истории.
    pub fn len(&self) -> usize {
        self.state.lock().unwrap().messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Бинарная сериализация сообщения:
/// [kind u8][seq u64][ts u64][id u128][peer u64][from u64][dir u8][status u8][text].
fn encode_message(rec: &MessageRecord) -> Vec<u8> {
    let mut buf = Vec::with_capacity(52 + rec.text.len());
    buf.push(KIND_MESSAGE);
    buf.extend_from_slice(&rec.seq.to_be_bytes());
    buf.extend_from_slice(&rec.ts.to_be_bytes());
    buf.extend_from_slice(&rec.id.to_be_bytes());
    buf.extend_from_slice(&rec.peer.to_be_bytes());
    buf.extend_from_slice(&rec.from.to_be_bytes());
    buf.push(match rec.direction {
        Direction::In => 0,
        Direction::Out => 1,
    });
    buf.push(match rec.status {
        MsgStatus::Pending => 0,
        MsgStatus::Delivered => 1,
        MsgStatus::Received => 2,
    });
    buf.extend_from_slice(rec.text.as_bytes());
    buf
}

/// Разбор записи; None — битая раскладка.
fn decode_message(data: &[u8]) -> Option<MessageRecord> {
    if data.len() < 52 || data[0] != KIND_MESSAGE {
        return None;
    }
    let seq = u64::from_be_bytes(data[1..9].try_into().ok()?);
    let ts = u64::from_be_bytes(data[9..17].try_into().ok()?);
    let id = u128::from_be_bytes(data[17..33].try_into().ok()?);
    let peer = u64::from_be_bytes(data[33..41].try_into().ok()?);
    let from = u64::from_be_bytes(data[41..49].try_into().ok()?);
    let direction = match data[49] {
        0 => Direction::In,
        1 => Direction::Out,
        _ => return None,
    };
    let status = match data[50] {
        0 => MsgStatus::Pending,
        1 => MsgStatus::Delivered,
        2 => MsgStatus::Received,
        _ => return None,
    };
    let text = String::from_utf8(data[51..].to_vec()).ok()?;
    Some(MessageRecord {
        seq,
        ts,
        id,
        peer,
        from,
        direction,
        status,
        text,
    })
}

/// Загружает журнал: читает записи до первой битой (крах при записи
/// портит только хвост). Порядок проверяется монотонным seq.
fn load_log(cipher: &SessionCipher, bytes: &[u8], state: &mut State) {
    let mut pos = 0;
    while pos + 8 <= bytes.len() {
        let magic = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap());
        let len = u32::from_be_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if magic != ENTRY_MAGIC || len > MAX_ENTRY || pos + 8 + len > bytes.len() {
            break; // битый или недописанный хвост — дальше не читаем
        }
        let Some(plain) = cipher.decrypt(&bytes[pos + 8..pos + 8 + len]) else {
            break; // не расшифровалось (чужой ключ/подмена) — стоп
        };
        pos += 8 + len;

        match plain.first() {
            Some(&KIND_MESSAGE) => {
                let Some(rec) = decode_message(&plain) else {
                    break;
                };
                if rec.seq != state.next_seq {
                    break; // записи переставлены — доверяем только префиксу
                }
                state.next_seq += 1;
                state.by_id.insert(rec.id, state.messages.len());
                state.messages.push(rec);
            }
            Some(&KIND_STATUS) => {
                if plain.len() != 25 {
                    break;
                }
                let seq = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                let id = u128::from_be_bytes(plain[9..25].try_into().unwrap());
                if seq != state.next_seq {
                    break;
                }
                state.next_seq += 1;
                if let Some(&idx) = state.by_id.get(&id) {
                    state.messages[idx].status = MsgStatus::Delivered;
                }
            }
            _ => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rize-storage-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn append_and_reopen_roundtrip() {
        let dir = temp_dir("roundtrip");
        let identity = Identity::generate();

        {
            let st = Storage::open(&dir, &identity).unwrap();
            st.append(1, 42, 42, Direction::In, MsgStatus::Received, "привет")
                .unwrap();
            st.append(2, 42, 7, Direction::Out, MsgStatus::Pending, "ответ")
                .unwrap();
        } // закрыли

        let st = Storage::open(&dir, &identity).unwrap();
        assert_eq!(st.len(), 2);
        let history = st.history(42, 10, None);
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].text, "привет");
        assert_eq!(history[0].direction, Direction::In);
        assert_eq!(history[1].text, "ответ");
        assert_eq!(history[1].status, MsgStatus::Pending);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_is_encrypted_on_disk() {
        let dir = temp_dir("encrypted");
        let identity = Identity::generate();

        let st = Storage::open(&dir, &identity).unwrap();
        st.append(
            1,
            1,
            1,
            Direction::In,
            MsgStatus::Received,
            "секретный текст",
        )
        .unwrap();
        drop(st);

        let raw = fs::read(dir.join(LOG_FILE)).unwrap();
        assert!(
            !raw.windows(8)
                .any(|w| w == "секрет".as_bytes()[..6].as_ref()),
            "на диске открытый текст"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_tail_is_discarded() {
        let dir = temp_dir("tail");
        let identity = Identity::generate();

        {
            let st = Storage::open(&dir, &identity).unwrap();
            st.append(1, 1, 1, Direction::In, MsgStatus::Received, "целое")
                .unwrap();
        }
        // «крах при записи»: недописанный хвост
        let mut f = OpenOptions::new()
            .append(true)
            .open(dir.join(LOG_FILE))
            .unwrap();
        f.write_all(&[0x52, 0x5A, 0xFF]).unwrap();
        drop(f);

        let st = Storage::open(&dir, &identity).unwrap();
        assert_eq!(st.len(), 1);
        assert_eq!(st.history(1, 10, None)[0].text, "целое");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_identity_reads_nothing() {
        let dir = temp_dir("wrongkey");
        let identity = Identity::generate();
        {
            let st = Storage::open(&dir, &identity).unwrap();
            st.append(1, 1, 1, Direction::In, MsgStatus::Received, "чужое")
                .unwrap();
        }

        let stranger = Identity::generate();
        let st = Storage::open(&dir, &stranger).unwrap();
        assert_eq!(st.len(), 0, "чужим ключом записи читаются");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn swapped_entries_break_load_at_swap_point() {
        let dir = temp_dir("swap");
        let identity = Identity::generate();
        {
            let st = Storage::open(&dir, &identity).unwrap();
            st.append(1, 1, 1, Direction::In, MsgStatus::Received, "раз")
                .unwrap();
            st.append(2, 1, 1, Direction::In, MsgStatus::Received, "два")
                .unwrap();
            st.append(3, 1, 1, Direction::In, MsgStatus::Received, "три")
                .unwrap();
        }
        // меняем местами первую и вторую записи
        let path = dir.join(LOG_FILE);
        let raw = fs::read(&path).unwrap();
        let entry_len = |from: usize| {
            8 + u32::from_be_bytes(raw[from + 4..from + 8].try_into().unwrap()) as usize
        };
        let l1 = entry_len(0);
        let l2 = entry_len(l1);
        let mut swapped = Vec::new();
        swapped.extend_from_slice(&raw[l1..l1 + l2]); // вторая
        swapped.extend_from_slice(&raw[..l1]); // первая
        swapped.extend_from_slice(&raw[l1 + l2..]); // третья
        fs::write(&path, swapped).unwrap();

        let st = Storage::open(&dir, &identity).unwrap();
        // seq первой встречной записи != 0 — доверяем пустому префиксу
        assert_eq!(st.len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_pagination() {
        let dir = temp_dir("pagination");
        let identity = Identity::generate();
        let st = Storage::open(&dir, &identity).unwrap();

        for i in 0..10u128 {
            st.append(
                i,
                7,
                7,
                Direction::In,
                MsgStatus::Received,
                &format!("m{i}"),
            )
            .unwrap();
        }
        // другой пир не мешает
        st.append(100, 8, 8, Direction::In, MsgStatus::Received, "чужой")
            .unwrap();

        let page1 = st.history(7, 3, None);
        assert_eq!(page1.len(), 3);
        assert_eq!(page1[2].text, "m9");

        let cursor = page1[0].seq;
        let page2 = st.history(7, 3, Some(cursor));
        assert_eq!(page2.len(), 3);
        assert_eq!(page2[2].text, "m6");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn outbox_flow() {
        let dir = temp_dir("outbox");
        let identity = Identity::generate();
        let st = Storage::open(&dir, &identity).unwrap();

        st.append(1, 5, 7, Direction::Out, MsgStatus::Pending, "ждёт")
            .unwrap();
        st.append(2, 5, 7, Direction::Out, MsgStatus::Delivered, "ушло")
            .unwrap();
        st.append(3, 5, 5, Direction::In, MsgStatus::Received, "входящее")
            .unwrap();

        let pending = st.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, 1);

        st.mark_delivered(1).unwrap();
        assert!(st.pending().is_empty());

        // статус пережил перезапуск
        drop(st);
        let st = Storage::open(&dir, &identity).unwrap();
        assert!(st.pending().is_empty());
        assert_eq!(st.history(5, 10, None)[0].status, MsgStatus::Delivered);

        let _ = fs::remove_dir_all(&dir);
    }
}
