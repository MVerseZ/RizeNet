//! Зашифрованная адресная книга узла.
//!
//! Контакт = node_id пира + человеческое имя + статус верификации
//! (сверили safety number голосом/лично). Журнал `contacts.log` —
//! тот же подход, что у хранилища сообщений: append-only,
//! каждая запись `[MAGIC][len][AES-256-GCM]`, ключ из идентичности
//! узла (контекст HKDF отделён от хранилища сообщений).
//!
//! Удаление и смена статуса — tombstone-записями; битый хвост
//! отбрасывается при загрузке.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rize_security::{Identity, SessionCipher};
use sha2::{Digest, Sha256};

/// Магия записи журнала ("RZC1").
const ENTRY_MAGIC: u32 = 0x525A_4331;

const MAX_ENTRY: usize = 64 * 1024;

const LOG_FILE: &str = "contacts.log";

const KIND_UPSERT: u8 = 0x00;
const KIND_REMOVE: u8 = 0x01;

/// Контакт адресной книги.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// порядковый номер записи (монотонный)
    pub seq: u64,
    /// когда добавлен/обновлён (UNIX-time)
    pub ts: u64,
    /// node_id пира
    pub node_id: u64,
    /// человеческое имя
    pub name: String,
    /// safety number сверен лично/голосом
    pub verified: bool,
}

struct State {
    next_seq: u64,
    by_id: HashMap<u64, Contact>,
}

/// Зашифрованная адресная книга.
pub struct Contacts {
    cipher: SessionCipher,
    file: Mutex<File>,
    state: Mutex<State>,
}

impl Contacts {
    /// Открывает (или создаёт) адресную книгу в папке `dir`.
    pub fn open(dir: &Path, identity: &Identity) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join(LOG_FILE);

        let cipher = identity.contacts_cipher();
        let mut state = State {
            next_seq: 0,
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

    /// Добавляет или обновляет контакт (имя/статус). Возвращает запись.
    pub fn upsert(&self, node_id: u64, name: &str, verified: bool) -> io::Result<Contact> {
        let mut state = self.state.lock().unwrap();
        let contact = Contact {
            seq: state.next_seq,
            ts: now_secs(),
            node_id,
            name: name.to_string(),
            verified,
        };
        self.append_entry(&encode_upsert(&contact))?;
        state.next_seq += 1;
        state.by_id.insert(node_id, contact.clone());
        Ok(contact)
    }

    /// Удаляет контакт. Возвращает true, если он был.
    pub fn remove(&self, node_id: u64) -> io::Result<bool> {
        let mut state = self.state.lock().unwrap();
        if !state.by_id.contains_key(&node_id) {
            return Ok(false);
        }
        let mut plaintext = Vec::with_capacity(17);
        plaintext.push(KIND_REMOVE);
        plaintext.extend_from_slice(&state.next_seq.to_be_bytes());
        plaintext.extend_from_slice(&node_id.to_be_bytes());
        self.append_entry(&plaintext)?;
        state.next_seq += 1;
        state.by_id.remove(&node_id);
        Ok(true)
    }

    /// Отмечает контакт верифицированным (safety number сверен).
    /// Возвращает false, если контакта нет.
    pub fn mark_verified(&self, node_id: u64) -> io::Result<bool> {
        let existing = {
            let state = self.state.lock().unwrap();
            state.by_id.get(&node_id).cloned()
        };
        match existing {
            Some(c) => {
                self.upsert(node_id, &c.name, true)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Контакт по node_id.
    pub fn get(&self, node_id: u64) -> Option<Contact> {
        self.state.lock().unwrap().by_id.get(&node_id).cloned()
    }

    /// Все контакты, по имени.
    pub fn list(&self) -> Vec<Contact> {
        let state = self.state.lock().unwrap();
        let mut list: Vec<Contact> = state.by_id.values().cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    pub fn len(&self) -> usize {
        self.state.lock().unwrap().by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Safety number для сверки с собеседником: группы цифр из хэша
/// публичного DSA-ключа. Одинаковый у обеих сторон диалога, если
/// ключи не подменены.
pub fn safety_number(dsa_pub: &[u8]) -> String {
    let hash = Sha256::digest(dsa_pub);
    // 6 групп по 5 цифр из первых 18 байт
    hash[..18]
        .chunks(3)
        .map(|c| {
            format!(
                "{:05}",
                (u32::from(c[0]) << 16 | u32::from(c[1]) << 8 | u32::from(c[2])) % 100_000
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// [kind][seq u64][ts u64][node_id u64][verified u8][name_len u16][name]
fn encode_upsert(c: &Contact) -> Vec<u8> {
    let mut buf = Vec::with_capacity(28 + c.name.len());
    buf.push(KIND_UPSERT);
    buf.extend_from_slice(&c.seq.to_be_bytes());
    buf.extend_from_slice(&c.ts.to_be_bytes());
    buf.extend_from_slice(&c.node_id.to_be_bytes());
    buf.push(c.verified as u8);
    buf.extend_from_slice(&(c.name.len() as u16).to_be_bytes());
    buf.extend_from_slice(c.name.as_bytes());
    buf
}

fn decode_upsert(data: &[u8]) -> Option<Contact> {
    if data.len() < 28 || data[0] != KIND_UPSERT {
        return None;
    }
    let name_len = u16::from_be_bytes(data[26..28].try_into().ok()?) as usize;
    if data.len() != 28 + name_len {
        return None;
    }
    Some(Contact {
        seq: u64::from_be_bytes(data[1..9].try_into().ok()?),
        ts: u64::from_be_bytes(data[9..17].try_into().ok()?),
        node_id: u64::from_be_bytes(data[17..25].try_into().ok()?),
        verified: data[25] != 0,
        name: String::from_utf8(data[28..].to_vec()).ok()?,
    })
}

fn load_log(cipher: &SessionCipher, bytes: &[u8], state: &mut State) {
    let mut pos = 0;
    while pos + 8 <= bytes.len() {
        let magic = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap());
        let len = u32::from_be_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if magic != ENTRY_MAGIC || len > MAX_ENTRY || pos + 8 + len > bytes.len() {
            break;
        }
        let Some(plain) = cipher.decrypt(&bytes[pos + 8..pos + 8 + len]) else {
            break;
        };
        pos += 8 + len;

        match plain.first() {
            Some(&KIND_UPSERT) => {
                let Some(contact) = decode_upsert(&plain) else {
                    break;
                };
                if contact.seq != state.next_seq {
                    break;
                }
                state.next_seq += 1;
                state.by_id.insert(contact.node_id, contact);
            }
            Some(&KIND_REMOVE) => {
                if plain.len() != 17 {
                    break;
                }
                let seq = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                let node_id = u64::from_be_bytes(plain[9..17].try_into().unwrap());
                if seq != state.next_seq {
                    break;
                }
                state.next_seq += 1;
                state.by_id.remove(&node_id);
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
            std::env::temp_dir().join(format!("rize-contacts-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn upsert_and_reopen_roundtrip() {
        let dir = temp_dir("roundtrip");
        let identity = Identity::generate();

        {
            let c = Contacts::open(&dir, &identity).unwrap();
            c.upsert(42, "Алиса", false).unwrap();
            c.upsert(7, "Боб", true).unwrap();
        }

        let c = Contacts::open(&dir, &identity).unwrap();
        assert_eq!(c.len(), 2);
        let alice = c.get(42).unwrap();
        assert_eq!(alice.name, "Алиса");
        assert!(!alice.verified);
        assert!(c.get(7).unwrap().verified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_updates_existing() {
        let dir = temp_dir("update");
        let identity = Identity::generate();
        let c = Contacts::open(&dir, &identity).unwrap();

        c.upsert(1, "Старое имя", false).unwrap();
        c.upsert(1, "Новое имя", true).unwrap();

        assert_eq!(c.len(), 1);
        let contact = c.get(1).unwrap();
        assert_eq!(contact.name, "Новое имя");
        assert!(contact.verified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_is_tombstone_and_persists() {
        let dir = temp_dir("remove");
        let identity = Identity::generate();

        {
            let c = Contacts::open(&dir, &identity).unwrap();
            c.upsert(1, "Останется", false).unwrap();
            c.upsert(2, "Уйдёт", false).unwrap();
            assert!(c.remove(2).unwrap());
            assert!(!c.remove(99).unwrap()); // нет такого
        }

        let c = Contacts::open(&dir, &identity).unwrap();
        assert_eq!(c.len(), 1);
        assert!(c.get(1).is_some());
        assert!(c.get(2).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mark_verified_flow() {
        let dir = temp_dir("verified");
        let identity = Identity::generate();
        let c = Contacts::open(&dir, &identity).unwrap();

        assert!(!c.mark_verified(1).unwrap()); // контакта нет
        c.upsert(1, "Алиса", false).unwrap();
        assert!(c.mark_verified(1).unwrap());
        assert!(c.get(1).unwrap().verified);
        assert_eq!(c.get(1).unwrap().name, "Алиса"); // имя не потерялось

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_identity_reads_nothing() {
        let dir = temp_dir("wrongkey");
        let identity = Identity::generate();
        {
            let c = Contacts::open(&dir, &identity).unwrap();
            c.upsert(1, "Секретный контакт", false).unwrap();
        }

        let stranger = Identity::generate();
        let c = Contacts::open(&dir, &stranger).unwrap();
        assert_eq!(c.len(), 0);

        // и на диске нет открытого текста
        let raw = fs::read(dir.join(LOG_FILE)).unwrap();
        assert!(!raw.windows(6).any(|w| w == &"Секрет".as_bytes()[..6]));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn safety_number_format_and_stability() {
        let key = b"some dsa public key bytes";
        let n1 = safety_number(key);
        let n2 = safety_number(key);
        assert_eq!(n1, n2);
        // 6 групп по 5 цифр через пробел
        let groups: Vec<&str> = n1.split(' ').collect();
        assert_eq!(groups.len(), 6);
        assert!(
            groups
                .iter()
                .all(|g| g.len() == 5 && g.chars().all(|c| c.is_ascii_digit()))
        );

        assert_ne!(safety_number(key), safety_number(b"other key"));
    }
}
