//! Узловые локальные данные: зашифрованные хранилище сообщений и
//! адресная книга контактов. Открываются при старте узла, если в
//! конфиге задан storage_dir (общая папка, разные файлы и ключи HKDF).

use std::io;
use std::path::Path;
use std::sync::OnceLock;

use rize_contacts::Contacts;
use rize_storage::Storage;

static STORAGE: OnceLock<Storage> = OnceLock::new();
static CONTACTS: OnceLock<Contacts> = OnceLock::new();

/// Открывает хранилище и адресную книгу (первый вызов wins,
/// как остальные синглтоны узла).
pub(crate) fn open(dir: &Path, identity: &rize_security::Identity) -> io::Result<()> {
    let storage = Storage::open(dir, identity)?;
    let _ = STORAGE.set(storage);
    let contacts = Contacts::open(dir, identity)?;
    let _ = CONTACTS.set(contacts);
    Ok(())
}

/// Хранилище сообщений, если открыто (storage_dir задан в конфиге).
pub(crate) fn storage() -> Option<&'static Storage> {
    STORAGE.get()
}

/// Адресная книга, если открыта (storage_dir задан в конфиге).
pub(crate) fn contacts() -> Option<&'static Contacts> {
    CONTACTS.get()
}
