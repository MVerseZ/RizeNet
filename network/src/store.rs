//! Узловое хранилище сообщений: глобальная точка доступа к rize-storage.
//! Открывается при старте узла, если в конфиге задан storage_dir.

use std::io;
use std::path::Path;
use std::sync::OnceLock;

use rize_storage::Storage;

static STORAGE: OnceLock<Storage> = OnceLock::new();

/// Открывает хранилище (первый вызов wins, как остальные синглтоны узла).
pub(crate) fn open(dir: &Path, identity: &rize_security::Identity) -> io::Result<()> {
    let storage = Storage::open(dir, identity)?;
    let _ = STORAGE.set(storage);
    Ok(())
}

/// Хранилище, если открыто (storage_dir задан в конфиге).
pub(crate) fn storage() -> Option<&'static Storage> {
    STORAGE.get()
}
