//! Криптографическая идентичность узла на постквантовой криптографии.
//!
//! Узел владеет парой ключей ML-DSA (NIST FIPS 204, библиотека qux-pqc).
//! Публичный ключ определяет постоянный `node_id` (первые 8 байт sha256
//! от публичного ключа), приватный ключ подписывает данные. Идентичность
//! сохраняется в файл и переживает перезапуск узла.
//!
//! Модуль [`keys`] — примеры генерации KEM/DSA ключей qux-pqc.

pub mod keys;

use std::fs;
use std::io;
use std::path::Path;

use qux_pqc::{SecurityLevel, dsa, kem, symmetric};
use sha2::{Digest, Sha256};

/// Уровень стойкости ключей узла.
const LEVEL: SecurityLevel = SecurityLevel::Level5;

/// Пара ключей ML-DSA + долгоживущая пара ML-KEM — идентичность узла.
/// DSA подписывает, долгоживущий KEM принимает E2E-сообщения:
/// его публичная часть расходится в подписанных handshake.
pub struct Identity {
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
    kem_public: Vec<u8>,
    kem_secret: Vec<u8>,
}

/// Контекст HKDF для E2E-сообщений (отделён от сессионного шифрования).
const E2E_CONTEXT: &str = "rizenet-e2e-v1";

/// Магия формата файла ключа v2 (DSA + долгоживущий KEM).
const KEY_FILE_MAGIC: &[u8; 4] = b"RZK2";

impl Identity {
    /// Генерирует новую случайную идентичность (DSA + KEM).
    pub fn generate() -> Self {
        let dsa = dsa::generate_keypair(LEVEL).expect("генерация ключей ML-DSA");
        let kem = kem::generate_keypair(LEVEL).expect("генерация ключей ML-KEM");
        // KeyPair'ы реализуют Drop (zeroize), поля двигаются только клоном
        Self {
            public_key: dsa.public_key.clone(),
            secret_key: dsa.secret_key.clone(),
            kem_public: kem.public_key.clone(),
            kem_secret: kem.secret_key.clone(),
        }
    }

    /// Загружает идентичность из файла. Если файла нет — генерирует
    /// новую и сохраняет.
    pub fn load_or_generate(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        match fs::read(path) {
            Ok(bytes) => Self::from_bytes(&bytes).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{}: повреждённый файл ключа ({} байт)",
                        path.display(),
                        bytes.len()
                    ),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let identity = Self::generate();
                fs::write(path, identity.to_bytes())?;
                Ok(identity)
            }
            Err(e) => Err(e),
        }
    }

    fn push_field(buf: &mut Vec<u8>, field: &[u8]) {
        buf.extend_from_slice(&(field.len() as u32).to_be_bytes());
        buf.extend_from_slice(field);
    }

    fn take_field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (len_bytes, tail) = rest.split_first_chunk::<4>()?;
        let len = u32::from_be_bytes(*len_bytes) as usize;
        let (field, tail) = tail.split_at_checked(len)?;
        *rest = tail;
        Some(field)
    }

    /// Идентичность из байтов файла.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(KEY_FILE_MAGIC.as_slice())?;
        let mut rest = rest;
        let public_key = Self::take_field(&mut rest)?.to_vec();
        let secret_key = Self::take_field(&mut rest)?.to_vec();
        let kem_public = Self::take_field(&mut rest)?.to_vec();
        let kem_secret = Self::take_field(&mut rest)?.to_vec();
        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            public_key,
            secret_key,
            kem_public,
            kem_secret,
        })
    }

    /// Байтовое представление для сохранения в файл.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = KEY_FILE_MAGIC.to_vec();
        Self::push_field(&mut buf, &self.public_key);
        Self::push_field(&mut buf, &self.secret_key);
        Self::push_field(&mut buf, &self.kem_public);
        Self::push_field(&mut buf, &self.kem_secret);
        buf
    }

    /// Постоянный node_id узла: первые 8 байт sha256 от публичного ключа.
    pub fn node_id(&self) -> u64 {
        node_id_of(&self.public_key)
    }

    /// Публичный ключ DSA (для проверки подписей другими узлами).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Публичный долгоживущий KEM-ключ (публикуется в handshake,
    /// на него пиры шифруют E2E-сообщения).
    pub fn kem_public(&self) -> &[u8] {
        &self.kem_public
    }

    /// Подписывает данные приватным ключом (ML-DSA).
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        dsa::sign(data, &self.secret_key).expect("подпись ML-DSA")
    }

    /// Проверяет подпись по публичному ключу.
    pub fn verify(public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
        dsa::verify(data, signature, public_key).unwrap_or(false)
    }

    /// Расшифровывает E2E-тело, адресованное этой идентичности.
    pub fn e2e_decrypt(&self, capsule: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let secret = kem_decapsulate(capsule, &self.kem_secret)?;
        SessionCipher::from_secret_ctx(&secret, E2E_CONTEXT).decrypt(ciphertext)
    }

    /// Шифр локального хранилища: ключ выводится HKDF от приватного
    /// ключа идентичности (контекст отделён от сессий и E2E).
    /// Отдельный ключевой файл не нужен — хранилище открывается
    /// только вместе с node.key.
    pub fn storage_cipher(&self) -> SessionCipher {
        SessionCipher::from_secret_ctx(&self.secret_key, "rizenet-storage-v1")
    }

    /// Шифр адресной книги контактов (свой контекст HKDF —
    /// записи контактов и сообщений криптографически разделены).
    pub fn contacts_cipher(&self) -> SessionCipher {
        SessionCipher::from_secret_ctx(&self.secret_key, "rizenet-contacts-v1")
    }
}

/// Шифрует E2E-сообщение получателю по его долгоживущему KEM-ключу.
/// Возвращает (капсула, nonce+шифротекст).
pub fn e2e_encrypt(recipient_kem_pub: &[u8], plaintext: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (capsule, secret) = kem_encapsulate(recipient_kem_pub)?;
    let cipher = SessionCipher::from_secret_ctx(&secret, E2E_CONTEXT);
    Some((capsule, cipher.encrypt(plaintext)))
}

/// node_id, выведенный из публичного ключа ML-DSA (любого узла).
/// Позволяет проверить, что пир предъявил ключ, соответствующий его id.
pub fn node_id_of(public_key: &[u8]) -> u64 {
    let hash = Sha256::digest(public_key);
    u64::from_be_bytes(hash[..8].try_into().unwrap())
}

/// Пара ключей ML-KEM для одной сессии (генерируется на каждое соединение).
pub struct KemKeyPair {
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
}

/// Генерирует сессионную пару ML-KEM.
pub fn kem_generate() -> KemKeyPair {
    let pair = kem::generate_keypair(LEVEL).expect("генерация ключей ML-KEM");
    // KemKeyPair реализует Drop (zeroize), поля двигаются только клоном
    KemKeyPair {
        public: pair.public_key.clone(),
        secret: pair.secret_key.clone(),
    }
}

/// Инкапсуляция: общий секрет под публичный ключ пира.
/// Возвращает (капсула, общий секрет).
pub fn kem_encapsulate(peer_public: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    kem::encapsulate(peer_public).ok()
}

/// Декапсуляция: восстановление общего секрета своим приватным ключом.
pub fn kem_decapsulate(capsule: &[u8], secret: &[u8]) -> Option<Vec<u8>> {
    kem::decapsulate(capsule, secret).ok()
}

/// Симметричный шифр сессии (AES-256-GCM, ключ через HKDF из KEM-секрета).
/// Формат на проводе: [nonce 12 байт][ciphertext+tag].
pub struct SessionCipher {
    key: [u8; symmetric::KEY_SIZE],
}

impl SessionCipher {
    pub fn from_shared_secret(secret: &[u8]) -> Self {
        Self::from_secret_ctx(secret, "rizenet-session-v1")
    }

    /// Ключ из общего секрета с явным контекстом HKDF
    /// (разделение сессионного и E2E-шифрования).
    pub fn from_secret_ctx(secret: &[u8], context: &str) -> Self {
        Self {
            key: symmetric::derive_key(secret, Some(context)),
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let data = symmetric::encrypt(plaintext, &self.key).expect("AES-256-GCM encrypt");
        let mut out = Vec::with_capacity(symmetric::NONCE_SIZE + data.ciphertext.len());
        out.extend_from_slice(&data.nonce);
        out.extend_from_slice(&data.ciphertext);
        out
    }

    pub fn decrypt(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() < symmetric::NONCE_SIZE {
            return None;
        }
        let data = symmetric::EncryptedData {
            nonce: wire[..symmetric::NONCE_SIZE].to_vec(),
            ciphertext: wire[symmetric::NONCE_SIZE..].to_vec(),
        };
        symmetric::decrypt(&data, &self.key).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("rize-security-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let id = Identity::generate();
        let signature = id.sign(b"hello mesh");
        assert!(Identity::verify(id.public_key(), b"hello mesh", &signature));
    }

    #[test]
    fn verify_rejects_tampered_data() {
        let id = Identity::generate();
        let signature = id.sign(b"original");
        assert!(!Identity::verify(id.public_key(), b"tampered", &signature));
        // и чужим ключом
        let other = Identity::generate();
        assert!(!Identity::verify(
            other.public_key(),
            b"original",
            &signature
        ));
    }

    #[test]
    fn node_id_is_stable_for_same_key() {
        let id = Identity::generate();
        let restored = Identity::from_bytes(&id.to_bytes()).unwrap();
        assert_eq!(id.node_id(), restored.node_id());
        assert_eq!(id.public_key(), restored.public_key());
        // разные ключи — разные id
        assert_ne!(id.node_id(), Identity::generate().node_id());
    }

    #[test]
    fn load_or_generate_persists_identity() {
        let path = temp_path("persist.key");
        let _ = fs::remove_file(&path);

        let first = Identity::load_or_generate(&path).unwrap();
        let second = Identity::load_or_generate(&path).unwrap();
        assert_eq!(first.node_id(), second.node_id());
        assert_eq!(first.public_key(), second.public_key());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_corrupted_file() {
        let path = temp_path("bad.key");
        fs::write(&path, b"short").unwrap();
        assert!(Identity::load_or_generate(&path).is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn from_bytes_rejects_wrong_length() {
        assert!(Identity::from_bytes(&[1, 2, 3]).is_none());
    }

    #[test]
    fn keys_module_generates_pqc_keypairs() {
        // пример из keys.rs: KEM + DSA на qux-pqc
        keys::generate_keys();
    }

    #[test]
    fn kem_shared_secret_roundtrip() {
        let pair = kem_generate();
        let (capsule, secret) = kem_encapsulate(&pair.public).unwrap();
        let recovered = kem_decapsulate(&capsule, &pair.secret).unwrap();
        assert_eq!(secret, recovered);
    }

    #[test]
    fn session_cipher_roundtrip() {
        let pair = kem_generate();
        let (capsule, secret_tx) = kem_encapsulate(&pair.public).unwrap();
        let secret_rx = kem_decapsulate(&capsule, &pair.secret).unwrap();

        let tx = SessionCipher::from_shared_secret(&secret_tx);
        let rx = SessionCipher::from_shared_secret(&secret_rx);

        let wire = tx.encrypt(b"secret message");
        assert_eq!(rx.decrypt(&wire).unwrap(), b"secret message");
        // на проводе нет открытого текста
        assert!(!wire.windows(6).any(|w| w == b"secret"));
    }

    #[test]
    fn session_cipher_rejects_wrong_key_and_tampering() {
        let a = SessionCipher::from_shared_secret(b"secret-a");
        let b = SessionCipher::from_shared_secret(b"secret-b");

        let wire = a.encrypt(b"data");
        // чужой ключ
        assert!(b.decrypt(&wire).is_none());
        // подмена байта (GCM-тег не сойдётся)
        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(a.decrypt(&tampered).is_none());
        // обрезанные данные
        assert!(a.decrypt(&wire[..5]).is_none());
    }

    #[test]
    fn e2e_encrypt_decrypt_roundtrip() {
        let recipient = Identity::generate();
        let (capsule, ct) = e2e_encrypt(recipient.kem_public(), b"e2e secret").unwrap();

        assert_eq!(recipient.e2e_decrypt(&capsule, &ct).unwrap(), b"e2e secret");
        // в шифротексте нет открытого текста
        assert!(!ct.windows(3).any(|w| w == b"e2e"));
        // чужая идентичность не расшифрует
        let stranger = Identity::generate();
        assert!(stranger.e2e_decrypt(&capsule, &ct).is_none());
    }

    #[test]
    fn identity_persists_kem_keys() {
        let id = Identity::generate();
        let restored = Identity::from_bytes(&id.to_bytes()).unwrap();
        assert_eq!(id.kem_public(), restored.kem_public());
        // E2E, зашифрованное до «перезапуска», расшифровывается после
        let (capsule, ct) = e2e_encrypt(id.kem_public(), b"persistent").unwrap();
        assert_eq!(restored.e2e_decrypt(&capsule, &ct).unwrap(), b"persistent");
    }
}
