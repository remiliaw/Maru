//! Authenticated encryption (AES-256-GCM) and key-provider abstraction for local SQLite storage.
//!
//! Uses OS-native / locked standard cryptography only:
//! - Windows: CNG `bcrypt.dll` (`BCRYPT_AES_ALGORITHM` + `BCRYPT_CHAIN_MODE_GCM`)
//! - Linux: OpenSSL (`openssl::symm::Cipher::aes_256_gcm()`)
//! - macOS: CommonCrypto (`CCCryptorGCMOneshotEncrypt` / `CCCryptorGCMOneshotDecrypt`)

use std::{collections::HashMap, fmt, path::Path, sync::Mutex};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Row, types::ValueRef};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

use super::StorageError;

pub(crate) const MAGIC: [u8; 4] = *b"ME1\0";
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const KEY_LEN: usize = 32;
pub(crate) const DATABASE_ID_PREFIX: &str = "db2-";
pub(crate) const KEY_ID_PREFIX: &str = "k2-";
const RANDOM_ID_BYTES: usize = 16;
const RANDOM_ID_HEX_LEN: usize = 32;
const KEY_SERVICE: &str = "Maru.Mail.StorageKey";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KeyError {
    #[error("系统凭据库不可访问，请检查权限或解锁后重试")]
    Unavailable,
    #[error("本地缓存密钥格式无效")]
    Invalid,
    #[error("无法读取或写入本地缓存密钥")]
    StorageFailure,
}

#[derive(Clone)]
pub struct DataKey([u8; KEY_LEN]);

impl DataKey {
    pub fn generate() -> Result<Self, StorageError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| StorageError::CryptoFailed)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for DataKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataKey([redacted])")
    }
}

pub trait KeyProvider: Send + Sync {
    fn load_key(&self, scope_id: &str) -> Result<Option<DataKey>, KeyError>;
    fn store_key(&self, scope_id: &str, key: &DataKey) -> Result<(), KeyError>;
    fn delete_key(&self, scope_id: &str) -> Result<(), KeyError>;
}

#[derive(Default)]
pub struct MemoryKeyProvider {
    entries: Mutex<HashMap<String, [u8; KEY_LEN]>>,
}

impl Drop for MemoryKeyProvider {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.entries.lock() {
            for key in guard.values_mut() {
                key.zeroize();
            }
        }
    }
}

impl KeyProvider for MemoryKeyProvider {
    fn load_key(&self, scope_id: &str) -> Result<Option<DataKey>, KeyError> {
        validate_key_ref(scope_id)?;
        let guard = self.entries.lock().map_err(|_| KeyError::StorageFailure)?;
        Ok(guard.get(scope_id).copied().map(DataKey::from_bytes))
    }

    fn store_key(&self, scope_id: &str, key: &DataKey) -> Result<(), KeyError> {
        validate_key_ref(scope_id)?;
        let mut guard = self.entries.lock().map_err(|_| KeyError::StorageFailure)?;
        guard.insert(scope_id.to_owned(), *key.as_bytes());
        Ok(())
    }

    fn delete_key(&self, scope_id: &str) -> Result<(), KeyError> {
        validate_key_ref(scope_id)?;
        let mut guard = self.entries.lock().map_err(|_| KeyError::StorageFailure)?;
        if let Some(mut old) = guard.remove(scope_id) {
            old.zeroize();
        }
        Ok(())
    }
}

#[cfg(test)]
impl MemoryKeyProvider {
    pub fn key_count(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn contains_key(&self, id: &str) -> bool {
        self.entries
            .lock()
            .map(|g| g.contains_key(id))
            .unwrap_or(false)
    }
}

fn generate_prefixed_hex_id(prefix: &str) -> Result<String, StorageError> {
    use std::fmt::Write as _;
    let mut bytes = [0u8; RANDOM_ID_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| StorageError::CryptoFailed)?;
    let mut out = String::with_capacity(prefix.len() + RANDOM_ID_HEX_LEN);
    out.push_str(prefix);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn is_valid_prefixed_hex_id(value: &str, prefix: &str) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    rest.len() == RANDOM_ID_HEX_LEN
        && rest
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn generate_database_id() -> Result<String, StorageError> {
    generate_prefixed_hex_id(DATABASE_ID_PREFIX)
}

pub(crate) fn generate_key_id() -> Result<String, StorageError> {
    generate_prefixed_hex_id(KEY_ID_PREFIX)
}

pub(crate) fn is_valid_database_id(id: &str) -> bool {
    is_valid_prefixed_hex_id(id, DATABASE_ID_PREFIX)
}

pub(crate) fn is_valid_key_id(id: &str) -> bool {
    is_valid_prefixed_hex_id(id, KEY_ID_PREFIX)
}

pub(crate) fn validate_key_ref(key_ref: &str) -> Result<(), KeyError> {
    if key_ref.trim().is_empty()
        || key_ref.len() > 128
        || key_ref.chars().any(char::is_control)
        || key_ref.contains(':')
    {
        return Err(KeyError::Invalid);
    }
    if key_ref.starts_with(KEY_ID_PREFIX) && !is_valid_key_id(key_ref) {
        return Err(KeyError::Invalid);
    }
    Ok(())
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
#[derive(Default)]
pub struct KeyringKeyProvider;

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
mod platform_keyring {
    use super::*;

    fn entry(scope_id: &str) -> Result<keyring::Entry, KeyError> {
        validate_key_ref(scope_id)?;
        let user = if scope_id.starts_with(KEY_ID_PREFIX) {
            format!("db-v2:{scope_id}")
        } else {
            format!("db-v1:{scope_id}")
        };
        keyring::Entry::new(KEY_SERVICE, &user).map_err(map_error)
    }

    fn map_error(error: keyring::Error) -> KeyError {
        match error {
            keyring::Error::NoStorageAccess(_) => KeyError::Unavailable,
            keyring::Error::Invalid(_, _)
            | keyring::Error::TooLong(_, _)
            | keyring::Error::BadEncoding(_) => KeyError::Invalid,
            _ => KeyError::StorageFailure,
        }
    }

    impl KeyProvider for KeyringKeyProvider {
        fn load_key(&self, scope_id: &str) -> Result<Option<DataKey>, KeyError> {
            match entry(scope_id)?.get_password() {
                Ok(mut encoded) => {
                    let raw = URL_SAFE_NO_PAD
                        .decode(encoded.trim())
                        .map_err(|_| KeyError::Invalid);
                    encoded.zeroize();
                    let bytes = raw?;
                    if bytes.len() != KEY_LEN {
                        let mut b = bytes;
                        b.zeroize();
                        return Err(KeyError::Invalid);
                    }
                    let mut key = [0u8; KEY_LEN];
                    key.copy_from_slice(&bytes);
                    let mut b = bytes;
                    b.zeroize();
                    Ok(Some(DataKey::from_bytes(key)))
                }
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(error) => Err(map_error(error)),
            }
        }

        fn store_key(&self, scope_id: &str, key: &DataKey) -> Result<(), KeyError> {
            let mut encoded = URL_SAFE_NO_PAD.encode(key.as_bytes());
            let result = entry(scope_id)?.set_password(&encoded).map_err(map_error);
            encoded.zeroize();
            result
        }

        fn delete_key(&self, scope_id: &str) -> Result<(), KeyError> {
            match entry(scope_id)?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(error) => Err(map_error(error)),
            }
        }
    }
}

/// Computes a stable, domain-separated identifier for the database path so different
/// `MARU_DATA_DIR` locations or test temp directories never overwrite one another's key.
pub fn scope_id_for_path(path: &Path) -> Result<String, StorageError> {
    if path == Path::new(":memory:") {
        return Ok("memory".into());
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| StorageError::PermissionFailed)?
            .join(path)
    };
    let normalized = match abs.canonicalize() {
        Ok(canon) => canon,
        Err(_) => match (abs.parent(), abs.file_name()) {
            (Some(parent), Some(name)) => {
                if let Ok(canon_parent) = parent.canonicalize() {
                    canon_parent.join(name)
                } else {
                    abs
                }
            }
            _ => abs,
        },
    };
    let mut text = normalized.to_string_lossy().into_owned();
    if cfg!(windows) {
        if let Some(stripped) = text.strip_prefix(r"\\?\") {
            text = stripped.to_owned();
        }
        text.make_ascii_lowercase();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"maru-db-key-v1:");
    hasher.update(text.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(hasher.finalize()))
}

#[cfg(target_os = "windows")]
mod backend {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::{NTSTATUS, STATUS_AUTH_TAG_MISMATCH, STATUS_SUCCESS},
        Security::Cryptography::{
            BCRYPT_AES_ALGORITHM, BCRYPT_ALG_HANDLE, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO,
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION, BCRYPT_CHAIN_MODE_GCM,
            BCRYPT_CHAINING_MODE, BCRYPT_KEY_HANDLE, BCRYPT_OBJECT_LENGTH,
            BCryptCloseAlgorithmProvider, BCryptDecrypt, BCryptDestroyKey, BCryptEncrypt,
            BCryptGenerateSymmetricKey, BCryptGetProperty, BCryptOpenAlgorithmProvider,
            BCryptSetProperty,
        },
    };

    pub(super) struct AesGcmBackend {
        alg: BCRYPT_ALG_HANDLE,
        key: BCRYPT_KEY_HANDLE,
        key_object: Vec<u8>,
    }

    // SAFETY: CNG algorithm and key handles are only owned inside the dedicated SQLite worker.
    unsafe impl Send for AesGcmBackend {}

    impl Drop for AesGcmBackend {
        fn drop(&mut self) {
            unsafe {
                if !self.key.is_null() {
                    BCryptDestroyKey(self.key);
                }
                if !self.alg.is_null() {
                    BCryptCloseAlgorithmProvider(self.alg, 0);
                }
            }
            self.key_object.zeroize();
        }
    }

    impl AesGcmBackend {
        pub(super) fn new(key: &DataKey) -> Result<Self, StorageError> {
            let mut alg: BCRYPT_ALG_HANDLE = null_mut();
            let status: NTSTATUS =
                unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_AES_ALGORITHM, null(), 0) };
            if status != STATUS_SUCCESS || alg.is_null() {
                return Err(StorageError::CryptoFailed);
            }

            let mut mode: Vec<u16> = "ChainingModeGCM\0".encode_utf16().collect();
            let _ = BCRYPT_CHAIN_MODE_GCM; // Verified constant alignment.
            let mode_bytes =
                unsafe { std::slice::from_raw_parts(mode.as_ptr().cast::<u8>(), mode.len() * 2) };
            let status = unsafe {
                BCryptSetProperty(
                    alg,
                    BCRYPT_CHAINING_MODE,
                    mode_bytes.as_ptr(),
                    u32::try_from(mode_bytes.len()).map_err(|_| StorageError::CryptoFailed)?,
                    0,
                )
            };
            mode.zeroize();
            if status != STATUS_SUCCESS {
                unsafe {
                    BCryptCloseAlgorithmProvider(alg, 0);
                }
                return Err(StorageError::CryptoFailed);
            }

            let mut obj_len_bytes = [0u8; 4];
            let mut result_len = 0u32;
            let status = unsafe {
                BCryptGetProperty(
                    alg,
                    BCRYPT_OBJECT_LENGTH,
                    obj_len_bytes.as_mut_ptr(),
                    obj_len_bytes.len() as u32,
                    &mut result_len,
                    0,
                )
            };
            if status != STATUS_SUCCESS || result_len != 4 {
                unsafe {
                    BCryptCloseAlgorithmProvider(alg, 0);
                }
                return Err(StorageError::CryptoFailed);
            }
            let obj_len = u32::from_le_bytes(obj_len_bytes) as usize;
            let mut key_object = vec![0u8; obj_len];
            let mut key_handle: BCRYPT_KEY_HANDLE = null_mut();
            let status = unsafe {
                BCryptGenerateSymmetricKey(
                    alg,
                    &mut key_handle,
                    key_object.as_mut_ptr(),
                    u32::try_from(key_object.len()).map_err(|_| StorageError::CryptoFailed)?,
                    key.as_bytes().as_ptr(),
                    KEY_LEN as u32,
                    0,
                )
            };
            if status != STATUS_SUCCESS || key_handle.is_null() {
                key_object.zeroize();
                unsafe {
                    BCryptCloseAlgorithmProvider(alg, 0);
                }
                return Err(StorageError::CryptoFailed);
            }

            Ok(Self {
                alg,
                key: key_handle,
                key_object,
            })
        }

        pub(super) fn encrypt(
            &self,
            nonce: &[u8; NONCE_LEN],
            aad: &[u8],
            plaintext: &[u8],
            out_ciphertext: &mut Vec<u8>,
            out_tag: &mut [u8; TAG_LEN],
        ) -> Result<(), StorageError> {
            let input_len =
                u32::try_from(plaintext.len()).map_err(|_| StorageError::CryptoFailed)?;
            let aad_len = u32::try_from(aad.len()).map_err(|_| StorageError::CryptoFailed)?;
            let mut nonce_buf = *nonce;
            let mut auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
                cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
                dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
                pbNonce: nonce_buf.as_mut_ptr(),
                cbNonce: NONCE_LEN as u32,
                pbAuthData: if aad.is_empty() {
                    null_mut()
                } else {
                    aad.as_ptr().cast_mut()
                },
                cbAuthData: aad_len,
                pbTag: out_tag.as_mut_ptr(),
                cbTag: TAG_LEN as u32,
                ..Default::default()
            };

            let start = out_ciphertext.len();
            out_ciphertext.resize(start + plaintext.len(), 0);
            let dummy_in = [0u8; 1];
            let mut dummy_out = [0u8; 1];
            let in_ptr = if plaintext.is_empty() {
                dummy_in.as_ptr()
            } else {
                plaintext.as_ptr()
            };
            let out_ptr = if plaintext.is_empty() {
                dummy_out.as_mut_ptr()
            } else {
                out_ciphertext[start..].as_mut_ptr()
            };
            let mut written = 0u32;
            let status = unsafe {
                BCryptEncrypt(
                    self.key,
                    in_ptr,
                    input_len,
                    (&mut auth_info as *mut BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO).cast(),
                    null_mut(),
                    0,
                    out_ptr,
                    input_len,
                    &mut written,
                    0,
                )
            };
            if status != STATUS_SUCCESS || written != input_len {
                out_ciphertext[start..].zeroize();
                out_ciphertext.truncate(start);
                out_tag.zeroize();
                return Err(StorageError::CryptoFailed);
            }
            Ok(())
        }

        pub(super) fn decrypt(
            &self,
            nonce: &[u8; NONCE_LEN],
            aad: &[u8],
            ciphertext: &[u8],
            tag: &[u8; TAG_LEN],
        ) -> Result<Vec<u8>, StorageError> {
            let input_len =
                u32::try_from(ciphertext.len()).map_err(|_| StorageError::DecryptionFailed)?;
            let aad_len = u32::try_from(aad.len()).map_err(|_| StorageError::DecryptionFailed)?;
            let mut nonce_buf = *nonce;
            let mut tag_buf = *tag;
            let mut auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
                cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
                dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
                pbNonce: nonce_buf.as_mut_ptr(),
                cbNonce: NONCE_LEN as u32,
                pbAuthData: if aad.is_empty() {
                    null_mut()
                } else {
                    aad.as_ptr().cast_mut()
                },
                cbAuthData: aad_len,
                pbTag: tag_buf.as_mut_ptr(),
                cbTag: TAG_LEN as u32,
                ..Default::default()
            };

            let mut plaintext = vec![0u8; ciphertext.len()];
            let dummy_in = [0u8; 1];
            let mut dummy_out = [0u8; 1];
            let in_ptr = if ciphertext.is_empty() {
                dummy_in.as_ptr()
            } else {
                ciphertext.as_ptr()
            };
            let out_ptr = if ciphertext.is_empty() {
                dummy_out.as_mut_ptr()
            } else {
                plaintext.as_mut_ptr()
            };
            let mut written = 0u32;
            let status = unsafe {
                BCryptDecrypt(
                    self.key,
                    in_ptr,
                    input_len,
                    (&mut auth_info as *mut BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO).cast(),
                    null_mut(),
                    0,
                    out_ptr,
                    input_len,
                    &mut written,
                    0,
                )
            };
            if status == STATUS_AUTH_TAG_MISMATCH
                || status != STATUS_SUCCESS
                || written != input_len
            {
                plaintext.zeroize();
                return Err(StorageError::DecryptionFailed);
            }
            Ok(plaintext)
        }
    }
}

#[cfg(target_os = "linux")]
mod backend {
    use super::*;
    use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};

    pub(super) struct AesGcmBackend {
        key: DataKey,
    }

    impl AesGcmBackend {
        pub(super) fn new(key: &DataKey) -> Result<Self, StorageError> {
            Ok(Self { key: key.clone() })
        }

        pub(super) fn encrypt(
            &self,
            nonce: &[u8; NONCE_LEN],
            aad: &[u8],
            plaintext: &[u8],
            out_ciphertext: &mut Vec<u8>,
            out_tag: &mut [u8; TAG_LEN],
        ) -> Result<(), StorageError> {
            let ct = encrypt_aead(
                Cipher::aes_256_gcm(),
                self.key.as_bytes(),
                Some(nonce),
                aad,
                plaintext,
                out_tag,
            )
            .map_err(|_| StorageError::CryptoFailed)?;
            out_ciphertext.extend_from_slice(&ct);
            Ok(())
        }

        pub(super) fn decrypt(
            &self,
            nonce: &[u8; NONCE_LEN],
            aad: &[u8],
            ciphertext: &[u8],
            tag: &[u8; TAG_LEN],
        ) -> Result<Vec<u8>, StorageError> {
            decrypt_aead(
                Cipher::aes_256_gcm(),
                self.key.as_bytes(),
                Some(nonce),
                aad,
                ciphertext,
                tag,
            )
            .map_err(|_| StorageError::DecryptionFailed)
        }
    }
}

#[cfg(target_os = "macos")]
mod backend {
    use super::*;
    use core::ffi::c_void;

    const CC_ALG_AES: u32 = 0;
    const CC_SUCCESS: i32 = 0;

    unsafe extern "C" {
        fn CCCryptorGCMOneshotEncrypt(
            alg: u32,
            key: *const c_void,
            key_length: usize,
            iv: *const c_void,
            iv_length: usize,
            a_data: *const c_void,
            a_data_length: usize,
            data_in: *const c_void,
            data_in_length: usize,
            cipher_out: *mut c_void,
            tag_out: *mut c_void,
            tag_length: usize,
        ) -> i32;

        fn CCCryptorGCMOneshotDecrypt(
            alg: u32,
            key: *const c_void,
            key_length: usize,
            iv: *const c_void,
            iv_length: usize,
            a_data: *const c_void,
            a_data_length: usize,
            data_in: *const c_void,
            data_in_length: usize,
            data_out: *mut c_void,
            tag_in: *const c_void,
            tag_length: usize,
        ) -> i32;
    }

    pub(super) struct AesGcmBackend {
        key: DataKey,
    }

    impl AesGcmBackend {
        pub(super) fn new(key: &DataKey) -> Result<Self, StorageError> {
            Ok(Self { key: key.clone() })
        }

        pub(super) fn encrypt(
            &self,
            nonce: &[u8; NONCE_LEN],
            aad: &[u8],
            plaintext: &[u8],
            out_ciphertext: &mut Vec<u8>,
            out_tag: &mut [u8; TAG_LEN],
        ) -> Result<(), StorageError> {
            let start = out_ciphertext.len();
            out_ciphertext.resize(start + plaintext.len(), 0);
            let mut dummy = [0u8; 1];
            let status = unsafe {
                CCCryptorGCMOneshotEncrypt(
                    CC_ALG_AES,
                    self.key.as_bytes().as_ptr().cast(),
                    KEY_LEN,
                    nonce.as_ptr().cast(),
                    NONCE_LEN,
                    if aad.is_empty() {
                        core::ptr::null()
                    } else {
                        aad.as_ptr().cast()
                    },
                    aad.len(),
                    if plaintext.is_empty() {
                        dummy.as_ptr().cast()
                    } else {
                        plaintext.as_ptr().cast()
                    },
                    plaintext.len(),
                    if plaintext.is_empty() {
                        dummy.as_mut_ptr().cast()
                    } else {
                        out_ciphertext[start..].as_mut_ptr().cast()
                    },
                    out_tag.as_mut_ptr().cast(),
                    TAG_LEN,
                )
            };
            if status != CC_SUCCESS {
                out_ciphertext[start..].zeroize();
                out_ciphertext.truncate(start);
                out_tag.zeroize();
                return Err(StorageError::CryptoFailed);
            }
            Ok(())
        }

        pub(super) fn decrypt(
            &self,
            nonce: &[u8; NONCE_LEN],
            aad: &[u8],
            ciphertext: &[u8],
            tag: &[u8; TAG_LEN],
        ) -> Result<Vec<u8>, StorageError> {
            let mut plaintext = vec![0u8; ciphertext.len()];
            let mut dummy = [0u8; 1];
            let status = unsafe {
                CCCryptorGCMOneshotDecrypt(
                    CC_ALG_AES,
                    self.key.as_bytes().as_ptr().cast(),
                    KEY_LEN,
                    nonce.as_ptr().cast(),
                    NONCE_LEN,
                    if aad.is_empty() {
                        core::ptr::null()
                    } else {
                        aad.as_ptr().cast()
                    },
                    aad.len(),
                    if ciphertext.is_empty() {
                        dummy.as_ptr().cast()
                    } else {
                        ciphertext.as_ptr().cast()
                    },
                    ciphertext.len(),
                    if ciphertext.is_empty() {
                        dummy.as_mut_ptr().cast()
                    } else {
                        plaintext.as_mut_ptr().cast()
                    },
                    tag.as_ptr().cast(),
                    TAG_LEN,
                )
            };
            if status != CC_SUCCESS {
                plaintext.zeroize();
                return Err(StorageError::DecryptionFailed);
            }
            Ok(plaintext)
        }
    }
}

pub(crate) struct StorageCipher {
    aead: backend::AesGcmBackend,
    index_key: [u8; KEY_LEN],
}

impl Drop for StorageCipher {
    fn drop(&mut self) {
        self.index_key.zeroize();
    }
}

impl StorageCipher {
    pub(crate) fn new(key: &DataKey) -> Result<Self, StorageError> {
        let aead = backend::AesGcmBackend::new(key)?;
        let mut hasher = Sha256::new();
        hasher.update(b"maru-blind-index-subkey-v1\0");
        hasher.update(key.as_bytes());
        let digest = hasher.finalize();
        let mut index_key = [0u8; KEY_LEN];
        index_key.copy_from_slice(&digest);
        Ok(Self { aead, index_key })
    }

    pub(crate) fn encrypt_bytes(
        &self,
        aad: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| StorageError::CryptoFailed)?;
        let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + plaintext.len() + TAG_LEN);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&nonce);
        let mut tag = [0u8; TAG_LEN];
        self.aead
            .encrypt(&nonce, aad.as_bytes(), plaintext, &mut out, &mut tag)?;
        out.extend_from_slice(&tag);
        tag.zeroize();
        Ok(out)
    }

    pub(crate) fn decrypt_bytes(&self, aad: &str, blob: &[u8]) -> Result<Vec<u8>, StorageError> {
        let min_len = MAGIC.len() + NONCE_LEN + TAG_LEN;
        if blob.len() < min_len || blob[..MAGIC.len()] != MAGIC {
            return Err(StorageError::DecryptionFailed);
        }
        let nonce_start = MAGIC.len();
        let ct_start = nonce_start + NONCE_LEN;
        let tag_start = blob.len() - TAG_LEN;
        let nonce: &[u8; NONCE_LEN] = blob[nonce_start..ct_start]
            .try_into()
            .map_err(|_| StorageError::DecryptionFailed)?;
        let ciphertext = &blob[ct_start..tag_start];
        let tag: &[u8; TAG_LEN] = blob[tag_start..]
            .try_into()
            .map_err(|_| StorageError::DecryptionFailed)?;
        self.aead.decrypt(nonce, aad.as_bytes(), ciphertext, tag)
    }

    pub(crate) fn encrypt_str(&self, aad: &str, plaintext: &str) -> Result<Vec<u8>, StorageError> {
        self.encrypt_bytes(aad, plaintext.as_bytes())
    }

    pub(crate) fn decrypt_str(&self, aad: &str, blob: &[u8]) -> Result<String, StorageError> {
        let plain = self.decrypt_bytes(aad, blob)?;
        String::from_utf8(plain).map_err(|err| {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            StorageError::DecryptionFailed
        })
    }

    pub(crate) fn encrypt_opt_str(
        &self,
        aad: &str,
        plaintext: Option<&str>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        plaintext
            .map(|text| self.encrypt_str(aad, text))
            .transpose()
    }

    pub(crate) fn encrypt_opt_bytes(
        &self,
        aad: &str,
        plaintext: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        plaintext
            .map(|bytes| self.encrypt_bytes(aad, bytes))
            .transpose()
    }

    /// Keyed HMAC-SHA256 blind index for exact-match thread/contact lookups without plaintext leakage.
    pub(crate) fn blind_index(&self, domain: &str, value: &str) -> String {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for (i, &b) in self.index_key.iter().enumerate() {
            ipad[i] ^= b;
            opad[i] ^= b;
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(domain.as_bytes());
        inner.update(b"\0");
        inner.update(value.as_bytes());
        let inner_digest = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        let mac = outer.finalize();
        ipad.zeroize();
        opad.zeroize();
        URL_SAFE_NO_PAD.encode(&mac[..24])
    }

    pub(crate) fn read_str(
        &self,
        row: &Row<'_>,
        idx: usize,
        aad: &str,
    ) -> Result<String, StorageError> {
        let ValueRef::Blob(blob) = row.get_ref(idx)? else {
            return Err(StorageError::DecryptionFailed);
        };
        self.decrypt_str(aad, blob)
    }

    pub(crate) fn read_opt_str(
        &self,
        row: &Row<'_>,
        idx: usize,
        aad: &str,
    ) -> Result<Option<String>, StorageError> {
        match row.get_ref(idx)? {
            ValueRef::Null => Ok(None),
            ValueRef::Blob(blob) => self.decrypt_str(aad, blob).map(Some),
            _ => Err(StorageError::DecryptionFailed),
        }
    }

    pub(crate) fn read_bytes(
        &self,
        row: &Row<'_>,
        idx: usize,
        aad: &str,
    ) -> Result<Vec<u8>, StorageError> {
        let ValueRef::Blob(blob) = row.get_ref(idx)? else {
            return Err(StorageError::DecryptionFailed);
        };
        self.decrypt_bytes(aad, blob)
    }

    pub(crate) fn read_opt_bytes(
        &self,
        row: &Row<'_>,
        idx: usize,
        aad: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        match row.get_ref(idx)? {
            ValueRef::Null => Ok(None),
            ValueRef::Blob(blob) => self.decrypt_bytes(aad, blob).map(Some),
            _ => Err(StorageError::DecryptionFailed),
        }
    }
}

pub(crate) fn message_aad(col: &str, folder_id: &str, uid: u32) -> String {
    format!("v1|messages|{col}|{folder_id}|{uid}")
}

pub(crate) fn inline_image_aad(col: &str, message_id: i64, part: u32) -> String {
    format!("v1|inline_images|{col}|{message_id}|{part}")
}

pub(crate) fn attachment_aad(col: &str, message_id: i64, content_index: u32) -> String {
    format!("v1|attachments|{col}|{message_id}|{content_index}")
}

pub(crate) fn auth_aad(message_id: i64) -> String {
    format!("v1|message_auth|auth_json|{message_id}")
}

pub(crate) fn draft_aad(account_id: &str, slot: i64) -> String {
    format!("v1|drafts|payload|{account_id}|{slot}")
}

pub(crate) fn outbox_aad(col: &str, account_id: &str, message_id: &str) -> String {
    format!("v1|outbox|{col}|{account_id}|{message_id}")
}

pub(crate) fn account_aad(col: &str, account_id: &str) -> String {
    format!("v1|accounts|{col}|{account_id}")
}

pub(crate) fn profile_aad(col: &str, account_id: &str) -> String {
    format!("v1|account_profiles|{col}|{account_id}")
}

pub(crate) fn desktop_value_aad(key: &str) -> String {
    format!("v1|desktop_values|value|{key}")
}

pub(crate) fn key_check_v2_aad(database_id: &str, key_id: &str) -> String {
    format!("v2|storage_meta|key_check|{database_id}|{key_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_random_nonce_empty_and_tamper_checks() {
        let key = DataKey::generate().unwrap();
        let cipher = StorageCipher::new(&key).unwrap();
        let aad = "v1|messages|subject|in|1";

        let c1 = cipher.encrypt_str(aad, "绝密正文 Sentinel").unwrap();
        let c2 = cipher.encrypt_str(aad, "绝密正文 Sentinel").unwrap();
        assert_ne!(c1, c2);
        assert_eq!(cipher.decrypt_str(aad, &c1).unwrap(), "绝密正文 Sentinel");
        assert_eq!(cipher.decrypt_str(aad, &c2).unwrap(), "绝密正文 Sentinel");

        let empty = cipher.encrypt_bytes(aad, b"").unwrap();
        assert_eq!(cipher.decrypt_bytes(aad, &empty).unwrap(), b"");

        let mut tampered = c1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            cipher.decrypt_str(aad, &tampered),
            Err(StorageError::DecryptionFailed)
        ));

        assert!(matches!(
            cipher.decrypt_str("v1|messages|subject|in|2", &c1),
            Err(StorageError::DecryptionFailed)
        ));
    }

    #[test]
    fn memory_key_provider_and_scope_isolation() {
        let provider = MemoryKeyProvider::default();
        let key = DataKey::generate().unwrap();
        let s1 = scope_id_for_path(Path::new("dir_a/mail.sqlite")).unwrap();
        let s2 = scope_id_for_path(Path::new("dir_b/mail.sqlite")).unwrap();
        assert_ne!(s1, s2);
        provider.store_key(&s1, &key).unwrap();
        assert_eq!(
            provider.load_key(&s1).unwrap().unwrap().as_bytes(),
            key.as_bytes()
        );
        assert!(provider.load_key(&s2).unwrap().is_none());
        provider.delete_key(&s1).unwrap();
        assert!(provider.load_key(&s1).unwrap().is_none());

        let db_id = generate_database_id().unwrap();
        let key_id = generate_key_id().unwrap();
        assert!(is_valid_database_id(&db_id));
        assert!(is_valid_key_id(&key_id));
        assert!(!is_valid_database_id("db2-SHORT"));
        assert!(!is_valid_key_id("k2-ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"));
        assert_eq!(validate_key_ref("k2-bad"), Err(KeyError::Invalid));
        assert_eq!(validate_key_ref("db-v2:evil"), Err(KeyError::Invalid));
        assert_eq!(validate_key_ref("   "), Err(KeyError::Invalid));
        provider.store_key(&key_id, &key).unwrap();
        assert!(provider.contains_key(&key_id));
    }
}
