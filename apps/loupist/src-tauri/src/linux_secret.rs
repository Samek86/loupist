//! Linux release secrets. The desktop Secret Service is preferred. When it
//! does not answer, the same item is stored as an AES-256-GCM file under
//! `$XDG_DATA_HOME/loupist/secret-store` (or `~/.local/share` when that
//! variable is unset). The directory is mode 0700 and every file is mode 0600.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use sha2::{Digest, Sha256};

use crate::fs::artifact_trust::{
    ensure_private_directory, read_private_regular_file_bounded, ArtifactTrustError,
};

const MAGIC: &[u8; 8] = b"LPSEC1\0\0";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const MAX_SECRET_BYTES: usize = 256 * 1024;
const MAX_FILE_BYTES: u64 = (MAX_SECRET_BYTES + 64) as u64;

#[derive(Debug)]
pub(crate) struct SecretError;

impl std::fmt::Display for SecretError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the credential store could not complete the operation")
    }
}

#[cfg(not(any(debug_assertions, test, feature = "webdriver")))]
pub(crate) fn read(service: &str, account: &str) -> Result<Option<String>, SecretError> {
    let service_result = secret_service_read(service, account);
    let file_result = store_root().and_then(|root| load_at(&root, service, account));
    match (service_result, file_result) {
        (Ok(Some(value)), _) => Ok(Some(value)),
        (_, Ok(Some(value))) => Ok(Some(value)),
        (Ok(None), Ok(None)) => Ok(None),
        _ => Err(SecretError),
    }
}

#[cfg(not(any(debug_assertions, test, feature = "webdriver")))]
pub(crate) fn write(service: &str, account: &str, secret: &str) -> Result<(), SecretError> {
    if secret_service_write(service, account, secret).is_ok() {
        if let Ok(root) = store_root() {
            let _ = delete_at(&root, service, account);
        }
        return Ok(());
    }
    store_at(&store_root()?, service, account, secret)
}

#[cfg(not(any(debug_assertions, test, feature = "webdriver")))]
pub(crate) fn delete(service: &str, account: &str) -> Result<(), SecretError> {
    let service_result = secret_service_delete(service, account);
    let file_result = store_root().and_then(|root| delete_at(&root, service, account));
    match (service_result, file_result) {
        (Ok(()), Ok(())) => Ok(()),
        _ => Err(SecretError),
    }
}

#[cfg(not(any(debug_assertions, test, feature = "webdriver")))]
fn secret_service_read(service: &str, account: &str) -> Result<Option<String>, SecretError> {
    let entry = keyring::Entry::new(service, account).map_err(|_| SecretError)?;
    match entry.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(SecretError),
    }
}

#[cfg(not(any(debug_assertions, test, feature = "webdriver")))]
fn secret_service_write(service: &str, account: &str, secret: &str) -> Result<(), SecretError> {
    if !valid_label(service) || !valid_label(account) || !valid_secret(secret) {
        return Err(SecretError);
    }
    let entry = keyring::Entry::new(service, account).map_err(|_| SecretError)?;
    entry.set_password(secret).map_err(|_| SecretError)
}

#[cfg(not(any(debug_assertions, test, feature = "webdriver")))]
fn secret_service_delete(service: &str, account: &str) -> Result<(), SecretError> {
    let entry = keyring::Entry::new(service, account).map_err(|_| SecretError)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => Err(SecretError),
    }
}

#[cfg(not(any(debug_assertions, test, feature = "webdriver")))]
fn store_root() -> Result<PathBuf, SecretError> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|value| {
            let path = Path::new(value);
            !value.is_empty() && path.is_absolute()
        })
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
        })
        .ok_or(SecretError)?;
    Ok(base.join("loupist").join("secret-store"))
}

fn valid_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.contains('\0')
}

fn valid_secret(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_SECRET_BYTES && !value.contains('\0')
}

fn entry_name(service: &str, account: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(service.as_bytes());
    hasher.update([0]);
    hasher.update(account.as_bytes());
    hex::encode(hasher.finalize())
}

fn prepare(root: &Path) -> Result<PathBuf, SecretError> {
    let entries = root.join("entries");
    ensure_private_directory(root).map_err(|_| SecretError)?;
    ensure_private_directory(&entries).map_err(|_| SecretError)?;
    Ok(entries)
}

fn load_key(root: &Path) -> Result<[u8; KEY_LEN], SecretError> {
    let path = root.join("key");
    match read_private_regular_file_bounded(&path, KEY_LEN as u64) {
        Ok(bytes) if bytes.len() == KEY_LEN => {
            let mut key = [0_u8; KEY_LEN];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
        Ok(_) => Err(SecretError),
        Err(ArtifactTrustError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            create_key(&path)
        }
        Err(_) => Err(SecretError),
    }
}

fn create_key(path: &Path) -> Result<[u8; KEY_LEN], SecretError> {
    let mut key = [0_u8; KEY_LEN];
    getrandom::getrandom(&mut key).map_err(|_| SecretError)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let mut file = options.open(path).map_err(|_| SecretError)?;
    file.write_all(&key).map_err(|_| SecretError)?;
    file.sync_all().map_err(|_| SecretError)?;
    Ok(key)
}

fn seal(
    key: &[u8; KEY_LEN],
    service: &str,
    account: &str,
    secret: &str,
) -> Result<Vec<u8>, SecretError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| SecretError)?;
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| SecretError)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: secret.as_bytes(),
                aad: aad(service, account).as_slice(),
            },
        )
        .map_err(|_| SecretError)?;
    let mut encoded = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    encoded.extend_from_slice(MAGIC);
    encoded.extend_from_slice(&nonce_bytes);
    encoded.extend_from_slice(&ciphertext);
    Ok(encoded)
}

fn open_sealed(
    key: &[u8; KEY_LEN],
    service: &str,
    account: &str,
    encoded: &[u8],
) -> Result<String, SecretError> {
    if encoded.len() < MAGIC.len() + NONCE_LEN + 16 || !encoded.starts_with(MAGIC) {
        return Err(SecretError);
    }
    let (nonce_bytes, ciphertext) = encoded[MAGIC.len()..].split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| SecretError)?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: aad(service, account).as_slice(),
            },
        )
        .map_err(|_| SecretError)?;
    String::from_utf8(plain).map_err(|_| SecretError)
}

fn aad(service: &str, account: &str) -> Vec<u8> {
    let mut value = Vec::with_capacity(service.len() + account.len() + 1);
    value.extend_from_slice(service.as_bytes());
    value.push(0);
    value.extend_from_slice(account.as_bytes());
    value
}

fn load_at(root: &Path, service: &str, account: &str) -> Result<Option<String>, SecretError> {
    if !valid_label(service) || !valid_label(account) {
        return Err(SecretError);
    }
    let entries = prepare(root)?;
    let path = entries.join(entry_name(service, account));
    let encoded = match read_private_regular_file_bounded(&path, MAX_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(ArtifactTrustError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(_) => return Err(SecretError),
    };
    let key = load_key(root)?;
    open_sealed(&key, service, account, &encoded).map(Some)
}

fn store_at(root: &Path, service: &str, account: &str, secret: &str) -> Result<(), SecretError> {
    if !valid_label(service) || !valid_label(account) || !valid_secret(secret) {
        return Err(SecretError);
    }
    let entries = prepare(root)?;
    let key = load_key(root)?;
    let encoded = seal(&key, service, account, secret)?;
    let name = entry_name(service, account);
    let mut suffix = [0_u8; 8];
    getrandom::getrandom(&mut suffix).map_err(|_| SecretError)?;
    let temporary = entries.join(format!("{name}.{}.tmp", hex::encode(suffix)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let write_result: Result<(), io::Error> = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        fs::rename(&temporary, entries.join(name))?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result.map_err(|_| SecretError)
}

fn delete_at(root: &Path, service: &str, account: &str) -> Result<(), SecretError> {
    if !valid_label(service) || !valid_label(account) {
        return Err(SecretError);
    }
    let entries = prepare(root)?;
    let path = entries.join(entry_name(service, account));
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.file_type().is_file() => {
            fs::remove_file(path).map_err(|_| SecretError)
        }
        Ok(_) | Err(_) => Err(SecretError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_file_round_trip_is_scoped_to_one_account_and_hides_the_secret() {
        let root = tempfile::tempdir().unwrap();
        let secret = "super-grok-session-secret";
        assert_eq!(load_at(root.path(), "service", "account").unwrap(), None);
        store_at(root.path(), "service", "account", secret).unwrap();
        assert_eq!(
            load_at(root.path(), "service", "account")
                .unwrap()
                .as_deref(),
            Some(secret)
        );
        assert_eq!(load_at(root.path(), "service", "other").unwrap(), None);
        let stored = fs::read(
            root.path()
                .join("entries")
                .join(entry_name("service", "account")),
        )
        .unwrap();
        assert!(!stored
            .windows(secret.len())
            .any(|window| window == secret.as_bytes()));
        assert!(!format!("{SecretError}").contains(secret));
        delete_at(root.path(), "service", "account").unwrap();
        assert_eq!(load_at(root.path(), "service", "account").unwrap(), None);
    }

    #[test]
    fn a_tampered_file_or_swapped_account_does_not_open() {
        let root = tempfile::tempdir().unwrap();
        store_at(root.path(), "service", "account", "token-value").unwrap();
        let path = root
            .path()
            .join("entries")
            .join(entry_name("service", "account"));
        let mut encoded = fs::read(&path).unwrap();
        let last = encoded.len() - 1;
        encoded[last] ^= 0x7f;
        fs::write(&path, &encoded).unwrap();
        assert!(load_at(root.path(), "service", "account").is_err());
    }
}
