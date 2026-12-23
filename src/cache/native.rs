//! Authenticate native code independently of its configurable cache directory.
use ring::hmac;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use wasmtime::{Engine, Module};

const MAGIC: &[u8; 5] = b"UKCW2";
const MAX_MODULE_BYTES: u64 = 256 << 20;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::user_key;

fn regular_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NOFOLLOW | libc::O_NONBLOCK,
    );
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected regular file"));
    }
    Ok(file)
}

// Keep the signing key outside the artifact cache. Racing first-time writers
// publish it without replacement, then all read the same winning key.
#[cfg(unix)]
fn user_key() -> io::Result<hmac::Key> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let home = std::env::home_dir()
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("user home unavailable"))?;
    let dir = home.join(".unkernel-rs");
    let uid = unsafe { libc::geteuid() }; // geteuid has no preconditions.
    let meta = fs::metadata(&home)?;
    if meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other("user home is not private to its owner"));
    }
    if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    let meta = fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "private key directory permissions required",
        ));
    }
    let path = dir.join("native-cache-v1.key");
    let mut file = match regular_file(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut secret = [0; 32];
            SystemRandom::new()
                .fill(&mut secret)
                .map_err(|_| io::Error::other("OS entropy unavailable"))?;
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            tmp.write_all(&secret)?;
            match tmp.persist_noclobber(&path) {
                Ok(file) => {
                    drop(file);
                }
                Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.error),
            }
            regular_file(&path)?
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("private key file permissions required"));
    }
    if meta.len() != 32 {
        return Err(io::Error::other("invalid cache key"));
    }
    let mut secret = [0; 32];
    file.read_exact(&mut secret)?;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &secret))
}

#[cfg(not(any(unix, windows)))]
fn user_key() -> io::Result<hmac::Key> {
    Err(io::Error::other("no private cache key store for this host"))
}

/// Install-time verification stamps.
///
/// `fetch` (or the first start) verifies an artifact in full and leaves `<file>.ok` beside it, naming what was
/// checked and the file's identity (size, mtime, inode). Later starts trust a matching stamp instead of hashing
/// tens of MB again. Only honoured on Unix, and only when the file, the stamp and their directory belong to this
/// user and are not writable by others; elsewhere every start verifies in full.
fn stamp_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".ok");
    name.into()
}

#[cfg(unix)]
fn stamp_line(path: &Path, what: &str) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let uid = unsafe { libc::geteuid() }; // geteuid has no preconditions.
    if meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return None;
    }
    let dir = std::fs::metadata(path.parent()?).ok()?;
    if dir.uid() != uid || dir.mode() & 0o022 != 0 {
        return None;
    }
    Some(format!(
        "UKOK1 {what} {} {} {} {}\n",
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ino()
    ))
}

#[cfg(not(unix))]
fn stamp_line(_path: &Path, _what: &str) -> Option<String> {
    None
}

/// Install-time stamps are only honoured in a directory that nobody else can write, so keep ours private.
pub(super) fn make_private_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = unsafe { libc::geteuid() }; // geteuid has no preconditions.
        if let Ok(meta) = std::fs::symlink_metadata(dir)
            && meta.is_dir()
            && meta.uid() == uid
            && meta.mode() & 0o077 != 0
        {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// True when `path` carries an install-time stamp for exactly `what` and has not changed since.
pub(super) fn verified_at_install(path: &Path, what: &str) -> bool {
    let Some(want) = stamp_line(path, what) else {
        return false;
    };
    let stamp = stamp_path(path);
    stamp_line(&stamp, "stamp").is_some()
        && std::fs::read_to_string(&stamp).is_ok_and(|got| got == want)
}

/// Record that `path` was just verified in full as `what`.
pub(super) fn record_install_verified(path: &Path, what: &str) {
    let Some(line) = stamp_line(path, what) else {
        return;
    };
    let stamp = stamp_path(path);
    let Some(dir) = stamp.parent() else { return };
    if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(dir)
        && tmp.write_all(line.as_bytes()).is_ok()
    {
        let _ = tmp.persist(&stamp);
    }
}

pub(super) fn key_for(path: &Path) -> Option<hmac::Key> {
    static USER_KEY: OnceLock<Option<hmac::Key>> = OnceLock::new();
    let key = USER_KEY.get_or_init(|| user_key().ok()).as_ref()?;
    // The basename encodes the Wasm digest, runtime ABI, architecture and flags.
    let derived = hmac::sign(key, path.file_name()?.as_encoded_bytes());
    Some(hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref()))
}

pub(super) fn load(engine: &Engine, path: &Path, key: &hmac::Key) -> Option<Module> {
    let mut file = regular_file(path).ok()?;
    let mut magic = [0; MAGIC.len()];
    file.read_exact(&mut magic).ok()?;
    if &magic != MAGIC {
        return None;
    }
    let mut tag = [0; 32];
    file.read_exact(&mut tag).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_MODULE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_MODULE_BYTES {
        return None;
    }
    if !verified_at_install(path, "hmac") {
        hmac::verify(key, &bytes, &tag).ok()?;
        record_install_verified(path, "hmac");
    }
    // SAFETY: these exact, privately owned bytes were serialized by this host
    // for the selected kernel. Nothing from a writable cache is memory mapped.
    unsafe { Module::deserialize(engine, &bytes) }.ok()
}

pub(super) fn store(path: &Path, key: &hmac::Key, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() as u64 > MAX_MODULE_BYTES {
        return Err(io::Error::other("compiled kernel too large"));
    }
    let mut file = tempfile::NamedTempFile::new_in(
        path.parent()
            .ok_or_else(|| io::Error::other("missing parent"))?,
    )?;
    file.write_all(MAGIC)?;
    file.write_all(hmac::sign(key, bytes).as_ref())?;
    file.write_all(bytes)?;
    file.persist(path)?;
    record_install_verified(path, "hmac");
    Ok(())
}

#[cfg(all(test, unix))]
mod stamp_tests {
    use super::*;

    #[test]
    fn install_stamp_is_trusted_only_while_the_file_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        make_private_dir(dir.path());
        let file = dir.path().join("artifact");
        use std::os::unix::fs::PermissionsExt;
        let private =
            || std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&file, b"verified bytes").unwrap();
        private();
        assert!(!verified_at_install(&file, "abc"));
        record_install_verified(&file, "abc");
        assert!(verified_at_install(&file, "abc"));
        // A different pin, or a changed file, is not trusted.
        assert!(!verified_at_install(&file, "def"));
        std::fs::write(&file, b"tampered bytes!!").unwrap();
        private();
        assert!(!verified_at_install(&file, "abc"));
        // A group/world-writable file or directory is never trusted.
        record_install_verified(&file, "abc");
        assert!(verified_at_install(&file, "abc"));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(!verified_at_install(&file, "abc"));
    }
}
