//! Runtime SHA-256 integrity verification for official Ultralight SDK files and `maru-render.exe`.

use super::SpawnError;
use serde::Deserialize;
use std::{path::Path, sync::OnceLock};

const MANIFEST_JSON: &str = include_str!("../../../../../ultralight/manifest.json");
#[cfg(windows)]
const MIN_HELPER_BYTES: u64 = 64;
#[cfg(windows)]
const MAX_HELPER_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PinnedHelper {
    pub size: u64,
    pub sha256: &'static str,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    runtime_files: Vec<ManifestFile>,
}

#[derive(Debug, Deserialize)]
struct ManifestFile {
    path: String,
    size: u64,
    sha256: String,
}

fn manifest() -> Result<&'static Manifest, SpawnError> {
    static PARSED: OnceLock<Option<Manifest>> = OnceLock::new();
    PARSED
        .get_or_init(|| serde_json::from_str::<Manifest>(MANIFEST_JSON).ok())
        .as_ref()
        .ok_or(SpawnError::IntegrityFailed("manifest_parse"))
}

pub(crate) fn compiled_pinned_helper() -> Option<PinnedHelper> {
    let sha = option_env!("MARU_PINNED_HELPER_SHA256")?.trim();
    let size_raw = option_env!("MARU_PINNED_HELPER_SIZE")?.trim();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let size = size_raw.parse::<u64>().ok().filter(|&s| s > 0)?;
    Some(PinnedHelper { size, sha256: sha })
}

#[cfg(windows)]
pub(crate) fn verify_runtime_dir(exe_dir: &Path, helper_path: &Path) -> Result<(), SpawnError> {
    verify_runtime_dir_with_policy(
        exe_dir,
        helper_path,
        compiled_pinned_helper(),
        !cfg!(debug_assertions),
    )
}

#[cfg(windows)]
pub(crate) fn verify_runtime_dir_with_policy(
    exe_dir: &Path,
    helper_path: &Path,
    pinned_helper: Option<PinnedHelper>,
    require_pinned: bool,
) -> Result<(), SpawnError> {
    use super::windows::{open_no_reparse_read, to_wide_z};
    use std::io::{Read as _, Seek as _};
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;

    let manifest = manifest()?;

    // Ensure the runtime root and resource directories are real directories, not reparse points.
    for dir in [
        exe_dir.to_path_buf(),
        exe_dir.join("assets"),
        exe_dir.join("assets").join("resources"),
    ] {
        let wide = to_wide_z(dir.as_os_str())?;
        let (_, info) =
            open_no_reparse_read(&wide).map_err(|_| SpawnError::IntegrityFailed("dir_open"))?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(SpawnError::IntegrityFailed("not_a_directory"));
        }
    }

    for entry in &manifest.runtime_files {
        let mut target = exe_dir.to_path_buf();
        for segment in entry.path.split('/') {
            target.push(segment);
        }
        let wide = to_wide_z(target.as_os_str())?;
        let (handle, info) =
            open_no_reparse_read(&wide).map_err(|_| SpawnError::IntegrityFailed("file_open"))?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(SpawnError::IntegrityFailed("unexpected_directory"));
        }
        let actual_size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if actual_size != entry.size {
            return Err(SpawnError::IntegrityFailed("size_mismatch"));
        }
        let file = handle.into_file();
        let digest = mail_core::security::sha256_reader(file)
            .map_err(|_| SpawnError::IntegrityFailed("hash_io"))?;
        let actual_hex = mail_core::security::sha256_hex(&digest);
        if !actual_hex.eq_ignore_ascii_case(&entry.sha256) {
            return Err(SpawnError::IntegrityFailed("sha256_mismatch"));
        }
    }

    let helper_wide = to_wide_z(helper_path.as_os_str())?;
    let (helper_handle, helper_info) = open_no_reparse_read(&helper_wide)
        .map_err(|_| SpawnError::IntegrityFailed("helper_open"))?;
    if (helper_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(SpawnError::IntegrityFailed("helper_unexpected_directory"));
    }
    let helper_size =
        (u64::from(helper_info.nFileSizeHigh) << 32) | u64::from(helper_info.nFileSizeLow);
    if !(MIN_HELPER_BYTES..=MAX_HELPER_BYTES).contains(&helper_size) {
        return Err(SpawnError::IntegrityFailed("helper_invalid_size"));
    }
    let mut helper_file = helper_handle.into_file();
    let mut magic = [0u8; 2];
    helper_file
        .read_exact(&mut magic)
        .map_err(|_| SpawnError::IntegrityFailed("helper_hash_io"))?;
    if &magic != b"MZ" {
        return Err(SpawnError::IntegrityFailed("helper_invalid_pe"));
    }
    helper_file
        .rewind()
        .map_err(|_| SpawnError::IntegrityFailed("helper_hash_io"))?;

    match pinned_helper {
        Some(pin) => {
            if helper_size != pin.size {
                return Err(SpawnError::IntegrityFailed("helper_size_mismatch"));
            }
            let digest = mail_core::security::sha256_reader(helper_file)
                .map_err(|_| SpawnError::IntegrityFailed("helper_hash_io"))?;
            let actual_hex = mail_core::security::sha256_hex(&digest);
            if !actual_hex.eq_ignore_ascii_case(pin.sha256) {
                return Err(SpawnError::IntegrityFailed("helper_sha256_mismatch"));
            }
        }
        None if require_pinned => {
            return Err(SpawnError::IntegrityFailed("helper_hash_unpinned"));
        }
        None => {
            tracing::debug!("dev build running maru-render without compiled-in helper hash pin");
        }
    }

    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn verify_runtime_dir(_exe_dir: &Path, _helper_path: &Path) -> Result<(), SpawnError> {
    let _ = manifest()?;
    let _ = compiled_pinned_helper();
    Ok(())
}
