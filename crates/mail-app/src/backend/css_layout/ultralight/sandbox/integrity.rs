//! Runtime SHA-256 integrity verification for official Ultralight SDK files.

use super::SpawnError;
use serde::Deserialize;
use std::{path::Path, sync::OnceLock};

const MANIFEST_JSON: &str = include_str!("../../../../../ultralight/manifest.json");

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

#[cfg(windows)]
pub(crate) fn verify_runtime_dir(exe_dir: &Path) -> Result<(), SpawnError> {
    use super::windows::{open_no_reparse_read, to_wide_z};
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

    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn verify_runtime_dir(_exe_dir: &Path) -> Result<(), SpawnError> {
    let _ = manifest()?;
    Ok(())
}
