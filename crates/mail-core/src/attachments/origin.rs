use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

use tempfile::NamedTempFile;

use super::{AttachmentError, safe_filename, validate_destination, validate_directory};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginMark {
    WindowsMotw,
    UnsupportedFilesystem,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedAttachment {
    pub path: PathBuf,
    pub origin_mark: OriginMark,
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachmentServicesError {
    Blocked(i32),
    UnsupportedFilesystem(i32),
    Failed(i32),
}

#[cfg(any(windows, test))]
pub(crate) trait AttachmentSecurityBackend {
    fn supports_named_streams(&self, file: &std::fs::File) -> bool;
    fn write_zone_identifier(&self, path: &Path) -> io::Result<()>;
    fn has_internet_zone_identifier(&self, path: &Path) -> io::Result<bool>;
    fn invoke_attachment_services(
        &self,
        local_path: &Path,
        file_name: &str,
    ) -> Result<(), AttachmentServicesError>;
    fn is_regular_non_reparse_file(&self, path: &Path) -> bool;
}

pub(crate) enum PersistTarget<'a> {
    Directory { dir: &'a Path, safe_name: &'a str },
    ExactPath(&'a Path),
}

pub(crate) fn persist_secured(
    file: NamedTempFile,
    target: PersistTarget<'_>,
) -> Result<SavedAttachment, AttachmentError> {
    #[cfg(windows)]
    {
        persist_with_backend(file, target, &WindowsBackend)
    }
    #[cfg(not(windows))]
    {
        persist_posix(file, target)
    }
}

#[cfg(not(windows))]
fn persist_posix(
    mut file: NamedTempFile,
    target: PersistTarget<'_>,
) -> Result<SavedAttachment, AttachmentError> {
    match &target {
        PersistTarget::Directory { dir, .. } => validate_directory(dir)?,
        PersistTarget::ExactPath(path) => {
            validate_destination(path)?;
        }
    }
    file.flush()?;
    let temp_path = file.into_temp_path();
    let (final_path, _) = persist_temp_path(temp_path, target)?;
    if !std::fs::symlink_metadata(&final_path).is_ok_and(|meta| meta.is_file()) {
        let _ = std::fs::remove_file(&final_path);
        return Err(AttachmentError::SecurityCheckFailed);
    }
    Ok(SavedAttachment {
        path: final_path,
        origin_mark: OriginMark::NotApplicable,
    })
}

#[cfg(any(windows, test))]
pub(crate) fn persist_with_backend(
    mut file: NamedTempFile,
    target: PersistTarget<'_>,
    backend: &dyn AttachmentSecurityBackend,
) -> Result<SavedAttachment, AttachmentError> {
    match &target {
        PersistTarget::Directory { dir, .. } => validate_directory(dir)?,
        PersistTarget::ExactPath(path) => {
            validate_destination(path)?;
        }
    }

    file.flush()?;
    let supports_ads = backend.supports_named_streams(file.as_file());
    let temp_path = file.into_temp_path();
    if supports_ads {
        backend.write_zone_identifier(&temp_path)?;
    }

    let (final_path, final_name) = persist_temp_path(temp_path, target)?;

    if !backend.is_regular_non_reparse_file(&final_path) {
        let _ = std::fs::remove_file(&final_path);
        return Err(AttachmentError::SecurityCheckFailed);
    }

    match backend.invoke_attachment_services(&final_path, &final_name) {
        Ok(()) => {
            match std::fs::symlink_metadata(&final_path) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(AttachmentError::BlockedBySecurity);
                }
                Err(_) => {
                    let _ = std::fs::remove_file(&final_path);
                    return Err(AttachmentError::SecurityCheckFailed);
                }
            }
            if !backend.is_regular_non_reparse_file(&final_path) {
                let _ = std::fs::remove_file(&final_path);
                return Err(AttachmentError::SecurityCheckFailed);
            }
            if supports_ads {
                if !backend
                    .has_internet_zone_identifier(&final_path)
                    .unwrap_or(false)
                    && (backend.write_zone_identifier(&final_path).is_err()
                        || !backend
                            .has_internet_zone_identifier(&final_path)
                            .unwrap_or(false))
                {
                    let _ = std::fs::remove_file(&final_path);
                    return Err(AttachmentError::SecurityCheckFailed);
                }
                Ok(SavedAttachment {
                    path: final_path,
                    origin_mark: OriginMark::WindowsMotw,
                })
            } else {
                log::warn!(
                    "target filesystem does not support alternate data streams; Zone.Identifier skipped"
                );
                Ok(SavedAttachment {
                    path: final_path,
                    origin_mark: OriginMark::UnsupportedFilesystem,
                })
            }
        }
        Err(AttachmentServicesError::UnsupportedFilesystem(hr)) => {
            if !supports_ads
                && std::fs::symlink_metadata(&final_path).is_ok()
                && backend.is_regular_non_reparse_file(&final_path)
            {
                log::warn!(
                    "IAttachmentExecute reported unsupported filesystem ({hr:#x}); keeping saved attachment without ADS"
                );
                Ok(SavedAttachment {
                    path: final_path,
                    origin_mark: OriginMark::UnsupportedFilesystem,
                })
            } else {
                let _ = std::fs::remove_file(&final_path);
                Err(AttachmentError::SecurityCheckFailed)
            }
        }
        Err(AttachmentServicesError::Blocked(_)) => {
            let _ = std::fs::remove_file(&final_path);
            Err(AttachmentError::BlockedBySecurity)
        }
        Err(AttachmentServicesError::Failed(_)) => {
            let _ = std::fs::remove_file(&final_path);
            Err(AttachmentError::SecurityCheckFailed)
        }
    }
}

fn persist_temp_path(
    mut temp_path: tempfile::TempPath,
    target: PersistTarget<'_>,
) -> Result<(PathBuf, String), AttachmentError> {
    match target {
        PersistTarget::ExactPath(path) => {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(AttachmentError::NameUnavailable)?
                .to_owned();
            temp_path.persist_noclobber(path).map_err(|err| err.error)?;
            Ok((path.to_owned(), name))
        }
        PersistTarget::Directory { dir, safe_name } => {
            let name = safe_filename(safe_name);
            let (stem, extension) = name
                .rsplit_once('.')
                .map_or((name.as_str(), String::new()), |(stem, extension)| {
                    (stem, format!(".{extension}"))
                });
            for counter in 0..1000 {
                let candidate = if counter == 0 {
                    name.clone()
                } else {
                    format!("{stem} ({counter}){extension}")
                };
                let path = dir.join(&candidate);
                match temp_path.persist_noclobber(&path) {
                    Ok(()) => return Ok((path, candidate)),
                    Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                        temp_path = error.path;
                    }
                    Err(error) => return Err(error.error.into()),
                }
            }
            Err(AttachmentError::NameUnavailable)
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) fn zone_identifier_contains_internet(content: &str) -> bool {
    let mut in_zone_transfer = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_zone_transfer = line.eq_ignore_ascii_case("[ZoneTransfer]");
            continue;
        }
        if in_zone_transfer
            && let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("ZoneId")
            && matches!(value.trim(), "3" | "4")
        {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn ads_path(path: &Path) -> std::ffi::OsString {
    let mut os = path.as_os_str().to_os_string();
    os.push(":Zone.Identifier");
    os
}

#[cfg(windows)]
pub(crate) fn read_zone_identifier(path: &Path) -> io::Result<Option<String>> {
    match std::fs::read(ads_path(path)) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn write_zone_identifier_ads(path: &Path) -> io::Result<()> {
    use std::fs::OpenOptions;
    // Never create a phantom base file via ADS write if the target vanished.
    let _ = std::fs::symlink_metadata(path)?;
    let mut stream = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(ads_path(path))?;
    stream.write_all(b"[ZoneTransfer]\r\nZoneId=3\r\n")?;
    stream.flush()
}

#[cfg(windows)]
struct WindowsBackend;

#[cfg(windows)]
impl AttachmentSecurityBackend for WindowsBackend {
    fn supports_named_streams(&self, file: &std::fs::File) -> bool {
        use std::{os::windows::io::AsRawHandle, ptr};
        use windows_sys::Win32::{
            Foundation::HANDLE, Storage::FileSystem::GetVolumeInformationByHandleW,
            System::SystemServices::FILE_NAMED_STREAMS,
        };
        let mut flags: u32 = 0;
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle() as HANDLE,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut flags,
                ptr::null_mut(),
                0,
            )
        };
        ok != 0 && (flags & FILE_NAMED_STREAMS) != 0
    }

    fn write_zone_identifier(&self, path: &Path) -> io::Result<()> {
        write_zone_identifier_ads(path)
    }

    fn has_internet_zone_identifier(&self, path: &Path) -> io::Result<bool> {
        Ok(read_zone_identifier(path)?
            .as_deref()
            .is_some_and(zone_identifier_contains_internet))
    }

    fn invoke_attachment_services(
        &self,
        local_path: &Path,
        file_name: &str,
    ) -> Result<(), AttachmentServicesError> {
        windows_com::save_with_attachment_services(local_path, file_name)
    }

    fn is_regular_non_reparse_file(&self, path: &Path) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW,
            INVALID_FILE_ATTRIBUTES,
        };
        let wide = windows_com::to_wide(path.as_os_str());
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        attrs != INVALID_FILE_ATTRIBUTES
            && (attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0
    }
}

#[cfg(windows)]
mod windows_com {
    use std::{
        ffi::{OsStr, c_void},
        os::windows::ffi::OsStrExt,
        path::{Path, PathBuf},
        ptr,
    };

    use windows_sys::Win32::{
        Foundation::{
            E_ACCESSDENIED, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND,
            ERROR_INVALID_FUNCTION, ERROR_INVALID_NAME, ERROR_NOT_SUPPORTED, ERROR_VIRUS_DELETED,
            ERROR_VIRUS_INFECTED, HANDLE, HWND, RPC_E_CHANGED_MODE,
        },
        System::Com::Urlmon::INET_E_SECURITY_PROBLEM,
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
            CoCreateInstance, CoInitializeEx, CoUninitialize,
        },
        UI::Shell::{ATTACHMENT_ACTION, ATTACHMENT_PROMPT, AttachmentServices},
    };
    use windows_sys::core::{GUID, HRESULT, PCWSTR};

    use super::AttachmentServicesError;

    // {73DB1241-1E85-4581-8E4F-A81E1D0F8C57} from ShObjIdl_core.h
    const IID_IATTACHMENT_EXECUTE: GUID = GUID::from_u128(0x73db1241_1e85_4581_8e4f_a81e1d0f8c57);

    // Fixed Maru Client GUID for Windows Attachment Manager client identity.
    const MARU_ATTACHMENT_CLIENT_GUID: GUID =
        GUID::from_u128(0x8d3a9f14_7c2b_4e81_a512_6c4f9b0e3a21);

    // Neutral Internet zone marker. Never put sender, subject, account, or body here.
    const NEUTRAL_INTERNET_SOURCE: &str = "about:internet";

    #[repr(C)]
    #[allow(non_snake_case)]
    struct IAttachmentExecuteVtbl {
        QueryInterface: unsafe extern "system" fn(
            this: *mut IAttachmentExecute,
            riid: *const GUID,
            ppv_object: *mut *mut c_void,
        ) -> HRESULT,
        AddRef: unsafe extern "system" fn(this: *mut IAttachmentExecute) -> u32,
        Release: unsafe extern "system" fn(this: *mut IAttachmentExecute) -> u32,
        SetClientTitle:
            unsafe extern "system" fn(this: *mut IAttachmentExecute, psz_title: PCWSTR) -> HRESULT,
        SetClientGuid:
            unsafe extern "system" fn(this: *mut IAttachmentExecute, guid: *const GUID) -> HRESULT,
        SetLocalPath: unsafe extern "system" fn(
            this: *mut IAttachmentExecute,
            psz_local_path: PCWSTR,
        ) -> HRESULT,
        SetFileName: unsafe extern "system" fn(
            this: *mut IAttachmentExecute,
            psz_file_name: PCWSTR,
        ) -> HRESULT,
        SetSource:
            unsafe extern "system" fn(this: *mut IAttachmentExecute, psz_source: PCWSTR) -> HRESULT,
        SetReferrer: unsafe extern "system" fn(
            this: *mut IAttachmentExecute,
            psz_referrer: PCWSTR,
        ) -> HRESULT,
        CheckPolicy: unsafe extern "system" fn(this: *mut IAttachmentExecute) -> HRESULT,
        Prompt: unsafe extern "system" fn(
            this: *mut IAttachmentExecute,
            hwnd: HWND,
            prompt: ATTACHMENT_PROMPT,
            paction: *mut ATTACHMENT_ACTION,
        ) -> HRESULT,
        Save: unsafe extern "system" fn(this: *mut IAttachmentExecute) -> HRESULT,
        // Never call Execute(): Maru strictly forbids running saved attachments.
        Execute: unsafe extern "system" fn(
            this: *mut IAttachmentExecute,
            hwnd: HWND,
            psz_verb: PCWSTR,
            ph_process: *mut HANDLE,
        ) -> HRESULT,
        SaveWithUI: unsafe extern "system" fn(this: *mut IAttachmentExecute, hwnd: HWND) -> HRESULT,
        ClearClientState: unsafe extern "system" fn(this: *mut IAttachmentExecute) -> HRESULT,
    }

    #[repr(C)]
    struct IAttachmentExecute {
        lp_vtbl: *const IAttachmentExecuteVtbl,
    }

    struct ComGuard;
    impl Drop for ComGuard {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }

    struct AttachmentExecuteGuard(*mut IAttachmentExecute);
    impl Drop for AttachmentExecuteGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { ((*(*self.0).lp_vtbl).Release)(self.0) };
            }
        }
    }

    pub(super) fn to_wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn clean_absolute_path(path: &Path) -> PathBuf {
        let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let text = abs.to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\")
            && rest.as_bytes().get(1) == Some(&b':')
        {
            return PathBuf::from(rest);
        }
        abs
    }

    const fn hresult_from_win32(code: u32) -> HRESULT {
        if code == 0 {
            0
        } else {
            ((code & 0x0000_FFFF) | 0x8007_0000) as i32
        }
    }

    fn classify_hresult(hr: HRESULT) -> AttachmentServicesError {
        if hr == INET_E_SECURITY_PROBLEM
            || hr == E_ACCESSDENIED
            || hr == hresult_from_win32(ERROR_VIRUS_INFECTED)
            || hr == hresult_from_win32(ERROR_VIRUS_DELETED)
            || hr == hresult_from_win32(ERROR_ACCESS_DENIED)
            || hr == hresult_from_win32(ERROR_CANCELLED)
            || hr == hresult_from_win32(ERROR_FILE_NOT_FOUND)
        {
            AttachmentServicesError::Blocked(hr)
        } else if hr == hresult_from_win32(ERROR_NOT_SUPPORTED)
            || hr == hresult_from_win32(ERROR_INVALID_FUNCTION)
            || hr == hresult_from_win32(ERROR_INVALID_NAME)
        {
            AttachmentServicesError::UnsupportedFilesystem(hr)
        } else {
            AttachmentServicesError::Failed(hr)
        }
    }

    pub(super) fn save_with_attachment_services(
        local_path: &Path,
        file_name: &str,
    ) -> Result<(), AttachmentServicesError> {
        let local_path = clean_absolute_path(local_path);
        let hr = unsafe {
            CoInitializeEx(
                ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        if hr >= 0 {
            let _com = ComGuard;
            return run_on_sta_thread(&local_path, file_name);
        }
        if hr == RPC_E_CHANGED_MODE {
            // Current thread already initialized COM in another apartment (e.g. MTA);
            // never call CoUninitialize on it. Run on a clean STA worker thread instead.
            let owned_name = file_name.to_owned();
            let handle = std::thread::Builder::new()
                .name("maru-motw".into())
                .spawn(move || {
                    let inner_hr = unsafe {
                        CoInitializeEx(
                            ptr::null(),
                            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
                        )
                    };
                    if inner_hr < 0 {
                        return Err(AttachmentServicesError::Failed(inner_hr));
                    }
                    let _com = ComGuard;
                    run_on_sta_thread(&local_path, &owned_name)
                })
                .map_err(|_| AttachmentServicesError::Failed(-1))?;
            return handle
                .join()
                .map_err(|_| AttachmentServicesError::Failed(-1))?;
        }
        Err(AttachmentServicesError::Failed(hr))
    }

    fn run_on_sta_thread(
        local_path: &Path,
        file_name: &str,
    ) -> Result<(), AttachmentServicesError> {
        let mut raw: *mut c_void = ptr::null_mut();
        let hr = unsafe {
            CoCreateInstance(
                &AttachmentServices,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IATTACHMENT_EXECUTE,
                &mut raw,
            )
        };
        if hr < 0 || raw.is_null() {
            return Err(AttachmentServicesError::Failed(hr));
        }
        let instance = raw as *mut IAttachmentExecute;
        let _guard = AttachmentExecuteGuard(instance);
        let vtbl = unsafe { &*(*instance).lp_vtbl };

        let check = |code: HRESULT| -> Result<(), AttachmentServicesError> {
            if code < 0 {
                Err(classify_hresult(code))
            } else {
                Ok(())
            }
        };

        let title_w = to_wide(OsStr::new("Maru"));
        let path_w = to_wide(local_path.as_os_str());
        let name_w = to_wide(OsStr::new(file_name));
        let source_w = to_wide(OsStr::new(NEUTRAL_INTERNET_SOURCE));

        unsafe {
            check((vtbl.SetClientGuid)(instance, &MARU_ATTACHMENT_CLIENT_GUID))?;
            check((vtbl.SetClientTitle)(instance, title_w.as_ptr()))?;
            if !file_name.is_empty() {
                check((vtbl.SetFileName)(instance, name_w.as_ptr()))?;
            }
            check((vtbl.SetLocalPath)(instance, path_w.as_ptr()))?;
            check((vtbl.SetSource)(instance, source_w.as_ptr()))?;
            check((vtbl.Save)(instance))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    struct MockBackend {
        supports_ads: bool,
        regular_file: bool,
        service_result: Result<(), AttachmentServicesError>,
        delete_on_invoke: bool,
        clear_ads_on_invoke: bool,
        ads_written: Cell<usize>,
        service_invocations: RefCell<Vec<(PathBuf, String)>>,
        ads_content: RefCell<Option<String>>,
    }

    impl MockBackend {
        fn ntfs_ok() -> Self {
            Self {
                supports_ads: true,
                regular_file: true,
                service_result: Ok(()),
                delete_on_invoke: false,
                clear_ads_on_invoke: false,
                ads_written: Cell::new(0),
                service_invocations: RefCell::new(Vec::new()),
                ads_content: RefCell::new(None),
            }
        }
    }

    impl AttachmentSecurityBackend for MockBackend {
        fn supports_named_streams(&self, _file: &std::fs::File) -> bool {
            self.supports_ads
        }

        fn write_zone_identifier(&self, _path: &Path) -> io::Result<()> {
            self.ads_written.set(self.ads_written.get() + 1);
            *self.ads_content.borrow_mut() = Some("[ZoneTransfer]\r\nZoneId=3\r\n".into());
            Ok(())
        }

        fn has_internet_zone_identifier(&self, _path: &Path) -> io::Result<bool> {
            Ok(self
                .ads_content
                .borrow()
                .as_deref()
                .is_some_and(zone_identifier_contains_internet))
        }

        fn invoke_attachment_services(
            &self,
            local_path: &Path,
            file_name: &str,
        ) -> Result<(), AttachmentServicesError> {
            self.service_invocations
                .borrow_mut()
                .push((local_path.to_path_buf(), file_name.to_owned()));
            if self.delete_on_invoke {
                let _ = std::fs::remove_file(local_path);
            } else if self.clear_ads_on_invoke {
                *self.ads_content.borrow_mut() = None;
            }
            self.service_result
        }

        fn is_regular_non_reparse_file(&self, _path: &Path) -> bool {
            self.regular_file
        }
    }

    #[test]
    fn mock_backend_handles_policy_block_silent_av_delete_and_fallback() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Policy block deletes the persisted file and leaves zero files behind.
        let mut temp = NamedTempFile::new_in(dir.path()).unwrap();
        temp.write_all(b"payload").unwrap();
        let blocked = MockBackend {
            service_result: Err(AttachmentServicesError::Blocked(-2146697202)),
            ..MockBackend::ntfs_ok()
        };
        let err = persist_with_backend(
            temp,
            PersistTarget::Directory {
                dir: dir.path(),
                safe_name: "blocked.bin",
            },
            &blocked,
        )
        .unwrap_err();
        assert!(matches!(err, AttachmentError::BlockedBySecurity));
        assert!(!dir.path().join("blocked.bin").exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        // 2. AV silently removes file while returning S_OK: must fail closed and not recreate file.
        let mut temp = NamedTempFile::new_in(dir.path()).unwrap();
        temp.write_all(b"payload").unwrap();
        let silent_delete = MockBackend {
            delete_on_invoke: true,
            ..MockBackend::ntfs_ok()
        };
        let err = persist_with_backend(
            temp,
            PersistTarget::Directory {
                dir: dir.path(),
                safe_name: "deleted.bin",
            },
            &silent_delete,
        )
        .unwrap_err();
        assert!(matches!(err, AttachmentError::BlockedBySecurity));
        assert!(!dir.path().join("deleted.bin").exists());

        // 3. Unsupported filesystem (FAT32/exFAT): skips Zone.Identifier and keeps file.
        let mut temp = NamedTempFile::new_in(dir.path()).unwrap();
        temp.write_all(b"portable").unwrap();
        let fat32 = MockBackend {
            supports_ads: false,
            service_result: Err(AttachmentServicesError::UnsupportedFilesystem(
                0x8007_0032u32 as i32,
            )),
            ..MockBackend::ntfs_ok()
        };
        let saved = persist_with_backend(
            temp,
            PersistTarget::Directory {
                dir: dir.path(),
                safe_name: "portable.txt",
            },
            &fat32,
        )
        .unwrap();
        assert_eq!(saved.origin_mark, OriginMark::UnsupportedFilesystem);
        assert_eq!(fat32.ads_written.get(), 0);
        assert_eq!(fat32.service_invocations.borrow().len(), 1);
        assert_eq!(std::fs::read(&saved.path).unwrap(), b"portable");
        assert!(!dir.path().join("portable.txt:Zone.Identifier").exists());

        // 4. Pre-write ADS before persist (exact path) + normal service retention.
        let mut temp = NamedTempFile::new_in(dir.path()).unwrap();
        temp.write_all(b"ok").unwrap();
        let ok_backend = MockBackend::ntfs_ok();
        let saved = persist_with_backend(
            temp,
            PersistTarget::ExactPath(&dir.path().join("exact.pdf")),
            &ok_backend,
        )
        .unwrap();
        assert_eq!(saved.origin_mark, OriginMark::WindowsMotw);
        assert_eq!(ok_backend.ads_written.get(), 1);
        assert_eq!(std::fs::read(&saved.path).unwrap(), b"ok");

        // 5. Service clears/skips Zone.Identifier while keeping file -> backfill ZoneId=3.
        let mut temp = NamedTempFile::new_in(dir.path()).unwrap();
        temp.write_all(b"backfill").unwrap();
        let cleared_backend = MockBackend {
            clear_ads_on_invoke: true,
            ..MockBackend::ntfs_ok()
        };
        let saved = persist_with_backend(
            temp,
            PersistTarget::ExactPath(&dir.path().join("backfilled.pdf")),
            &cleared_backend,
        )
        .unwrap();
        assert_eq!(saved.origin_mark, OriginMark::WindowsMotw);
        assert_eq!(cleared_backend.ads_written.get(), 2);
        assert!(
            cleared_backend
                .has_internet_zone_identifier(&saved.path)
                .unwrap()
        );
        assert_eq!(std::fs::read(&saved.path).unwrap(), b"backfill");
    }

    #[cfg(windows)]
    #[test]
    fn windows_ntfs_sets_zone_identifier_across_both_paths_without_pii() {
        let dir = tempfile::tempdir().unwrap();
        let raw = include_bytes!("../../tests/fixtures/attachment.eml");
        let mail = mail_parser::MessageParser::default().parse(raw).unwrap();
        let part = mail.attachments().next().unwrap().id();

        // Path 1: whole-MIME save + save_as
        let saved_dir = crate::attachments::save_checked(raw, part, dir.path()).unwrap();
        assert_eq!(saved_dir.origin_mark, OriginMark::WindowsMotw);
        assert_eq!(std::fs::read(&saved_dir.path).unwrap(), [0, 1, 2, 255]);
        let ads1 = read_zone_identifier(&saved_dir.path).unwrap().unwrap();
        assert!(zone_identifier_contains_internet(&ads1), "ads={ads1}");
        assert!(!ads1.contains("example"));
        assert!(!ads1.contains("http"));

        let chosen = dir.path().join("chosen.bin");
        let saved_as = crate::attachments::save_as_checked(raw, part, &chosen).unwrap();
        assert_eq!(saved_as.origin_mark, OriginMark::WindowsMotw);
        let ads2 = read_zone_identifier(&saved_as.path).unwrap().unwrap();
        assert!(zone_identifier_contains_internet(&ads2), "ads={ads2}");

        // Path 2: streamed temp file persist + persist_as
        let mut streamed = NamedTempFile::new_in(dir.path()).unwrap();
        streamed.write_all(b"streamed-content").unwrap();
        let persisted =
            crate::attachments::persist_checked(streamed, dir.path(), "流式附件.txt").unwrap();
        assert_eq!(persisted.origin_mark, OriginMark::WindowsMotw);
        assert_eq!(std::fs::read(&persisted.path).unwrap(), b"streamed-content");
        let ads3 = read_zone_identifier(&persisted.path).unwrap().unwrap();
        assert!(zone_identifier_contains_internet(&ads3), "ads={ads3}");

        let mut streamed_as = NamedTempFile::new_in(dir.path()).unwrap();
        streamed_as.write_all(b"streamed-as").unwrap();
        let exact = dir.path().join("streamed-as.txt");
        let persisted_as = crate::attachments::persist_as_checked(streamed_as, &exact).unwrap();
        assert_eq!(persisted_as.origin_mark, OriginMark::WindowsMotw);
        let ads4 = read_zone_identifier(&persisted_as.path).unwrap().unwrap();
        assert!(zone_identifier_contains_internet(&ads4), "ads={ads4}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_com_handles_multithreaded_calls_and_changed_apartment_mode() {
        use windows_sys::Win32::System::Com::{
            COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize,
        };

        let dir = tempfile::tempdir().unwrap();
        let mut threads = Vec::new();
        for t in 0..4 {
            let base = dir.path().to_path_buf();
            threads.push(std::thread::spawn(move || {
                // Force RPC_E_CHANGED_MODE on half the threads by pre-initializing MTA.
                let mta = if t % 2 == 0 {
                    unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) >= 0 }
                } else {
                    false
                };
                for iter in 0..3 {
                    let mut tmp = NamedTempFile::new_in(&base).unwrap();
                    tmp.write_all(format!("t{t}-i{iter}").as_bytes()).unwrap();
                    let saved = crate::attachments::persist_checked(
                        tmp,
                        &base,
                        &format!("thread_{t}_{iter}.txt"),
                    )
                    .unwrap();
                    assert_eq!(saved.origin_mark, OriginMark::WindowsMotw);
                    let ads = read_zone_identifier(&saved.path).unwrap().unwrap();
                    assert!(zone_identifier_contains_internet(&ads));
                }
                if mta {
                    unsafe { CoUninitialize() };
                }
            }));
        }
        for handle in threads {
            handle.join().unwrap();
        }
    }
}
