//! Private filesystem permission hardening for Maru's local data directory and database files.
//!
//! - Windows: rejects reparse points / junctions (`FILE_FLAG_OPEN_REPARSE_POINT`) and applies a
//!   protected DACL granting access exclusively to the current user SID and `SYSTEM`, stripping
//!   inherited `Users` / `Everyone` / `Authenticated Users` permissions without requiring elevation.
//! - Unix (macOS / Linux): rejects symlinks and enforces `0700` on directories and `0600` on files.

use std::path::Path;

use super::StorageError;

/// Ensures `dir` exists as a real (non-reparse-point / non-symlink) directory accessible only by
/// the current user (and `SYSTEM` on Windows).
pub fn ensure_private_directory(dir: &Path) -> Result<(), StorageError> {
    if dir.as_os_str().is_empty() {
        return Err(StorageError::PermissionFailed);
    }
    platform::ensure_private_directory_impl(dir)
}

/// Hardens an existing regular file (rejecting reparse points / symlinks) so only the current
/// user (and `SYSTEM` on Windows) can access it.
pub fn harden_private_file(path: &Path) -> Result<(), StorageError> {
    if path.as_os_str().is_empty() {
        return Err(StorageError::PermissionFailed);
    }
    platform::harden_private_file_impl(path)
}

/// Hardens `mail.sqlite` and its companion `-wal` / `-shm` files if present.
pub(crate) fn harden_database_files(db_path: &Path) -> Result<(), StorageError> {
    harden_private_file(db_path)?;
    let base = db_path.as_os_str().to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let companion = std::path::PathBuf::from(format!("{base}{suffix}"));
        if std::fs::symlink_metadata(&companion).is_ok() {
            harden_private_file(&companion)?;
        }
    }
    Ok(())
}

#[cfg(all(test, windows))]
pub(crate) fn has_strict_private_dacl(path: &Path) -> Result<bool, StorageError> {
    platform::has_strict_private_dacl_impl(path)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        ffi::OsStr,
        fs,
        mem::size_of,
        os::windows::ffi::OsStrExt,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_SUCCESS, GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
            LocalFree,
        },
        Security::{
            ACL,
            Authorization::{
                EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
                SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
                TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
            },
            CONTAINER_INHERIT_ACE, CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
            GetLengthSid, GetTokenInformation, IsValidSid, NO_INHERITANCE, OBJECT_INHERIT_ACE,
            PROTECTED_DACL_SECURITY_INFORMATION, PSID, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
            OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn from_raw(raw: HANDLE) -> Option<Self> {
            (!raw.is_null() && raw != INVALID_HANDLE_VALUE).then_some(Self(raw))
        }
        fn as_raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocGuard(*mut core::ffi::c_void);

    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    #[derive(Clone)]
    struct OwnedSid {
        words: Vec<u64>,
    }

    impl OwnedSid {
        unsafe fn copy_from(raw: PSID) -> Result<Self, StorageError> {
            if raw.is_null() || unsafe { IsValidSid(raw) } == 0 {
                return Err(StorageError::PermissionFailed);
            }
            let len = unsafe { GetLengthSid(raw) } as usize;
            if len == 0 || len > 256 {
                return Err(StorageError::PermissionFailed);
            }
            let mut words = vec![0u64; len.div_ceil(size_of::<u64>())];
            if unsafe { CopySid(len as u32, words.as_mut_ptr().cast(), raw) } == 0 {
                return Err(StorageError::PermissionFailed);
            }
            Ok(Self { words })
        }

        fn as_psid(&self) -> PSID {
            self.words.as_ptr() as PSID
        }
    }

    fn to_wide_z(os: &OsStr) -> Result<Vec<u16>, StorageError> {
        let mut wide: Vec<u16> = os.encode_wide().collect();
        if wide.contains(&0) {
            return Err(StorageError::PermissionFailed);
        }
        wide.push(0);
        Ok(wide)
    }

    fn current_user_sid() -> Result<OwnedSid, StorageError> {
        let mut token_raw: HANDLE = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) } == 0 {
            return Err(StorageError::PermissionFailed);
        }
        let token = OwnedHandle::from_raw(token_raw).ok_or(StorageError::PermissionFailed)?;
        let mut needed = 0u32;
        unsafe {
            GetTokenInformation(token.as_raw(), TokenUser, null_mut(), 0, &mut needed);
        }
        if needed == 0 || needed > 4096 {
            return Err(StorageError::PermissionFailed);
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        if unsafe {
            GetTokenInformation(
                token.as_raw(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(StorageError::PermissionFailed);
        }
        let info = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        unsafe { OwnedSid::copy_from(info.User.Sid) }
    }

    fn local_system_sid() -> Result<OwnedSid, StorageError> {
        let mut size = 64u32;
        let mut words = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        if unsafe {
            CreateWellKnownSid(
                WinLocalSystemSid,
                null_mut(),
                words.as_mut_ptr().cast(),
                &mut size,
            )
        } == 0
        {
            return Err(StorageError::PermissionFailed);
        }
        unsafe { OwnedSid::copy_from(words.as_mut_ptr().cast()) }
    }

    fn open_no_reparse(
        path: &Path,
        desired_access: u32,
        expect_dir: bool,
    ) -> Result<OwnedHandle, StorageError> {
        let wide = to_wide_z(path.as_os_str())?;
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        let handle = OwnedHandle::from_raw(raw).ok_or_else(|| {
            let _ = unsafe { GetLastError() };
            StorageError::PermissionFailed
        })?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
            return Err(StorageError::PermissionFailed);
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(StorageError::PermissionFailed);
        }
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if is_dir != expect_dir {
            return Err(StorageError::PermissionFailed);
        }
        Ok(handle)
    }

    fn reject_existing_reparse_ancestor(dir: &Path) -> Result<(), StorageError> {
        let mut probe = Some(dir);
        while let Some(current) = probe {
            if fs::symlink_metadata(current).is_ok() {
                let _ = open_no_reparse(current, READ_CONTROL, true)?;
                return Ok(());
            }
            probe = current.parent().filter(|p| !p.as_os_str().is_empty());
        }
        Ok(())
    }

    fn apply_private_dacl(path: &Path, is_dir: bool) -> Result<(), StorageError> {
        let handle = open_no_reparse(path, READ_CONTROL | WRITE_DAC, is_dir)?;
        let user_sid = current_user_sid()?;
        let system_sid = local_system_sid()?;
        let inheritance = if is_dir {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT | OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        } else {
            NO_INHERITANCE
        };
        let entries = [
            EXPLICIT_ACCESS_W {
                grfAccessPermissions: FILE_ALL_ACCESS,
                grfAccessMode: SET_ACCESS,
                grfInheritance: inheritance,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_USER,
                    ptstrName: user_sid.as_psid().cast(),
                },
            },
            EXPLICIT_ACCESS_W {
                grfAccessPermissions: FILE_ALL_ACCESS,
                grfAccessMode: SET_ACCESS,
                grfInheritance: inheritance,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                    ptstrName: system_sid.as_psid().cast(),
                },
            },
        ];

        let mut new_acl: *mut ACL = null_mut();
        let rc = unsafe {
            SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), null(), &mut new_acl)
        };
        let _acl_guard = LocalAllocGuard(new_acl.cast());
        if rc != ERROR_SUCCESS || new_acl.is_null() {
            return Err(StorageError::PermissionFailed);
        }

        let rc = unsafe {
            SetSecurityInfo(
                handle.as_raw(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_acl,
                null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(StorageError::PermissionFailed);
        }
        Ok(())
    }

    pub(super) fn ensure_private_directory_impl(dir: &Path) -> Result<(), StorageError> {
        reject_existing_reparse_ancestor(dir)?;
        fs::create_dir_all(dir).map_err(|_| StorageError::PermissionFailed)?;
        apply_private_dacl(dir, true)
    }

    pub(super) fn harden_private_file_impl(path: &Path) -> Result<(), StorageError> {
        apply_private_dacl(path, false)
    }

    #[cfg(test)]
    pub(super) fn has_strict_private_dacl_impl(path: &Path) -> Result<bool, StorageError> {
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AclSizeInformation,
            Authorization::GetSecurityInfo, EqualSid, GetAce, GetAclInformation,
            PSECURITY_DESCRIPTOR,
        };
        let is_dir = fs::symlink_metadata(path)
            .map_err(|_| StorageError::PermissionFailed)?
            .is_dir();
        let handle = open_no_reparse(path, READ_CONTROL, is_dir)?;
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle.as_raw(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        let _sd_guard = LocalAllocGuard(sd);
        if rc != ERROR_SUCCESS || dacl.is_null() {
            return Ok(false);
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return Ok(false);
        }
        let user_sid = current_user_sid()?;
        let system_sid = local_system_sid()?;
        let mut seen_user = false;
        let mut seen_system = false;
        for i in 0..info.AceCount {
            let mut ace_ptr: *mut core::ffi::c_void = null_mut();
            if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Ok(false);
            }
            let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
            if header.AceType != 0 {
                return Ok(false);
            }
            let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
            let sid = (&raw const ace.SidStart) as PSID;
            if unsafe { EqualSid(sid, user_sid.as_psid()) } != 0 {
                seen_user = true;
            } else if unsafe { EqualSid(sid, system_sid.as_psid()) } != 0 {
                seen_system = true;
            } else {
                return Ok(false);
            }
        }
        Ok(seen_user && seen_system)
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn reject_symlink(path: &Path) -> Result<(), StorageError> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(StorageError::PermissionFailed),
            Ok(_) | Err(_) => Ok(()),
        }
    }

    pub(super) fn ensure_private_directory_impl(dir: &Path) -> Result<(), StorageError> {
        reject_symlink(dir)?;
        fs::create_dir_all(dir).map_err(|_| StorageError::PermissionFailed)?;
        reject_symlink(dir)?;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir, perms).map_err(|_| StorageError::PermissionFailed)
    }

    pub(super) fn harden_private_file_impl(path: &Path) -> Result<(), StorageError> {
        let meta = fs::symlink_metadata(path).map_err(|_| StorageError::PermissionFailed)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StorageError::PermissionFailed);
        }
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms).map_err(|_| StorageError::PermissionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_directory_and_file_permissions_apply() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("vault");
        ensure_private_directory(&target_dir).unwrap();
        let file = target_dir.join("mail.sqlite");
        std::fs::write(&file, b"fixture").unwrap();
        harden_private_file(&file).unwrap();
        #[cfg(windows)]
        {
            assert!(has_strict_private_dacl(&target_dir).unwrap());
            assert!(has_strict_private_dacl(&file).unwrap());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::symlink_metadata(&target_dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::symlink_metadata(&file)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_junction_directory() {
        let dir = tempfile::tempdir().unwrap();
        let real_target = dir.path().join("real");
        let junction = dir.path().join("junction");
        std::fs::create_dir_all(&real_target).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&real_target)
            .output()
            .unwrap();
        assert!(status.status.success(), "mklink /J failed: {status:?}");
        assert!(matches!(
            ensure_private_directory(&junction),
            Err(StorageError::PermissionFailed)
        ));
        assert!(matches!(
            ensure_private_directory(&junction.join("nested")),
            Err(StorageError::PermissionFailed)
        ));
    }
}
