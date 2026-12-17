//! Windows OS-level sandbox for the Ultralight offscreen renderer.
//!
//! Enforces:
//! 1. Zero-capability AppContainer (`Capabilities = []`)
//! 2. Job Object created and assigned while suspended (`KILL_ON_JOB_CLOSE`,
//!    `ActiveProcessLimit = 1`, process/job memory limits, UI restrictions)
//! 3. Explicit handle whitelist (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`)
//! 4. Minimal environment block (`SystemDrive`, `SystemRoot`, `WINDIR` only)
//! 5. Process creation mitigation policies and child-process restriction
//! 6. Minimal, non-inheriting Read+Execute ACL on the runtime directory/files
//!    with reparse-point rejection (fail-closed, never falls back to unsandboxed).

use super::{PipeHandle, SpawnError};
use std::{
    ffi::OsStr,
    fs::{self, File},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{FromRawHandle, RawHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    sync::Mutex,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GENERIC_ALL, GENERIC_EXECUTE,
        GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, WAIT_OBJECT_0,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
        AclSizeInformation,
        Authorization::{
            EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
            SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
        },
        CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, FreeSid, GetAce,
        GetAclInformation, GetLengthSid, INHERIT_ONLY_ACE, IsValidSid,
        Isolation::{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName},
        NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
        WinBuiltinAnyPackageSid,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    },
    System::{
        IO::CancelIoEx,
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
            JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
            JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
            JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
            JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        Pipes::CreatePipe,
        Threading::{
            CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
            InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
            TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
        },
    },
};

const APPCONTAINER_NAME: &str = "Maru.Ultralight.Renderer.v1";
const APPCONTAINER_DISPLAY: &str = "Maru Mail Renderer";
const APPCONTAINER_DESC: &str = "Zero-capability sandbox for Maru offline HTML renderer";

// 384 MiB hard commit cap (1.5x Ultralight's 256 MiB override_ram_size).
const JOB_MEMORY_LIMIT_BYTES: usize = 384 * 1024 * 1024;
const PROCESS_MEMORY_LIMIT_BYTES: usize = 384 * 1024 * 1024;

const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;
const REQUIRED_RX_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

// WinBase.h constants verified against Windows SDK 10.0.26100.0.
const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 0x01;
const MITIGATION_DEP_ENABLE: u64 = 0x01;
const MITIGATION_FORCE_RELOCATE_IMAGES_ALWAYS_ON: u64 = 1u64 << 8;
const MITIGATION_HEAP_TERMINATE_ALWAYS_ON: u64 = 1u64 << 12;
const MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON: u64 = 1u64 << 16;
const MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON: u64 = 1u64 << 20;
const MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON: u64 = 1u64 << 24;
const MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 = 1u64 << 32;
const MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON: u64 = 1u64 << 36;
const MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 1u64 << 52;
const MITIGATION_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 1u64 << 56;
const MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON: u64 = 1u64 << 60;

const BASE_MITIGATION_POLICY: u64 = MITIGATION_DEP_ENABLE
    | MITIGATION_FORCE_RELOCATE_IMAGES_ALWAYS_ON
    | MITIGATION_HEAP_TERMINATE_ALWAYS_ON
    | MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON
    | MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON
    | MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON
    | MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON
    | MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON
    | MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
    | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
    | MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON;

static CACHED_APPCONTAINER_SID: Mutex<Option<OwnedSid>> = Mutex::new(None);

#[derive(Clone)]
struct OwnedSid {
    // 8-byte aligned storage for a Windows SID.
    words: Vec<u64>,
}

impl OwnedSid {
    unsafe fn from_raw_free_sid(raw: PSID) -> Result<Self, SpawnError> {
        let cloned = unsafe { Self::copy_from(raw) };
        unsafe {
            FreeSid(raw);
        }
        cloned
    }

    unsafe fn copy_from(raw: PSID) -> Result<Self, SpawnError> {
        if raw.is_null() || unsafe { IsValidSid(raw) } == 0 {
            return Err(SpawnError::SandboxInit("invalid_sid", 0));
        }
        let len = unsafe { GetLengthSid(raw) } as usize;
        if len == 0 || len > 256 {
            return Err(SpawnError::SandboxInit("sid_length", len as u32));
        }
        let word_count = len.div_ceil(size_of::<u64>());
        let mut words = vec![0u64; word_count];
        if unsafe { CopySid(len as u32, words.as_mut_ptr().cast(), raw) } == 0 {
            return Err(SpawnError::SandboxInit("copy_sid", unsafe {
                GetLastError()
            }));
        }
        Ok(Self { words })
    }

    fn as_psid(&self) -> PSID {
        self.words.as_ptr() as PSID
    }
}

// SAFETY: `OwnedSid` owns an immutable heap buffer containing a valid self-contained SID.
unsafe impl Send for OwnedSid {}
unsafe impl Sync for OwnedSid {}

pub(super) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    fn as_raw(&self) -> HANDLE {
        self.0
    }

    pub(super) fn into_file(self) -> File {
        let raw = self.0;
        std::mem::forget(self);
        unsafe { File::from_raw_handle(raw as RawHandle) }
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

// SAFETY: Windows kernel handles wrapped in `OwnedHandle` have unique ownership.
unsafe impl Send for OwnedHandle {}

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

struct AttributeListGuard {
    buffer: Vec<u64>,
    initialized: bool,
}

impl AttributeListGuard {
    fn new(count: u32) -> Result<Self, SpawnError> {
        let mut size = 0usize;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
        }
        if size == 0 {
            return Err(SpawnError::SandboxLaunch("attr_list_size", unsafe {
                GetLastError()
            }));
        }
        let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
        if unsafe {
            InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), count, 0, &mut size)
        } == 0
        {
            return Err(SpawnError::SandboxLaunch("attr_list_init", unsafe {
                GetLastError()
            }));
        }
        Ok(Self {
            buffer,
            initialized: true,
        })
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr().cast()
    }

    unsafe fn update(
        &mut self,
        attribute: usize,
        value: *const core::ffi::c_void,
        size: usize,
    ) -> Result<(), SpawnError> {
        if unsafe {
            UpdateProcThreadAttribute(self.as_ptr(), 0, attribute, value, size, null_mut(), null())
        } == 0
        {
            return Err(SpawnError::SandboxLaunch("attr_list_update", unsafe {
                GetLastError()
            }));
        }
        Ok(())
    }
}

impl Drop for AttributeListGuard {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(self.as_ptr());
            }
        }
    }
}

pub(super) fn to_wide_z(os: &OsStr) -> Result<Vec<u16>, SpawnError> {
    let mut wide: Vec<u16> = os.encode_wide().collect();
    if wide.contains(&0) {
        return Err(SpawnError::SandboxLaunch("interior_nul", 0));
    }
    wide.push(0);
    Ok(wide)
}

fn hresult_already_exists() -> i32 {
    (0x8007_0000u32 | ERROR_ALREADY_EXISTS) as i32
}

fn ensure_appcontainer_sid() -> Result<OwnedSid, SpawnError> {
    let mut guard = CACHED_APPCONTAINER_SID
        .lock()
        .map_err(|_| SpawnError::SandboxInit("sid_mutex_poisoned", 0))?;
    if let Some(sid) = guard.as_ref() {
        return Ok(sid.clone());
    }

    let name = to_wide_z(OsStr::new(APPCONTAINER_NAME))?;
    let display = to_wide_z(OsStr::new(APPCONTAINER_DISPLAY))?;
    let desc = to_wide_z(OsStr::new(APPCONTAINER_DESC))?;

    let mut raw_sid: PSID = null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display.as_ptr(),
            desc.as_ptr(),
            null(),
            0,
            &mut raw_sid,
        )
    };
    let sid = if hr >= 0 {
        unsafe { OwnedSid::from_raw_free_sid(raw_sid)? }
    } else if hr == hresult_already_exists() {
        raw_sid = null_mut();
        let derive_hr =
            unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut raw_sid) };
        if derive_hr < 0 {
            return Err(SpawnError::SandboxInit(
                "derive_appcontainer_sid",
                derive_hr as u32,
            ));
        }
        unsafe { OwnedSid::from_raw_free_sid(raw_sid)? }
    } else {
        return Err(SpawnError::SandboxInit("create_appcontainer", hr as u32));
    };

    *guard = Some(sid.clone());
    Ok(sid)
}

fn all_application_packages_sid() -> Result<OwnedSid, SpawnError> {
    let mut size = 64u32;
    let mut words = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAnyPackageSid,
            null_mut(),
            words.as_mut_ptr().cast(),
            &mut size,
        )
    } == 0
    {
        return Err(SpawnError::SandboxAcl("any_package_sid", unsafe {
            GetLastError()
        }));
    }
    unsafe { OwnedSid::copy_from(words.as_mut_ptr().cast()) }
}

fn expand_generic_file_mask(mask: u32) -> u32 {
    let mut specific = mask & 0x00FF_FFFF;
    if (mask & GENERIC_ALL) != 0 {
        specific |= 0x001F_01FF;
    }
    if (mask & GENERIC_READ) != 0 {
        specific |= FILE_GENERIC_READ;
    }
    if (mask & GENERIC_EXECUTE) != 0 {
        specific |= FILE_GENERIC_EXECUTE;
    }
    specific
}

fn dacl_grants_rx(dacl: *const ACL, app_sid: PSID, any_pkg_sid: PSID) -> Result<bool, SpawnError> {
    if dacl.is_null() {
        return Ok(false);
    }
    let mut size_info = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(SpawnError::SandboxAcl("get_acl_info", unsafe {
            GetLastError()
        }));
    }
    let mut denied_mask = 0u32;
    for i in 0..size_info.AceCount {
        let mut ace_ptr: *mut core::ffi::c_void = null_mut();
        if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(SpawnError::SandboxAcl("get_ace", unsafe { GetLastError() }));
        }
        let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
        if (u32::from(header.AceFlags) & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        match header.AceType {
            ACCESS_DENIED_ACE_TYPE_U8 => {
                let ace = unsafe { &*(ace_ptr.cast::<ACCESS_DENIED_ACE>()) };
                let sid = (&raw const ace.SidStart) as PSID;
                let matches =
                    unsafe { EqualSid(sid, app_sid) != 0 || EqualSid(sid, any_pkg_sid) != 0 };
                if matches {
                    denied_mask |= expand_generic_file_mask(ace.Mask);
                }
            }
            ACCESS_ALLOWED_ACE_TYPE_U8 => {
                let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                let sid = (&raw const ace.SidStart) as PSID;
                let matches =
                    unsafe { EqualSid(sid, app_sid) != 0 || EqualSid(sid, any_pkg_sid) != 0 };
                if matches {
                    let effective = expand_generic_file_mask(ace.Mask) & !denied_mask;
                    if (effective & REQUIRED_RX_MASK) == REQUIRED_RX_MASK {
                        return Ok(true);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

pub(super) fn open_no_reparse_read(
    wide_path: &[u16],
) -> Result<(OwnedHandle, BY_HANDLE_FILE_INFORMATION), SpawnError> {
    open_no_reparse(wide_path, FILE_GENERIC_READ)
}

fn open_no_reparse(
    wide_path: &[u16],
    desired_access: u32,
) -> Result<(OwnedHandle, BY_HANDLE_FILE_INFORMATION), SpawnError> {
    let raw = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let handle = OwnedHandle::from_raw(raw)
        .ok_or_else(|| SpawnError::SandboxAcl("open_for_acl", unsafe { GetLastError() }))?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(SpawnError::SandboxAcl("file_info", unsafe {
            GetLastError()
        }));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(SpawnError::SandboxAcl("reparse_point", 0));
    }
    Ok((handle, info))
}

fn ensure_object_rx(
    path: &Path,
    expect_dir: bool,
    app_sid: &OwnedSid,
    any_pkg_sid: &OwnedSid,
) -> Result<(), SpawnError> {
    let wide = to_wide_z(path.as_os_str())?;
    let (read_handle, info) = open_no_reparse(&wide, READ_CONTROL)?;
    let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if is_dir != expect_dir {
        return Err(SpawnError::SandboxAcl("unexpected_file_type", 0));
    }

    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            read_handle.as_raw(),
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
    if rc != ERROR_SUCCESS {
        return Err(SpawnError::SandboxAcl("get_security_info", rc));
    }
    if dacl_grants_rx(dacl, app_sid.as_psid(), any_pkg_sid.as_psid())? {
        return Ok(());
    }
    drop(_sd_guard);
    drop(read_handle);

    let (write_handle, info2) = open_no_reparse(&wide, READ_CONTROL | WRITE_DAC)?;
    if (info2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        != (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        || info2.dwVolumeSerialNumber != info.dwVolumeSerialNumber
        || info2.nFileIndexHigh != info.nFileIndexHigh
        || info2.nFileIndexLow != info.nFileIndexLow
    {
        return Err(SpawnError::SandboxAcl("file_identity_changed", 0));
    }

    let mut old_dacl: *mut ACL = null_mut();
    let mut sd2: PSECURITY_DESCRIPTOR = null_mut();
    let rc2 = unsafe {
        GetSecurityInfo(
            write_handle.as_raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut sd2,
        )
    };
    let _sd2_guard = LocalAllocGuard(sd2);
    if rc2 != ERROR_SUCCESS {
        return Err(SpawnError::SandboxAcl("get_security_info_rw", rc2));
    }

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: REQUIRED_RX_MASK,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: app_sid.as_psid().cast(),
        },
    };
    let mut new_dacl: *mut ACL = null_mut();
    let set_entries_rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    let _new_dacl_guard = LocalAllocGuard(new_dacl.cast());
    if set_entries_rc != ERROR_SUCCESS || new_dacl.is_null() {
        return Err(SpawnError::SandboxAcl("set_entries_in_acl", set_entries_rc));
    }

    let set_rc = unsafe {
        SetSecurityInfo(
            write_handle.as_raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    if set_rc != ERROR_SUCCESS {
        return Err(SpawnError::SandboxAcl("set_security_info", set_rc));
    }
    Ok(())
}

fn prepare_runtime_acl(
    exe_path: &Path,
    exe_dir: &Path,
    app_sid: &OwnedSid,
) -> Result<(), SpawnError> {
    let any_pkg_sid = all_application_packages_sid()?;

    ensure_object_rx(exe_dir, true, app_sid, &any_pkg_sid)?;
    ensure_object_rx(exe_path, false, app_sid, &any_pkg_sid)?;

    let entries = fs::read_dir(exe_dir).map_err(|err| {
        SpawnError::SandboxAcl("read_runtime_dir", err.raw_os_error().unwrap_or(0) as u32)
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            SpawnError::SandboxAcl("read_runtime_entry", err.raw_os_error().unwrap_or(0) as u32)
        })?;
        let path = entry.path();
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
        {
            ensure_object_rx(&path, false, app_sid, &any_pkg_sid)?;
        }
    }

    let assets_dir = exe_dir.join("assets");
    match fs::symlink_metadata(&assets_dir) {
        Ok(_) => {
            ensure_object_rx(&assets_dir, true, app_sid, &any_pkg_sid)?;
            let resources_dir = assets_dir.join("resources");
            match fs::symlink_metadata(&resources_dir) {
                Ok(_) => {
                    ensure_object_rx(&resources_dir, true, app_sid, &any_pkg_sid)?;
                    for file in ["icudt67l.dat", "cacert.pem"] {
                        let res_file = resources_dir.join(file);
                        match fs::symlink_metadata(&res_file) {
                            Ok(_) => ensure_object_rx(&res_file, false, app_sid, &any_pkg_sid)?,
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(err) => {
                                return Err(SpawnError::SandboxAcl(
                                    "stat_resource_file",
                                    err.raw_os_error().unwrap_or(0) as u32,
                                ));
                            }
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(SpawnError::SandboxAcl(
                        "stat_resources_dir",
                        err.raw_os_error().unwrap_or(0) as u32,
                    ));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SpawnError::SandboxAcl(
                "stat_assets_dir",
                err.raw_os_error().unwrap_or(0) as u32,
            ));
        }
    }

    Ok(())
}

fn create_sandbox_job() -> Result<OwnedHandle, SpawnError> {
    let job = OwnedHandle::from_raw(unsafe { CreateJobObjectW(null(), null()) })
        .ok_or_else(|| SpawnError::SandboxJob("create_job", unsafe { GetLastError() }))?;

    let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    ext.BasicLimitInformation.ActiveProcessLimit = 1;
    ext.ProcessMemoryLimit = PROCESS_MEMORY_LIMIT_BYTES;
    ext.JobMemoryLimit = JOB_MEMORY_LIMIT_BYTES;
    if unsafe {
        SetInformationJobObject(
            job.as_raw(),
            JobObjectExtendedLimitInformation,
            (&raw const ext).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(SpawnError::SandboxJob("set_job_limits", unsafe {
            GetLastError()
        }));
    }

    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS,
    };
    if unsafe {
        SetInformationJobObject(
            job.as_raw(),
            JobObjectBasicUIRestrictions,
            (&raw const ui).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        return Err(SpawnError::SandboxJob("set_job_ui_limits", unsafe {
            GetLastError()
        }));
    }

    Ok(job)
}

fn create_pipe_pair() -> Result<(OwnedHandle, OwnedHandle), SpawnError> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    let mut read = null_mut();
    let mut write = null_mut();
    if unsafe { CreatePipe(&mut read, &mut write, &sa, 0) } == 0 {
        return Err(SpawnError::Io("create_pipe", unsafe { GetLastError() } as i32));
    }
    let read_h = OwnedHandle::from_raw(read).ok_or(SpawnError::Io("pipe_read_handle", 0))?;
    let write_h = OwnedHandle::from_raw(write).ok_or(SpawnError::Io("pipe_write_handle", 0))?;
    Ok((read_h, write_h))
}

fn open_nul_write() -> Result<OwnedHandle, SpawnError> {
    let nul = to_wide_z(OsStr::new("\\\\.\\NUL"))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    let raw = unsafe {
        CreateFileW(
            nul.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    OwnedHandle::from_raw(raw)
        .ok_or_else(|| SpawnError::Io("open_nul", unsafe { GetLastError() } as i32))
}

fn make_inheritable(handle: &OwnedHandle) -> Result<(), SpawnError> {
    if unsafe { SetHandleInformation(handle.as_raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
        == 0
    {
        return Err(SpawnError::SandboxLaunch("set_handle_inherit", unsafe {
            GetLastError()
        }));
    }
    Ok(())
}

fn build_minimal_env_block() -> Vec<u16> {
    let sys_drive = std::env::var("SystemDrive")
        .ok()
        .filter(|v| !v.is_empty() && !v.contains('\0'))
        .unwrap_or_else(|| "C:".to_owned());
    let sys_root = std::env::var("SystemRoot")
        .ok()
        .filter(|v| !v.is_empty() && !v.contains('\0'))
        .unwrap_or_else(|| r"C:\Windows".to_owned());

    // Windows BasepCreateLowBox requires `LOCALAPPDATA` to exist in lpEnvironment;
    // pass an empty value so no user profile path or username is disclosed.
    // Variables must be sorted case-insensitively by name for CREATE_UNICODE_ENVIRONMENT.
    let mut block = Vec::new();
    for (k, v) in [
        ("LOCALAPPDATA", ""),
        ("SystemDrive", sys_drive.as_str()),
        ("SystemRoot", sys_root.as_str()),
        ("WINDIR", sys_root.as_str()),
    ] {
        block.extend(OsStr::new(k).encode_wide());
        block.push(b'=' as u16);
        block.extend(OsStr::new(v).encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

fn build_command_line(exe_path: &Path) -> Result<Vec<u16>, SpawnError> {
    let wide_exe: Vec<u16> = exe_path.as_os_str().encode_wide().collect();
    if wide_exe.is_empty() || wide_exe.contains(&0) || wide_exe.contains(&(b'"' as u16)) {
        return Err(SpawnError::SandboxLaunch("invalid_exe_path", 0));
    }
    let mut cmd = Vec::with_capacity(wide_exe.len() + 12);
    cmd.push(b'"' as u16);
    cmd.extend_from_slice(&wide_exe);
    cmd.extend(OsStr::new("\" --reuse").encode_wide());
    cmd.push(0);
    Ok(cmd)
}

pub(super) struct SandboxedProcess {
    job: OwnedHandle,
    process: OwnedHandle,
    #[cfg(test)]
    pid: u32,
    stdin: Option<File>,
    stdout: Option<File>,
}

impl Drop for SandboxedProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

impl SandboxedProcess {
    pub(super) fn spawn(path: &Path) -> Result<Self, SpawnError> {
        let exe_dir = path
            .parent()
            .ok_or(SpawnError::SandboxAcl("missing_parent", 0))?;
        let verify = if cfg!(test) {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("maru-render.exe"))
        } else {
            true
        };
        if verify {
            super::integrity::verify_runtime_dir(exe_dir, path)?;
        }
        let app_sid = ensure_appcontainer_sid()?;
        prepare_runtime_acl(path, exe_dir, &app_sid)?;
        let job = create_sandbox_job()?;

        let (stdin_read, stdin_write) = create_pipe_pair()?;
        let (stdout_read, stdout_write) = create_pipe_pair()?;
        let stderr_nul = open_nul_write()?;

        make_inheritable(&stdin_read)?;
        make_inheritable(&stdout_write)?;
        make_inheritable(&stderr_nul)?;

        let mut inherit_handles = [
            stdin_read.as_raw(),
            stdout_write.as_raw(),
            stderr_nul.as_raw(),
        ];
        let mut security_caps = SECURITY_CAPABILITIES {
            AppContainerSid: app_sid.as_psid(),
            Capabilities: null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        let child_policy: u32 = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let mitigation_policy: u64 = BASE_MITIGATION_POLICY;

        let mut attr_list = AttributeListGuard::new(4)?;
        unsafe {
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&raw mut security_caps).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
            )?;
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                inherit_handles.as_mut_ptr().cast(),
                size_of::<[HANDLE; 3]>(),
            )?;
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                (&raw const child_policy).cast(),
                size_of::<u32>(),
            )?;
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                (&raw const mitigation_policy).cast(),
                size_of::<u64>(),
            )?;
        }

        let app_wide = to_wide_z(path.as_os_str())?;
        let mut cmd_wide = build_command_line(path)?;
        let cwd_wide = to_wide_z(exe_dir.as_os_str())?;
        let env_block = build_minimal_env_block();
        // Empty desktop string avoids inheriting a restricted custom desktop DACL;
        // Job Object UI restrictions still block desktop switching and window/handle access.
        let mut empty_desktop = [0u16];

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.lpDesktop = empty_desktop.as_mut_ptr();
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdin_read.as_raw();
        si.StartupInfo.hStdOutput = stdout_write.as_raw();
        si.StartupInfo.hStdError = stderr_nul.as_raw();
        si.lpAttributeList = attr_list.as_ptr();

        let mut pi = PROCESS_INFORMATION::default();
        let created = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                1,
                // DETACHED_PROCESS hides the console without spawning conhost.exe,
                // which would otherwise be blocked by CHILD_PROCESS_RESTRICTED (0xC0000142).
                CREATE_SUSPENDED
                    | DETACHED_PROCESS
                    | EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_ptr().cast(),
                cwd_wide.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            )
        };
        let create_err = if created == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };

        // Drop attribute list and child-side pipe ends immediately in parent.
        drop(attr_list);
        drop(stdin_read);
        drop(stdout_write);
        drop(stderr_nul);

        if created == 0 {
            return Err(SpawnError::SandboxLaunch("create_process", create_err));
        }

        let proc_handle = OwnedHandle::from_raw(pi.hProcess)
            .ok_or(SpawnError::SandboxLaunch("null_process_handle", 0))?;
        let thread_handle = OwnedHandle::from_raw(pi.hThread)
            .ok_or(SpawnError::SandboxLaunch("null_thread_handle", 0))?;

        if unsafe { AssignProcessToJobObject(job.as_raw(), proc_handle.as_raw()) } == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                TerminateProcess(proc_handle.as_raw(), 1);
            }
            return Err(SpawnError::SandboxJob("assign_job", err));
        }

        if unsafe { ResumeThread(thread_handle.as_raw()) } == u32::MAX {
            let err = unsafe { GetLastError() };
            unsafe {
                TerminateJobObject(job.as_raw(), 1);
                TerminateProcess(proc_handle.as_raw(), 1);
            }
            return Err(SpawnError::SandboxLaunch("resume_thread", err));
        }
        drop(thread_handle);

        Ok(Self {
            job,
            process: proc_handle,
            #[cfg(test)]
            pid: pi.dwProcessId,
            stdin: Some(stdin_write.into_file()),
            stdout: Some(stdout_read.into_file()),
        })
    }

    pub(super) fn take_stdio(&mut self) -> Option<(File, File)> {
        Some((self.stdin.take()?, self.stdout.take()?))
    }

    pub(super) fn restore_stdio(&mut self, stdin: File, stdout: File) {
        self.stdin = Some(stdin);
        self.stdout = Some(stdout);
    }

    pub(super) fn cancel_io(&self, stdin_handle: PipeHandle, stdout_handle: PipeHandle) {
        unsafe {
            if stdin_handle.raw() != 0 {
                CancelIoEx(stdin_handle.raw() as HANDLE, null());
            }
            if stdout_handle.raw() != 0 {
                CancelIoEx(stdout_handle.raw() as HANDLE, null());
            }
        }
    }

    pub(super) fn terminate(&mut self) {
        self.stdin.take();
        self.stdout.take();
        unsafe {
            TerminateJobObject(self.job.as_raw(), 1);
            if WaitForSingleObject(self.process.as_raw(), 500) != WAIT_OBJECT_0 {
                TerminateProcess(self.process.as_raw(), 1);
                WaitForSingleObject(self.process.as_raw(), 500);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }

    #[cfg(test)]
    pub(super) fn peak_job_memory_bytes(&self) -> Option<usize> {
        let mut info = std::mem::MaybeUninit::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>::zeroed();
        let ok = unsafe {
            windows_sys::Win32::System::JobObjects::QueryInformationJobObject(
                self.job.as_raw(),
                JobObjectExtendedLimitInformation,
                info.as_mut_ptr().cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let info = unsafe { info.assume_init() };
        Some(info.PeakJobMemoryUsed)
    }
}

#[cfg(test)]
pub(in super::super) fn compile_test_probe(dir: &Path) -> std::path::PathBuf {
    let src = dir.join("maru_sandbox_probe.rs");
    let exe = dir.join("maru_sandbox_probe.exe");
    std::fs::write(&src, include_str!("test_probe.rs")).unwrap();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = std::process::Command::new(rustc)
        .arg("--edition")
        .arg("2024")
        .arg("-O")
        .arg("-C")
        .arg("target-feature=+crt-static")
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("failed to invoke rustc for sandbox probe");
    assert!(
        output.status.success(),
        "rustc probe compile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    exe
}

#[cfg(test)]
pub(in super::super) fn is_process_alive(pid: u32) -> bool {
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let _guard = OwnedHandle::from_raw(handle);
        let mut code = 0u32;
        if GetExitCodeProcess(handle, &mut code) == 0 {
            return false;
        }
        code == STILL_ACTIVE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        process::Command,
        sync::{
            Arc, OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    static PROBE_DIR: OnceLock<tempfile::TempDir> = OnceLock::new();

    fn shared_probe() -> std::path::PathBuf {
        let dir = PROBE_DIR.get_or_init(|| {
            let temp = tempfile::tempdir().unwrap();
            compile_test_probe(temp.path());
            temp
        });
        dir.path().join("maru_sandbox_probe.exe")
    }

    struct EnvGuard(Vec<(&'static str, Option<std::ffi::OsString>)>);

    impl EnvGuard {
        fn set(vars: &[(&'static str, &str)]) -> Self {
            let mut prev = Vec::with_capacity(vars.len());
            for &(k, v) in vars {
                prev.push((k, std::env::var_os(k)));
                // SAFETY: tests serialize env mutations using `ENV_LOCK`.
                unsafe {
                    std::env::set_var(k, v);
                }
            }
            Self(prev)
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, old) in self.0.drain(..) {
                unsafe {
                    match old {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
    }

    #[test]
    fn windows_sandbox_enforces_appcontainer_network_fs_process_env_and_handle_isolation() {
        let _lock = ENV_LOCK.lock().unwrap();
        let probe = shared_probe();

        let secret_dir = tempfile::tempdir().unwrap();
        let sqlite_path = secret_dir.path().join("mail.sqlite");
        let dotenv_path = secret_dir.path().join(".env");
        std::fs::write(&sqlite_path, b"simulated-sqlite-bytes").unwrap();
        std::fs::write(&dotenv_path, b"MAIL_PASS=fixture-secret\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let stop_accept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accept_count_bg = accept_count.clone();
        let stop_bg = stop_accept.clone();
        let acceptor = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok(_) => {
                        accept_count_bg.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // Open an explicitly inheritable parent file handle to verify HANDLE_LIST blocks leakage.
        let leaked_path = secret_dir.path().join("leaked.txt");
        std::fs::write(&leaked_path, b"parent-only-handle").unwrap();
        let leaked_wide = to_wide_z(leaked_path.as_os_str()).unwrap();
        let inheritable_sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let leaked_handle = OwnedHandle::from_raw(unsafe {
            CreateFileW(
                leaked_wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &inheritable_sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        })
        .unwrap();

        let _env = EnvGuard::set(&[
            ("MARU_GOOGLE_CLIENT_SECRET", "fixture-client-secret"),
            ("MAIL_PASS", "fixture-mail-pass"),
            ("MARU_DATA_DIR", &secret_dir.path().to_string_lossy()),
        ]);

        let mut proc = SandboxedProcess::spawn(&probe).unwrap();
        let pid = proc.pid();
        let spawn_target = std::env::var("SystemRoot")
            .map(|r| format!(r"{r}\System32\whoami.exe"))
            .unwrap_or_else(|_| r"C:\Windows\System32\whoami.exe".to_owned());
        let config = format!(
            "secret={}\nloopback={}\nspawn={}\nhandle={}\nalloc_mb=0\n",
            sqlite_path.display(),
            addr,
            spawn_target,
            leaked_handle.as_raw() as usize
        );
        let (mut stdin, mut stdout) = proc.take_stdio().unwrap();
        stdin.write_all(&0x5052_4F42u32.to_le_bytes()).unwrap();
        stdin
            .write_all(&(config.len() as u32).to_le_bytes())
            .unwrap();
        stdin.write_all(config.as_bytes()).unwrap();
        stdin.flush().unwrap();

        let mut len_bytes = [0u8; 4];
        stdout.read_exact(&mut len_bytes).unwrap();
        let len = u32::from_le_bytes(len_bytes) as usize;
        assert!(len < 64 * 1024);
        let mut buf = vec![0u8; len];
        stdout.read_exact(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let report: std::collections::BTreeMap<String, String> = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();

        assert_eq!(report.get("is_appcontainer").map(String::as_str), Some("1"));
        assert_eq!(report.get("cap_count").map(String::as_str), Some("0"));
        assert_eq!(
            report.get("secret_err").map(String::as_str),
            Some("5"),
            "AppContainer must receive ERROR_ACCESS_DENIED (5) reading isolated data dir: {report:?}"
        );
        assert_ne!(
            report.get("loopback_err").map(String::as_str),
            Some("0"),
            "AppContainer must not connect to loopback TCP: {report:?}"
        );
        assert_eq!(accept_count.load(Ordering::Relaxed), 0);
        assert_ne!(
            report.get("spawn_err").map(String::as_str),
            Some("0"),
            "Job/ChildProcessPolicy must block spawning grandchild process: {report:?}"
        );
        assert_eq!(
            report.get("sensitive_env").map(String::as_str),
            Some("0"),
            "sensitive parent env leaked into sandbox: {report:?}"
        );
        for env_key in ["localappdata", "temp", "tmp"] {
            let val = report.get(env_key).map(String::as_str).unwrap_or("");
            assert!(
                val.is_empty()
                    || val
                        .to_ascii_lowercase()
                        .contains(r"packages\maru.ultralight.renderer.v1\ac"),
                "unexpected {env_key} value in AppContainer: {val}"
            );
        }
        let env_keys: Vec<&str> = report
            .get("env_keys")
            .map(|s| s.split(',').filter(|k| !k.is_empty()).collect())
            .unwrap_or_default();
        for key in &env_keys {
            assert!(
                matches!(
                    *key,
                    "LOCALAPPDATA" | "SystemDrive" | "SystemRoot" | "TEMP" | "TMP" | "WINDIR"
                ),
                "unexpected env var leaked into sandbox: {key}"
            );
        }

        // Verify the parent's inheritable handle was NOT inherited: either GetFileType
        // fails, or STRICT_HANDLE_CHECKS_ALWAYS_ON kills the child with 0xC0000008.
        let mut h_len = [0u8; 4];
        if stdout.read_exact(&mut h_len).is_ok() {
            let hlen = u32::from_le_bytes(h_len) as usize;
            let mut hbuf = vec![0u8; hlen.min(4096)];
            stdout.read_exact(&mut hbuf).unwrap();
            let htext = String::from_utf8_lossy(&hbuf);
            assert!(htext.contains("leaked_ok=0"), "handle leaked: {htext}");
        } else {
            let mut exit_code = 0u32;
            unsafe {
                WaitForSingleObject(proc.process.as_raw(), 500);
                windows_sys::Win32::System::Threading::GetExitCodeProcess(
                    proc.process.as_raw(),
                    &mut exit_code,
                );
            }
            assert_eq!(
                exit_code, 0xC000_0008,
                "expected STATUS_INVALID_HANDLE on uninherited handle, got 0x{exit_code:08x}"
            );
        }
        proc.restore_stdio(stdin, stdout);

        drop(proc);
        stop_accept.store(true, Ordering::Relaxed);
        let _ = acceptor.join();
        for _ in 0..20 {
            if !is_process_alive(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !is_process_alive(pid),
            "sandboxed process lingered after drop"
        );
    }

    #[test]
    fn windows_sandbox_enforces_job_memory_limit() {
        let probe = shared_probe();
        let mut proc = SandboxedProcess::spawn(&probe).unwrap();
        let pid = proc.pid();
        let (mut stdin, mut stdout) = proc.take_stdio().unwrap();
        stdin.write_all(&0x5052_4F42u32.to_le_bytes()).unwrap();
        let config = "alloc_mb=450\n";
        stdin
            .write_all(&(config.len() as u32).to_le_bytes())
            .unwrap();
        stdin.write_all(config.as_bytes()).unwrap();
        stdin.flush().unwrap();

        let mut len_bytes = [0u8; 4];
        if stdout.read_exact(&mut len_bytes).is_ok() {
            let len = u32::from_le_bytes(len_bytes) as usize;
            let mut buf = vec![0u8; len.min(64 * 1024)];
            let _ = stdout.read_exact(&mut buf);
            let text = String::from_utf8_lossy(&buf);
            assert!(
                text.contains("alloc_ok=0"),
                "450 MiB commit exceeded 384 MiB job limit: {text}"
            );
        }
        drop(stdin);
        drop(stdout);
        drop(proc);
        assert!(!is_process_alive(pid));
    }

    #[test]
    fn windows_sandbox_fail_closed_on_reparse_point() {
        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        compile_test_probe(&real_dir);

        let junction = dir.path().join("junction");
        let status = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real_dir)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        let err = match SandboxedProcess::spawn(&junction.join("maru_sandbox_probe.exe")) {
            Ok(_) => panic!("junction path must fail closed"),
            Err(err) => err,
        };
        assert!(matches!(err, SpawnError::SandboxAcl("reparse_point", 0)));
    }
}
