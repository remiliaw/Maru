use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt, path::Path, ptr};

use windows_sys::Win32::{
    System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    },
    UI::{
        Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW},
        WindowsAndMessaging::SW_SHOWNORMAL,
    },
};

pub(super) fn open_preview(path: &Path) -> io::Result<()> {
    let Err(error) = shell_open(path.as_os_str(), None) else {
        return Ok(());
    };
    // A removed browser can leave a broken .html association. A file URL
    // encodes spaces and other characters before passing the path as an argument.
    if let Ok(url) = url::Url::from_file_path(path) {
        for browser in ["chrome.exe", "msedge.exe", "firefox.exe"] {
            let command = open::with_command(url.as_str(), browser);
            let program = Path::new(command.get_program());
            if program.is_absolute()
                && program.is_file()
                && shell_open(program.as_os_str(), Some(OsStr::new(url.as_str()))).is_ok()
            {
                return Ok(());
            }
        }
    }
    Err(error)
}

fn shell_open(target: &OsStr, argument: Option<&OsStr>) -> io::Result<()> {
    let wide = |value: &OsStr| {
        value
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>()
    };
    let target = wide(target);
    let argument = argument.map(wide);
    let mut operation = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpFile: target.as_ptr(),
        lpParameters: argument.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        nShow: SW_SHOWNORMAL as i32,
        ..Default::default()
    };
    // The encoded strings live through the call. Pair COM initialization on
    // this worker thread with uninitialization only when initialization succeeds.
    unsafe {
        let initialized = CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        ) >= 0;
        let result = if ShellExecuteExW(&mut operation) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        if initialized {
            CoUninitialize();
        }
        result
    }
}
