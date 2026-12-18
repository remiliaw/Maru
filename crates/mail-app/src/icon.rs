use std::{cell::RefCell, collections::BTreeMap, ptr};

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::ComponentHandle;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        HiDpi::GetDpiForWindow,
        Shell::{
            DefSubclassProc, RemoveWindowSubclass, SetCurrentProcessExplicitAppUserModelID,
            SetWindowSubclass,
        },
        WindowsAndMessaging::{
            DestroyIcon, GetPropW, HICON, ICON_BIG, IMAGE_ICON, LoadImageW, RemovePropW,
            SendMessageW, SetPropW, WM_DPICHANGED, WM_ENDSESSION, WM_GETICON, WM_NCDESTROY,
            WM_QUERYENDSESSION, WM_SETICON,
        },
    },
};

pub fn configure_app_user_model_id() {
    let Some(app_id) = crate::notifications::installed_windows_app_id() else {
        return;
    };
    let mut wide: Vec<u16> = app_id.encode_utf16().collect();
    if wide.is_empty() || wide.contains(&0) {
        return;
    }
    wide.push(0);
    // Ignore failures so desktop notification identity issues never block startup.
    let _ = unsafe { SetCurrentProcessExplicitAppUserModelID(wide.as_ptr()) };
}

use crate::AppWindow;

const ICON_RESOURCE: usize = 1;
const SUBCLASS_ID: usize = 1;
const CACHE_PROPERTY: windows_sys::core::PCWSTR = windows_sys::w!("Maru.TaskbarIcons");
// Available frames in maru.ico at or above the 24 px taskbar size at 96 DPI.
const TASKBAR_FRAMES: [u32; 18] = [
    24, 30, 32, 36, 40, 42, 48, 54, 60, 64, 66, 72, 78, 84, 90, 96, 128, 256,
];

#[derive(Default)]
struct TaskbarIcons(RefCell<BTreeMap<i32, HICON>>);

impl TaskbarIcons {
    fn at_dpi(&self, dpi: u32) -> HICON {
        let target = dpi.max(96).div_ceil(4);
        let size = TASKBAR_FRAMES
            .into_iter()
            .find(|frame| *frame >= target)
            .unwrap_or(256) as i32;
        if let Some(&icon) = self.0.borrow().get(&size) {
            return icon;
        }

        // Without LR_SHARED, LoadImageW returns a handle owned by this window's cache.
        let icon = unsafe {
            let module = GetModuleHandleW(ptr::null());
            if module.is_null() {
                return ptr::null_mut();
            }
            LoadImageW(
                module,
                ptr::without_provenance(ICON_RESOURCE),
                IMAGE_ICON,
                size,
                size,
                0,
            )
        };
        if !icon.is_null() {
            self.0.borrow_mut().insert(size, icon);
        }
        icon
    }
}

impl Drop for TaskbarIcons {
    fn drop(&mut self) {
        for &icon in self.0.get_mut().values() {
            // The window no longer references these owned handles.
            unsafe { DestroyIcon(icon) };
        }
    }
}

pub fn apply_taskbar(window: &AppWindow) {
    let provider = window.window().window_handle();
    let Ok(handle) = provider.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(native) = handle.as_raw() else {
        return;
    };
    let hwnd = native.hwnd.get() as HWND;

    // The live HWND belongs to this UI thread. The installed subclass owns its cache
    // until WM_NCDESTROY, including across repeated tray restores.
    unsafe {
        if !GetPropW(hwnd, CACHE_PROPERTY).is_null() {
            return;
        }
        let icons = Box::into_raw(Box::<TaskbarIcons>::default());
        if SetPropW(hwnd, CACHE_PROPERTY, icons.cast()) == 0
            || SetWindowSubclass(hwnd, Some(taskbar_subclass), SUBCLASS_ID, icons as usize) == 0
        {
            RemovePropW(hwnd, CACHE_PROPERTY);
            drop(Box::from_raw(icons));
            return;
        }
        let icon = (*icons).at_dpi(GetDpiForWindow(hwnd));
        set_big_icon(hwnd, icon);
    }
}

unsafe extern "system" fn taskbar_subclass(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    id: usize,
    data: usize,
) -> LRESULT {
    let icons = data as *mut TaskbarIcons;
    // Win32 supplies the cache pointer registered by apply_taskbar on this UI thread.
    unsafe {
        match message {
            WM_GETICON if wparam == ICON_BIG as usize => {
                let dpi = u32::try_from(lparam).unwrap_or(0);
                let dpi = if dpi == 0 { GetDpiForWindow(hwnd) } else { dpi };
                let icon = (*icons).at_dpi(dpi);
                if !icon.is_null() {
                    return icon as LRESULT;
                }
            }
            WM_DPICHANGED => {
                let dpi = (wparam & 0xffff) as u32;
                let icon = (*icons).at_dpi(dpi);
                set_big_icon(hwnd, icon);
            }
            WM_QUERYENDSESSION => {
                return 1;
            }
            WM_ENDSESSION => {
                if wparam != 0 {
                    let _ = slint::quit_event_loop();
                }
                return 0;
            }
            WM_NCDESTROY => {
                RemovePropW(hwnd, CACHE_PROPERTY);
                RemoveWindowSubclass(hwnd, Some(taskbar_subclass), id);
                let result = DefSubclassProc(hwnd, message, wparam, lparam);
                drop(Box::from_raw(icons));
                return result;
            }
            _ => {}
        }
        DefSubclassProc(hwnd, message, wparam, lparam)
    }
}

fn set_big_icon(hwnd: HWND, icon: HICON) {
    if !icon.is_null() {
        // The cached icon stays alive until the native window is destroyed.
        unsafe { SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon as LPARAM) };
    }
}
