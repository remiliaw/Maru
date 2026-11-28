use crate::AppWindow;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::ComponentHandle;
use windows_sys::Win32::{
    Foundation::HWND,
    Graphics::Dwm::{
        DWMSBT_MAINWINDOW, DWMWA_CAPTION_COLOR, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_TEXT_COLOR,
        DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute,
    },
};

pub fn connect(window: &AppWindow) {
    let weak = window.as_weak();
    window.on_native_theme_changed(move || {
        if let Some(window) = weak.upgrade() {
            apply(&window);
        }
    });
}

pub fn apply(window: &AppWindow) {
    let provider = window.window().window_handle();
    let Ok(handle) = provider.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(native) = handle.as_raw() else {
        return;
    };
    let hwnd = native.hwnd.get() as HWND;
    let background = window.get_theme_background();
    let luminance = 299 * u32::from(background.red())
        + 587 * u32::from(background.green())
        + 114 * u32::from(background.blue());
    let dark = luminance < 128_000;
    let _ = set(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, i32::from(dark));
    // Unsupported builds reject this public attribute. Keep the opaque Fluent
    // client surface because Slint's software renderer presents RGB pixels.
    let mica = set(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_MAINWINDOW);
    let manual = window.get_explicit_theme();
    let caption = if manual || !mica {
        u32::from(background.red())
            | (u32::from(background.green()) << 8)
            | (u32::from(background.blue()) << 16)
    } else {
        0xffff_ffff
    };
    let text: u32 = if manual || !mica {
        if dark { 0x00ff_ffff } else { 0x001a_1a1a }
    } else {
        0xffff_ffff
    };
    let _ = set(hwnd, DWMWA_CAPTION_COLOR, caption);
    let _ = set(hwnd, DWMWA_TEXT_COLOR, text);
    tracing::debug!(mica, dark, manual, "DWM window theme");
}

fn set<T>(hwnd: HWND, attribute: i32, value: T) -> bool {
    // The handle is borrowed from the live Slint window on its UI thread.
    // Each DWM attribute here reads the matching four-byte value synchronously.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            attribute as u32,
            (&raw const value).cast(),
            size_of::<T>() as u32,
        ) >= 0
    }
}
