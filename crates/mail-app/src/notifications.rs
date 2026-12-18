use mail_core::sync::NewUnread;

pub async fn show(new: NewUnread) {
    let result = tokio::task::spawn_blocking(move || {
        let sender = if new.sender.is_empty() {
            "未知发件人"
        } else {
            &new.sender
        };
        let subject = if new.subject.is_empty() {
            "（无主题）"
        } else {
            &new.subject
        };
        let (title, body) = if new.count == 1 {
            (one_line(sender, 60), one_line(subject, 150))
        } else {
            (
                format!("{} 封新邮件", new.count),
                format!("{} · {}", one_line(sender, 36), one_line(subject, 100)),
            )
        };
        platform_show(&title, &body)
    })
    .await;
    if !matches!(result, Ok(true)) {
        tracing::debug!("desktop notification unavailable");
    }
}

#[cfg(target_os = "windows")]
pub(crate) const INSTALLED_WINDOWS_APP_ID: &str = "Maru.Mail.Desktop";
#[cfg(target_os = "windows")]
const FALLBACK_WINDOWS_APP_ID: &str =
    r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe";

#[cfg(target_os = "windows")]
pub(crate) fn installed_windows_app_id() -> Option<String> {
    if let Ok(explicit) = std::env::var("MARU_WINDOWS_APP_ID") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    let current = std::env::current_exe().ok()?;
    let registered = read_hkcu_string(
        r"Software\Classes\AppUserModelId\Maru.Mail.Desktop",
        "MaruExecutable",
    )?;
    paths_refer_to_same_exe(&registered, &current).then(|| INSTALLED_WINDOWS_APP_ID.to_owned())
}

#[cfg(target_os = "windows")]
fn read_hkcu_string(subkey: &str, value_name: &str) -> Option<String> {
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW},
    };
    let mut subkey_w: Vec<u16> = subkey.encode_utf16().collect();
    subkey_w.push(0);
    let mut value_w: Vec<u16> = value_name.encode_utf16().collect();
    value_w.push(0);
    let mut bytes = 0u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS || !(2..=65536).contains(&bytes) {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(any(target_os = "windows", test))]
fn paths_refer_to_same_exe(registered: &str, current: &std::path::Path) -> bool {
    let normalize = |raw: &str| -> String {
        let trimmed = raw.trim().trim_matches('"').trim();
        let no_verbatim = trimmed
            .strip_prefix(r"\\?\")
            .or_else(|| trimmed.strip_prefix(r"//?/"))
            .unwrap_or(trimmed);
        no_verbatim.replace('/', "\\").to_ascii_lowercase()
    };
    let left = normalize(registered);
    let right = normalize(&current.to_string_lossy());
    !left.is_empty() && left == right
}

#[cfg(target_os = "windows")]
fn platform_show(title: &str, body: &str) -> bool {
    use windows::{
        Data::Xml::Dom::XmlDocument,
        UI::Notifications::{ToastNotification, ToastNotificationManager},
        Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
        core::HSTRING,
    };
    // The thread pool worker has no UI objects. Balance this WinRT init on
    // the same thread, including when toast construction fails.
    if unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_err() {
        return false;
    }
    let sent = (|| -> windows::core::Result<()> {
        let document = XmlDocument::new()?;
        let xml = format!(
            "<toast><visual><binding template='ToastGeneric'><text>{title}</text><text>{body}</text></binding></visual></toast>"
        );
        document.LoadXml(&HSTRING::from(xml))?;
        let show_with_id = |app_id: &str| -> windows::core::Result<()> {
            let toast = ToastNotification::CreateToastNotification(&document)?;
            toast.SetTag(&HSTRING::from("MaruMail"))?;
            ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(app_id))?
                .Show(&toast)
        };
        if let Some(installed_id) = installed_windows_app_id()
            && show_with_id(&installed_id).is_ok()
        {
            return Ok(());
        }
        show_with_id(FALLBACK_WINDOWS_APP_ID)
    })();
    unsafe { RoUninitialize() };
    sent.is_ok()
}

#[cfg(target_os = "macos")]
fn platform_show(title: &str, body: &str) -> bool {
    mac_notification_sys::send_notification(title, None, body, None).is_ok()
}

#[cfg(target_os = "linux")]
fn platform_show(title: &str, body: &str) -> bool {
    let notify = || -> zbus::Result<u32> {
        let connection = zbus::blocking::connection::Builder::session()?
            .method_timeout(std::time::Duration::from_secs(3))
            .build()?;
        let service = "org.freedesktop.Notifications";
        let proxy = zbus::blocking::Proxy::new(
            &connection,
            service,
            "/org/freedesktop/Notifications",
            service,
        )?;
        let actions: [&str; 0] = [];
        let hints = std::collections::HashMap::<&str, zbus::zvariant::Value<'_>>::new();
        proxy.call(
            "Notify",
            &(
                "Maru",
                0_u32,
                "mail-unread",
                title,
                body,
                actions,
                hints,
                -1_i32,
            ),
        )
    };
    notify().is_ok()
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn platform_show(_: &str, _: &str) -> bool {
    false
}

fn one_line(text: &str, limit: usize) -> String {
    // Some desktop notification servers treat the body as marked-up text.
    text.chars()
        .filter(|c| !c.is_control())
        .take(limit)
        .map(|c| match c {
            '<' => '‹',
            '>' => '›',
            '&' => '＆',
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::paths_refer_to_same_exe;
    use std::path::Path;

    #[test]
    fn matches_installed_exe_paths_with_quotes_case_and_unicode() {
        assert!(paths_refer_to_same_exe(
            r#""C:\Users\张三\AppData\Local\Programs\Maru\mail-app.exe""#,
            Path::new(r"\\?\c:\Users\张三\AppData\Local\Programs\Maru\MAIL-APP.EXE"),
        ));
        assert!(!paths_refer_to_same_exe(
            r"C:\Users\张三\AppData\Local\Programs\Maru\mail-app.exe",
            Path::new(r"D:\Portable\Maru\mail-app.exe"),
        ));
        assert!(!paths_refer_to_same_exe(
            "",
            Path::new(r"C:\Users\张三\AppData\Local\Programs\Maru\mail-app.exe"),
        ));
    }
}
