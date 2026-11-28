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
        let toast = ToastNotification::CreateToastNotification(&document)?;
        toast.SetTag(&HSTRING::from("MaruMail"))?;
        // A built-in desktop AUMID works for the portable EXE; an installed
        // distribution can provide its registered AUMID.
        let app_id = std::env::var("MARU_WINDOWS_APP_ID").unwrap_or_else(|_| {
            r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe".into()
        });
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(app_id))?.Show(&toast)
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
