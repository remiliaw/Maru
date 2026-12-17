mod reader_stress;

use std::{
    rc::Rc,
    sync::mpsc as std_channel,
    thread,
    time::{Duration, Instant},
};

use super::*;
use mail_core::{
    AccountConfig, ServerConfig, TlsMode,
    storage::{CachedMessageSeed, DraftSlot, MemoryKeyProvider, Storage},
};
use slint::{
    EventLoopError, Model, PlatformError,
    platform::{
        self, EventLoopProxy, Platform, WindowAdapter,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};

type UiEvent = Box<dyn FnOnce() + Send>;

type Surface = Rc<std::cell::OnceCell<Rc<MinimalSoftwareWindow>>>;
struct TestPlatform(std_channel::Sender<UiEvent>, Surface);
struct TestProxy(std_channel::Sender<UiEvent>);

impl Platform for TestPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        let _ = self.1.set(window.clone());
        Ok(window)
    }
    fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
        Some(Box::new(TestProxy(self.0.clone())))
    }
}

impl EventLoopProxy for TestProxy {
    fn quit_event_loop(&self) -> Result<(), EventLoopError> {
        Ok(())
    }
    fn invoke_from_event_loop(&self, event: UiEvent) -> Result<(), EventLoopError> {
        self.0
            .send(event)
            .map_err(|_| EventLoopError::EventLoopTerminated)
    }
}

fn wait_for(events: &std_channel::Receiver<UiEvent>, stage: &str, ready: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !ready() {
        let event = events
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|err| panic!("{stage}: {err}"));
        event();
    }
}

fn seed_accounts(runtime: &tokio::runtime::Runtime, db: &Storage, a: &str, b: &str) {
    runtime.block_on(async {
        for id in [a, b] {
            let server = ServerConfig {
                host: "127.0.0.1".into(),
                port: 9,
                username: id.to_owned(),
                tls: TlsMode::Tls,
            };
            let config = AccountConfig {
                id: id.to_owned(),
                email: format!("{id}@example.test"),
                display_name: id.to_owned(),
                imap: server.clone(),
                smtp: server,
                imap_security: TlsMode::Tls,
                smtp_security: TlsMode::Tls,
                provider_id: Some(if id == a { "gmail" } else { "qq" }.into()),
                requires_imap_id: false,
                smtp_auto_saves_sent: true,
                disable_sent_copy: false,
            };
            db.save_profile(&config, None, id == a).await.unwrap();
            db.save_folder(mail_core::Folder {
                id: format!("{id}|INBOX"),
                account_id: id.to_owned(),
                remote_name: "INBOX".into(),
                display_name: "收件箱".into(),
            })
            .await
            .unwrap();
        }
    });
}

#[test]
fn aggregate_reply_and_cross_account_sender_via_window_callbacks() {
    let folder = tempfile::tempdir().unwrap();
    let fixture_id = folder.path().file_name().unwrap().to_string_lossy();
    let a = format!("maru-{fixture_id}-a");
    let b = format!("maru-{fixture_id}-b");
    let path = folder.path().join("mail.sqlite");
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let keys = std::sync::Arc::new(MemoryKeyProvider::default());
    let db = runtime
        .block_on(Storage::open_with_key_provider(&path, keys))
        .unwrap();
    seed_accounts(&runtime, &db, &a, &b);
    let mailbox = format!("{b}|INBOX");
    runtime.block_on(async {
        db.set_folder_uid_validity(&a, 1).await.unwrap();
        db.set_folder_uid_validity(&b, 1).await.unwrap();
        db.seed_cached_message(CachedMessageSeed {
            folder_id: format!("{a}|INBOX"),
            uid: 1,
            date: 10,
            subject: "Fixture".into(),
            sender_address: "peer@example.test".into(),
            readable_text: Some("Cached message".into()),
            message_id_header: Some("<fixture@example.test>".into()),
            ..Default::default()
        })
        .await
        .unwrap();
        db.seed_cached_message(CachedMessageSeed {
            folder_id: mailbox.clone(),
            uid: 1,
            date: 20,
            subject: "Fixture".into(),
            sender_address: "peer@example.test".into(),
            readable_text: Some("Cached message".into()),
            html: Some("<style>@media (prefers-color-scheme: dark){.tile{background-color:#232a39}}</style><a style=\"color:#16528c\" href=\"https://docs.example.test/guide\">Guide</a><img src=\"https://assets.example.test/cover.png\" alt=\"Cover\"><div class=\"tile\" style=\"height:30px;background-image:url(https://assets.example.test/backdrop.png)\"></div>".into()),
            message_id_header: Some("<fixture@example.test>".into()),
            thread_id: Some("fixture-thread".into()),
            to_addresses: Some(format!("{b}@example.test\nother@example.test")),
            cc_addresses: Some("copy@example.test".into()),
            attachments: vec![
                (3, Some("fixture.bin".into()), "application/octet-stream".into(), 4),
                (5, Some("invoice_\u{202e}fdp.exe".into()), "application/pdf".into(), 128),
                (
                    6,
                    Some("budget.xlsm".into()),
                    "application/vnd.ms-excel.sheet.macroEnabled.12".into(),
                    256,
                ),
                (7, Some("docs.zip".into()), "application/zip".into(), 512),
                (
                    8,
                    Some("report.pdf     .exe".into()),
                    "application/octet-stream".into(),
                    64,
                ),
            ],
            inline_images: vec![(
                4,
                "fixture image".into(),
                2,
                2,
                vec![255_u8; 16],
                None,
                None,
                None,
            )],
            ..Default::default()
        })
        .await
        .unwrap();
        db.seed_cached_message(CachedMessageSeed {
            folder_id: mailbox,
            uid: 2,
            date: 15,
            subject: "Older reply".into(),
            sender_address: "peer@example.test".into(),
            seen: true,
            readable_text: Some("Older message".into()),
            thread_id: Some("fixture-thread".into()),
            to_addresses: Some(String::new()),
            cc_addresses: Some(String::new()),
            ..Default::default()
        })
        .await
        .unwrap();
    });
    let db_handle = db.clone();

    let (ui_tx, events) = std_channel::channel();
    platform::set_platform(Box::new(TestPlatform(ui_tx, Rc::default()))).unwrap();
    let window = AppWindow::new().unwrap();
    window.show().unwrap();
    window.on_update_provider(account::update_provider);
    let (commands, rx) = mpsc::channel(16);
    connect(&window, commands.clone());
    // No backend consumer yet: the burst must use just one of the 16 slots.
    let queued = rx.len();
    for width in 901..=1000 {
        window.invoke_reading_size(width, 625, 1.25);
    }
    assert_eq!(rx.len(), queued + 1);
    // Edits must not crowd out commands. Clearing cancels the pending search.
    let queued = rx.len();
    for i in 0..100 {
        window.invoke_filter_mail(format!("query-{i}").into(), false);
    }
    assert_eq!(rx.len(), queued);
    window.invoke_filter_mail("".into(), false);
    assert_eq!(rx.len(), queued + 1);
    let worker_rt = Builder::new_current_thread().enable_all().build().unwrap();
    let weak = window.as_weak();
    let worker =
        thread::spawn(move || worker_rt.block_on(backend::run_with_storage(weak, rx, db, None)));

    wait_for(&events, "initial account", || {
        window.get_messages().row_count() == 1 && window.get_account_rows().row_count() == 2
    });
    for row in window.get_account_rows().iter() {
        assert_eq!(row.state, "需要重新授权");
    }
    assert_eq!(window.get_selected_account(), a.as_str());
    window.invoke_account_view("".into());
    wait_for(&events, "unified inbox", || {
        window.get_messages().row_count() == 2
    });
    for query in ["missing", "old", "Older reply"] {
        window.invoke_filter_mail(query.into(), false);
    }
    thread::sleep(Duration::from_millis(180));
    platform::update_timers_and_animations();
    wait_for(&events, "only the last search term", || {
        window.get_messages().row_count() == 1
            && window.get_messages().row_data(0).unwrap().subject == "Older reply"
    });
    window.invoke_filter_mail("".into(), false);
    wait_for(&events, "clear search immediately", || {
        window.get_messages().row_count() == 2
    });
    let newest = window.get_messages().row_data(0).unwrap();
    assert_eq!(newest.source, format!("{b}@example.test").as_str());
    assert_eq!(newest.thread_count, 2);
    window.invoke_select_mail(newest.id.clone());
    wait_for(&events, "cached reader and tools", || {
        window.get_reading().replyable
            && window.get_history().row_count() == 2
            && window.get_links().row_count() == 1
            && window.get_inline_images().row_count() == 1
            && window.get_attachments().row_count() == 5
    });
    let rows: Vec<_> = window.get_attachments().iter().collect();
    assert_eq!(rows[0].name, "fixture.bin");
    assert_eq!(rows[0].risk_label, "");
    assert_eq!(rows[0].risk_level, 0);
    assert_eq!(rows[1].name, "invoice__fdp.exe");
    assert!(!rows[1].name.contains('\u{202e}'));
    assert_eq!(rows[1].risk_label, "文件名异常");
    assert_eq!(rows[1].risk_level, 2);
    assert_eq!(rows[2].name, "budget.xlsm");
    assert_eq!(rows[2].risk_label, "含宏文档");
    assert_eq!(rows[2].risk_level, 1);
    assert_eq!(rows[3].name, "docs.zip");
    assert_eq!(rows[3].risk_label, "压缩包");
    assert_eq!(rows[3].risk_level, 1);
    assert_eq!(rows[4].name, "report.pdf     .exe");
    assert_eq!(rows[4].risk_label, "文件名异常");
    assert_eq!(rows[4].risk_level, 2);
    assert_eq!(window.get_remote_images_remaining(), 2);
    window.invoke_reading_theme_changed(false);
    window.invoke_reading_size(1000, 625, 1.25);
    let ultra = std::env::var_os("MARU_TEST_RENDERER").is_some();
    if ultra {
        wait_for(&events, "Ultralight page", || window.get_css_height() > 0.);
        assert!(window.get_page_regions().iter().any(|op| op.link == 0));
        assert_eq!(
            window.get_page_strips().row_data(0).unwrap().size().width,
            1000
        );
        assert_eq!(window.get_css_width(), 800.);
        let selected = window.get_reading().id;
        window.invoke_reader_suspended(true);
        wait_for(&events, "suspended reader", || {
            window.get_page_strips().row_count() == 0
        });
        assert_eq!(window.get_page_regions().row_count(), 0);
        window.invoke_reader_suspended(false);
        wait_for(&events, "restored reader", || {
            window.get_page_strips().row_count() > 0
        });
        assert_eq!(window.get_reading().id, selected);
        assert!(window.get_page_regions().iter().any(|op| op.link == 0));
        for width in 1001..=1100 {
            window.invoke_reading_size(width, 625, 1.25);
        }
        wait_for(&events, "last viewport after resize burst", || {
            window
                .get_page_strips()
                .row_data(0)
                .is_some_and(|strip| strip.size().width == 1100)
        });
        assert_eq!(window.get_css_width(), 880.);
        window.invoke_reading_size(1000, 625, 1.25);
        wait_for(&events, "return to original logical width", || {
            window.get_css_width() == 800.
        });
        window.invoke_reading_size(1200, 750, 1.5);
        wait_for(&events, "DPI change at constant logical size", || {
            window.get_page_strips().row_data(0).unwrap().size().width == 1200
        });
        assert_eq!(window.get_css_width(), 800.);
        window.invoke_reading_theme_changed(true);
        wait_for(&events, "dark reader CSS after a theme change", || {
            window
                .get_page_strips()
                .row_data(0)
                .unwrap()
                .to_rgba8_premultiplied()
                .is_some_and(|img| {
                    img.as_bytes()
                        .chunks_exact(4)
                        .any(|p| p == [35, 42, 57, 255])
                })
        });
    } else {
        wait_for(&events, "missing renderer notice", || {
            !window.get_render_notice().is_empty()
        });
        assert_eq!(window.get_css_height(), 0.);
        assert!(!window.get_reading().text.is_empty());
    }
    let older = window.get_history().row_data(1).unwrap();
    let cached_page = window.get_messages();
    window.invoke_history_open(older.id.clone());
    wait_for(&events, "open older conversation mail", || {
        window.get_reading().id == older.id && window.get_reading().text == "Older message"
    });
    if ultra {
        wait_for(&events, "plain text via Ultralight", || {
            window.get_css_height() > 0.
        });
        assert_eq!(window.get_page_regions().row_count(), 0);
    }
    assert!(window.get_messages() == cached_page);
    assert_eq!(window.get_remote_images_remaining(), 0);
    window.invoke_select_mail(newest.id.clone());
    wait_for(&events, "reopen latest mail", || {
        window.get_links().row_count() == 1
    });
    window.invoke_inspect_link(newest.id.clone(), 0);
    wait_for(&events, "review canonical link destination", || {
        window.get_modal() == 5
    });
    assert_eq!(window.get_link_host(), "docs.example.test");
    window.set_modal(0);
    window.invoke_compose_reply(newest.id.clone(), 1);
    wait_for(&events, "reply compose", || window.get_modal() == 2);
    let mut draft = window.get_draft();
    assert_eq!(draft.sender_id, b.as_str());
    assert_eq!(draft.to, "peer@example.test, other@example.test");
    assert_eq!(draft.cc, "copy@example.test");
    draft.markdown = true;
    draft.sender_id = a.as_str().into();
    draft.body = "Reply from alternate account".into();
    window.invoke_send_mail(draft);
    wait_for(&events, "queued reply", || {
        assert!(
            window.get_send_notice().is_empty(),
            "{}",
            window.get_send_notice()
        );
        window.get_modal() == 0
    });
    let mimes = runtime.block_on(db_handle.inspect_outbox_mime(&a)).unwrap();
    assert_eq!(mimes.len(), 1);
    let mime = &mimes[0];
    assert!(String::from_utf8_lossy(mime).contains(&format!("{a}@example.test")));
    assert!(String::from_utf8_lossy(mime).contains("multipart/alternative"));
    window.invoke_compose_reply(newest.id.clone(), 2);
    wait_for(&events, "forward attachment list", || {
        window.get_modal() == 2 && window.get_draft().forwarding
    });
    assert_eq!(
        window.get_draft_attachments().row_data(0).unwrap().name,
        "fixture.bin"
    );
    assert_eq!(
        window.get_draft_attachments().row_data(1).unwrap().name,
        "invoice__fdp.exe"
    );
    window.invoke_discard_draft();
    wait_for(&events, "discard forward", || window.get_modal() == 0);

    let save_prompts = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let hook_log = save_prompts.clone();
    files::set_save_dialog_hook(Some(Box::new(move |suggested| {
        hook_log.lock().unwrap().push(suggested);
        None
    })));
    window.invoke_save_attachment(newest.id.clone(), "5".into());
    wait_for(&events, "high risk RLO attachment confirm modal", || {
        window.get_modal() == 7
    });
    assert!(save_prompts.lock().unwrap().is_empty());
    let confirm = window.get_attachment_confirm();
    assert_eq!(confirm.filename, "invoice__fdp.exe");
    assert_eq!(confirm.extension, "exe");
    assert_eq!(confirm.mime_type, "application/pdf");
    assert!(confirm.high_risk);
    assert_eq!(confirm.risk_label, "文件名异常");
    assert!(confirm.reasons.contains("方向控制符"));
    assert!(confirm.reasons.contains("MIME"));
    window.set_modal(0);
    window.invoke_cancel_save_attachment();
    window.invoke_save_attachment(newest.id.clone(), "6".into());
    wait_for(&events, "macro attachment confirm modal", || {
        window.get_modal() == 7
    });
    assert!(!window.get_attachment_confirm().high_risk);
    assert_eq!(window.get_attachment_confirm().risk_label, "含宏文档");
    assert!(save_prompts.lock().unwrap().is_empty());
    // Switching message automatically dismisses the pending attachment confirmation.
    window.invoke_history_open(older.id.clone());
    wait_for(&events, "switch mail closes attachment confirm", || {
        window.get_reading().id == older.id && window.get_modal() == 0
    });
    assert!(window.get_attachment_confirm().filename.is_empty());

    window.invoke_select_mail(newest.id.clone());
    wait_for(&events, "reopen latest for attachment confirm", || {
        window.get_attachments().row_count() == 5
    });
    window.invoke_save_attachment(newest.id.clone(), "7".into());
    wait_for(&events, "archive attachment confirm modal", || {
        window.get_modal() == 7
    });
    window.set_modal(0);
    window.invoke_confirm_save_attachment();
    wait_for(&events, "confirmed archive enters save dialog", || {
        save_prompts.lock().unwrap().len() == 1 && !window.get_file_busy()
    });
    assert_eq!(save_prompts.lock().unwrap()[0], "docs.zip");

    // Normal attachment skips the security warning modal and opens the save dialog directly.
    window.invoke_save_attachment(newest.id.clone(), "3".into());
    wait_for(
        &events,
        "normal attachment enters save dialog directly",
        || save_prompts.lock().unwrap().len() == 2 && !window.get_file_busy(),
    );
    assert_eq!(window.get_modal(), 0);
    assert_eq!(save_prompts.lock().unwrap()[1], "fixture.bin");

    // Switching account while confirmation modal is open also auto-dismisses it.
    window.invoke_save_attachment(newest.id.clone(), "8".into());
    wait_for(
        &events,
        "double-ext confirm modal before account switch",
        || window.get_modal() == 7,
    );

    window.invoke_multi_select_changed(true);
    wait_for(&events, "ungrouped multi-select", || {
        window.get_multi_select() && window.get_messages().row_count() == 3
    });
    let page = window.get_messages();
    window.invoke_toggle_selection(newest.id.clone());
    wait_for(&events, "selected mail", || {
        window.get_selection_count() == 1
    });
    assert!(window.get_messages() == page);
    assert!(page.row_data(0).unwrap().checked);
    window.invoke_toggle_selection(newest.id.clone());
    wait_for(&events, "uncheck without replacing the page", || {
        window.get_selection_count() == 0
    });
    assert!(!page.row_data(0).unwrap().checked);
    window.invoke_toggle_selection(newest.id.clone());
    wait_for(&events, "reselect mail", || {
        window.get_selection_count() == 1
    });
    window.invoke_batch_mail(0);
    wait_for(&events, "batch failure keeps selection", || {
        window.get_status().contains("1 封失败")
    });
    assert_eq!(window.get_selection_count(), 1);
    window.invoke_multi_select_changed(false);
    wait_for(&events, "restore grouped list", || {
        !window.get_multi_select() && window.get_messages().row_count() == 2
    });

    window.invoke_account_view(b.as_str().into());
    wait_for(&events, "switch to second account", || {
        window.get_selected_account() == b.as_str()
            && window.get_messages().row_count() == 1
            && window.get_modal() == 0
    });
    files::set_save_dialog_hook(None);
    assert_eq!(window.get_messages().row_data(0).unwrap().source, "");
    runtime
        .block_on(db_handle.save_draft(
            b.clone(),
            Some(r#"{"to":"","cc":"","subject":"existing","body":"saved","reply_id":""}"#.into()),
        ))
        .unwrap();
    window.invoke_modal_changed(0);
    commands
        .try_send(BackendCommand::Activation(Some(
            crate::mailto::parse("mailto:new@example.test?subject=hello%2Bworld&body=one%0D%0Atwo")
                .unwrap(),
        )))
        .map_err(|_| "activation queue unavailable")
        .unwrap();
    wait_for(&events, "mailto draft", || {
        window.get_modal() == 2 && window.get_draft().subject == "hello+world"
    });
    let link = window.get_draft();
    assert_eq!(link.to, "new@example.test");
    assert_eq!(link.body, "one\ntwo");
    // Check the background timer before closing the editor can force a flush.
    let mut edited = link;
    edited.body = "background-save-fixture".into();
    window.invoke_draft_changed(edited);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let saved = runtime
            .block_on(db_handle.draft_in(b.clone(), DraftSlot::Link))
            .unwrap()
            .is_some_and(|payload| payload.contains("background-save-fixture"));
        if saved {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "draft was not saved while editing"
        );
        thread::sleep(Duration::from_millis(25));
    }
    window.set_modal(0);
    window.invoke_link_draft();
    wait_for(&events, "reopen saved mailto draft", || {
        window.get_modal() == 2
    });
    let regular = runtime
        .block_on(db_handle.draft(b.clone()))
        .unwrap()
        .unwrap();
    assert!(regular.contains("existing"));
    verify_s5_antiphishing_desktop(&window, &runtime, &db_handle, &events, &a, &b);
    verify_s8_auth_badge_desktop(&window, &runtime, &db_handle, &events, &a, &b);
    verify_s7_budget_degradation_desktop(&window, &runtime, &db_handle, &events, &a);
    verify_s6_cache_privacy_desktop(&window, &runtime, &db_handle, &events, &path, &a, &b);
    window.hide().unwrap();
    drop(commands);
    drop(window);
    worker.join().unwrap();
}

fn verify_s5_antiphishing_desktop(
    window: &AppWindow,
    runtime: &tokio::runtime::Runtime,
    db: &Storage,
    events: &std_channel::Receiver<UiEvent>,
    a: &str,
    b: &str,
) {
    window.set_modal(0);
    window.invoke_modal_changed(0);
    runtime.block_on(db.save_draft(b.to_owned(), None)).unwrap();
    window.invoke_thread_view(false);
    wait_for(events, "disable threading for s5 fixture", || {
        window.get_messages().row_count() >= 1
    });

    let b_inbox = format!("{b}|INBOX");
    let a_inbox = format!("{a}|INBOX");
    let (phish_id, b_known_id, a_stranger_id) = runtime.block_on(async {
        let phish_id = db
            .seed_cached_message(CachedMessageSeed {
                folder_id: b_inbox.clone(),
                uid: 100,
                date: 500,
                subject: "紧急通知\u{202e}fdp".into(),
                sender_name: "security@bank.example\u{202e}txt".into(),
                sender_address: "phish@evil.example".into(),
                reply_address: Some("collect@reply-evil.example".into()),
                readable_text: Some("Phish body".into()),
                html: Some(r#"<a href="https://evil.example/steal">点击查看</a><a href="https://evil.example/steal">https://paypal.com/login</a><a href="https://你好.example.test/p">中文</a>"#.into()),
                attachments: vec![(
                    1,
                    Some("urgent.xlsm".into()),
                    "application/vnd.ms-excel.sheet.macroEnabled.12".into(),
                    128,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        let b_known_id = db
            .seed_cached_message(CachedMessageSeed {
                folder_id: b_inbox,
                uid: 101,
                date: 400,
                subject: "正常来信".into(),
                sender_name: "Friend".into(),
                sender_address: "friend@example.test".into(),
                readable_text: Some("Friend body".into()),
                html: Some("<a href=\"https://example.test/ok\">查看详情</a>".into()),
                attachments: vec![(
                    1,
                    Some("notes.xlsm".into()),
                    "application/vnd.ms-excel.sheet.macroEnabled.12".into(),
                    128,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        db.record_known_contact_for_test(b, "friend@example.test")
            .await
            .unwrap();
        let a_stranger_id = db
            .seed_cached_message(CachedMessageSeed {
                folder_id: a_inbox,
                uid: 102,
                date: 400,
                subject: "同地址跨账号".into(),
                sender_name: "Friend".into(),
                sender_address: "friend@example.test".into(),
                readable_text: Some("Friend body".into()),
                html: Some("<a href=\"https://example.test/ok\">查看详情</a>".into()),
                attachments: vec![(
                    1,
                    Some("notes.xlsm".into()),
                    "application/vnd.ms-excel.sheet.macroEnabled.12".into(),
                    128,
                )],
                ..Default::default()
            })
            .await
            .unwrap();
        (phish_id, b_known_id, a_stranger_id)
    });

    window.invoke_filter_mail("".into(), false);
    wait_for(events, "reload b inbox with s5 fixtures", || {
        window
            .get_messages()
            .iter()
            .any(|row| row.id == phish_id.to_string().as_str())
    });

    window.invoke_select_mail(phish_id.to_string().into());
    wait_for(events, "open phishing fixture", || {
        window.get_reading().id == phish_id.to_string().as_str()
            && window.get_links().row_count() == 2
    });
    let reading = window.get_reading();
    assert!(!reading.sender.contains('\u{202e}'));
    assert!(reading.sender.contains("<phish@evil.example>"));
    assert!(!reading.subject.contains('\u{202e}'));
    assert!(reading.security_high_risk);
    assert!(reading.security_banner.contains("冒充"));
    assert!(
        reading
            .security_banner
            .contains("collect@reply-evil.example")
    );
    assert!(reading.security_banner.contains("方向控制"));
    assert_eq!(reading.auth_label, "");

    // Hover preview reflects canonical target domain & risk badge, then clears.
    window.set_hovered_link(0);
    assert!(window.get_hovered_link_preview().contains("evil.example"));
    assert!(window.get_hovered_link_preview().contains("域名不符"));
    window.set_hovered_link(-1);
    assert_eq!(window.get_hovered_link_preview(), "");

    // Inspecting spoofed link shows comparison and auto-closes when switching messages.
    window.set_hovered_link(0);
    window.invoke_inspect_link(phish_id.to_string().into(), 0);
    wait_for(events, "open spoofed link confirmation", || {
        window.get_modal() == 5
    });
    let link_confirm = window.get_link_confirm();
    assert!(link_confirm.has_mismatch);
    assert_eq!(link_confirm.display_text, "https://paypal.com/login");
    assert_eq!(link_confirm.host, "evil.example");
    assert_eq!(link_confirm.risk_level, 2);
    assert_eq!(link_confirm.risk_label, "域名不符");
    assert!(link_confirm.reasons.contains("paypal.com"));

    window.invoke_select_mail(b_known_id.to_string().into());
    wait_for(events, "switch message closes link modal", || {
        window.get_reading().id == b_known_id.to_string().as_str() && window.get_modal() == 0
    });
    assert_eq!(window.get_link_confirm().url, "");
    assert_eq!(window.get_hovered_link(), -1);
    let clean = window.get_reading();
    assert_eq!(clean.sender, "Friend <friend@example.test>");
    assert_eq!(clean.security_banner, "");

    // Reply-To notice on phishing email.
    window.invoke_select_mail(phish_id.to_string().into());
    wait_for(events, "reopen phishing mail", || {
        window.get_reading().id == phish_id.to_string().as_str()
            && window.get_reading().replyable
            && !window.get_loading()
    });
    window.invoke_compose_reply(phish_id.to_string().into(), 0);
    wait_for(events, "reply compose shows reply-to notice", || {
        window.get_modal() == 2
    });
    assert_eq!(window.get_draft().to, "collect@reply-evil.example");
    assert!(
        window
            .get_reply_notice()
            .contains("collect@reply-evil.example")
    );
    window.set_modal(0);
    window.invoke_modal_changed(0);

    // Attachment confirmation integrates sender risk & per-account known contact isolation.
    window.invoke_save_attachment(phish_id.to_string().into(), "1".into());
    wait_for(events, "phish sender attachment confirm", || {
        window.get_modal() == 7
    });
    let phish_att = window.get_attachment_confirm();
    assert!(!phish_att.high_risk);
    assert!(phish_att.sender_high_risk);
    assert!(phish_att.sender_notice.contains("不在当前账号"));
    window.set_modal(0);
    window.invoke_cancel_save_attachment();

    window.invoke_select_mail(b_known_id.to_string().into());
    wait_for(events, "select known sender in b", || {
        window.get_reading().id == b_known_id.to_string().as_str() && !window.get_loading()
    });
    window.invoke_save_attachment(b_known_id.to_string().into(), "1".into());
    wait_for(events, "known sender attachment confirm in b", || {
        window.get_modal() == 7
    });
    assert_eq!(window.get_attachment_confirm().sender_notice, "");
    assert!(!window.get_attachment_confirm().sender_high_risk);
    window.set_modal(0);
    window.invoke_cancel_save_attachment();

    window.invoke_account_view(a.into());
    wait_for(events, "switch to account a for isolation check", || {
        window.get_selected_account() == a
            && window
                .get_messages()
                .iter()
                .any(|row| row.id == a_stranger_id.to_string().as_str())
    });
    window.invoke_select_mail(a_stranger_id.to_string().into());
    wait_for(events, "select same peer in account a", || {
        window.get_reading().id == a_stranger_id.to_string().as_str() && !window.get_loading()
    });
    window.invoke_save_attachment(a_stranger_id.to_string().into(), "1".into());
    wait_for(events, "stranger sender attachment confirm in a", || {
        window.get_modal() == 7
    });
    let a_att = window.get_attachment_confirm();
    assert!(!a_att.sender_high_risk);
    assert!(a_att.sender_notice.contains("陌生发件人"));
    window.set_modal(0);
    window.invoke_cancel_save_attachment();
}

fn verify_s6_cache_privacy_desktop(
    window: &AppWindow,
    runtime: &tokio::runtime::Runtime,
    db: &Storage,
    events: &std_channel::Receiver<UiEvent>,
    db_path: &std::path::Path,
    a: &str,
    _b: &str,
) {
    runtime
        .block_on(db.save_draft(
            a.to_owned(),
            Some(r#"{"to":"keep@example.test","cc":"","subject":"KeepDraft","body":"S6_PRESERVED_DRAFT_TEXT","reply_id":""}"#.into()),
        ))
        .unwrap();

    // Open CachePrivacyDialog and inspect summary + retention presets.
    window.invoke_open_cache_privacy();
    wait_for(events, "open cache privacy dialog", || {
        window.get_modal() == 8
    });
    let info = window.get_cache_privacy();
    assert_eq!(info.retention_index, 0);
    assert!(info.summary.contains("已缓存"));
    assert!(info.preserve_note.contains("草稿"));

    // Change retention preset to 30 days (index 2) and verify persistence.
    window.invoke_cache_retention_changed(2);
    wait_for(events, "update cache retention to 30 days", || {
        window.get_cache_privacy().retention_index == 2
    });
    assert_eq!(
        runtime.block_on(db.cache_retention_days()).unwrap(),
        (30, false)
    );

    // Open ClearCacheConfirmDialog, then cancel: messages must remain intact.
    window.set_modal(9);
    window.invoke_modal_changed(9);
    assert!(window.get_messages().row_count() > 0);
    window.set_modal(8);
    window.invoke_modal_changed(8);
    assert!(window.get_messages().row_count() > 0);

    // Confirm clear: list & reading pane empty out, accounts/drafts/outbox preserved.
    window.set_modal(9);
    window.set_cache_busy(true);
    window.invoke_clear_local_cache();
    wait_for(events, "clear all local cache", || {
        !window.get_cache_busy()
            && window.get_modal() == 0
            && window.get_messages().row_count() == 0
            && window.get_reading().id.is_empty()
            && window.get_status().contains("已安全清除全部本地缓存")
    });

    let (summary, profiles, draft_a, outbox_a) = runtime.block_on(async {
        let summary = db.cache_summary().await.unwrap();
        let profiles = db.profiles().await.unwrap();
        let draft_a = db.draft(a.to_owned()).await.unwrap();
        let outbox_a = db.outbox(a.to_owned()).await.unwrap();
        (summary, profiles, draft_a, outbox_a)
    });
    assert_eq!(summary.message_count, 0);
    assert_eq!(summary.body_count, 0);
    assert_eq!(profiles.len(), 2);
    assert!(draft_a.is_some_and(|d| d.contains("S6_PRESERVED_DRAFT_TEXT")));
    assert_eq!(outbox_a.len(), 1);

    // Verify zero plaintext email sentinels on disk across sqlite/wal/shm.
    runtime.block_on(db.checkpoint_truncate()).unwrap();
    let base = db_path.as_os_str().to_string_lossy();
    let mut disk = Vec::new();
    for p in [
        db_path.to_path_buf(),
        std::path::PathBuf::from(format!("{base}-wal")),
        std::path::PathBuf::from(format!("{base}-shm")),
    ] {
        if let Ok(bytes) = std::fs::read(&p) {
            disk.extend_from_slice(&bytes);
        }
    }
    for sentinel in [
        b"Older reply".as_slice(),
        b"Phish body",
        b"Friend body",
        b"phish@evil.example",
        b"collect@reply-evil.example",
        b"S6_PRESERVED_DRAFT_TEXT",
    ] {
        assert!(
            !disk.windows(sentinel.len()).any(|w| w == sentinel),
            "plaintext sentinel leaked on disk: {}",
            String::from_utf8_lossy(sentinel)
        );
    }
}

fn verify_s7_budget_degradation_desktop(
    window: &AppWindow,
    runtime: &tokio::runtime::Runtime,
    db: &Storage,
    events: &std_channel::Receiver<UiEvent>,
    a: &str,
) {
    let deep_html = format!(
        "{}<p>Safe fallback body</p>{}",
        "<div>".repeat(180),
        "</div>".repeat(180)
    );
    let bomb_id = runtime
        .block_on(db.seed_cached_message(CachedMessageSeed {
            folder_id: format!("{a}|INBOX"),
            uid: 103,
            date: 500,
            subject: "HTML深度炸弹测试".into(),
            sender_name: "BombTest".into(),
            sender_address: "bomb@example.test".into(),
            readable_text: Some("Safe bounded fallback text".into()),
            html: Some(deep_html),
            ..Default::default()
        }))
        .unwrap();

    window.invoke_filter_mail("".into(), false);
    wait_for(events, "filter s7 bomb message", || {
        window
            .get_messages()
            .iter()
            .any(|row| row.id == bomb_id.to_string().as_str())
    });
    window.invoke_select_mail(bomb_id.to_string().into());
    wait_for(events, "open s7 degraded bomb message", || {
        window.get_reading().id == bomb_id.to_string().as_str()
            && !window.get_loading()
            && !window.get_render_notice().is_empty()
    });
    assert_eq!(window.get_reading().text, "Safe bounded fallback text");
    assert!(
        window
            .get_render_notice()
            .contains("已自动降级为安全纯文本阅读")
    );
    assert_eq!(window.get_css_height(), 0.);
}

fn verify_s8_auth_badge_desktop(
    window: &AppWindow,
    runtime: &tokio::runtime::Runtime,
    db: &Storage,
    events: &std_channel::Receiver<UiEvent>,
    a: &str,
    b: &str,
) {
    let seed_with_raw = |folder_id: String,
                         uid: u32,
                         date: i64,
                         subject: &str,
                         sender_name: &str,
                         sender_address: &str,
                         raw_mime: &[u8]| {
        let parsed = mail_core::parser::parse_mail(raw_mime).unwrap();
        assert!(parsed.auth_trace.is_some());
        runtime.block_on(async {
            db.seed_cached_message(CachedMessageSeed {
                folder_id,
                uid,
                date,
                subject: subject.into(),
                sender_name: sender_name.into(),
                sender_address: sender_address.into(),
                readable_text: Some(parsed.readable_text),
                auth_trace: parsed.auth_trace,
                ..Default::default()
            })
            .await
            .unwrap()
        })
    };

    let missing_align_id = runtime
        .block_on(db.seed_cached_message(CachedMessageSeed {
            folder_id: format!("{a}|INBOX"),
            uid: 104,
            date: 450,
            subject: "缺失对齐证据认证检查".into(),
            sender_name: "AuthCheck".into(),
            sender_address: "user@example.test".into(),
            readable_text: Some("Auth check body".into()),
            ..Default::default()
        }))
        .unwrap();

    let co_at_verified_id = seed_with_raw(
        format!("{a}|INBOX"),
        105,
        460,
        "可信 co.at 认证检查",
        "Bank",
        "security@mail.bank.co.at",
        concat!(
            "Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=bank.co.at; dkim=pass header.d=bank.co.at; dmarc=pass header.from=bank.co.at\r\n",
            "Received: from mail.bank.co.at (mail.bank.co.at [198.51.100.10])\r\n",
            "        by mx.google.com with ESMTPS id edge1.google.com;\r\n",
            "        Wed, 16 Dec 2026 10:00:00 +0000\r\n",
            "From: Bank <security@mail.bank.co.at>\r\n",
            "Subject: 可信 co.at 认证检查\r\n\r\nVerified co.at body",
        )
        .as_bytes(),
    );

    let co_at_separate_id = seed_with_raw(
        format!("{a}|INBOX"),
        106,
        470,
        "独立 co.at 组织不对齐检查",
        "VictimBank",
        "victim@bank.co.at",
        concat!(
            "Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=attacker.co.at; dkim=pass header.d=attacker.co.at\r\n",
            "Received: from attacker.co.at (attacker.co.at [198.51.100.11])\r\n",
            "        by mx.google.com with ESMTPS id edge2.google.com;\r\n",
            "        Wed, 16 Dec 2026 10:00:00 +0000\r\n",
            "From: VictimBank <victim@bank.co.at>\r\n",
            "Subject: 独立 co.at 组织不对齐检查\r\n\r\nSeparate co.at body",
        )
        .as_bytes(),
    );

    let dmarc_fail_id = seed_with_raw(
        format!("{a}|INBOX"),
        107,
        480,
        "DMARC 失败风险提示检查",
        "Bank",
        "alert@bank.co.at",
        concat!(
            "Authentication-Results: mx.google.com; dmarc=fail header.from=bank.co.at; spf=fail smtp.mailfrom=evil.example\r\n",
            "Received: from evil.example (evil.example [198.51.100.12])\r\n",
            "        by mx.google.com with ESMTPS id edge3.google.com;\r\n",
            "        Wed, 16 Dec 2026 10:00:00 +0000\r\n",
            "From: Bank <alert@bank.co.at>\r\n",
            "Subject: DMARC 失败风险提示检查\r\n\r\nDMARC fail body",
        )
        .as_bytes(),
    );

    let b_cross_boundary_id = seed_with_raw(
        format!("{b}|INBOX"),
        108,
        490,
        "跨账号信任边界隔离检查",
        "Bank",
        "security@bank.co.at",
        concat!(
            "Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=bank.co.at; dkim=pass header.d=bank.co.at; dmarc=pass header.from=bank.co.at\r\n",
            "Received: from mail.bank.co.at (mail.bank.co.at [198.51.100.13])\r\n",
            "        by mx.google.com with ESMTPS id edge4.google.com;\r\n",
            "        Wed, 16 Dec 2026 10:00:00 +0000\r\n",
            "From: Bank <security@bank.co.at>\r\n",
            "Subject: 跨账号信任边界隔离检查\r\n\r\nCross account boundary body",
        )
        .as_bytes(),
    );

    window.invoke_filter_mail("".into(), false);
    wait_for(events, "filter s8 auth check messages", || {
        window
            .get_messages()
            .iter()
            .any(|row| row.id == dmarc_fail_id.to_string().as_str())
    });

    // 1. Missing alignment evidence -> no badge.
    window.invoke_select_mail(missing_align_id.to_string().into());
    wait_for(events, "open s8 auth check message", || {
        window.get_reading().id == missing_align_id.to_string().as_str()
            && !window.get_loading()
            && !window.get_reading().text.is_empty()
    });
    assert_eq!(window.get_reading().auth_level, 0);
    assert_eq!(window.get_reading().auth_label, "");

    // 2. Trusted aligned co.at -> green verified badge.
    window.invoke_select_mail(co_at_verified_id.to_string().into());
    wait_for(events, "open verified co.at message", || {
        window.get_reading().id == co_at_verified_id.to_string().as_str()
            && !window.get_loading()
            && !window.get_reading().text.is_empty()
    });
    assert_eq!(window.get_reading().auth_level, 1);
    assert_eq!(
        window.get_reading().auth_label,
        "域名认证通过（SPF/DKIM/DMARC）"
    );
    assert_eq!(window.get_reading().security_banner, "");

    // 3. Switch from verified mail to separate-org co.at mail -> no green badge, no stale state.
    window.invoke_select_mail(co_at_separate_id.to_string().into());
    wait_for(events, "open separate co.at message", || {
        window.get_reading().id == co_at_separate_id.to_string().as_str()
            && !window.get_loading()
            && !window.get_reading().text.is_empty()
    });
    assert_eq!(window.get_reading().auth_level, 0);
    assert_eq!(window.get_reading().auth_label, "");
    assert_eq!(window.get_reading().security_banner, "");

    // 4. DMARC fail -> red failure badge and Chinese warning banner.
    window.invoke_select_mail(dmarc_fail_id.to_string().into());
    wait_for(events, "open dmarc fail message", || {
        window.get_reading().id == dmarc_fail_id.to_string().as_str()
            && !window.get_loading()
            && !window.get_reading().text.is_empty()
    });
    assert_eq!(window.get_reading().auth_level, 3);
    assert_eq!(window.get_reading().auth_label, "域名认证未通过（DMARC）");
    assert!(window.get_reading().security_banner.contains("DMARC"));
    assert!(window.get_reading().security_high_risk);

    // 5. Switch back to unverified mail -> clears previous failure badge & banner.
    window.invoke_select_mail(missing_align_id.to_string().into());
    wait_for(
        events,
        "switch back to unverified clears auth state",
        || {
            window.get_reading().id == missing_align_id.to_string().as_str()
                && !window.get_loading()
                && !window.get_reading().text.is_empty()
        },
    );
    assert_eq!(window.get_reading().auth_level, 0);
    assert_eq!(window.get_reading().auth_label, "");
    assert_eq!(window.get_reading().security_banner, "");

    // 6. Switch to QQ account `b`: Google Authentication-Results must NOT verify under QQ boundary.
    window.invoke_account_view(b.into());
    wait_for(events, "switch to qq account b for trust isolation", || {
        window.get_selected_account() == b
            && window
                .get_messages()
                .iter()
                .any(|row| row.id == b_cross_boundary_id.to_string().as_str())
    });
    window.invoke_select_mail(b_cross_boundary_id.to_string().into());
    wait_for(events, "open google-authed mail in qq account b", || {
        window.get_reading().id == b_cross_boundary_id.to_string().as_str()
            && !window.get_loading()
            && !window.get_reading().text.is_empty()
    });
    assert_eq!(window.get_reading().auth_level, 0);
    assert_eq!(window.get_reading().auth_label, "");

    // Switch back to account `a` for subsequent S7/S6 checks.
    window.invoke_account_view(a.into());
    wait_for(events, "restore account a after s8.1 checks", || {
        window.get_selected_account() == a
    });
}
