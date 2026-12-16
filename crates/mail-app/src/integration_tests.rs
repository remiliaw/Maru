mod reader_stress;

use std::{
    rc::Rc,
    sync::mpsc as std_channel,
    thread,
    time::{Duration, Instant},
};

use super::*;
use mail_core::{AccountConfig, ServerConfig, TlsMode, storage::Storage};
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
                provider_id: None,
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
    let db = runtime.block_on(Storage::open(&path)).unwrap();
    seed_accounts(&runtime, &db, &a, &b);
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute("UPDATE folders SET uid_validity=1", [])
        .unwrap();
    for (id, date) in [(&a, 10), (&b, 20)] {
        connection.execute("INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,message_id_header)
            VALUES (?1,1,?2,'Fixture','','peer@example.test',0,0,'Cached message','<fixture@example.test>')",
            rusqlite::params![format!("{id}|INBOX"),date]).unwrap();
    }

    let mailbox = format!("{b}|INBOX");
    connection.execute("UPDATE messages SET thread_id='fixture-thread',to_addresses=?2,cc_addresses='copy@example.test',
        html='<style>@media (prefers-color-scheme: dark){.tile{background-color:#232a39}}</style><a style=\"color:#16528c\" href=\"https://docs.example.test/guide\">Guide</a><img src=\"https://assets.example.test/cover.png\" alt=\"Cover\"><div class=\"tile\" style=\"height:30px;background-image:url(https://assets.example.test/backdrop.png)\"></div>' WHERE folder_id=?1",
        rusqlite::params![mailbox,format!("{b}@example.test\nother@example.test")]).unwrap();
    let latest: i64 = connection
        .query_row(
            "SELECT id FROM messages WHERE folder_id=?1",
            [&mailbox],
            |row| row.get(0),
        )
        .unwrap();
    connection.execute("INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,thread_id,to_addresses,cc_addresses)
        VALUES (?1,2,15,'Older reply','','peer@example.test',1,0,'Older message','fixture-thread','','')",[mailbox]).unwrap();
    connection
        .execute(
            "INSERT INTO attachments VALUES (?1,3,'fixture.bin','application/octet-stream',4)",
            [latest],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO inline_images (message_id,part,label,width,height,rgba) VALUES (?1,4,'fixture image',2,2,?2)",
            rusqlite::params![latest, vec![255_u8; 16]],
        )
        .unwrap();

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
    let weak = window.as_weak();
    let worker =
        thread::spawn(move || runtime.block_on(backend::run_with_storage(weak, rx, db, None)));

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
    });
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
    let (owner, mime): (String, Vec<u8>) = connection
        .query_row("SELECT account_id,mime FROM outbox", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(owner, a);
    assert!(String::from_utf8_lossy(&mime).contains(&format!("{a}@example.test")));
    assert!(String::from_utf8_lossy(&mime).contains("multipart/alternative"));
    window.invoke_compose_reply(newest.id.clone(), 2);
    wait_for(&events, "forward attachment list", || {
        window.get_modal() == 2 && window.get_draft().forwarding
    });
    assert_eq!(
        window.get_draft_attachments().row_data(0).unwrap().name,
        "fixture.bin"
    );
    window.invoke_discard_draft();
    wait_for(&events, "discard forward", || window.get_modal() == 0);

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
        window.get_selected_account() == b.as_str() && window.get_messages().row_count() == 1
    });
    assert_eq!(window.get_messages().row_data(0).unwrap().source, "");
    connection
        .execute(
            "INSERT INTO drafts(account_id,slot,payload) VALUES (?1,0,?2)",
            rusqlite::params![
                b,
                r#"{"to":"","cc":"","subject":"existing","body":"saved","reply_id":""}"#
            ],
        )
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
        let saved: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM drafts WHERE slot=-1 AND payload LIKE '%background-save-fixture%')",
            [], |row| row.get(0),
        ).unwrap();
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
    let regular: String = connection
        .query_row(
            "SELECT payload FROM drafts WHERE account_id=?1 AND slot=0",
            [&b],
            |row| row.get(0),
        )
        .unwrap();
    assert!(regular.contains("existing"));
    window.hide().unwrap();
    drop(commands);
    drop(window);
    worker.join().unwrap();
}
