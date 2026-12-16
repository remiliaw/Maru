use super::*;

/// Run alone with MARU_TEST_RENDERER pointing at the real helper.
/// Prints fixture indices and timings for a parent sampling both processes.
#[test]
#[ignore = "manual 60-message Slint and Ultralight memory test"]
fn cached_reader_stress() {
    assert!(std::env::var_os("MARU_TEST_RENDERER").is_some());
    let folder = tempfile::tempdir().unwrap();
    let key = folder.path().file_name().unwrap().to_string_lossy();
    let account = format!("maru-{key}-reader");
    let path = folder.path().join("mail.sqlite");
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let db = runtime.block_on(Storage::open(&path)).unwrap();
    seed_accounts(&runtime, &db, &account, &format!("maru-{key}-other"));
    let inbox = format!("{account}|INBOX");
    {
        let mut connection = rusqlite::Connection::open(&path).unwrap();
        let tx = connection.transaction().unwrap();
        tx.execute("UPDATE folders SET uid_validity=1", []).unwrap();
        for uid in 1..=60 {
            let card = format!(
                r#"<table style="width:100%;background:#eee"><tr><td><img src="cid:cover@example.test"></td>
                <td><b>消息 {uid}</b><p>Cached HTML fixture</p><a href="https://example.test/{uid}">Link</a></td></tr></table>"#
            );
            let html = (uid % 3 != 0).then(|| card.repeat(if uid % 3 == 1 { 5 } else { 18 }));
            tx.execute("INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,
                readable_text,thread_id,to_addresses,html) VALUES(?1,?2,?2,?3,'Reader','test@example.test',1,0,?4,?3,'',?5)",
                rusqlite::params![inbox, uid,format!("fixture-{uid}"),format!("Message {uid}\n").repeat(24),html]).unwrap();
            if html.is_some() {
                tx.execute("INSERT INTO inline_images(message_id,part,label,width,height,rgba,content_id,original_width,original_height)
                    VALUES(?1,1,'Cover',160,100,?2,'cover@example.test',160,100)",
                    rusqlite::params![tx.last_insert_rowid(), [uid as u8,128,180,255].repeat(160*100)]).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let (tx, events) = std_channel::channel();
    let adapter = Surface::default();
    platform::set_platform(Box::new(TestPlatform(tx, adapter.clone()))).unwrap();
    let window = AppWindow::new().unwrap();
    window.show().unwrap();
    let surface = adapter.get().unwrap();
    surface.set_size(slint::PhysicalSize::new(1440, 900));
    let mut pixels = vec![slint::Rgb8Pixel::default(); 1440 * 900];
    let mut draw = || {
        platform::update_timers_and_animations();
        surface.request_redraw();
        assert!(surface.draw_if_needed(|r| {
            r.render(&mut pixels, 1440);
        }));
    };
    let (commands, rx) = mpsc::channel(64);
    connect(&window, commands);
    let weak = window.as_weak();
    let worker =
        thread::spawn(move || runtime.block_on(backend::run_with_storage(weak, rx, db, None)));
    wait_for(&events, "stress inbox", || {
        window.get_messages().row_count() == 60
    });
    draw();
    // MinimalSoftwareWindow has no OS resize event after callbacks are connected.
    window.invoke_reading_size(800, 600, 1.);
    let page = window.get_messages();
    let mut samples = Vec::new();
    let rounds = std::env::var("MARU_STRESS_ROUNDS").map_or(1, |v| v.parse::<usize>().unwrap());
    assert!((1..=1000).contains(&rounds));
    for (i, row) in (0..rounds).flat_map(|_| page.iter()).enumerate() {
        let start = Instant::now();
        window.invoke_select_mail(row.id.clone());
        wait_for(&events, "cached frame", || {
            assert!(
                window.get_render_notice().is_empty(),
                "{}",
                window.get_render_notice()
            );
            assert!(
                window.get_read_error().is_empty(),
                "{}",
                window.get_read_error()
            );
            window.get_reading().id == row.id && window.get_css_height() > 0.
        });
        assert!(window.get_page_strips().row_count() > 0);
        assert_eq!(window.get_page_regions().row_count() > 0, i % 3 != 0);
        draw();
        samples.push(start.elapsed().as_millis());
        println!("frame {} {}", i + 1, samples[i]);
    }
    samples.sort_unstable();
    println!(
        "latency_ms median={} p95={}",
        samples[samples.len() / 2 - 1],
        samples[samples.len() * 95 / 100 - 1]
    );
    thread::sleep(Duration::from_millis(3400));
    window.invoke_account_view("".into());
    wait_for(&events, "release current mail", || {
        window.get_reading().id.is_empty() && window.get_page_strips().row_count() == 0
    });
    draw();
    println!("idle");
    thread::sleep(Duration::from_secs(1));
    window.hide().unwrap();
    drop(window);
    worker.join().unwrap();
}

#[test]
#[ignore = "run alone with a dedicated Slint platform"]
fn reader_scroll_loads_only_visible_strips() {
    struct Bands(std::cell::RefCell<Vec<usize>>);
    impl Model for Bands {
        type Data = slint::Image;
        fn row_count(&self) -> usize {
            48
        }
        fn row_data(&self, i: usize) -> Option<Self::Data> {
            self.0.borrow_mut().push(i);
            let mut pixels = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(
                700,
                if i == 47 { 101 } else { 256 },
            );
            for pixel in pixels.make_mut_bytes().chunks_exact_mut(4) {
                pixel.copy_from_slice(&[i as u8, 173, 97, 255]);
            }
            Some(slint::Image::from_rgba8_premultiplied(pixels))
        }
        fn model_tracker(&self) -> &dyn slint::ModelTracker {
            &()
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    let adapter = Surface::default();
    let (tx, _events) = std_channel::channel();
    platform::set_platform(Box::new(TestPlatform(tx, adapter.clone()))).unwrap();
    let window = AppWindow::new().unwrap();
    window.show().unwrap();
    let surface = adapter.get().unwrap();
    surface.set_size(slint::PhysicalSize::new(1440, 900));
    let bands = Rc::new(Bands(Default::default()));
    window.set_reading(crate::Reading {
        id: "1".into(),
        ..Default::default()
    });

    window.set_page_strips(bands.clone().into());
    let mut pixels = vec![slint::Rgb8Pixel::default(); 1440 * 900];
    let mut draw = || {
        platform::update_timers_and_animations();
        surface.request_redraw();
        assert!(surface.draw_if_needed(|r| {
            r.render(&mut pixels, 1440);
        }));
        let colors: Vec<_> = pixels
            .chunks_exact(1440)
            .map(|row| row[1000])
            .filter(|p| p.g == 173 && p.b == 97)
            .map(|p| p.r)
            .collect();
        assert!(colors.len() > 400, "missing bands: {}", colors.len());
        assert!(colors.windows(2).all(|w| w[1] == w[0] || w[1] == w[0] + 1));
        (colors[0], *colors.last().unwrap())
    };
    let scroll = |delta_y| {
        window
            .window()
            .dispatch_event(platform::WindowEvent::PointerScrolled {
                position: slint::LogicalPosition::new(1000., 500.),
                delta_x: 0.,
                delta_y,
            })
    };
    for scale_factor in [1., 1.25] {
        window
            .window()
            .dispatch_event(platform::WindowEvent::ScaleFactorChanged { scale_factor });
        surface.set_size(slint::PhysicalSize::new(1440, 900));
        window.set_css_width(700. / scale_factor);
        window.set_css_height((47. * 256. + 101.) / scale_factor);
        bands.0.borrow_mut().clear();
        let first = draw();
        assert_eq!(first.0, 0);
        assert!(bands.0.borrow().iter().all(|&i| i < 5));
        bands.0.borrow_mut().clear();
        scroll(-20000.);
        assert_eq!(draw().1, 47);
        assert!(bands.0.borrow().iter().all(|&i| i >= 43));
        scroll(20000.);
        assert_eq!(draw(), first);
    }
    window.hide().unwrap();
}
