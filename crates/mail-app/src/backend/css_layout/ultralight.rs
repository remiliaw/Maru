//! Ultralight offscreen reader. No page, credentials or URL is passed on the command line.
use super::*;
use std::{
    io::{Read, Write},
    path::Path,
    time::{Duration, Instant},
};

// Keep the physical stride in sync with reader.slint.
const ROWS: u32 = 256;
const MAX_WIDTH: u32 = 4096;
const MAX_HEIGHT: u32 = 16384;
const MAX_PIXELS: u32 = 12 * 1024 * 1024;
const MAX_REGIONS: u32 = 672;
const MAX_HTML_BYTES: usize = 12 * 1024 * 1024;
const MAX_REUSE_HTML_BYTES: usize = 2 * 1024 * 1024;
const MAX_REUSE_PIXELS: u32 = 3 * 1024 * 1024;
const MAX_REUSE_FRAMES: usize = 16;

type Pixels = slint::SharedPixelBuffer<slint::Rgba8Pixel>;

mod sandbox;
mod strips;
use strips::{Strip, Strips};

struct Frame {
    width: u32,
    height: u32,
    strips: Vec<Strip>,
    regions: Vec<MailRegion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenderFailure {
    MissingHelper,
    Cancelled,
    IntegrityFailed,
    SandboxUnavailable,
    LayoutFailed,
}

fn number(reader: &mut impl Read) -> Option<u32> {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes).ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_trailer(reader: &mut impl Read) -> Result<bool, ()> {
    let mut buf = [0u8; 4];
    let mut read = 0usize;
    while read < buf.len() {
        match reader.read(&mut buf[read..]) {
            Ok(0) => {
                return if read == 0 { Ok(false) } else { Err(()) };
            }
            Ok(n) => read += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
    if u32::from_le_bytes(buf) == 3 {
        Ok(true)
    } else {
        Err(())
    }
}

fn decode(mut reader: impl Read, doc: &LayoutMarkup) -> Option<Frame> {
    if number(&mut reader)? != 2 {
        return None;
    }
    let w = number(&mut reader)?;
    let h = number(&mut reader)?;
    let count = number(&mut reader)?;
    let total_pixels = w.checked_mul(h)?;
    if !(1..=MAX_WIDTH).contains(&w)
        || !(1..=MAX_HEIGHT).contains(&h)
        || total_pixels > MAX_PIXELS
        || total_pixels.checked_mul(4).is_none()
        || count > MAX_REGIONS
    {
        return None;
    }
    let mut regions = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let image = number(&mut reader)?;
        let index = usize::try_from(number(&mut reader)?).ok()?;
        let mut coord = || number(&mut reader).map(f32::from_bits);
        let (left, top, width, height) = (coord()?, coord()?, coord()?, coord()?);
        if ![left, top, width, height].iter().all(|n| n.is_finite()) || width <= 0. || height <= 0.
        {
            return None;
        }
        if ![left, top, width, height]
            .iter()
            .all(|n| n.abs() < 100_000.)
        {
            continue;
        }
        let (link, part) = match image {
            0 => {
                let link = i32::try_from(*doc.links.get(index)?).ok()?;
                (link, Default::default())
            }
            1 => {
                let Some(part) = doc.images.get(index)?.part else {
                    continue;
                };
                (-1, part.to_string().into())
            }
            _ => return None,
        };
        regions.push(MailRegion {
            link,
            part,
            left,
            top,
            w: width,
            h: height,
        });
    }
    // Match the physical stride in reader.slint. Read directly into each
    // strip so scrolling never needs a single oversized Slint texture.
    let mut strips = Vec::with_capacity(h.div_ceil(ROWS) as usize);
    for y in (0..h).step_by(ROWS as usize) {
        let mut pixels = slint::SharedPixelBuffer::new(w, ROWS.min(h - y));
        reader.read_exact(pixels.make_mut_bytes()).ok()?;
        strips.push(Strip::pack(pixels));
    }
    Some(Frame {
        width: w,
        height: h,
        strips,
        regions,
    })
}

pub(super) struct Renderer {
    process: sandbox::SandboxedProcess,
    frames: usize,
    pub(super) expires: tokio::time::Instant,
}

impl Renderer {
    fn spawn(path: &Path) -> Result<Self, sandbox::SpawnError> {
        let process = sandbox::SandboxedProcess::spawn(path)?;
        Ok(Self {
            process,
            frames: 0,
            expires: tokio::time::Instant::now(),
        })
    }

    fn exchange(
        &mut self,
        req: &Request,
        html: &str,
        cancelled: impl Fn() -> bool,
    ) -> Option<(Frame, bool)> {
        let width = u32::try_from(req.size.width).ok()?;
        let height = u32::try_from(req.size.height).ok()?;
        if !(1..=MAX_WIDTH).contains(&width)
            || !(1..=MAX_HEIGHT).contains(&height)
            || width.checked_mul(height).is_none_or(|px| px > MAX_PIXELS)
            || !req.size.scale.is_finite()
            || !(0.5..=8.0).contains(&req.size.scale)
        {
            return None;
        }
        let html_len = u32::try_from(html.len()).ok()?;
        if html_len == 0 || html.len() > MAX_HTML_BYTES {
            return None;
        }

        let (mut input, mut output) = self.process.take_stdio()?;
        let stdin_id = sandbox::PipeHandle::from_file(&input);
        let stdout_id = sandbox::PipeHandle::from_file(&output);

        std::thread::scope(|s| {
            let io = s.spawn(|| {
                for field in [2, width, height, req.size.scale.to_bits(), html_len] {
                    input.write_all(&field.to_le_bytes()).ok()?;
                }
                input.write_all(html.as_bytes()).ok()?;
                input.flush().ok()?;
                let frame = decode(&mut output, &req.doc)?;
                // Old single-shot helpers close stdout after a complete frame.
                let ready = read_trailer(&mut output).ok()?;
                Some((frame, ready))
            });
            while !io.is_finished() {
                if cancelled() {
                    self.process.terminate();
                    self.process.cancel_io(stdin_id, stdout_id);
                    let _ = io.join();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(4));
            }
            io.join().ok()?
        })
        .inspect(|_| {
            self.process.restore_stdio(input, output);
        })
    }
}

fn spawn_renderer(path: &Path) -> Result<Renderer, RenderFailure> {
    Renderer::spawn(path).map_err(|err| {
        err.log_sanitized();
        if err.is_integrity_failure() {
            RenderFailure::IntegrityFailed
        } else if err.is_sandbox_failure() {
            RenderFailure::SandboxUnavailable
        } else {
            RenderFailure::LayoutFailed
        }
    })
}

fn render(
    cache: &mut Option<Renderer>,
    path: &Path,
    req: &Request,
    active: &AtomicU64,
) -> Result<Frame, RenderFailure> {
    let start = Instant::now();
    let cancelled = || {
        active.load(Ordering::Acquire) != req.generation
            || start.elapsed() >= Duration::from_secs(5)
    };
    if cancelled() {
        return Err(RenderFailure::Cancelled);
    }
    let html = req.offline_html().ok_or(RenderFailure::LayoutFailed)?;
    if cancelled() {
        return Err(RenderFailure::Cancelled);
    }
    if html.len() > MAX_HTML_BYTES {
        return Err(RenderFailure::LayoutFailed);
    }
    let mut renderer = match cache
        .take()
        .filter(|r| r.expires > tokio::time::Instant::now())
    {
        Some(r) => r,
        None => spawn_renderer(path)?,
    };
    loop {
        if let Some((frame, ready)) = renderer.exchange(req, &html, cancelled) {
            renderer.frames += 1;
            if ready
                && !cancelled()
                && renderer.frames < MAX_REUSE_FRAMES
                && html.len() <= MAX_REUSE_HTML_BYTES
                && frame
                    .width
                    .checked_mul(frame.height)
                    .is_some_and(|px| px <= MAX_REUSE_PIXELS)
            {
                renderer.expires = tokio::time::Instant::now() + Duration::from_secs(3);
                *cache = Some(renderer);
            }
            return Ok(frame);
        }
        if cancelled() {
            return Err(RenderFailure::Cancelled);
        }
        // Retry a broken warm pipe only once, within the original time budget.
        if renderer.frames == 0 {
            return Err(RenderFailure::LayoutFailed);
        }
        drop(renderer);
        renderer = spawn_renderer(path)?;
    }
}

fn helper_path() -> Option<std::path::PathBuf> {
    #[cfg(test)]
    return std::env::var_os("MARU_TEST_RENDERER").map(Into::into);
    #[cfg(not(test))]
    {
        let file = if cfg!(windows) {
            "maru-render.exe"
        } else {
            "maru-render"
        };
        Some(
            std::env::current_exe()
                .ok()?
                .parent()?
                .join("ultralight")
                .join(file),
        )
    }
}

pub(super) fn publish(
    cache: &mut Option<Renderer>,
    req: &Request,
    active: &Arc<AtomicU64>,
    ui: &slint::Weak<AppWindow>,
) {
    let path = helper_path().filter(|path| path.is_file());
    let outcome = match path.as_deref() {
        Some(path) => render(cache, path, req, active),
        None => Err(RenderFailure::MissingHelper),
    };
    let generation = req.generation;
    if active.load(Ordering::Acquire) != generation {
        return;
    }
    let scale = req.size.scale;
    let current = active.clone();
    let id = req.id.to_string();
    let _ = ui.upgrade_in_event_loop(move |window| {
        if current.load(Ordering::Acquire) != generation || window.get_reading().id != id.as_str() {
            return;
        }
        match outcome {
            Ok(frame) => {
                window.set_css_width(frame.width as f32 / scale);
                window.set_css_height(frame.height as f32 / scale);
                window.set_page_strips(slint::ModelRc::new(Strips(frame.strips)));
                window.set_page_regions(model(frame.regions));
                window.set_render_notice(Default::default());
            }
            Err(RenderFailure::Cancelled) => {}
            Err(reason) => {
                window.set_css_width(0.);
                window.set_css_height(0.);
                window.set_page_strips(Default::default());
                window.set_page_regions(Default::default());
                let notice = match reason {
                    RenderFailure::MissingHelper => "未找到 Ultralight 渲染程序，已显示邮件文本。",
                    RenderFailure::IntegrityFailed => {
                        "Ultralight 运行组件完整性校验失败，已拒绝启动渲染进程并显示邮件文本。"
                    }
                    RenderFailure::SandboxUnavailable => {
                        "Ultralight 安全沙箱启动失败，已显示邮件文本。"
                    }
                    RenderFailure::LayoutFailed => "Ultralight 无法完成排版，已显示邮件文本。",
                    RenderFailure::Cancelled => unreachable!(),
                };
                window.set_render_notice(notice.into());
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_core::parser::layout_markup;

    #[cfg(windows)]
    fn make_v2_request(html: &str) -> Request {
        Request {
            id: 1,
            generation: 1,
            doc: Arc::new(layout_markup(html, &[], &[]).unwrap()),
            size: Viewport {
                width: 800,
                height: 600,
                scale: 1.0,
            },
            images: Pictures {
                inline: Arc::default(),
                remote: Arc::default(),
            },
            dark: false,
            encoded: Arc::default(),
        }
    }

    #[test]
    fn last_strip_preserves_every_row() {
        let mut wire = Vec::new();
        for v in [2u32, 1, 10001, 0] {
            wire.extend(v.to_le_bytes());
        }
        for row in 0..10001u32 {
            wire.extend(row.to_le_bytes());
        }
        let frame = decode(&wire[..], &LayoutMarkup::default()).unwrap();
        assert_eq!(frame.strips.len(), 40);
        let pixels: Vec<_> = frame
            .strips
            .iter()
            .flat_map(|s| s.pixels().as_bytes().to_vec())
            .collect();
        assert_eq!(pixels, wire[16..]);
        assert!(decode(&wire[..wire.len() - 1], &LayoutMarkup::default()).is_none());
    }

    #[test]
    fn decode_rejects_malformed_and_overflowing_frames() {
        let doc = layout_markup(r#"<a href="https://example.test">link</a>"#, &[], &[]).unwrap();
        let header = |magic: u32, w: u32, h: u32, count: u32| -> Vec<u8> {
            [magic, w, h, count]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect()
        };

        assert!(decode(&header(1, 2, 2, 0)[..], &doc).is_none());
        assert!(decode(&header(2, 0, 2, 0)[..], &doc).is_none());
        assert!(decode(&header(2, 4097, 2, 0)[..], &doc).is_none());
        assert!(decode(&header(2, 2, 16385, 0)[..], &doc).is_none());
        assert!(decode(&header(2, 4096, 4096, 0)[..], &doc).is_none());
        assert!(decode(&header(2, 2, 2, 673)[..], &doc).is_none());

        // Non-finite coordinate must reject the frame.
        let mut bad_nan = header(2, 2, 2, 1);
        bad_nan.extend(0u32.to_le_bytes());
        bad_nan.extend(0u32.to_le_bytes());
        for f in [f32::NAN, 0.0, 10.0, 10.0] {
            bad_nan.extend(f.to_bits().to_le_bytes());
        }
        bad_nan.extend([0u8; 16]);
        assert!(decode(&bad_nan[..], &doc).is_none());

        // Zero width region must reject the frame.
        let mut bad_zero = header(2, 2, 2, 1);
        bad_zero.extend(0u32.to_le_bytes());
        bad_zero.extend(0u32.to_le_bytes());
        for f in [0.0f32, 0.0, 0.0, 10.0] {
            bad_zero.extend(f.to_bits().to_le_bytes());
        }
        bad_zero.extend([0u8; 16]);
        assert!(decode(&bad_zero[..], &doc).is_none());

        // Out-of-bounds link index must reject the frame.
        let mut bad_idx = header(2, 2, 2, 1);
        bad_idx.extend(0u32.to_le_bytes());
        bad_idx.extend(99u32.to_le_bytes());
        for f in [0.0f32, 0.0, 10.0, 10.0] {
            bad_idx.extend(f.to_bits().to_le_bytes());
        }
        bad_idx.extend([0u8; 16]);
        assert!(decode(&bad_idx[..], &doc).is_none());

        // Unknown region tag must reject the frame.
        let mut bad_tag = header(2, 2, 2, 1);
        bad_tag.extend(2u32.to_le_bytes());
        bad_tag.extend(0u32.to_le_bytes());
        for f in [0.0f32, 0.0, 10.0, 10.0] {
            bad_tag.extend(f.to_bits().to_le_bytes());
        }
        bad_tag.extend([0u8; 16]);
        assert!(decode(&bad_tag[..], &doc).is_none());
    }

    #[test]
    fn read_trailer_distinguishes_clean_eof_reuse_and_corrupt_bytes() {
        assert_eq!(read_trailer(&mut &[][..]), Ok(false));
        assert_eq!(read_trailer(&mut &3u32.to_le_bytes()[..]), Ok(true));
        assert_eq!(read_trailer(&mut &[3u8, 0][..]), Err(()));
        assert_eq!(read_trailer(&mut &99u32.to_le_bytes()[..]), Err(()));
    }

    #[cfg(windows)]
    #[test]
    fn sandboxed_probe_rejects_malicious_ipc_and_recovers_without_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let probe = sandbox::compile_test_probe(dir.path());
        let active = AtomicU64::new(1);

        for marker in [
            "PROBE:BAD_MAGIC",
            "PROBE:OVERSIZED_DIM",
            "PROBE:HUGE_REGION_COUNT",
            "PROBE:NAN_REGION",
            "PROBE:BAD_INDEX",
            "PROBE:TRUNCATED",
            "PROBE:GARBAGE_FLOOD",
            "PROBE:BAD_TRAILER",
        ] {
            let mut cache = None;
            let req = make_v2_request(&format!("<p>{marker}</p>"));
            let res = render(&mut cache, &probe, &req, &active);
            assert_eq!(res.err(), Some(RenderFailure::LayoutFailed), "{marker}");
            assert!(cache.is_none(), "{marker} must not retain renderer");
        }

        // Verify prompt cancel terminates hung child and leaves no orphan process.
        let cancel_active = Arc::new(AtomicU64::new(1));
        let cancel_bg = cancel_active.clone();
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            cancel_bg.store(2, Ordering::Release);
        });
        let mut cache = None;
        let started = Instant::now();
        let hang_req = make_v2_request("<p>PROBE:HANG</p>");
        let res = render(&mut cache, &probe, &hang_req, &cancel_active);
        trigger.join().unwrap();
        assert_eq!(res.err(), Some(RenderFailure::Cancelled));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancel took too long: {:?}",
            started.elapsed()
        );

        // Verify valid reuse shares one sandboxed PID and cleans up on drop.
        let active_ok = AtomicU64::new(1);
        let ok_req = make_v2_request("<p>PROBE:VALID_REUSE</p>");
        let first = render(&mut cache, &probe, &ok_req, &active_ok).unwrap();
        assert_eq!((first.width, first.height), (2, 2));
        let pid1 = cache.as_ref().unwrap().process.pid();
        assert!(sandbox::is_process_alive(pid1));
        let second = render(&mut cache, &probe, &ok_req, &active_ok).unwrap();
        assert_eq!((second.width, second.height), (2, 2));
        let pid2 = cache.as_ref().unwrap().process.pid();
        assert_eq!(pid1, pid2, "warm reuse must keep same sandboxed PID");
        drop(cache);
        for _ in 0..20 {
            if !sandbox::is_process_alive(pid1) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !sandbox::is_process_alive(pid1),
            "warm renderer lingered after drop"
        );

        // Fail-closed: junction path returns SandboxUnavailable without fallback.
        let junction = dir.path().join("junction");
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        sandbox::compile_test_probe(&real);
        let mk = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real)
            .output()
            .unwrap();
        assert!(mk.status.success());
        let mut bad_cache = None;
        let err = render(
            &mut bad_cache,
            &junction.join("maru_sandbox_probe.exe"),
            &ok_req,
            &active_ok,
        );
        assert_eq!(err.err(), Some(RenderFailure::SandboxUnavailable));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires MARU_TEST_RENDERER pointing at maru-render.exe"]
    fn real_ultralight_sandboxed_rendering_and_reuse() {
        let path = std::path::PathBuf::from(
            std::env::var_os("MARU_TEST_RENDERER").expect("MARU_TEST_RENDERER must be set"),
        );
        let active = AtomicU64::new(1);
        let mut cache = None;

        // 1. Complex HTML: table, CJK + multi-weight fonts, embedded PNG, link, 1.25 DPI, dark mode.
        let html = r#"
            <table style="width:100%;border-collapse:collapse;background:#f4f6f8">
              <tr>
                <td style="padding:12px;font-family:'Noto Sans SC','Microsoft YaHei','Segoe UI',sans-serif">
                  <p style="font-weight:300">轻字重中文 Light</p>
                  <p style="font-weight:700">粗字重中文 Bold</p>
                  <p style="font-family:Consolas,monospace;font-weight:400">Monospace 123</p>
                  <a href="https://example.test/doc">查看文档</a>
                </td>
                <td><img src="cid:logo@example.test" alt="Logo"></td>
              </tr>
            </table>
        "#;
        let inline = Arc::new(vec![mail_core::parser::InlineImage {
            part: 1,
            content_id: Some("logo@example.test".into()),
            label: "Logo".into(),
            width: 32,
            height: 24,
            original_size: Some((32, 24)),
            rgba: [20, 120, 210, 255].repeat(32 * 24),
        }]);
        let links = vec![
            mail_core::parser::MailLink::from_url(
                &mail_core::parser::web_url("https://example.test/doc").unwrap(),
                Some("查看文档"),
            )
            .unwrap(),
        ];
        let doc = Arc::new(layout_markup(html, &inline, &links).unwrap());
        let req = Request {
            id: 1,
            generation: 1,
            doc,
            size: Viewport {
                width: 750,
                height: 600,
                scale: 1.25,
            },
            images: Pictures {
                inline,
                remote: Arc::default(),
            },
            dark: true,
            encoded: Arc::default(),
        };
        let frame1 = render(&mut cache, &path, &req, &active).unwrap();
        assert_eq!(frame1.width, 750);
        assert!(frame1.height > 0);
        assert!(frame1.regions.iter().any(|r| r.link == 0));
        assert!(frame1.regions.iter().any(|r| r.link == -1));
        let pid1 = cache.as_ref().unwrap().process.pid();
        let peak1 = cache
            .as_ref()
            .unwrap()
            .process
            .peak_job_memory_bytes()
            .unwrap_or(0);
        println!(
            "real_ultralight_frame1_peak_job_commit_bytes={peak1} ({:.2} MiB)",
            peak1 as f64 / (1024.0 * 1024.0)
        );
        assert!(peak1 > 0 && peak1 <= 384 * 1024 * 1024);

        // 2. Reuse with tall page (~10,345 physical rows at 1.25 DPI).
        let tall_req = Request {
            id: 2,
            generation: 1,
            doc: Arc::new(
                layout_markup(
                    r#"<div style="height:8260px;background:#773355"></div>"#,
                    &[],
                    &[],
                )
                .unwrap(),
            ),
            size: Viewport {
                width: 750,
                height: 600,
                scale: 1.25,
            },
            images: Pictures {
                inline: Arc::default(),
                remote: Arc::default(),
            },
            dark: false,
            encoded: Arc::default(),
        };
        let tall = render(&mut cache, &path, &tall_req, &active).unwrap();
        assert_eq!(tall.width, 750);
        assert_eq!(tall.height, 10345);
        assert_eq!(tall.strips.len(), 41);
        // Verify reuse happened and inspect job peak memory.
        if let Some(ref r) = cache {
            assert_eq!(r.process.pid(), pid1);
            let peak = r.process.peak_job_memory_bytes().unwrap_or(0);
            println!(
                "real_ultralight_peak_job_commit_bytes={peak} ({:.2} MiB)",
                peak as f64 / (1024.0 * 1024.0)
            );
            assert!(peak > 0 && peak <= 384 * 1024 * 1024);
        }
        drop(cache);
        for _ in 0..30 {
            if !sandbox::is_process_alive(pid1) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!sandbox::is_process_alive(pid1));
    }

    #[cfg(windows)]
    #[test]
    fn integrity_verification_fails_closed_on_missing_or_tampered_sdk_files() {
        let dir = tempfile::tempdir().unwrap();
        let req = make_v2_request("<p>integrity check</p>");
        let active = AtomicU64::new(1);

        // 1. Missing SDK DLLs/resources next to `maru-render.exe` must fail closed with IntegrityFailed.
        let fake_exe = dir.path().join("maru-render.exe");
        std::fs::write(&fake_exe, b"not-a-real-binary").unwrap();
        let mut cache = None;
        let missing_res = render(&mut cache, &fake_exe, &req, &active);
        assert_eq!(missing_res.err(), Some(RenderFailure::IntegrityFailed));
        assert!(cache.is_none());

        // 2. If real Ultralight runtime exists, verify it passes and measure cold verification time,
        //    then test single-byte tampering on an isolated copy.
        let release_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("release")
            .join("ultralight");
        if release_dir.join("maru-render.exe").is_file() {
            let release_helper = release_dir.join("maru-render.exe");
            let t0 = Instant::now();
            sandbox::verify_runtime_dir(&release_dir, &release_helper).unwrap();
            println!(
                "ultralight_integrity_verify_ms={:.2}",
                t0.elapsed().as_secs_f64() * 1000.0
            );

            let copy_dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(copy_dir.path().join("assets").join("resources")).unwrap();
            for rel in [
                "maru-render.exe",
                "AppCore.dll",
                "Ultralight.dll",
                "UltralightCore.dll",
                "WebCore.dll",
                "assets/resources/icudt67l.dat",
                "assets/resources/cacert.pem",
            ] {
                let mut src = release_dir.clone();
                let mut dst = copy_dir.path().to_path_buf();
                for seg in rel.split('/') {
                    src.push(seg);
                    dst.push(seg);
                }
                std::fs::copy(&src, &dst).unwrap();
            }
            let copy_helper = copy_dir.path().join("maru-render.exe");
            sandbox::verify_runtime_dir(copy_dir.path(), &copy_helper).unwrap();

            // Helper SHA-256 pinning policy checks (Release fail-closed vs Dev mode vs tamper).
            let helper_bytes = std::fs::read(&copy_helper).unwrap();
            let helper_sha = mail_core::security::sha256_hex(
                &mail_core::security::sha256_reader(std::io::Cursor::new(&helper_bytes)).unwrap(),
            );
            let helper_sha_static: &'static str = Box::leak(helper_sha.into_boxed_str());
            let pin = sandbox::PinnedHelper {
                size: helper_bytes.len() as u64,
                sha256: helper_sha_static,
            };
            sandbox::verify_runtime_dir_with_policy(copy_dir.path(), &copy_helper, Some(pin), true)
                .unwrap();
            assert!(matches!(
                sandbox::verify_runtime_dir_with_policy(copy_dir.path(), &copy_helper, None, true),
                Err(sandbox::SpawnError::IntegrityFailed("helper_hash_unpinned"))
            ));
            sandbox::verify_runtime_dir_with_policy(copy_dir.path(), &copy_helper, None, false)
                .unwrap();

            // Flip 1 byte in maru-render.exe -> must fail closed when pinned.
            let mut tampered_helper = helper_bytes.clone();
            let last_h = tampered_helper.len() - 1;
            tampered_helper[last_h] ^= 0x5A;
            std::fs::write(&copy_helper, &tampered_helper).unwrap();
            assert!(matches!(
                sandbox::verify_runtime_dir_with_policy(
                    copy_dir.path(),
                    &copy_helper,
                    Some(pin),
                    true,
                ),
                Err(sandbox::SpawnError::IntegrityFailed(
                    "helper_sha256_mismatch"
                ))
            ));

            // Non-PE helper -> must fail closed even in dev mode.
            std::fs::write(&copy_helper, vec![0x00u8; 128]).unwrap();
            assert!(matches!(
                sandbox::verify_runtime_dir_with_policy(copy_dir.path(), &copy_helper, None, false,),
                Err(sandbox::SpawnError::IntegrityFailed("helper_invalid_pe"))
            ));

            // Missing helper -> must fail closed.
            std::fs::remove_file(&copy_helper).unwrap();
            assert!(matches!(
                sandbox::verify_runtime_dir_with_policy(
                    copy_dir.path(),
                    &copy_helper,
                    Some(pin),
                    true,
                ),
                Err(sandbox::SpawnError::IntegrityFailed("helper_open"))
            ));
            std::fs::write(&copy_helper, &helper_bytes).unwrap();

            // Flip 1 byte in AppCore.dll -> must fail closed before spawning any process.
            let tampered_dll = copy_dir.path().join("AppCore.dll");
            let mut bytes = std::fs::read(&tampered_dll).unwrap();
            bytes[0] ^= 0xFF;
            std::fs::write(&tampered_dll, &bytes).unwrap();
            assert!(matches!(
                sandbox::verify_runtime_dir(copy_dir.path(), &copy_helper),
                Err(sandbox::SpawnError::IntegrityFailed("sha256_mismatch"))
            ));
            let mut tamper_cache = None;
            let tamper_res = render(&mut tamper_cache, &copy_helper, &req, &active);
            assert_eq!(tamper_res.err(), Some(RenderFailure::IntegrityFailed));
            assert!(tamper_cache.is_none());

            // Missing SDK DLL -> must fail closed.
            std::fs::remove_file(&tampered_dll).unwrap();
            assert!(matches!(
                sandbox::verify_runtime_dir(copy_dir.path(), &copy_helper),
                Err(sandbox::SpawnError::IntegrityFailed("file_open"))
            ));
        }
    }
}
