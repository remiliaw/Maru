//! Ultralight offscreen reader. No page, credentials or URL is passed on the command line.
use super::*;
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// Keep the physical stride in sync with reader.slint.
const ROWS: u32 = 256;
type Pixels = slint::SharedPixelBuffer<slint::Rgba8Pixel>;

mod strips;
use strips::{Strip, Strips};

struct Frame {
    width: u32,
    height: u32,
    strips: Vec<Strip>,
    regions: Vec<MailRegion>,
}

fn number(reader: &mut impl Read) -> Option<u32> {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes).ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn decode(mut reader: impl Read, doc: &LayoutMarkup) -> Option<Frame> {
    if number(&mut reader)? != 2 {
        return None;
    }
    let w = number(&mut reader)?;
    let h = number(&mut reader)?;
    let count = number(&mut reader)?;
    if !(1..=4096).contains(&w)
        || !(1..=16384).contains(&h)
        || w * h > 12 * 1024 * 1024
        || count > 672
    {
        return None;
    }
    let mut regions = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let image = number(&mut reader)?;
        let index = number(&mut reader)? as usize;
        let mut coord = || number(&mut reader).map(f32::from_bits);
        let (left, top, width, height) = (coord()?, coord()?, coord()?, coord()?);
        if ![left, top, width, height]
            .iter()
            .all(|n| n.is_finite() && n.abs() < 100_000.)
            || width <= 0.
            || height <= 0.
        {
            continue;
        }
        let (link, part) = match image {
            0 => (*doc.links.get(index)? as i32, Default::default()),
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
    let mut strips = Vec::new();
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
    child: std::process::Child,
    frames: usize,
    pub(super) expires: tokio::time::Instant,
}

impl Drop for Renderer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Renderer {
    fn spawn(path: &Path) -> Option<Self> {
        let mut command = Command::new(path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        let child = command
            .arg("--reuse")
            .current_dir(path.parent()?)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        Some(Self {
            child,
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
        let mut input = self.child.stdin.take()?;
        let mut output = self.child.stdout.take()?;
        std::thread::scope(|s| {
            let io = s.spawn(|| {
                for field in [
                    2,
                    req.size.width as u32,
                    req.size.height as u32,
                    req.size.scale.to_bits(),
                    html.len() as u32,
                ] {
                    input.write_all(&field.to_le_bytes()).ok()?;
                }
                input.write_all(html.as_bytes()).ok()?;
                let frame = decode(&mut output, &req.doc)?;
                // Old single-shot helpers close stdout after a complete frame.
                Some((frame, number(&mut output) == Some(3)))
            });
            while !io.is_finished() {
                if cancelled() {
                    let _ = self.child.kill();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(4));
            }
            io.join().ok()?
        })
        .inspect(|_| {
            self.child.stdin = Some(input);
            self.child.stdout = Some(output);
        })
    }
}

fn render(
    cache: &mut Option<Renderer>,
    path: &Path,
    req: &Request,
    active: &AtomicU64,
) -> Option<Frame> {
    let start = Instant::now();
    let cancelled = || {
        active.load(Ordering::Acquire) != req.generation
            || start.elapsed() >= Duration::from_secs(5)
    };
    if cancelled() {
        return None;
    }
    let html = req.offline_html()?;
    if cancelled() || html.len() > 12 * 1024 * 1024 {
        return None;
    }
    let mut renderer = cache
        .take()
        .filter(|r| r.expires > tokio::time::Instant::now())
        .or_else(|| Renderer::spawn(path))?;
    loop {
        if let Some((frame, ready)) = renderer.exchange(req, &html, cancelled) {
            renderer.frames += 1;
            if ready
                && !cancelled()
                && renderer.frames < 16
                && html.len() <= 2 * 1024 * 1024
                && frame.width * frame.height <= 3 * 1024 * 1024
            {
                renderer.expires = tokio::time::Instant::now() + Duration::from_secs(3);
                *cache = Some(renderer);
            }
            return Some(frame);
        }
        // Retry a broken warm pipe only once, within the original time budget.
        if renderer.frames == 0 || cancelled() {
            return None;
        }
        drop(renderer);
        renderer = Renderer::spawn(path)?;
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
    let frame = path
        .as_deref()
        .and_then(|path| render(cache, path, req, active));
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
        if let Some(frame) = frame {
            window.set_css_width(frame.width as f32 / scale);
            window.set_css_height(frame.height as f32 / scale);
            window.set_page_strips(slint::ModelRc::new(Strips(frame.strips)));
            window.set_page_regions(model(frame.regions));
            window.set_render_notice(Default::default());
        } else {
            window.set_css_width(0.);
            window.set_css_height(0.);
            window.set_page_strips(Default::default());
            window.set_page_regions(Default::default());
            window.set_render_notice(
                if path.is_none() {
                    "未找到 Ultralight 渲染程序，已显示邮件文本。"
                } else {
                    "Ultralight 无法完成排版，已显示邮件文本。"
                }
                .into(),
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
