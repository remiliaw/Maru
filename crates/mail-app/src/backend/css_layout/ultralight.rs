//! Ultralight offscreen reader. No page, credentials or URL is passed on the command line.
use super::*;
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

struct Frame {
    width: u32,
    height: u32,
    strips: Vec<slint::SharedPixelBuffer<slint::Rgba8Pixel>>,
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
    const ROWS: u32 = 1024;
    let mut strips = Vec::new();
    for y in (0..h).step_by(ROWS as usize) {
        let mut pixels = slint::SharedPixelBuffer::new(w, ROWS.min(h - y));
        reader.read_exact(pixels.make_mut_bytes()).ok()?;
        strips.push(pixels);
    }
    Some(Frame {
        width: w,
        height: h,
        strips,
        regions,
    })
}

fn render(path: &Path, req: &Request, active: &AtomicU64) -> Option<Frame> {
    let stale = || active.load(Ordering::Acquire) != req.generation;
    if stale() {
        return None;
    }
    let html = req
        .doc
        .offline_html(req.dark, &req.images.inline, &req.images.remote)?;
    if stale() || html.len() > 12 * 1024 * 1024 {
        return None;
    }
    let mut command = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = command
        .current_dir(path.parent()?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut input = child.stdin.take()?;
    let output = child.stdout.take()?;
    let start = Instant::now();
    std::thread::scope(|s| {
        let io = s.spawn(move || {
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
            drop(input);
            decode(output, &req.doc)
        });
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return io.join().ok()?,
                Ok(Some(_)) => return None,
                Ok(None) if !stale() && start.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(Duration::from_millis(8))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    })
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

pub(super) fn publish(req: &Request, active: &Arc<AtomicU64>, ui: &slint::Weak<AppWindow>) {
    let path = helper_path().filter(|path| path.is_file());
    let frame = path.as_deref().and_then(|path| render(path, req, active));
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
            window.set_page_strips(model(
                frame
                    .strips
                    .into_iter()
                    .map(slint::Image::from_rgba8_premultiplied)
                    .collect(),
            ));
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
        assert_eq!(frame.strips.len(), 10);
        let pixels: Vec<_> = frame
            .strips
            .iter()
            .flat_map(|s| s.as_bytes().iter().copied())
            .collect();
        assert_eq!(pixels, wire[16..]);
        assert!(decode(&wire[..wire.len() - 1], &LayoutMarkup::default()).is_none());
    }
}
