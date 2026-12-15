//! Coalesce viewport and message changes before dispatching to Ultralight.
mod ultralight;

use super::{AppWindow, model};
use crate::MailRegion;
use mail_core::parser::LayoutMarkup;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::watch;

pub(super) struct Pictures {
    pub inline: Arc<Vec<super::InlineImage>>,
    pub remote: Arc<Vec<super::RemotePicture>>,
}

/// Physical viewport dimensions and the current screen's pixel ratio.
#[derive(Clone, Copy, Default, PartialEq)]
pub(super) struct Viewport {
    pub width: i32,
    pub height: i32,
    pub scale: f32,
}

struct Request {
    id: i64,
    generation: u64,
    doc: Arc<LayoutMarkup>,
    size: Viewport,
    images: Pictures,
    dark: bool,
    encoded: Arc<OnceLock<Box<str>>>,
}

impl Request {
    // HTML is independent of viewport dimensions. Only reuse it for identical
    // immutable inputs, including the exact set of approved remote pixels.
    fn offline_html(&self) -> Option<std::borrow::Cow<'_, str>> {
        use std::borrow::Cow;
        if let Some(page) = self.encoded.get() {
            return Some(Cow::Borrowed(page));
        }
        let page = self
            .doc
            .offline_html(self.dark, &self.images.inline, &self.images.remote)?;
        if page.len() <= 512 * 1024
            && !self.doc.images.is_empty()
            && page.contains("data:image/png;base64,")
        {
            return Some(Cow::Borrowed(
                self.encoded.get_or_init(|| page.into_boxed_str()),
            ));
        }
        Some(Cow::Owned(page))
    }
}

#[derive(Default)]
pub(super) struct Worker {
    generation: Arc<AtomicU64>,
    sender: Option<watch::Sender<Option<Arc<Request>>>>,
}

impl Worker {
    pub fn invalidate_size(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub fn cancel(&self) {
        self.invalidate_size();
        if let Some(tx) = &self.sender {
            tx.send_replace(None);
        }
    }
    pub fn suspend(&mut self) {
        self.cancel();
        self.sender = None;
    }

    pub fn render(
        &mut self,
        ui: slint::Weak<AppWindow>,
        id: i64,
        doc: Arc<LayoutMarkup>,
        size: Viewport,
        images: Pictures,
        dark: bool,
    ) {
        if self.sender.is_none() {
            let (tx, mut rx) = watch::channel::<Option<Arc<Request>>>(None);
            let active = self.generation.clone();
            let worker_ui = ui.clone();
            let thread = std::thread::Builder::new()
                .name("mail-layout".into())
                .spawn(move || {
                    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                    else {
                        return;
                    };
                    let mut cache: Option<ultralight::Renderer> = None;
                    runtime.block_on(async {
                        loop {
                            let changed = if let Some(renderer) = &cache {
                                match tokio::time::timeout_at(renderer.expires, rx.changed()).await
                                {
                                    Ok(result) => result,
                                    Err(_) => {
                                        cache = None;
                                        continue;
                                    }
                                }
                            } else {
                                rx.changed().await
                            };
                            if changed.is_err() {
                                break;
                            }
                            let request = rx.borrow_and_update().clone();
                            if let Some(request) = request {
                                ultralight::publish(&mut cache, &request, &active, &worker_ui);
                            }
                        }
                    });
                });
            if thread.is_err() {
                let _ = ui.upgrade_in_event_loop(move |window| {
                    if window.get_reading().id == id.to_string().as_str() {
                        window.set_render_notice("无法启动排版线程，已显示邮件文本。".into());
                    }
                });
                return;
            }
            self.sender = Some(tx);
        }
        let generation = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if let Some(tx) = &self.sender {
            // Release the watch borrow before replacing its value.
            let encoded = tx
                .borrow()
                .as_ref()
                .filter(|prev| {
                    prev.id == id
                        && prev.dark == dark
                        && Arc::ptr_eq(&prev.doc, &doc)
                        && Arc::ptr_eq(&prev.images.inline, &images.inline)
                        && Arc::ptr_eq(&prev.images.remote, &images.remote)
                })
                .map(|prev| prev.encoded.clone())
                .unwrap_or_default();
            tx.send_replace(Some(Arc::new(Request {
                encoded,
                id,
                generation,
                doc,
                size,
                images,
                dark,
            })));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_core::parser::{RemotePicture, layout_markup};

    #[test]
    fn resize_reuses_only_the_current_approved_page() {
        let doc =
            Arc::new(layout_markup(r#"<img src="https://example.org/a">"#, &[], &[]).unwrap());
        let pixels = Arc::new(vec![RemotePicture {
            url: "https://example.org/a".into(),
            width: 160,
            height: 100,
            original_size: (160, 100),
            rgba: [13, 57, 120, 255].repeat(160 * 100),
        }]);
        let inline = Arc::default();
        let (sender, rx) = watch::channel(None);
        let mut worker = Worker {
            sender: Some(sender),
            generation: Arc::default(),
        };
        let request = |worker: &mut Worker, width, dark, remote| {
            worker.render(
                Default::default(),
                1,
                doc.clone(),
                Viewport {
                    width,
                    height: 600,
                    scale: 1.,
                },
                Pictures {
                    inline: Arc::clone(&inline),
                    remote,
                },
                dark,
            );
            rx.borrow().clone().unwrap()
        };
        let first = request(&mut worker, 800, false, pixels.clone());
        let html = first.offline_html().unwrap();
        assert!(html.contains("data:image/png;base64,"));
        worker.invalidate_size();
        assert_ne!(first.generation, worker.generation.load(Ordering::Acquire));
        let next = request(&mut worker, 900, false, pixels.clone());
        assert_eq!(next.offline_html().unwrap().as_ptr(), html.as_ptr());
        let dark = request(&mut worker, 900, true, pixels.clone());
        assert!(dark.encoded.get().is_none());
        assert!(
            dark.offline_html()
                .unwrap()
                .contains("data:image/png;base64,")
        );
        let blocked = request(&mut worker, 900, true, Arc::default());
        assert!(blocked.offline_html().unwrap().contains("about:blank"));
        assert!(blocked.encoded.get().is_none());
        worker.cancel();
        assert!(rx.borrow().is_none());
        let reopened = request(&mut worker, 900, false, pixels);
        assert!(reopened.encoded.get().is_none());
        worker.suspend();
        assert!(rx.borrow().is_none());
    }

    #[test]
    fn oversized_pages_are_rendered_without_retaining_a_second_copy() {
        let mut doc = layout_markup(r#"<img src="https://example.org/a">"#, &[], &[]).unwrap();
        doc.html.push_str(&"x".repeat(512 * 1024));
        let request = Request {
            id: 1,
            generation: 1,
            size: Viewport::default(),
            dark: false,
            doc: Arc::new(doc),
            encoded: Arc::default(),
            images: Pictures {
                inline: Arc::default(),
                remote: Arc::new(vec![RemotePicture {
                    url: "https://example.org/a".into(),
                    width: 1,
                    height: 1,
                    original_size: (1, 1),
                    rgba: vec![0, 0, 0, 255],
                }]),
            },
        };
        assert!(
            request
                .offline_html()
                .unwrap()
                .contains("data:image/png;base64,")
        );
        assert!(request.encoded.get().is_none());
    }
}
