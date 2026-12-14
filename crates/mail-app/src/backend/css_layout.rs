//! Coalesce viewport and message changes before dispatching to Ultralight.
mod ultralight;

use super::{AppWindow, model};
use crate::MailRegion;
use mail_core::parser::LayoutMarkup;
use std::sync::{
    Arc,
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
}

#[derive(Default)]
pub(super) struct Worker {
    generation: Arc<AtomicU64>,
    sender: Option<watch::Sender<Option<Arc<Request>>>>,
}

impl Worker {
    pub fn cancel(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Some(tx) = &self.sender {
            tx.send_replace(None);
        }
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
                    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().build() else {
                        return;
                    };
                    while runtime.block_on(rx.changed()).is_ok() {
                        let request = rx.borrow_and_update().clone();
                        if let Some(request) = request {
                            ultralight::publish(&request, &active, &worker_ui);
                        }
                    }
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
            tx.send_replace(Some(Arc::new(Request {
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
