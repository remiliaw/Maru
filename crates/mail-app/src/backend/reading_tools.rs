use super::*;
use crate::{HistoryRow, InlineRow, LinkRow};
use slint::Model;
pub(super) const HISTORY_PAGE: usize = 80;

fn image_source(image: &InlineImage) -> slint::Image {
    let pixels = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
        &image.rgba,
        image.width,
        image.height,
    );
    slint::Image::from_rgba8(pixels)
}

impl Backend {
    pub(super) fn reflow(&mut self) {
        self.resize_deadline = None;
        if self.reader_suspended {
            return;
        }
        if let (Some(open), Some(id)) = (&self.opened, self.selection)
            && !open.force_plain_text
            && self.viewport.width > 0
            && self.viewport.height > 0
        {
            self.layout_worker.render(
                self.ui.clone(),
                id,
                open.layout.clone(),
                self.viewport,
                css_layout::Pictures {
                    inline: open.inline_images.clone(),
                    remote: open.remote_pixels.clone(),
                },
                self.reading_dark,
            );
        }
    }
    pub(super) fn load_remote_images(&mut self, id: i64) {
        if self.remote_loading || self.selection != Some(id) {
            return;
        }
        let Some(opened) = &self.opened else { return };
        let mut urls = opened.remote_urls.clone();
        if urls.is_empty() {
            return;
        }
        urls.extend(opened.remote_pixels.iter().map(|p| p.url.clone()));
        let cache = self.picture_cache.clone();
        self.remote_loading = true;
        let session = Arc::downgrade(&self.reading_session);
        post(&self.ui, |window| {
            window.set_remote_images_loading(true);
            window.set_remote_images_notice(Default::default());
        });
        self.tasks.spawn(async move {
            let current = session.clone();
            let pictures = tokio::task::spawn_blocking(move || {
                cache.load(&urls, || current.strong_count() != 0)
            })
            .await
            .unwrap_or_default();
            Completion::RemoteImages { session, pictures }
        });
    }

    pub(super) fn finish_remote_images(&mut self, pictures: Arc<Vec<RemotePicture>>) {
        self.remote_loading = false;
        let Some(opened) = &mut self.opened else {
            post(&self.ui, |window| window.set_remote_images_loading(false));
            return;
        };
        let before = opened.remote_urls.len();
        opened
            .remote_urls
            .retain(|url| !pictures.iter().any(|picture| &picture.url == url));
        let remaining = opened.remote_urls.len() as i32;
        let failed = opened.remote_urls.len() == before;
        if !failed {
            self.layout_worker.cancel();
            opened.remote_pixels = pictures;
        }
        let pixel_exhausted = self.picture_cache.pixel_budget_exceeded();
        post(&self.ui, move |window| {
            let notice = if pixel_exhausted && remaining > 0 {
                "部分远程图片超出单封邮件累计解码像素预算，已省略。"
            } else if failed {
                "图片未能加载，可重试或查看原版。"
            } else if remaining > 0 {
                "部分图片未能加载。"
            } else {
                ""
            };
            window.set_remote_images_remaining(remaining);
            window.set_remote_images_loading(false);
            window.set_remote_images_notice(notice.into());
        });
        if !failed {
            self.reflow();
        }
    }

    pub(super) fn publish_reading_tools(&self) {
        let Some(mail) = &self.opened else { return };
        let links = mail
            .links
            .iter()
            .map(|link| LinkRow {
                host: link.host.as_str().into(),
                url: link.url.as_str().into(),
                display_text: link.display_text.as_str().into(),
                risk_label: link.badge_label().into(),
                risk_level: i32::from(link.risk_level()),
            })
            .collect::<Vec<_>>();
        let images = mail.inline_images.clone();
        let update_history = self.history_update();
        post(&self.ui, move |window| {
            let images = images
                .iter()
                .filter_map(|image| {
                    if !image.is_valid() {
                        return None;
                    }
                    let thumb = image_source(image);
                    Some(InlineRow {
                        id: image.part.to_string().into(),
                        label: image.label.as_str().into(),
                        thumb,
                    })
                })
                .collect();
            window.set_inline_images(model(images));
            window.set_links(model(links));
            update_history(window);
        });
    }

    fn history_update(&self) -> impl FnOnce(AppWindow) + Send + use<> {
        let history = if self.history.len() > 1 || self.history_offset > 0 {
            self.history
                .iter()
                .map(|item| {
                    let header = &item.header;
                    HistoryRow {
                        id: header.id.to_string().into(),
                        label: format!(
                            "{} · {} · {}",
                            display_date(header.date, "%m/%d %H:%M"),
                            sender(header),
                            subject(header)
                        )
                        .into(),
                    }
                })
                .collect()
        } else {
            vec![]
        };
        let more = self.history_more;
        let back = self.history_offset > 0;
        move |window| {
            window.set_history(model(history));
            window.set_history_more(more);
            window.set_history_back(back);
        }
    }

    pub(super) fn open_history(&mut self, id: i64) {
        if self.selection == Some(id) {
            return;
        }
        if let Some(item) = self.history.iter().find(|item| item.header.id == id) {
            let reading = Self::preview(&item.header);
            self.open_known(
                (item.account_id.clone(), item.folder_id.clone()),
                reading,
                id,
                !item.header.seen,
            );
        }
    }

    pub(super) async fn page_history(&mut self, direction: i32) {
        let (Some(id), Some((account, _))) = (self.selection, &self.selection_owner) else {
            return;
        };
        let step = HISTORY_PAGE as u32;
        let offset = if direction < 0 {
            self.history_offset.saturating_sub(step)
        } else if self.history_more {
            self.history_offset.saturating_add(step)
        } else {
            return;
        };
        match self
            .db
            .conversation_history(account, id, offset, HISTORY_PAGE as u32 + 1)
            .await
        {
            Ok(page) => {
                self.history_more = page.len() > HISTORY_PAGE;
                self.history_offset = offset;
                self.history = page.into_iter().take(HISTORY_PAGE).collect();
                post(&self.ui, self.history_update());
            }
            Err(error) => self.status(error.to_string()),
        }
    }

    pub(super) fn open_inline_image(&mut self, part: u32) {
        let Some(image) = self
            .opened
            .as_ref()
            .and_then(|mail| mail.inline_images.iter().find(|image| image.part == part))
            .cloned()
        else {
            return;
        };
        let exports = self.exports.clone();
        let session = Arc::downgrade(&self.reading_session);
        self.tasks.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                exports
                    .lock()
                    .map_err(|_| anyhow::anyhow!("无法启动图片预览"))?
                    .open_image(&image, session)?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
            Completion::Image(result.map_err(Into::into).and_then(std::convert::identity))
        });
    }

    pub(super) fn inspect_link(&mut self, index: usize) {
        let Some(link) = self.opened.as_ref().and_then(|mail| mail.links.get(index)) else {
            return;
        };
        self.approved_link = Some(link.url.clone());
        let host = link.host.clone();
        let url = link.url.clone();
        let confirm = LinkConfirm {
            host: link.host.as_str().into(),
            unicode_host: link.unicode_host.as_str().into(),
            url: link.url.as_str().into(),
            display_text: link.display_text.as_str().into(),
            has_mismatch: link.has_text_mismatch(),
            risk_label: link.badge_label().into(),
            risk_level: i32::from(link.risk_level()),
            reasons: link.warning_messages().join("\n").into(),
        };
        post(&self.ui, move |window| {
            window.set_link_confirm(confirm);
            window.set_link_host(host.into());
            window.set_link_url(url.into());
            window.set_modal(5);
        });
    }

    pub(super) fn open_link(&mut self) {
        let Some(value) = self.approved_link.take() else {
            return;
        };
        let Some(url) = mail_core::parser::web_url(&value) else {
            return;
        };
        self.tasks.spawn(async move {
            Completion::Link(
                tokio::task::spawn_blocking(move || open::that_detached(url.as_str()))
                    .await
                    .map_err(Into::into)
                    .and_then(|result| result.map_err(Into::into)),
            )
        });
    }

    pub(super) fn toggle_batch_selection(&mut self, id: i64) {
        if !self.multi_select || self.mutating {
            return;
        }
        let Some(index) = self.page.iter().position(|item| item.header.id == id) else {
            return;
        };
        let checked = self.batch_selection.remove(&id).is_none();
        if checked {
            if self.batch_selection.len() >= MAX_BATCH {
                self.status("一次最多选择 500 封邮件");
                return;
            }
            self.batch_selection
                .insert(id, self.page[index].account_id.clone());
        }
        let count = self.batch_selection.len() as i32;
        post(&self.ui, move |window| {
            let messages = window.get_messages();
            if let Some(mut row) = messages.row_data(index)
                && row.id == id.to_string().as_str()
            {
                row.checked = checked;
                messages.set_row_data(index, row);
            }
            window.set_selection_count(count);
        });
    }

    pub(super) fn start_batch(&mut self, action: BatchAction) {
        if !self.multi_select || self.mutating || self.batch_selection.is_empty() {
            return;
        }
        let mut accounts: HashMap<String, Vec<i64>> = HashMap::new();
        for (&id, account) in &self.batch_selection {
            accounts.entry(account.clone()).or_default().push(id);
        }
        let affects_active = self
            .active
            .as_ref()
            .is_some_and(|active| accounts.contains_key(&active.config.id));
        let engines = accounts
            .into_iter()
            .map(|(account, ids)| (self.engine(&account), ids))
            .collect::<Vec<_>>();
        self.begin_mutation(affects_active);
        self.tasks.spawn(async move {
            let mut work = JoinSet::new();
            for (engine, ids) in engines {
                work.spawn(async move {
                    if let Some(engine) = engine {
                        engine.batch(ids, action).await
                    } else {
                        BatchResult {
                            applied: vec![],
                            failed: ids
                                .into_iter()
                                .map(|id| (id, "账号连接不可用".into()))
                                .collect(),
                        }
                    }
                });
            }
            let mut final_result = BatchResult::default();
            while let Some(job) = work.join_next().await {
                match job {
                    Ok(result) => {
                        final_result.applied.extend(result.applied);
                        final_result.failed.extend(result.failed);
                    }
                    Err(error) => final_result.failed.push((0, error.to_string())),
                }
            }
            Completion::Batch(final_result)
        });
    }

    pub(super) async fn finish_batch(&mut self, result: BatchResult) {
        self.finish_mutation(false);
        for id in &result.applied {
            self.batch_selection.remove(id);
        }
        if let Some((_, error)) = result.failed.first() {
            self.status(format!(
                "已处理 {} 封，{} 封失败。{}",
                result.applied.len(),
                result.failed.len(),
                error
            ));
        } else {
            self.status(format!("已处理 {} 封邮件", result.applied.len()));
        }
        self.refresh_or_status().await;
    }
}
