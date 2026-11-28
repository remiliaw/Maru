use super::*;
use crate::{HistoryRow, InlineRow, LinkRow};

pub(super) const HISTORY_PAGE: usize = 80;

impl Backend {
    pub(super) fn publish_reading_tools(&self) {
        let Some(mail) = &self.opened else { return };
        let links = mail
            .links
            .iter()
            .map(|link| LinkRow {
                host: link.host.as_str().into(),
                url: link.url.as_str().into(),
            })
            .collect::<Vec<_>>();
        let images = mail.inline_images.clone();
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
        post(&self.ui, move |window| {
            let images = images
                .into_iter()
                .filter_map(|image| {
                    if !image.is_valid() {
                        return None;
                    }
                    let pixels = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
                        &image.rgba,
                        image.width,
                        image.height,
                    );
                    Some(InlineRow {
                        id: image.part.to_string().into(),
                        label: image.label.into(),
                        thumb: slint::Image::from_rgba8(pixels),
                    })
                })
                .collect();
            window.set_inline_images(model(images));
            window.set_links(model(links));
            window.set_history(model(history));
            window.set_history_more(more);
            window.set_history_back(back);
        });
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
                self.publish_reading_tools();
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
        self.tasks.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                exports
                    .lock()
                    .map_err(|_| anyhow::anyhow!("无法访问临时图片文件"))?
                    .open_image(&image)?;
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
        post(&self.ui, move |window| {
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

    pub(super) async fn toggle_batch_selection(&mut self, id: i64) {
        if !self.multi_select || self.mutating {
            return;
        }
        if self.batch_selection.remove(&id).is_none()
            && let Some((account, _)) = self.owners.get(&id)
        {
            if self.batch_selection.len() >= MAX_BATCH {
                self.status("一次最多选择 500 封邮件");
                return;
            }
            self.batch_selection.insert(id, account.clone());
        }
        self.refresh_or_status().await;
    }

    pub(super) fn start_batch(&mut self, action: BatchAction) {
        if !self.multi_select || self.mutating || self.batch_selection.is_empty() {
            return;
        }
        let mut accounts: HashMap<String, Vec<i64>> = HashMap::new();
        for (&id, account) in &self.batch_selection {
            accounts.entry(account.clone()).or_default().push(id);
        }
        let engines = accounts
            .into_iter()
            .map(|(account, ids)| (self.engine(&account), ids))
            .collect::<Vec<_>>();
        self.mutating = true;
        post(&self.ui, |window| window.set_mutating(true));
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
        self.mutating = false;
        post(&self.ui, |window| window.set_mutating(false));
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
