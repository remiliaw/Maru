//! MIME decoding and native/browser views of untrusted mail.
mod browser;
#[cfg(windows)]
mod browser_launch;
pub mod budget;
#[cfg(test)]
mod budget_tests;
pub use browser::HtmlExports;
mod css_urls;
mod layout;
mod media;
mod remote;
mod srcset;
mod vector;
pub use budget::{BudgetReason, ImagePixelBudget};
pub use layout::{LayoutImage, LayoutMarkup, layout_markup};
pub use media::{InlineImage, MailLink, mail_links, web_url};
pub use remote::{
    RemotePicture, SessionPictures, fetch_remote_pictures, fetch_remote_pictures_while,
};
pub use vector::{Raster as SvgRaster, SvgRasterBudget};

use ammonia::{Builder, UrlRelative};
use html5ever::{parse_document, serialize, tendril::TendrilSink};
use mail_parser::{MessageParser, PartFlags, PartKind};
use markup5ever_rcdom::{Handle, NodeData, RcDom, SerializableHandle};
use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("无法解析 MIME 邮件")]
    InvalidMessage,
    #[error("邮件原始体积超出 64 MiB 安全上限")]
    MessageTooLarge,
    #[error("邮件没有 HTML 正文")]
    NoHtml,
    #[error("无法启动默认浏览器")]
    Browser(#[source] io::Error),
    #[error("处理 HTML 邮件失败")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ParsedAttachment {
    /// Decoded display name. Never use it directly as a filesystem path.
    pub filename: Option<String>,
    pub mime_type: String,
    pub size_bytes: u64,
    /// BODYSTRUCTURE reports encoded octets, including Base64 line breaks.
    #[serde(default)]
    pub size_estimated: bool,
    /// mail-parser part ID within this RFC822 message.
    pub content_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMail {
    pub subject: Option<String>,
    pub sender_name: Option<String>,
    pub sender_address: Option<String>,
    pub recipients: String,
    pub reply_address: Option<String>,
    pub message_id: Option<String>,
    pub auth_trace: Option<crate::security::AuthTrace>,
    pub thread: crate::mail_headers::ThreadHeaders,
    pub to_addresses: Vec<String>,
    pub cc_addresses: Vec<String>,
    pub inline_images: Vec<InlineImage>,
    pub legacy_cache: bool,
    pub plain_text: Option<String>,
    /// Decoded but untrusted. Use the export API to create a browser document.
    pub html: Option<String>,
    pub readable_text: String,
    pub has_rich_html: bool,
    pub budget_degradation: Option<BudgetReason>,
    pub attachments: Vec<ParsedAttachment>,
}

pub(crate) fn bounded_mime_parser() -> MessageParser {
    MessageParser::new()
        .max_depth(budget::MAX_MIME_DEPTH)
        .max_parts(budget::MAX_MIME_PARTS)
        .max_encoded_nesting(budget::MAX_MIME_ENCODED_NESTING)
}

fn record_budget(slot: &mut Option<BudgetReason>, candidate: BudgetReason) {
    match (*slot, candidate.forces_plain_text()) {
        (None, _) => *slot = Some(candidate),
        (Some(existing), true) if !existing.forces_plain_text() => *slot = Some(candidate),
        _ => {}
    }
}

pub fn parse_mail(raw: &[u8]) -> Result<ParsedMail, ParseError> {
    if raw.len() > budget::MAX_RAW_MIME_BYTES {
        return Err(ParseError::MessageTooLarge);
    }
    let message = bounded_mime_parser()
        .parse(raw)
        .ok_or(ParseError::InvalidMessage)?;
    let mut degradation = None;
    let mut part_count = 0usize;
    let mut limit_reached = false;
    for part in message.parts() {
        part_count += 1;
        if part
            .flags()
            .intersects(PartFlags::LIMIT_REACHED | PartFlags::NESTING_LIMIT)
        {
            limit_reached = true;
        }
    }
    if part_count >= budget::MAX_MIME_PARTS {
        record_budget(&mut degradation, BudgetReason::MimePartCountExceeded);
    } else if limit_reached {
        record_budget(&mut degradation, BudgetReason::MimeDepthExceeded);
    }

    let from = message.from().and_then(|list| list.first());
    let addresses = |list: Option<mail_parser::AddressList<'_>>| {
        list.into_iter()
            .flat_map(|list| list.mailboxes())
            .filter_map(|mailbox| mailbox.address().map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let to_addresses = addresses(message.to());
    let cc_addresses = addresses(message.cc());
    let recipients = to_addresses
        .iter()
        .chain(&cc_addresses)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("、");

    let collect_body = |kind: PartKind<'_>, limit: usize| -> (Option<String>, bool) {
        let mut out = String::new();
        let mut truncated = false;
        let parts: Vec<_> = if matches!(kind, PartKind::Html) {
            message.html_body().collect()
        } else {
            message.text_body().collect()
        };
        for part in parts
            .into_iter()
            .filter(|part| {
                matches!(
                    (part.kind(), &kind),
                    (PartKind::Text, PartKind::Text) | (PartKind::Html, PartKind::Html)
                )
            })
            .take(budget::MAX_MIME_PARTS)
        {
            let used_with_sep = if out.is_empty() { 0 } else { out.len() + 2 };
            if used_with_sep >= limit {
                truncated = true;
                break;
            }
            let remaining = limit - used_with_sep;
            let Some(chunk) = part.text_prefix_bytes(remaining + 4) else {
                continue;
            };
            if chunk.trim().is_empty() {
                continue;
            }
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            if chunk.len() > remaining {
                let end = chunk.floor_char_boundary(remaining);
                out.push_str(&chunk[..end]);
                truncated = true;
                break;
            }
            out.push_str(&chunk);
        }
        ((!out.is_empty()).then_some(out), truncated)
    };

    let (mut plain_text, plain_truncated) =
        collect_body(PartKind::Text, budget::MAX_PLAIN_TEXT_BYTES);
    if plain_truncated {
        record_budget(&mut degradation, BudgetReason::TextBodyTooLarge);
        if let Some(text) = &mut plain_text {
            *text = budget::force_truncate_utf8_with_marker(
                text,
                budget::MAX_PLAIN_TEXT_BYTES,
                "\n\n[正文过长，已安全截断]",
            );
        }
    }

    let mime_structural_limit = degradation.is_some_and(BudgetReason::forces_plain_text);
    let (mut html, html_truncated) = if mime_structural_limit {
        (None, false)
    } else {
        collect_body(PartKind::Html, budget::MAX_HTML_BYTES)
    };
    if html_truncated {
        record_budget(&mut degradation, BudgetReason::HtmlBytesExceeded);
    }

    let mut inline_images = Vec::new();
    let mut readable_text = if let Some(text) = &plain_text {
        text.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        String::new()
    };

    if html_truncated {
        if readable_text.is_empty()
            && let Some(ref html_prefix) = html
        {
            let tree = dom(html_prefix);
            readable_text = extract_bounded_plain_text(&tree);
        }
        html = None;
    } else if let Some(ref html_str) = html {
        let tree = dom(html_str);
        match inspect_dom(&tree, budget::MAX_DOM_DEPTH, budget::MAX_DOM_NODES) {
            Ok(()) => {
                let mut pixel_budget = ImagePixelBudget::default();
                inline_images = media::inline_images_from_tree(
                    &message,
                    &tree,
                    html_str.len(),
                    &mut pixel_budget,
                );
                if pixel_budget.is_exceeded() {
                    record_budget(&mut degradation, BudgetReason::ImagePixelBudgetExceeded);
                }
                if readable_text.is_empty() {
                    readable_text = readable_html(&sanitize_tree(&tree)?);
                }
            }
            Err(reason) => {
                record_budget(&mut degradation, reason);
                if readable_text.is_empty() {
                    readable_text = extract_bounded_plain_text(&tree);
                    if readable_text.is_empty() {
                        readable_text =
                            mail_parser::preview_html(html_str, budget::MAX_READABLE_TEXT_BYTES);
                    }
                }
                html = None;
            }
        }
    }

    if readable_text.is_empty() && mime_structural_limit {
        readable_text = "（邮件 MIME 结构超出安全上限，已降级为受限纯文本模式。）".into();
    }
    let (bounded_readable, readable_truncated) = budget::truncate_utf8_with_marker(
        &readable_text,
        budget::MAX_READABLE_TEXT_BYTES,
        "\n\n[正文过长，已安全截断]",
    );
    readable_text = bounded_readable;
    if readable_truncated {
        record_budget(&mut degradation, BudgetReason::TextBodyTooLarge);
    }

    let mut attachments = Vec::new();
    for (idx, part) in message.attachments().enumerate() {
        if idx >= budget::MAX_ATTACHMENTS_META {
            record_budget(&mut degradation, BudgetReason::AttachmentCountTruncated);
            break;
        }
        attachments.push(ParsedAttachment {
            filename: part.attachment_name().map(str::to_owned),
            mime_type: part
                .content_type()
                .and_then(|kind| Some(format!("{}/{}", kind.ctype(), kind.subtype()?)))
                .unwrap_or_else(|| "application/octet-stream".into()),
            size_bytes: part.decoded_len() as u64,
            size_estimated: false,
            content_index: part.id(),
        });
    }

    Ok(ParsedMail {
        subject: message.subject().map(str::to_owned),
        sender_name: from
            .as_ref()
            .and_then(|from| from.name())
            .map(str::to_owned),
        sender_address: from
            .as_ref()
            .and_then(|from| from.address())
            .map(str::to_owned),
        recipients,
        reply_address: message
            .reply_to()
            .and_then(|list| list.first())
            .and_then(|mailbox| mailbox.address().map(str::to_owned)),
        message_id: message.message_id().map(str::to_owned),
        auth_trace: crate::security::extract_auth_trace(&message),
        thread: crate::mail_headers::ThreadHeaders::new(
            message.message_id(),
            message.in_reply_to(),
            message.references(),
        ),
        to_addresses,
        cc_addresses,
        inline_images,
        legacy_cache: false,
        plain_text,
        has_rich_html: html.is_some(),
        budget_degradation: degradation,
        html,
        readable_text,
        attachments,
    })
}

#[derive(Debug)]
pub struct ReaderPreparation {
    pub links: Vec<MailLink>,
    pub markup: Option<LayoutMarkup>,
    pub degradation: Option<BudgetReason>,
    pub svg_pixels: u64,
}

/// Collect link targets and prepare layout from the same HTML tree, tracking resource budgets.
pub fn prepare_reader_with_budget(
    plain: Option<&str>,
    html: Option<&str>,
    images: &[InlineImage],
) -> ReaderPreparation {
    let Some(html) = html else {
        return ReaderPreparation {
            links: mail_links(plain, None),
            markup: None,
            degradation: None,
            svg_pixels: 0,
        };
    };
    if html.len() > budget::MAX_HTML_BYTES {
        let prefix = &html[..html.floor_char_boundary(budget::MAX_HTML_BYTES)];
        let tree = dom(prefix);
        let links = media::links_from_tree(plain, Some(&tree));
        return ReaderPreparation {
            links,
            markup: None,
            degradation: Some(BudgetReason::HtmlBytesExceeded),
            svg_pixels: 0,
        };
    }
    let tree = dom(html);
    let links = media::links_from_tree(plain, Some(&tree));
    let inline_pixels: u64 = images
        .iter()
        .map(|img| {
            let (w, h) = img.intrinsic_size();
            u64::from(w) * u64::from(h)
        })
        .sum();
    let mut pixel_budget = ImagePixelBudget::with_used(inline_pixels);
    match layout::from_tree_budgeted(&tree, images, &links, &mut pixel_budget) {
        Ok((markup, svg_pixels)) => ReaderPreparation {
            links,
            markup: Some(markup),
            degradation: pixel_budget
                .is_exceeded()
                .then_some(BudgetReason::ImagePixelBudgetExceeded),
            svg_pixels,
        },
        Err(reason) => ReaderPreparation {
            links,
            markup: None,
            degradation: Some(reason),
            svg_pixels: 0,
        },
    }
}

/// Collect link targets and prepare layout from the same HTML tree.
pub fn prepare_reader(
    plain: Option<&str>,
    html: Option<&str>,
    images: &[InlineImage],
) -> (Vec<MailLink>, Option<LayoutMarkup>) {
    let prep = prepare_reader_with_budget(plain, html, images);
    (prep.links, prep.markup)
}

fn dom(html: &str) -> RcDom {
    parse_document(RcDom::default(), Default::default()).one(html)
}

fn inspect_dom(tree: &RcDom, max_depth: usize, max_nodes: usize) -> Result<(), BudgetReason> {
    let mut stack = vec![(tree.document.clone(), 0usize)];
    let mut count = 0usize;
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(BudgetReason::HtmlDepthExceeded);
        }
        count += 1;
        if count > max_nodes {
            return Err(BudgetReason::HtmlNodeCountExceeded);
        }
        let children = node.children.borrow();
        if count.saturating_add(children.len()) > max_nodes.saturating_add(64) {
            return Err(BudgetReason::HtmlNodeCountExceeded);
        }
        stack.extend(children.iter().rev().map(|c| (c.clone(), depth + 1)));
    }
    Ok(())
}

fn extract_bounded_plain_text(tree: &RcDom) -> String {
    let mut out = String::new();
    let mut stack = vec![(tree.document.clone(), 0usize)];
    let mut visited = 0usize;
    while let Some((node, depth)) = stack.pop() {
        if visited >= budget::MAX_DOM_NODES || out.len() >= budget::MAX_READABLE_TEXT_BYTES {
            break;
        }
        if depth > budget::MAX_DOM_DEPTH {
            continue;
        }
        visited += 1;
        if invisible(&node) {
            continue;
        }
        match &node.data {
            NodeData::Text { contents } => {
                let raw = contents.borrow();
                for c in raw.chars() {
                    if out.len() >= budget::MAX_READABLE_TEXT_BYTES {
                        break;
                    }
                    if c.is_whitespace() {
                        if !out.is_empty() && !out.ends_with([' ', '\n']) {
                            out.push(' ');
                        }
                    } else {
                        out.push(c);
                    }
                }
            }
            NodeData::Element { name, .. } => {
                let tag = name.local.as_ref();
                if matches!(
                    tag,
                    "script"
                        | "style"
                        | "iframe"
                        | "object"
                        | "embed"
                        | "template"
                        | "svg"
                        | "math"
                        | "noscript"
                        | "head"
                ) {
                    continue;
                }
                if matches!(
                    tag,
                    "p" | "div" | "li" | "tr" | "br" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                ) && !out.is_empty()
                    && !out.ends_with('\n')
                {
                    out.push('\n');
                }
                let children = node.children.borrow();
                let take = budget::MAX_DOM_NODES.saturating_sub(visited);
                stack.extend(
                    children
                        .iter()
                        .take(take)
                        .rev()
                        .map(|c| (c.clone(), depth + 1)),
                );
            }
            NodeData::Document => {
                let children = node.children.borrow();
                let take = budget::MAX_DOM_NODES.saturating_sub(visited);
                stack.extend(
                    children
                        .iter()
                        .take(take)
                        .rev()
                        .map(|c| (c.clone(), depth + 1)),
                );
            }
            _ => {}
        }
    }
    out.trim().to_owned()
}

fn invisible(node: &Handle) -> bool {
    let NodeData::Element { name, attrs, .. } = &node.data else {
        return false;
    };
    if &*name.local == "head" {
        return true;
    }
    let attrs = attrs.borrow();
    attrs.iter().any(|attr| match attr.name.local.as_ref() {
        "hidden" => true,
        "aria-hidden" => attr.value.trim().eq_ignore_ascii_case("true"),
        "width" | "height" if &*name.local == "img" => attr
            .value
            .trim()
            .trim_end_matches("px")
            .parse::<f32>()
            .is_ok_and(|size| size <= 1.0),
        "style" => {
            attr.value.len() <= budget::MAX_INLINE_STYLE_BYTES
                && attr
                    .value
                    .split(';')
                    .take(budget::MAX_DECLARATIONS_PER_STYLE)
                    .any(|rule| {
                        let Some((property, value)) = rule.split_once(':') else {
                            return false;
                        };
                        let value = value
                            .split('!')
                            .next()
                            .unwrap_or_default()
                            .trim()
                            .to_ascii_lowercase();
                        match property.trim().to_ascii_lowercase().as_str() {
                            "display" => value == "none",
                            "visibility" => matches!(value.as_str(), "hidden" | "collapse"),
                            "opacity" => value.parse::<f32>() == Ok(0.0),
                            "mso-hide" => value == "all",
                            "width" | "height" if &*name.local == "img" => value
                                .trim_end_matches("px")
                                .parse::<f32>()
                                .is_ok_and(|size| size <= 1.0),
                            _ => false,
                        }
                    })
        }
        _ => false,
    })
}

fn sanitize_tree(tree: &RcDom) -> Result<String, ParseError> {
    let mut pending = vec![(tree.document.clone(), 0usize)];
    let mut visited = 0usize;
    while let Some((node, depth)) = pending.pop() {
        if depth > budget::MAX_DOM_DEPTH || visited >= budget::MAX_DOM_NODES {
            break;
        }
        visited += 1;
        let mut children = node.children.borrow_mut();
        children.retain(|child| !invisible(child));
        pending.extend(children.iter().map(|c| (c.clone(), depth + 1)));
    }
    let mut visible = Vec::new();
    serialize(
        &mut visible,
        &SerializableHandle::from(tree.document.clone()),
        Default::default(),
    )?;
    let mut builder = Builder::default();
    builder
        .tags(
            [
                "a",
                "b",
                "blockquote",
                "br",
                "code",
                "div",
                "em",
                "h1",
                "h2",
                "h3",
                "h4",
                "h5",
                "h6",
                "hr",
                "i",
                "li",
                "ol",
                "p",
                "pre",
                "span",
                "strong",
                "table",
                "tbody",
                "td",
                "th",
                "thead",
                "tr",
                "ul",
            ]
            .into_iter()
            .collect(),
        )
        .clean_content_tags(
            [
                "script", "style", "iframe", "object", "embed", "template", "svg", "math",
                "noscript",
            ]
            .into(),
        )
        .generic_attributes(Default::default())
        .tag_attributes([("a", ["href"].into())].into())
        .url_schemes(["http", "https", "mailto"].into())
        .url_relative(UrlRelative::Deny);
    Ok(builder.clean_from_reader(visible.as_slice())?.to_string())
}

fn readable_html(html: &str) -> String {
    // Explicit traversal keeps deeply nested input off the call stack.
    let tree = dom(html);
    let mut stack = vec![(tree.document.clone(), false, 0usize)];
    let mut visited = 0usize;
    let mut out = String::new();
    let mut quote = 0usize;
    let mut pre = 0usize;
    while let Some((node, closing, depth)) = stack.pop() {
        if depth > budget::MAX_DOM_DEPTH
            || visited >= budget::MAX_DOM_NODES
            || out.len() >= budget::MAX_READABLE_TEXT_BYTES
        {
            break;
        }
        if !closing {
            visited += 1;
        }
        if let NodeData::Text { contents } = &node.data {
            let contents = contents.borrow();
            if pre > 0 {
                let remain = budget::MAX_READABLE_TEXT_BYTES.saturating_sub(out.len());
                let slice = &contents[..contents.floor_char_boundary(remain)];
                out.push_str(slice);
            } else {
                for c in contents.chars() {
                    if out.len() >= budget::MAX_READABLE_TEXT_BYTES {
                        break;
                    }
                    if c.is_whitespace() {
                        if !out.is_empty() && !out.ends_with([' ', '\n']) {
                            out.push(' ');
                        }
                    } else {
                        if quote > 0 && (out.is_empty() || out.ends_with('\n')) {
                            out.push_str(&">".repeat(quote.min(16)));
                            out.push(' ');
                        }
                        out.push(c);
                    }
                }
            }
            continue;
        }
        if let NodeData::Element { name, attrs, .. } = &node.data {
            let tag: &str = name.local.as_ref();
            let heading = match tag {
                "h1" => 1,
                "h2" => 2,
                "h3" => 3,
                "h4" => 4,
                "h5" => 5,
                "h6" => 6,
                _ => 0,
            };
            if closing
                && tag == "a"
                && let Some(href) = attrs
                    .borrow()
                    .iter()
                    .find(|attr| &*attr.name.local == "href")
                && !out.trim_end().ends_with(href.value.as_ref())
            {
                out.push_str(" (");
                out.push_str(&href.value);
                out.push(')');
            }
            if tag == "blockquote" {
                if closing {
                    quote = quote.saturating_sub(1);
                } else {
                    quote += 1;
                }
            }
            if tag == "pre" {
                if closing {
                    pre = pre.saturating_sub(1);
                } else {
                    pre += 1;
                }
            }
            if heading > 0
                || matches!(tag, "p" | "div" | "blockquote" | "pre" | "li" | "tr" | "hr")
                || (!closing && tag == "br")
            {
                while out.ends_with(' ') {
                    out.pop();
                }
                let lines = if heading > 0 || matches!(tag, "p" | "blockquote" | "pre") {
                    2
                } else {
                    1
                };
                if !out.is_empty() {
                    let trailing = out.chars().rev().take_while(|c| *c == '\n').count();
                    for _ in trailing..lines {
                        out.push('\n');
                    }
                    if tag == "br" && trailing > 0 {
                        out.push('\n');
                    }
                }
            }
            if !closing && (heading > 0 || tag == "li") {
                if quote > 0 {
                    out.push_str(&">".repeat(quote.min(16)));
                    out.push(' ');
                }
                if heading > 0 {
                    out.push_str(&"#".repeat(heading));
                    out.push(' ');
                } else {
                    out.push_str("- ");
                }
            }
            if closing && matches!(tag, "td" | "th") {
                out.push(' ');
            }
        }
        if !closing {
            stack.push((node.clone(), true, depth));
            stack.extend(
                node.children
                    .borrow()
                    .iter()
                    .rev()
                    .cloned()
                    .map(|child| (child, false, depth + 1)),
            );
        }
    }
    out.trim().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HTML: &[u8] = include_bytes!("../tests/fixtures/html.eml");

    #[test]
    fn decodes_utf8_gbk_and_four_byte_gb18030() {
        let plain = parse_mail(include_bytes!("../tests/fixtures/plain.eml")).unwrap();
        assert_eq!(plain.subject.as_deref(), Some("你好"));
        assert_eq!(plain.sender_name.as_deref(), Some("Café"));
        assert_eq!(
            plain.readable_text.trim_end(),
            "Hello 你好.\n\nSecond paragraph."
        );
        assert!(!plain.has_rich_html);
        let gbk = parse_mail(include_bytes!("../tests/fixtures/gbk.eml")).unwrap();
        assert_eq!(gbk.subject.as_deref(), Some("中文主题"));
        assert_eq!(gbk.sender_name.as_deref(), Some("张三"));
        assert_eq!(gbk.readable_text.trim(), "中文正文");
        let gb18030 = parse_mail(include_bytes!("../tests/fixtures/gb18030.eml")).unwrap();
        assert_eq!(gb18030.subject.as_deref(), Some("𠀀正文"));
        assert_eq!(gb18030.readable_text.trim(), "𠀀正文");
    }

    #[test]
    fn preserves_plain_preference_and_decoded_attachment_part() {
        let fixture = include_bytes!("../tests/fixtures/attachment.eml");
        let mail = parse_mail(fixture).unwrap();
        assert_eq!(mail.readable_text.trim(), "Preferred plain content.");
        assert!(mail.has_rich_html);
        assert!(mail.html.as_deref().unwrap().contains("Alternate 你好."));
        let [attachment] = mail.attachments.as_slice() else {
            panic!("expected one attachment")
        };
        assert_eq!(attachment.filename.as_deref(), Some("报告.bin"));
        assert_eq!(attachment.mime_type, "application/octet-stream");
        assert_eq!(attachment.size_bytes, 4);
        let parsed = MessageParser::default().parse(fixture).unwrap();
        let part = parsed
            .attachments()
            .find(|part| part.id() == attachment.content_index)
            .unwrap();
        assert_eq!(part.decoded().as_ref(), &[0, 1, 2, 255]);
    }

    #[test]
    fn filters_html_and_blocks_active_content() {
        let mail = parse_mail(HTML).unwrap();
        assert!(mail.plain_text.is_none() && mail.has_rich_html);
        for expected in [
            "# Overview & notes",
            "### Details",
            "First paragraph\nSecond line",
            "> Quoted reply",
            "Document (https://example.com/doc)",
        ] {
            assert!(mail.readable_text.contains(expected), "missing {expected}");
        }
        assert!(!mail.readable_text.contains("marker"));
        let offline = browser::Preview::mail(&mail).unwrap().render(&[]).unwrap();
        for unwanted in [
            "tracking.invalid",
            "marker",
            "javascript:",
            "file://",
            "<script",
            "<form",
            "onerror",
            "<iframe",
            "http-equiv=\"refresh\"",
            "https://example.com/photo",
        ] {
            assert!(!offline.contains(unwanted), "unexpected {unwanted}");
        }
        assert!(offline.contains("Overview &amp; notes"));
    }
}
