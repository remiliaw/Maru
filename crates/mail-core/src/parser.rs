//! MIME decoding and native/browser views of untrusted mail.
#[cfg(windows)]
mod browser_launch;
mod css_urls;
mod layout;
mod media;
mod remote;
mod srcset;
mod vector;
pub use layout::{LayoutImage, LayoutMarkup, layout_markup};
pub use media::{InlineImage, MailLink, mail_links, web_url};
pub use remote::{RemotePicture, fetch_remote_pictures, fetch_remote_pictures_while};
pub use vector::{Raster as SvgRaster, SvgRasterBudget};

use std::{
    collections::VecDeque,
    io::{self, Write},
    path::PathBuf,
};

use ammonia::{Builder, UrlRelative};
use html5ever::{parse_document, serialize, tendril::TendrilSink};
use mail_parser::{MessageParser, PartKind};
use markup5ever_rcdom::{Handle, NodeData, RcDom, SerializableHandle};
use tempfile::NamedTempFile;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("无法解析 MIME 邮件")]
    InvalidMessage,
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
    pub attachments: Vec<ParsedAttachment>,
}

pub fn parse_mail(raw: &[u8]) -> Result<ParsedMail, ParseError> {
    let message = MessageParser::default()
        .parse(raw)
        .ok_or(ParseError::InvalidMessage)?;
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
    let body = |kind: PartKind<'_>| {
        let parts: Vec<_> = (if matches!(kind, PartKind::Html) {
            message.html_body().collect::<Vec<_>>()
        } else {
            message.text_body().collect()
        })
        .into_iter()
        .filter(|part| {
            matches!(
                (part.kind(), &kind),
                (PartKind::Text, PartKind::Text) | (PartKind::Html, PartKind::Html)
            )
        })
        .filter_map(|part| part.text())
        .filter(|text| !text.trim().is_empty())
        .collect();
        (!parts.is_empty()).then(|| parts.join("\n\n"))
    };
    let plain_text = body(PartKind::Text);
    let html = body(PartKind::Html);
    let readable_text = if let Some(text) = &plain_text {
        text.replace("\r\n", "\n").replace('\r', "\n")
    } else if let Some(html) = &html {
        readable_html(&sanitize(html, false)?)
    } else {
        String::new()
    };
    let attachments = message
        .attachments()
        .map(|part| ParsedAttachment {
            filename: part.attachment_name().map(str::to_owned),
            mime_type: part
                .content_type()
                .and_then(|kind| Some(format!("{}/{}", kind.ctype(), kind.subtype()?)))
                .unwrap_or_else(|| "application/octet-stream".into()),
            size_bytes: part.decoded_len() as u64,
            size_estimated: false,
            content_index: part.id(),
        })
        .collect();
    let inline_images = media::inline_images(&message, html.as_deref());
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
        html,
        readable_text,
        attachments,
    })
}

/// Collect link targets and prepare layout from the same HTML tree.
pub fn prepare_reader(
    plain: Option<&str>,
    html: Option<&str>,
    images: &[InlineImage],
) -> (Vec<MailLink>, Option<LayoutMarkup>) {
    let Some(html) = html else {
        return (mail_links(plain, None), None);
    };
    let tree = dom(html);
    let links = media::links_from_tree(plain, Some(&tree));
    let markup = (html.len() <= layout::MAX_HTML_BYTES)
        .then(|| layout::from_tree(&tree, images, &links))
        .flatten();
    (links, markup)
}

fn dom(html: &str) -> RcDom {
    parse_document(RcDom::default(), Default::default()).one(html)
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
        "style" => attr.value.split(';').any(|rule| {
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
        }),
        _ => false,
    })
}

fn sanitize(html: &str, allow_remote_images: bool) -> Result<String, ParseError> {
    let tree = dom(html);
    let mut pending = vec![tree.document.clone()];
    while let Some(node) = pending.pop() {
        let mut children = node.children.borrow_mut();
        children.retain(|child| !invisible(child));
        pending.extend(children.iter().cloned());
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
            .chain(allow_remote_images.then_some("img"))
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
        .tag_attributes([("a", ["href"].into()), ("img", ["src", "alt"].into())].into())
        .url_schemes(["http", "https", "mailto"].into())
        .url_relative(UrlRelative::Deny)
        .attribute_filter(|element, attribute, value| {
            if element == "img"
                && attribute == "src"
                && !ammonia::Url::parse(value)
                    .is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
            {
                return None;
            }
            Some(value.into())
        });
    Ok(builder.clean_from_reader(visible.as_slice())?.to_string())
}

fn readable_html(html: &str) -> String {
    // Explicit traversal keeps deeply nested input off the call stack.
    let tree = dom(html);
    let mut stack = vec![(tree.document.clone(), false)];
    let mut out = String::new();
    let mut quote = 0;
    let mut pre = 0;
    while let Some((node, closing)) = stack.pop() {
        if let NodeData::Text { contents } = &node.data {
            let contents = contents.borrow();
            if pre > 0 {
                out.push_str(&contents);
            } else {
                for c in contents.chars() {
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
                if closing { quote -= 1 } else { quote += 1 }
            }
            if tag == "pre" {
                if closing { pre -= 1 } else { pre += 1 }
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
            stack.push((node.clone(), true));
            stack.extend(
                node.children
                    .borrow()
                    .iter()
                    .rev()
                    .cloned()
                    .map(|child| (child, false)),
            );
        }
    }
    out.trim().into()
}

/// Own one for the application's lifetime. Dropping it removes the exported files.
#[derive(Default)]
pub struct HtmlExports {
    files: VecDeque<NamedTempFile>,
}

impl HtmlExports {
    /// Remote image loading is opt-in. Tiny and explicitly hidden images are
    /// discarded even when loading ordinary remote images is enabled.
    pub fn export_sanitized_html_to_temp(
        &mut self,
        mail: &ParsedMail,
        allow_remote_images: bool,
    ) -> Result<PathBuf, ParseError> {
        let html = sanitize(
            mail.html.as_deref().ok_or(ParseError::NoHtml)?,
            allow_remote_images,
        )?;
        let mut file = tempfile::Builder::new()
            .prefix("maru-mail-")
            .suffix(".html")
            .tempfile()?;
        let images = if allow_remote_images {
            " img-src https: http:;"
        } else {
            ""
        };
        write!(
            file,
            "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';{images}\"><title>Maru Mail</title><style>body{{max-width:72ch;margin:2rem auto;padding:0 1rem;font:1rem/1.6 system-ui;overflow-wrap:anywhere}}img{{max-width:100%;height:auto}}blockquote{{border-inline-start:3px solid #888;margin-inline:0;padding-inline:1rem}}pre{{white-space:pre-wrap}}</style></head><body>{html}</body></html>"
        )?;
        file.flush()?;
        Ok(self.retain(file))
    }

    fn retain(&mut self, file: NamedTempFile) -> PathBuf {
        let path = file.path().to_owned();
        const RETAINED_EXPORTS: usize = 12;
        if self.files.len() == RETAINED_EXPORTS {
            self.files.pop_front();
        }
        self.files.push_back(file);
        path
    }

    pub fn export_inline_image_to_temp(
        &mut self,
        thumbnail: &InlineImage,
    ) -> Result<PathBuf, ParseError> {
        use image::ImageEncoder as _;
        if !thumbnail.is_valid() {
            return Err(ParseError::InvalidMessage);
        }
        let mut file = tempfile::Builder::new()
            .prefix("maru-inline-")
            .suffix(".png")
            .tempfile()?;
        image::codecs::png::PngEncoder::new(&mut file)
            .write_image(
                &thumbnail.rgba,
                thumbnail.width,
                thumbnail.height,
                image::ExtendedColorType::Rgba8,
            )
            .map_err(io::Error::other)?;
        file.flush()?;
        Ok(self.retain(file))
    }

    pub fn open_image(&mut self, thumbnail: &InlineImage) -> Result<(), ParseError> {
        open::that_detached(self.export_inline_image_to_temp(thumbnail)?)?;
        Ok(())
    }

    pub fn open_in_browser(
        &mut self,
        mail: &ParsedMail,
        allow_remote_images: bool,
    ) -> Result<(), ParseError> {
        open::that(self.export_sanitized_html_to_temp(mail, allow_remote_images)?)?;
        Ok(())
    }

    pub fn open_browser_preview(&mut self, mail: &ParsedMail) -> Result<(), ParseError> {
        let path = self.export_browser_preview(mail)?;
        #[cfg(windows)]
        let result = browser_launch::open_preview(&path);
        #[cfg(not(windows))]
        let result = open::that_detached(&path);
        result.map_err(ParseError::Browser)
    }

    fn export_browser_preview(&mut self, mail: &ParsedMail) -> Result<PathBuf, ParseError> {
        use base64::prelude::{BASE64_STANDARD, Engine as _};

        let original = mail.html.as_deref().ok_or(ParseError::NoHtml)?;
        let offline = BASE64_STANDARD.encode(sanitize(original, false)?);
        let with_images = BASE64_STANDARD.encode(sanitize(original, true)?);
        let original = BASE64_STANDARD.encode(original);
        let mut file = tempfile::Builder::new()
            .prefix("maru-mail-")
            .suffix(".html")
            .tempfile()?;
        // The Base64 alphabet cannot close the inert script element or add HTML.
        write!(
            file,
            "{}<script type=\"text/plain\" id=\"mail-payload\">{offline}\n{with_images}\n{original}</script>\n</body></html>",
            include_str!("parser/browser_preview.html"),
        )?;
        file.flush()?;
        Ok(self.retain(file))
    }
}

#[cfg(test)]
#[test]
fn browser_preview_inerts_original_until_opt_in() {
    use base64::prelude::{BASE64_STANDARD, Engine as _};

    let mail = parse_mail(
        b"Subject: fixture\r\nContent-Type: text/html\r\n\r\n<p onclick='alert(1)'>fixture</p><script>parent.postMessage('fixture', '*')</script><img src='https://example.test/image.png'>",
    )
    .unwrap();
    let mut exports = HtmlExports::default();
    let path = exports.export_browser_preview(&mail).unwrap();
    let page = std::fs::read_to_string(&path).unwrap();
    assert!(!page.contains("parent.postMessage"));
    assert!(!page.contains("https://example.test/image.png"));
    let (_, data) = page.split_once("id=\"mail-payload\">").unwrap();
    let (data, _) = data.split_once("</script>").unwrap();
    let payloads: Vec<_> = data
        .lines()
        .map(|line| String::from_utf8(BASE64_STANDARD.decode(line).unwrap()).unwrap())
        .collect();
    assert_eq!(payloads.len(), 3);
    assert!(payloads[0].contains("<p>fixture</p>"));
    assert!(!payloads[0].contains("<img"));
    assert!(payloads[1].contains("https://example.test/image.png"));
    assert!(!payloads[1].contains("onclick"));
    assert!(!payloads[1].contains("<script"));
    assert_eq!(Some(payloads[2].as_str()), mail.html.as_deref());
    drop(exports);
    assert!(!path.exists());
}

#[cfg(test)]
#[test]
fn repeated_html_exports_bound_live_files() {
    let mail =
        parse_mail(b"Subject: fixture\r\nContent-Type: text/html\r\n\r\n<p>fixture</p>").unwrap();
    let mut exports = HtmlExports::default();
    let first = exports.export_sanitized_html_to_temp(&mail, false).unwrap();
    let paths: Vec<_> = (0..30)
        .map(|_| exports.export_sanitized_html_to_temp(&mail, false).unwrap())
        .collect();
    assert!(!first.exists());
    assert_eq!(paths.iter().filter(|path| path.exists()).count(), 12);
    drop(exports);
    assert!(paths.iter().all(|path| !path.exists()));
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
    fn filters_html_and_reclaims_exported_files() {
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
        let mut exports = HtmlExports::default();
        let offline = exports.export_sanitized_html_to_temp(&mail, false).unwrap();
        let online = exports.export_sanitized_html_to_temp(&mail, true).unwrap();
        for path in [&offline, &online] {
            let contents = std::fs::read_to_string(path).unwrap();
            for unwanted in [
                "tracking.invalid",
                "marker",
                "javascript:",
                "file://",
                "<script",
                "<form",
                "srcset",
                "onerror",
                "<iframe",
                "http-equiv=\"refresh\"",
            ] {
                assert!(!contents.contains(unwanted), "unexpected {unwanted}");
            }
            assert!(contents.contains("default-src 'none'"));
        }
        assert!(!std::fs::read_to_string(&offline).unwrap().contains("<img"));
        assert!(
            std::fs::read_to_string(&online)
                .unwrap()
                .contains("<img src=\"https://example.com/photo\"")
        );
        drop(exports);
        assert!(!offline.exists() && !online.exists());
    }
}
