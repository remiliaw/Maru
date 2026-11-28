use image::{ImageFormat, ImageReader, Limits};
use mail_parser::Message;
use markup5ever_rcdom::NodeData;
use std::{collections::HashSet, io::Cursor};
use url::Url;

use super::{dom, invisible};

const MAX_IMAGES: usize = 6;
const THUMB_WIDTH: u32 = 160;
const THUMB_HEIGHT: u32 = 100;
const MAX_COMPRESSED: usize = 2 * 1024 * 1024;
const MAX_SIDE: u32 = 3072;
const MAX_PIXELS: u64 = 4_000_000;
const MAX_LINKS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineImage {
    pub part: u32,
    pub label: String,
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl InlineImage {
    pub fn is_valid(&self) -> bool {
        (1..=THUMB_WIDTH).contains(&self.width)
            && (1..=THUMB_HEIGHT).contains(&self.height)
            && (self.width * self.height * 4) as usize == self.rgba.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailLink {
    pub host: String,
    pub url: String,
}

/// Keep the URL's canonical host (including IDNA ASCII) visible and reject userinfo.
pub fn web_url(value: &str) -> Option<Url> {
    let raw = value.trim();
    if raw.len() > 8192 || raw.chars().any(char::is_control) {
        return None;
    }
    let (scheme, _) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    (url.host().is_some() && url.username().is_empty() && url.password().is_none()).then_some(url)
}

fn html_values(html: &str, tag: &str, attribute: &str, limit: usize) -> Vec<String> {
    let tree = dom(html);
    let mut nodes = vec![tree.document.clone()];
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    while let Some(node) = nodes.pop() {
        if invisible(&node) {
            continue;
        }
        if let NodeData::Element { name, attrs, .. } = &node.data {
            let name = name.local.as_ref();
            if matches!(
                name,
                "script"
                    | "style"
                    | "iframe"
                    | "object"
                    | "embed"
                    | "noscript"
                    | "template"
                    | "svg"
                    | "math"
            ) {
                continue;
            }
            if name == tag
                && let Some(value) = attrs
                    .borrow()
                    .iter()
                    .find(|attr| &*attr.name.local == attribute)
            {
                let value = value.value.to_string();
                if value.len() <= 8192 && seen.insert(value.clone()) {
                    values.push(value);
                    if values.len() >= limit {
                        break;
                    }
                }
            }
        }
        nodes.extend(node.children.borrow().iter().rev().cloned());
    }
    values
}

pub fn mail_links(plain: Option<&str>, html: Option<&str>) -> Vec<MailLink> {
    let html = html.map_or_else(Vec::new, |html| {
        html_values(html, "a", "href", MAX_LINKS * 4)
    });
    let plain = plain.into_iter().flat_map(|text| {
        text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '“' | '”'))
    });
    let mut seen = HashSet::new();
    let plain_urls = plain.filter_map(|text| {
        let text = text.trim_matches(|c| matches!(c, '[' | ']' | ',' | '.' | '。' | '，'));
        let text = text.trim_start_matches('(');
        if text.len() > 8192 {
            return None;
        }
        let opens = text.bytes().filter(|b| *b == b'(').count();
        let closes = text.bytes().filter(|b| *b == b')').count();
        let trailing = text.bytes().rev().take_while(|b| *b == b')').count();
        web_url(&text[..text.len() - trailing.min(closes.saturating_sub(opens))])
    });
    html.iter()
        .filter_map(|text| web_url(text))
        .chain(plain_urls)
        .filter_map(|url| {
            let host = url.host_str()?.to_owned();
            let url: String = url.into();
            seen.insert(url.clone()).then_some(MailLink { host, url })
        })
        .take(MAX_LINKS)
        .collect()
}

fn thumbnail(bytes: &[u8]) -> Option<image::RgbaImage> {
    if bytes.len() > MAX_COMPRESSED {
        return None;
    }
    let format = image::guess_format(bytes).ok()?;
    if !matches!(
        format,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::Gif | ImageFormat::WebP
    ) {
        return None;
    }
    let reader = || ImageReader::with_format(Cursor::new(bytes), format);
    let (width, height) = reader().into_dimensions().ok()?;
    if width < 2
        || height < 2
        || width > MAX_SIDE
        || height > MAX_SIDE
        || u64::from(width) * u64::from(height) > MAX_PIXELS
    {
        return None;
    }
    let mut reader = reader();
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    Some(
        reader
            .decode()
            .ok()?
            .thumbnail(THUMB_WIDTH, THUMB_HEIGHT)
            .into_rgba8(),
    )
}

pub(super) fn inline_images(message: &Message<'_>, html: Option<&str>) -> Vec<InlineImage> {
    let Some(html) = html else { return vec![] };
    let refs = html_values(html, "img", "src", 128)
        .into_iter()
        .filter_map(|value| {
            let (scheme, cid) = value.trim().split_once(':')?;
            if !scheme.eq_ignore_ascii_case("cid") {
                return None;
            }
            let cid = percent_encoding::percent_decode_str(cid)
                .decode_utf8()
                .ok()?;
            super::super::mail_headers::normalize_id(&cid)
                .or_else(|| Some(cid.trim_matches(['<', '>']).to_owned()))
        })
        .collect::<HashSet<_>>();
    let mut seen = HashSet::new();
    message
        .parts()
        .filter_map(|part| {
            let id = part.content_id()?;
            let id = crate::mail_headers::normalize_id(id)
                .unwrap_or_else(|| id.trim_matches(['<', '>']).to_owned());
            if !refs.contains(&id) || seen.contains(&id) || part.decoded_len() > MAX_COMPRESSED {
                return None;
            }
            let image = thumbnail(&part.decoded())?;
            seen.insert(id);
            Some(InlineImage {
                part: part.id(),
                label: part
                    .attachment_name()
                    .unwrap_or("内嵌图片")
                    .chars()
                    .take(96)
                    .collect(),
                width: image.width(),
                height: image.height(),
                rgba: image.into_raw(),
            })
        })
        .take(MAX_IMAGES)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn png(width: u32, height: u32) -> String {
        let img = image::RgbaImage::from_pixel(width, height, image::Rgba([0, 92, 190, 255]));
        let mut bytes = Cursor::new(Vec::new());
        img.write_to(&mut bytes, ImageFormat::Png).unwrap();
        STANDARD.encode(bytes.into_inner())
    }

    #[test]
    fn cid_thumbnails_check_references_format_dimensions_and_count() {
        let valid = png(260, 180);
        let large = png(MAX_SIDE + 1, 2);
        let small = png(1, 1);
        let mut raw="MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=fixture\r\n\r\n--fixture\r\nContent-Type: text/html\r\n\r\n".to_owned();
        raw.push_str("<img src='https://remote.example.test/image'><img src='cid:too-large@example.test'><img src='cid:tiny@example.test'>");
        for index in 0..9 {
            raw.push_str(&format!("<img src='cid:img{index}%40example.test'>"));
        }
        raw.push_str("\r\n");
        for (id, data) in [
            ("too-large", large.as_str()),
            ("tiny", small.as_str()),
            ("unreferenced", valid.as_str()),
        ]
        .into_iter()
        .map(|(id, bytes)| (id.to_owned(), bytes))
        .chain((0..9).map(|index| (format!("img{index}"), valid.as_str())))
        {
            raw.push_str(&format!("--fixture\r\nContent-Type: image/png\r\nContent-ID: <{id}@example.test>\r\nContent-Transfer-Encoding: base64\r\n\r\n{data}\r\n"));
        }
        raw.push_str("--fixture--\r\n");
        let parsed = crate::parser::parse_mail(raw.as_bytes()).unwrap();
        assert_eq!(parsed.inline_images.len(), MAX_IMAGES);
        assert_eq!(parsed.inline_images[0].part, 5);
        assert!(parsed.inline_images.iter().all(|item| item.width <= 160
            && item.height <= 100
            && item.rgba.len() == (item.width * item.height * 4) as usize));
        assert!(thumbnail(&vec![0; MAX_COMPRESSED + 1]).is_none());
        let mut exports = crate::parser::HtmlExports::default();
        let first = &parsed.inline_images[0];
        let path = exports.export_inline_image_to_temp(first).unwrap();
        let pixels = image::open(&path).unwrap().into_rgba8();
        assert_eq!(pixels.as_raw(), &first.rgba);
        drop(exports);
        assert!(!path.exists());
    }

    #[test]
    fn links_display_the_canonical_host_and_reject_non_web_schemes_and_userinfo() {
        let links = mail_links(
            Some("visit https://plain.example.test/path"),
            Some(
                r#"<a href="https://example.com@other.example.test/">spoof</a>
            <a href="file:///test">local</a><a href="https://你好.example.test/p">idna</a>
            <a hidden href="http://hidden.example.test">hidden</a>"#,
            ),
        );
        assert_eq!(
            links
                .iter()
                .map(|link| link.host.as_str())
                .collect::<Vec<_>>(),
            ["xn--6qq79v.example.test", "plain.example.test"]
        );
    }
}
