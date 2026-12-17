use image::{ImageFormat, ImageReader, Limits};
use mail_parser::Message;
use markup5ever_rcdom::NodeData;
use std::{
    collections::{HashMap, HashSet},
    io::Cursor,
};
use url::Url;

use crate::security::{LinkRisk, LinkWarning, analyze_link};

use super::{budget, dom, invisible};

const MAX_IMAGES: usize = budget::MAX_INLINE_IMAGES;
const THUMB_WIDTH: u32 = 160;
const THUMB_HEIGHT: u32 = 100;
pub(super) const MAX_COMPRESSED: usize = budget::MAX_IMAGE_COMPRESSED_BYTES;
const MAX_SIDE: u32 = budget::MAX_IMAGE_SIDE;
const MAX_PIXELS: u64 = budget::MAX_SINGLE_IMAGE_PIXELS;
const MAX_LINKS: usize = budget::MAX_LINKS;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineImage {
    pub part: u32,
    pub content_id: Option<String>,
    pub label: String,
    pub width: u32,
    pub height: u32,
    pub original_size: Option<(u32, u32)>,
    pub rgba: Vec<u8>,
}

impl InlineImage {
    pub fn intrinsic_size(&self) -> (u32, u32) {
        self.original_size
            .filter(|&(w, h)| (2..=MAX_SIDE).contains(&w) && (2..=MAX_SIDE).contains(&h))
            .unwrap_or((self.width, self.height))
    }

    pub fn is_valid(&self) -> bool {
        (1..=THUMB_WIDTH).contains(&self.width)
            && (1..=THUMB_HEIGHT).contains(&self.height)
            && (self.width * self.height * 4) as usize == self.rgba.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailLink {
    pub host: String,
    pub unicode_host: String,
    pub url: String,
    pub display_text: String,
    pub risk: LinkRisk,
    pub warnings: Vec<LinkWarning>,
}

impl MailLink {
    pub fn from_url(url: &Url, anchor_text: Option<&str>) -> Option<Self> {
        let analysis = analyze_link(url, anchor_text)?;
        Some(Self {
            host: analysis.ascii_host,
            unicode_host: analysis.unicode_host,
            url: url.as_str().to_owned(),
            display_text: analysis.display_text,
            risk: analysis.risk,
            warnings: analysis.warnings,
        })
    }

    pub fn has_text_mismatch(&self) -> bool {
        self.warnings
            .iter()
            .any(|warning| matches!(warning, LinkWarning::TextDomainMismatch { .. }))
    }

    pub fn risk_level(&self) -> u8 {
        match self.risk {
            LinkRisk::Normal => 0,
            LinkRisk::Caution => 1,
            LinkRisk::High => 2,
        }
    }

    pub fn badge_label(&self) -> &'static str {
        if self.has_text_mismatch() {
            return "域名不符";
        }
        if self
            .warnings
            .iter()
            .any(|w| matches!(w, LinkWarning::HomographIdn { .. }))
        {
            return "同形域名";
        }
        if self.warnings.contains(&LinkWarning::IpLiteralHost) {
            return "IP 地址";
        }
        if self.warnings.contains(&LinkWarning::HiddenOrBidiText) {
            return "文本异常";
        }
        if self.warnings.contains(&LinkWarning::SuspiciousSubdomain) {
            return "可疑子域";
        }
        if self.warnings.contains(&LinkWarning::InsecureHttp) {
            return "明文 HTTP";
        }
        if self
            .warnings
            .iter()
            .any(|w| matches!(w, LinkWarning::NonStandardPort { .. }))
        {
            return "非标准端口";
        }
        if self
            .warnings
            .iter()
            .any(|w| matches!(w, LinkWarning::PunycodeIdn { .. }))
        {
            return "国际化域名";
        }
        ""
    }

    pub fn warning_messages(&self) -> Vec<String> {
        self.warnings
            .iter()
            .map(|warning| match warning {
                LinkWarning::TextDomainMismatch {
                    claimed_domain,
                    actual_domain,
                } => format!(
                    "链接显示文字声称指向 {claimed_domain}，实际目标域名为 {actual_domain}，疑似钓鱼欺骗。"
                ),
                LinkWarning::HomographIdn {
                    ascii_host,
                    unicode_host,
                } => format!(
                    "目标域名（{unicode_host}）存在 Unicode 同形字符仿冒风险，真实 Punycode 域名为 {ascii_host}。"
                ),
                LinkWarning::PunycodeIdn {
                    ascii_host,
                    unicode_host,
                } => format!(
                    "目标为国际化域名（{unicode_host}），真实 Punycode 域名为 {ascii_host}。"
                ),
                LinkWarning::IpLiteralHost => {
                    "链接直接使用 IP 地址而非规范域名，常用于钓鱼或绕过域名识别。".into()
                }
                LinkWarning::InsecureHttp => {
                    "链接使用未加密的明文 HTTP 协议，传输内容可能被窃听或篡改。".into()
                }
                LinkWarning::NonStandardPort { port } => {
                    format!("链接使用非标准网络端口（:{port}），请确认访问服务是否可信。")
                }
                LinkWarning::SuspiciousSubdomain => {
                    "目标域名的子域结构异常或内嵌了其他域名后缀，请仔细核对主域名。".into()
                }
                LinkWarning::HiddenOrBidiText => {
                    "链接显示文字包含隐藏或方向控制字符（BiDi/RLO），已强制净化，请警惕伪装。".into()
                }
            })
            .collect()
    }

    pub(super) fn merge_occurrence(&mut self, other: Self) {
        let other_mismatch = other.has_text_mismatch();
        let self_mismatch = self.has_text_mismatch();
        self.risk = self.risk.max(other.risk);
        for warning in other.warnings {
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
        }
        if (other_mismatch && !self_mismatch)
            || (self.display_text.is_empty() && !other.display_text.is_empty())
        {
            self.display_text = other.display_text;
        }
    }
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

fn html_values(tree: &super::RcDom, tag: &str, attribute: &str, limit: usize) -> Vec<String> {
    let mut nodes = vec![(tree.document.clone(), 0usize)];
    let mut visited = 0usize;
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    while let Some((node, depth)) = nodes.pop() {
        if depth > budget::MAX_DOM_DEPTH || visited >= budget::MAX_DOM_NODES {
            break;
        }
        visited += 1;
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
        nodes.extend(
            node.children
                .borrow()
                .iter()
                .rev()
                .map(|child| (child.clone(), depth + 1)),
        );
    }
    values
}

fn collect_anchor_text(root: &super::Handle) -> String {
    let mut text = String::new();
    let mut visited = 0usize;
    let mut stack: Vec<(super::Handle, usize)> = root
        .children
        .borrow()
        .iter()
        .rev()
        .map(|child| (child.clone(), 1usize))
        .collect();
    while let Some((node, depth)) = stack.pop() {
        if depth > budget::MAX_ANCHOR_TEXT_DEPTH || visited >= budget::MAX_ANCHOR_TEXT_NODES {
            break;
        }
        visited += 1;
        if invisible(&node) {
            continue;
        }
        match &node.data {
            NodeData::Text { contents } => {
                let raw = contents.borrow();
                for ch in raw.chars() {
                    if ch.is_whitespace() {
                        if !text.is_empty() && !text.ends_with(' ') {
                            text.push(' ');
                        }
                    } else {
                        text.push(ch);
                    }
                    if text.chars().count() >= 256 {
                        return text.trim().to_owned();
                    }
                }
            }
            NodeData::Element { name, .. } => {
                if matches!(
                    name.local.as_ref(),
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
                stack.extend(
                    node.children
                        .borrow()
                        .iter()
                        .rev()
                        .map(|child| (child.clone(), depth + 1)),
                );
            }
            _ => {}
        }
    }
    text.trim().to_owned()
}

fn html_anchors(tree: &super::RcDom, limit: usize) -> Vec<(String, String)> {
    let mut nodes = vec![(tree.document.clone(), 0usize)];
    let mut visited = 0usize;
    let mut values = Vec::new();
    while let Some((node, depth)) = nodes.pop() {
        if depth > budget::MAX_DOM_DEPTH || visited >= budget::MAX_DOM_NODES {
            break;
        }
        visited += 1;
        if invisible(&node) {
            continue;
        }
        if let NodeData::Element { name, attrs, .. } = &node.data {
            let tag = name.local.as_ref();
            if matches!(
                tag,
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
            if tag == "a"
                && let Some(value) = attrs
                    .borrow()
                    .iter()
                    .find(|attr| &*attr.name.local == "href")
            {
                let href = value.value.to_string();
                if href.len() <= 8192 {
                    let anchor_text = collect_anchor_text(&node);
                    values.push((href, anchor_text));
                    if values.len() >= limit {
                        break;
                    }
                }
            }
        }
        nodes.extend(
            node.children
                .borrow()
                .iter()
                .rev()
                .map(|child| (child.clone(), depth + 1)),
        );
    }
    values
}

pub fn mail_links(plain: Option<&str>, html: Option<&str>) -> Vec<MailLink> {
    let plain = plain.map(|text| {
        if text.len() > budget::MAX_PLAIN_TEXT_BYTES {
            &text[..text.floor_char_boundary(budget::MAX_PLAIN_TEXT_BYTES)]
        } else {
            text
        }
    });
    let html = html.map(|raw| {
        let bounded = if raw.len() > budget::MAX_HTML_BYTES {
            &raw[..raw.floor_char_boundary(budget::MAX_HTML_BYTES)]
        } else {
            raw
        };
        dom(bounded)
    });
    links_from_tree(plain, html.as_ref())
}

pub(super) fn links_from_tree(plain: Option<&str>, tree: Option<&super::RcDom>) -> Vec<MailLink> {
    let html = tree.map_or_else(Vec::new, |html| html_anchors(html, MAX_LINKS * 4));
    let plain = plain.into_iter().flat_map(|text| {
        text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '“' | '”'))
    });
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

    let mut links: Vec<MailLink> = Vec::new();
    let mut index_by_url = HashMap::<String, usize>::new();

    for (href, text) in html {
        let Some(url) = web_url(&href) else {
            continue;
        };
        let Some(link) = MailLink::from_url(&url, Some(&text)) else {
            continue;
        };
        if let Some(&idx) = index_by_url.get(&link.url) {
            links[idx].merge_occurrence(link);
        } else if links.len() < MAX_LINKS {
            index_by_url.insert(link.url.clone(), links.len());
            links.push(link);
        }
    }

    for url in plain_urls {
        if links.len() >= MAX_LINKS {
            break;
        }
        if !index_by_url.contains_key(url.as_str())
            && let Some(link) = MailLink::from_url(&url, None)
        {
            index_by_url.insert(link.url.clone(), links.len());
            links.push(link);
        }
    }

    links
}

fn thumbnail(
    bytes: &[u8],
    pixel_budget: &mut budget::ImagePixelBudget,
) -> Option<(image::RgbaImage, (u32, u32))> {
    bounded_image_with_budget(bytes, THUMB_WIDTH, THUMB_HEIGHT, pixel_budget)
}

#[cfg(test)]
pub(super) fn bounded_image(
    bytes: &[u8],
    width_limit: u32,
    height_limit: u32,
) -> Option<(image::RgbaImage, (u32, u32))> {
    let mut budget = budget::ImagePixelBudget::default();
    bounded_image_with_budget(bytes, width_limit, height_limit, &mut budget)
}

pub(super) fn bounded_image_with_budget(
    bytes: &[u8],
    width_limit: u32,
    height_limit: u32,
    pixel_budget: &mut budget::ImagePixelBudget,
) -> Option<(image::RgbaImage, (u32, u32))> {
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
    let total_pixels = u64::from(width) * u64::from(height);
    if width < 2 || height < 2 || width > MAX_SIDE || height > MAX_SIDE || total_pixels > MAX_PIXELS
    {
        return None;
    }
    if !pixel_budget.try_consume(total_pixels) {
        return None;
    }
    let mut reader = reader();
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(budget::MAX_IMAGE_DECODER_ALLOC_BYTES);
    reader.limits(limits);
    let decoded = reader.decode().ok()?;
    let pixels = if width > width_limit || height > height_limit {
        decoded.thumbnail(width_limit, height_limit).into_rgba8()
    } else {
        decoded.into_rgba8()
    };
    Some((pixels, (width, height)))
}

pub(super) fn inline_images_from_tree(
    message: &Message<'_>,
    tree: &super::RcDom,
    html_len: usize,
    pixel_budget: &mut budget::ImagePixelBudget,
) -> Vec<InlineImage> {
    let mut refs = html_values(tree, "img", "src", 128)
        .into_iter()
        .filter_map(|value| content_id(&value))
        .collect::<HashSet<_>>();
    if html_len <= budget::MAX_HTML_BYTES && refs.len() < budget::MAX_LAYOUT_IMAGES {
        let mut nodes = vec![(tree.document.clone(), 0usize)];
        let mut visited = 0usize;
        let mut css_budget = budget::CssBudget::default();
        while let Some((node, depth)) = nodes.pop() {
            if refs.len() >= budget::MAX_LAYOUT_IMAGES
                || depth > budget::MAX_DOM_DEPTH
                || visited >= budget::MAX_DOM_NODES
            {
                break;
            }
            visited += 1;
            if let NodeData::Element { name, attrs, .. } = &node.data {
                let attributes = attrs.borrow();
                let attribute = |key: &str| {
                    attributes
                        .iter()
                        .find(|attr| &*attr.name.local == key)
                        .map_or("", |attr| attr.value.as_ref())
                };
                if &*name.local == "video"
                    && !invisible(&node)
                    && let Some(id) = content_id(attribute("poster"))
                {
                    refs.insert(id);
                }
                if &*name.local == "img"
                    || (&*name.local == "source"
                        && super::srcset::supported_source_type(attribute("type"))
                        && super::srcset::picture_parent(&node).is_some())
                {
                    for (url, _, _) in super::srcset::candidates(attribute("srcset")) {
                        if refs.len() >= budget::MAX_LAYOUT_IMAGES {
                            break;
                        }
                        if let Some(id) = content_id(url) {
                            refs.insert(id);
                        }
                    }
                }
                if super::layout::allows_background_attribute(&name.local)
                    && let Some(background) = attributes
                        .iter()
                        .find(|attr| &*attr.name.local == "background")
                    && let Some(id) = content_id(&background.value)
                {
                    refs.insert(id);
                }
                let mut collect = |css: &str, inline: bool| {
                    let _ = super::css_urls::visit_values_budgeted(
                        css,
                        inline,
                        &mut css_budget,
                        |_, value| {
                            if refs.len() < budget::MAX_LAYOUT_IMAGES
                                && let super::css_urls::CssValue::Url(url) = value
                                && let Some(id) = content_id(url)
                            {
                                refs.insert(id);
                            }
                        },
                    );
                };
                for attr in attributes
                    .iter()
                    .filter(|attr| &*attr.name.local == "style")
                {
                    collect(&attr.value, true);
                }
                if &*name.local == "style" {
                    for child in node.children.borrow().iter() {
                        if let NodeData::Text { contents } = &child.data {
                            collect(&contents.borrow(), false);
                        }
                    }
                }
                if matches!(name.local.as_ref(), "video" | "svg") {
                    continue;
                }
            }
            nodes.extend(
                node.children
                    .borrow()
                    .iter()
                    .map(|child| (child.clone(), depth + 1)),
            );
        }
    }
    let mut seen = HashSet::new();
    message
        .parts()
        .take(budget::MAX_MIME_PARTS)
        .filter_map(|part| {
            let id = part.content_id()?;
            let id = crate::mail_headers::normalize_id(id)
                .unwrap_or_else(|| id.trim_matches(['<', '>']).to_owned());
            if !refs.contains(&id) || seen.contains(&id) || part.decoded_len() > MAX_COMPRESSED {
                return None;
            }
            let (image, original_size) = thumbnail(&part.decoded(), pixel_budget)?;
            seen.insert(id.clone());
            Some(InlineImage {
                part: part.id(),
                content_id: Some(id),
                label: part
                    .attachment_name()
                    .unwrap_or("内嵌图片")
                    .chars()
                    .take(96)
                    .collect(),
                width: image.width(),
                height: image.height(),
                original_size: Some(original_size),
                rgba: image.into_raw(),
            })
        })
        .take(MAX_IMAGES)
        .collect()
}

pub(super) fn content_id(src: &str) -> Option<String> {
    let (scheme, cid) = src.trim().split_once(':')?;
    if !scheme.eq_ignore_ascii_case("cid") {
        return None;
    }
    let cid = percent_encoding::percent_decode_str(cid)
        .decode_utf8()
        .ok()?;
    crate::mail_headers::normalize_id(&cid)
        .or_else(|| Some(cid.trim_matches(['<', '>']).to_owned()))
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
        raw.push_str("<style>.hero{background-image:url('cid:img0@example.test')}</style><section class=hero></section>");
        raw.push_str(
            "<table><tr><td background='cid:img1@example.test'>Legacy background</td></tr></table>",
        );
        raw.push_str("<picture><source type='image/png' srcset='cid:img2@example.test 1x'><img alt='Responsive cover'></picture>");
        raw.push_str(
            "<video poster='cid:img3@example.test' src='cid:unreferenced@example.test'></video>",
        );
        for index in 4..9 {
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
            && item.intrinsic_size() == (260, 180)
            && item.rgba.len() == (item.width * item.height * 4) as usize));
        let mut pixel_budget = budget::ImagePixelBudget::default();
        let encoded_small = STANDARD.decode(png(26, 18)).unwrap();
        let (small, size) = thumbnail(&encoded_small, &mut pixel_budget).unwrap();
        assert_eq!(small.dimensions(), size);
        assert!(thumbnail(&vec![0; MAX_COMPRESSED + 1], &mut pixel_budget).is_none());
        let first = &parsed.inline_images[0];
        let preview = crate::parser::browser::Preview::image(first).unwrap();
        let html = preview.render(&[]).unwrap();
        assert!(html.contains("data:image/png;base64,"));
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
        assert_eq!(links[0].unicode_host, "你好.example.test");
    }

    #[test]
    fn deduplication_retains_spoofed_anchor_text_and_risk_signals() {
        let html = r#"
            <a href="https://evil.example/verify">点击查看</a>
            <a href="https://evil.example/verify">https://bank.example/login</a>
            <a href="javascript:alert(1)">js</a>
            <a href="data:text/html,hi">data</a>
            <a href="ms-msdt:/id%20PCWDiagnostic">msdt</a>
            <a href="http://192.0.2.5:8080/auth">Login</a>
            <a href="https://[2001:db8::1]/login">IPv6</a>
        "#;
        let links = mail_links(None, Some(html));
        assert_eq!(links.len(), 3);
        assert_eq!(links[0].url, "https://evil.example/verify");
        assert!(links[0].has_text_mismatch());
        assert_eq!(links[0].risk, LinkRisk::High);
        assert_eq!(links[0].badge_label(), "域名不符");
        assert_eq!(links[0].display_text, "https://bank.example/login");

        assert_eq!(links[1].host, "192.0.2.5");
        assert_eq!(links[1].risk, LinkRisk::High);
        assert!(links[1].warnings.contains(&LinkWarning::IpLiteralHost));
        assert!(links[1].warnings.contains(&LinkWarning::InsecureHttp));
        assert!(
            links[1]
                .warnings
                .contains(&LinkWarning::NonStandardPort { port: 8080 })
        );

        assert_eq!(links[2].host, "[2001:db8::1]");
        assert_eq!(links[2].risk, LinkRisk::High);
        assert!(links[2].warnings.contains(&LinkWarning::IpLiteralHost));
    }
}
