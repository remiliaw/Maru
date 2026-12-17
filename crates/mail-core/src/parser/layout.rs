//! Inert input for the desktop HTML layout engine. Resource names in the output
//! are local indices. The renderer has no URL or filesystem resolver.
use super::{
    InlineImage, MailLink,
    budget::{self, BudgetReason, CssBudget, ImagePixelBudget},
    css_urls, dom, media, remote, srcset, vector, web_url,
};
use markup5ever_rcdom::{Handle, NodeData};
use std::{fmt::Write, ops::Range};

const MAX_LAYOUT_IMAGES: usize = budget::MAX_LAYOUT_IMAGES;

#[derive(Debug)]
pub struct LayoutImage {
    pub alt: String,
    pub part: Option<u32>,
    pub remote: Option<String>,
    pub intrinsic: (u32, u32),
    pub raster: Option<vector::Raster>,
    pub svg: Option<vector::ResponsiveSvg>,
}

#[derive(Debug, Default)]
pub struct LayoutMarkup {
    pub html: String,
    pub images: Vec<LayoutImage>,
    /// One entry for each anchor occurrence, including repeated destinations.
    pub links: Vec<usize>,
    resources: Vec<(Range<usize>, usize)>,
    color_schemes: Vec<(Range<usize>, bool)>,
}

impl LayoutMarkup {
    // Offsets come from our serializer, never from a search through user text.
    fn resource(&mut self, prefix: &str, index: usize) {
        let start = self.html.len();
        let _ = write!(self.html, "{prefix}{index}");
        self.resources.push((start..self.html.len(), index));
    }

    /// Supply only previously decoded pixels. The returned page has no external
    /// image URLs and is scoped to this message and its current image grants.
    pub fn offline_html(
        &self,
        dark: bool,
        inline: &[InlineImage],
        remote: &[super::RemotePicture],
    ) -> Option<String> {
        use base64::prelude::{BASE64_STANDARD, Engine as _};
        use image::ImageEncoder;
        const MAX_BYTES: usize = budget::MAX_OFFLINE_HTML_BYTES;
        let mut result = String::with_capacity(self.html.len());
        // Store offsets, not a second copy of each data URL. No cross-message cache.
        let mut encoded = std::collections::HashMap::<_, Range<usize>>::new();
        let mut end = 0;
        let mut schemes = self.color_schemes.iter().peekable();
        for (span, index) in &self.resources {
            while let Some((range, night)) = schemes.next_if(|(r, _)| r.start < span.start) {
                result.push_str(&self.html[end..range.start]);
                result.push_str(if dark == *night {
                    "(min-width:0px)"
                } else {
                    "(max-width:0px)"
                });
                end = range.end;
            }
            result.push_str(&self.html[end..span.start]);
            if result.ends_with(" src=\"") {
                result.truncate(result.len() - 6);
                let _ = write!(result, " data-maru-image=\"{index}\" src=\"");
            }
            end = span.end;
            let item = self.images.get(*index)?;
            let key = (item.part, item.remote.as_deref());
            if item.raster.is_none()
                && let Some(range) = encoded.get(&key)
            {
                if result.len() + range.len() > MAX_BYTES {
                    return None;
                }
                result.extend_from_within(range.clone());
                continue;
            }
            let unassociated;
            let pixels = if let Some(svg) = &item.raster {
                let mut rgba = svg.premultiplied_rgba.clone();
                for pixel in rgba.as_chunks_mut::<4>().0 {
                    let alpha = u32::from(pixel[3]);
                    if let Some(alpha) = std::num::NonZeroU32::new(alpha) {
                        for c in &mut pixel[..3] {
                            *c = ((u32::from(*c) * 255 + alpha.get() / 2) / alpha).min(255) as u8;
                        }
                    }
                }
                unassociated = rgba;
                Some((svg.width, svg.height, unassociated.as_slice()))
            } else if let Some(part) = item.part {
                inline
                    .iter()
                    .find(|i| i.part == part && i.is_valid())
                    .map(|i| (i.width, i.height, i.rgba.as_slice()))
            } else {
                remote
                    .iter()
                    .find(|i| Some(&i.url) == item.remote.as_ref())
                    .map(|i| (i.width, i.height, i.rgba.as_slice()))
            };
            if let Some((width, height, rgba)) = pixels {
                if width == 0
                    || height == 0
                    || u64::from(width) * u64::from(height) > 2_097_152
                    || rgba.len() != width as usize * height as usize * 4
                {
                    return None;
                }
                let mut png = Vec::new();
                image::codecs::png::PngEncoder::new(&mut png)
                    .write_image(rgba, width, height, image::ExtendedColorType::Rgba8)
                    .ok()?;
                let start = result.len();
                result.push_str("data:image/png;base64,");
                BASE64_STANDARD.encode_string(png, &mut result);
                if item.raster.is_none() {
                    encoded.insert(key, start..result.len());
                }
            } else {
                result.push_str("about:blank");
            }
            if result.len() > MAX_BYTES {
                return None;
            }
        }
        for (range, night) in schemes {
            result.push_str(&self.html[end..range.start]);
            result.push_str(if dark == *night {
                "(min-width:0px)"
            } else {
                "(max-width:0px)"
            });
            end = range.end;
        }
        result.push_str(&self.html[end..]);
        Some(result)
    }

    /// Keep plain text inert while using the same DPI-aware viewport as HTML.
    pub fn plain_text(text: &str) -> Self {
        let mut doc = Self::default();
        doc.html.push_str("<style>body{margin:12px;font-size:14px;line-height:1.5;white-space:pre-wrap;overflow-wrap:anywhere} @media ");
        let start = doc.html.len();
        doc.html.push_str("(prefers-color-scheme:dark)");
        doc.color_schemes.push((start..doc.html.len(), true));
        doc.html
            .push_str("{body{background:#1d1d1d;color:#efefef}}</style><body>");
        escape(&mut doc.html, text);
        doc.html.push_str("</body>");
        doc
    }
}

pub(super) fn escape(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\0' => (),
            _ => out.push(c),
        }
    }
}

fn layout_image(source: &str, alt: String, images: &[InlineImage]) -> LayoutImage {
    let inline = media::content_id(source).and_then(|id| {
        images
            .iter()
            .find(|image| image.content_id.as_deref() == Some(&id) && image.is_valid())
    });
    LayoutImage {
        alt,
        part: inline.map(|image| image.part),
        intrinsic: inline.map_or((0, 0), InlineImage::intrinsic_size),
        remote: remote::image_url(source).map(String::from),
        raster: None,
        svg: None,
    }
}

pub(super) fn allows_background_attribute(tag: &str) -> bool {
    matches!(tag, "body" | "table" | "td" | "th")
}

fn register_background(
    source: &str,
    assets: &mut Vec<LayoutImage>,
    images: &[InlineImage],
) -> Option<usize> {
    if assets.len() >= MAX_LAYOUT_IMAGES {
        return None;
    }
    let image = layout_image(source, String::new(), images);
    if image.part.is_none() && image.remote.is_none() {
        return None;
    }
    let index = assets.len();
    assets.push(image);
    Some(index)
}

fn write_css(
    doc: &mut LayoutMarkup,
    css: &str,
    images: &[InlineImage],
    attribute: bool,
    css_budget: &mut CssBudget,
) -> Result<(), BudgetReason> {
    let append = if attribute { escape } else { String::push_str };
    let mut end = 0;
    css_urls::visit_values_budgeted(css, attribute, css_budget, |span, value| {
        append(&mut doc.html, &css[end..span.start]);
        end = span.end;
        match value {
            css_urls::CssValue::Url(url) => {
                if let Some(index) = register_background(url, &mut doc.images, images) {
                    append(&mut doc.html, "url(\"");
                    doc.resource("maru-background-", index);
                    append(&mut doc.html, "\")");
                } else {
                    doc.html.push_str("none");
                }
            }
            css_urls::CssValue::ColorScheme(dark) => {
                let start = doc.html.len();
                append(&mut doc.html, &css[span]);
                doc.color_schemes.push((start..doc.html.len(), dark));
            }
        }
    })?;
    append(&mut doc.html, &css[end..]);
    Ok(())
}

fn write_srcset(doc: &mut LayoutMarkup, raw: &str, alt: &str, images: &[InlineImage]) -> bool {
    let mut first = true;
    for (url, value, descriptor) in srcset::candidates(raw) {
        if doc.images.len() >= MAX_LAYOUT_IMAGES {
            break;
        }
        let asset = layout_image(url, alt.chars().take(160).collect(), images);
        if asset.part.is_none() && asset.remote.is_none() {
            continue;
        }
        if first {
            doc.html.push_str(" srcset=\"");
            first = false;
        } else {
            doc.html.push(',');
        }
        doc.resource("maru-image-", doc.images.len());
        let _ = write!(doc.html, " {value}{descriptor}");
        doc.images.push(asset);
    }
    if !first {
        doc.html.push('"');
    }
    !first
}

pub(super) const MAX_HTML_BYTES: usize = budget::MAX_HTML_BYTES;

pub fn layout_markup(
    html: &str,
    images: &[InlineImage],
    links: &[MailLink],
) -> Option<LayoutMarkup> {
    if html.len() > MAX_HTML_BYTES {
        return None;
    }
    from_tree(&dom(html), images, links)
}

pub(super) fn from_tree(
    tree: &super::RcDom,
    images: &[InlineImage],
    links: &[MailLink],
) -> Option<LayoutMarkup> {
    let mut pixel_budget = ImagePixelBudget::default();
    from_tree_budgeted(tree, images, links, &mut pixel_budget)
        .ok()
        .map(|(doc, _)| doc)
}

pub(super) fn from_tree_budgeted(
    tree: &super::RcDom,
    images: &[InlineImage],
    links: &[MailLink],
    pixel_budget: &mut ImagePixelBudget,
) -> Result<(LayoutMarkup, u64), BudgetReason> {
    let mut doc = LayoutMarkup::default();
    let mut pending: Vec<(Handle, bool, usize, bool)> =
        vec![(tree.document.clone(), false, 0, false)];
    let mut count = 0usize;
    let mut vector_budget = vector::SvgRasterBudget::default();
    let mut css_budget = CssBudget::default();
    let start_pixels = pixel_budget.used();
    while let Some((node, closing, depth, css)) = pending.pop() {
        if depth > budget::MAX_LAYOUT_DOM_DEPTH {
            return Err(BudgetReason::HtmlDepthExceeded);
        }
        if count > budget::MAX_DOM_NODES {
            return Err(BudgetReason::HtmlNodeCountExceeded);
        }
        if doc.html.len() > budget::MAX_LAYOUT_OUTPUT_BYTES {
            return Err(BudgetReason::LayoutOutputTooLarge);
        }
        count += usize::from(!closing);
        let mut children_css = false;
        match &node.data {
            NodeData::Document => (),
            NodeData::Text { contents } => {
                if css {
                    write_css(&mut doc, &contents.borrow(), images, false, &mut css_budget)?;
                } else {
                    escape(&mut doc.html, &contents.borrow());
                }
                continue;
            }
            NodeData::Element { name, attrs, .. } => {
                let tag = name.local.as_ref();
                if !matches!(
                    tag,
                    "html"
                        | "head"
                        | "style"
                        | "body"
                        | "div"
                        | "center"
                        | "p"
                        | "span"
                        | "a"
                        | "img"
                        | "video"
                        | "svg"
                        | "picture"
                        | "source"
                        | "br"
                        | "wbr"
                        | "hr"
                        | "table"
                        | "thead"
                        | "tbody"
                        | "tfoot"
                        | "tr"
                        | "th"
                        | "td"
                        | "col"
                        | "colgroup"
                        | "caption"
                        | "ol"
                        | "ul"
                        | "li"
                        | "h1"
                        | "h2"
                        | "h3"
                        | "h4"
                        | "h5"
                        | "h6"
                        | "font"
                        | "b"
                        | "strong"
                        | "i"
                        | "em"
                        | "u"
                        | "strike"
                        | "s"
                        | "small"
                        | "big"
                        | "sub"
                        | "sup"
                        | "pre"
                        | "code"
                        | "kbd"
                        | "samp"
                        | "tt"
                        | "var"
                        | "cite"
                        | "dfn"
                        | "abbr"
                        | "acronym"
                        | "mark"
                        | "time"
                        | "data"
                        | "ins"
                        | "del"
                        | "address"
                        | "menu"
                        | "label"
                        | "output"
                        | "blockquote"
                        | "header"
                        | "footer"
                        | "section"
                        | "article"
                        | "main"
                        | "nav"
                        | "aside"
                        | "figure"
                        | "figcaption"
                        | "dl"
                        | "dt"
                        | "dd"
                ) {
                    // Discard active subtrees. Unwrap unknown formatting tags without
                    // copying the tag name or any of its attributes.
                    if !matches!(
                        tag,
                        "script"
                            | "link"
                            | "meta"
                            | "base"
                            | "title"
                            | "iframe"
                            | "noscript"
                            | "object"
                            | "embed"
                            | "input"
                            | "template"
                            | "textarea"
                            | "select"
                            | "audio"
                            | "canvas"
                            | "math"
                            | "xmp"
                            | "noembed"
                    ) {
                        pending.extend(
                            node.children
                                .borrow()
                                .iter()
                                .rev()
                                .map(|child| (child.clone(), false, depth + 1, false)),
                        );
                    }
                    continue;
                }
                if closing {
                    let _ = write!(doc.html, "</{tag}>");
                    continue;
                }
                let a = attrs.borrow();
                let value = |key: &str| {
                    a.iter()
                        .find(|v| &*v.name.local == key)
                        .map_or("", |v| v.value.as_ref())
                };
                let embedded_media = matches!(tag, "video" | "svg");
                if (tag == "img" || embedded_media) && super::invisible(&node) {
                    continue;
                }
                if tag == "source" {
                    let media = value("media");
                    if media.len() <= 1024
                        && srcset::supported_source_type(value("type"))
                        && let Some(parent) = srcset::picture_parent(&node)
                    {
                        let alt = parent
                            .children
                            .borrow()
                            .iter()
                            .skip_while(|child| !std::rc::Rc::ptr_eq(child, &node))
                            .find_map(|child| match &child.data {
                                NodeData::Element { name, attrs, .. } if &*name.local == "img" => {
                                    Some(
                                        attrs
                                            .borrow()
                                            .iter()
                                            .find(|attr| &*attr.name.local == "alt")
                                            .map_or_else(String::new, |attr| {
                                                attr.value.to_string()
                                            }),
                                    )
                                }
                                _ => None,
                            })
                            .unwrap_or_default();
                        let start = doc.html.len();
                        doc.html.push_str("<source");
                        if write_srcset(&mut doc, value("srcset"), &alt, images) {
                            for (attr, text) in [
                                ("media", media),
                                ("sizes", value("sizes")),
                                ("width", value("width")),
                                ("height", value("height")),
                            ] {
                                if !text.is_empty() && text.len() <= 1024 {
                                    let _ = write!(doc.html, " {attr}=\"");
                                    if matches!(attr, "media" | "sizes") {
                                        write_css(&mut doc, text, images, true, &mut css_budget)?;
                                    } else {
                                        escape(&mut doc.html, text);
                                    }
                                    doc.html.push('"');
                                }
                            }
                            doc.html.push('>');
                        } else {
                            doc.html.truncate(start);
                        }
                    }
                    continue;
                }
                // SVG and video are inert stills. Emit the final tag before expanding data URLs.
                let output_tag = if embedded_media { "img" } else { tag };
                let _ = write!(doc.html, "<{output_tag}");
                if allows_background_attribute(tag)
                    && let Some(index) =
                        register_background(value("background"), &mut doc.images, images)
                {
                    doc.html.push_str(" background=\"");
                    doc.resource("maru-background-", index);
                    doc.html.push('"');
                }
                for attr in a.iter() {
                    let key = attr.name.local.as_ref();
                    if matches!(
                        key,
                        "style"
                            | "class"
                            | "id"
                            | "width"
                            | "height"
                            | "align"
                            | "valign"
                            | "cellpadding"
                            | "cellspacing"
                            | "border"
                            | "color"
                            | "bgcolor"
                            | "face"
                            | "size"
                            | "dir"
                            | "lang"
                            | "start"
                            | "type"
                            | "nowrap"
                            | "hidden"
                            | "alt"
                    ) || matches!(
                        (tag, key),
                        ("abbr" | "acronym", "title")
                            | ("time" | "ins" | "del", "datetime")
                            | ("data", "value")
                    ) {
                        let _ = write!(doc.html, " {key}=\"");
                        if key == "style" {
                            write_css(&mut doc, &attr.value, images, true, &mut css_budget)?;
                        } else if tag == "img" && key == "alt" {
                            let alt: String = attr.value.chars().take(160).collect();
                            escape(&mut doc.html, &alt);
                        } else {
                            escape(&mut doc.html, &attr.value);
                        }
                        doc.html.push('"');
                    } else if matches!(key, "colspan" | "rowspan" | "span") {
                        let span = attr.value.parse::<u16>().unwrap_or(1).clamp(1, 32);
                        let _ = write!(doc.html, " {key}=\"{span}\"");
                    }
                }
                if tag == "a"
                    && let Some(url) = web_url(value("href"))
                    && let Some(index) = links.iter().position(|link| link.url == url.as_str())
                {
                    let anchor = doc.links.len();
                    if anchor >= budget::MAX_LAYOUT_ANCHORS {
                        return Err(BudgetReason::HtmlNodeCountExceeded);
                    }
                    let _ = write!(
                        doc.html,
                        " href=\"#mail-link-{anchor}\" data-maru-anchor=\"{anchor}\""
                    );
                    doc.links.push(index);
                }
                if tag == "img" || embedded_media {
                    let index = doc.images.len();
                    if index >= MAX_LAYOUT_IMAGES {
                        return Err(BudgetReason::HtmlNodeCountExceeded);
                    }
                    let (source, alt) = match tag {
                        "video" => (value("poster"), "视频"),
                        "svg" => ("", "矢量图"),
                        _ => (value("src"), value("alt")),
                    };
                    let alt: String = if embedded_media {
                        [value("alt"), value("aria-label"), value("title"), alt]
                            .into_iter()
                            .find(|label| !label.trim().is_empty())
                            .unwrap_or_default()
                            .chars()
                            .take(160)
                            .collect()
                    } else {
                        alt.chars().take(160).collect()
                    };
                    let mut asset = layout_image(source, alt, images);
                    if tag == "svg"
                        && let Some((intrinsic, raster, svg)) =
                            vector_budget.read_with_pixel_budget(&node, pixel_budget)
                    {
                        asset.intrinsic = intrinsic;
                        asset.raster = Some(raster);
                        asset.svg = Some(svg);
                    }
                    doc.images.push(asset);
                    doc.html.push_str(" src=\"");
                    doc.resource("maru-image-", index);
                    doc.html.push('"');
                    // The layout engine sees the tag and a local image ID only.
                    if embedded_media {
                        doc.html.push('>');
                        continue;
                    }
                    write_srcset(&mut doc, value("srcset"), value("alt"), images);
                    let sizes = value("sizes");
                    if !sizes.is_empty() && sizes.len() <= 1024 {
                        doc.html.push_str(" sizes=\"");
                        write_css(&mut doc, sizes, images, true, &mut css_budget)?;
                        doc.html.push('"');
                    }
                }
                doc.html.push('>');
                if matches!(tag, "img" | "br" | "wbr" | "hr" | "col") {
                    continue;
                }
                pending.push((node.clone(), true, depth, false));
                children_css = tag == "style";
            }
            _ => continue,
        }
        let children = node.children.borrow();
        if count.saturating_add(children.len()) > budget::MAX_DOM_NODES.saturating_add(64) {
            return Err(BudgetReason::HtmlNodeCountExceeded);
        }
        pending.extend(
            children
                .iter()
                .rev()
                .map(|c| (c.clone(), false, depth + 1, children_css)),
        );
    }
    let svg_pixels = pixel_budget.used().saturating_sub(start_pixels);
    Ok((doc, svg_pixels))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_tree_preserves_link_order_and_fallbacks() {
        let html =
            r#"<a href="https://example.org/a">A</a><a href="https://example.org/a">again</a>"#;
        let plain = Some("https://example.org/b");
        let (links, doc) = super::super::prepare_reader(plain, Some(html), &[]);
        assert_eq!(links, super::super::mail_links(plain, Some(html)));
        assert_eq!(links.len(), 2);
        let doc = doc.unwrap();
        assert_eq!(doc.links, [0, 0]);
        assert_eq!(doc.html, layout_markup(html, &[], &links).unwrap().html);
        let large = format!("{html}{}", " ".repeat(MAX_HTML_BYTES));
        let (fallback_links, fallback) = super::super::prepare_reader(plain, Some(&large), &[]);
        assert_eq!(fallback_links, links);
        assert!(fallback.is_none());
        let (plain_links, text) = super::super::prepare_reader(plain, None, &[]);
        assert_eq!(plain_links, links[1..]);
        assert!(text.is_none());
    }

    #[test]
    fn repeated_images_keep_separate_indices_and_pixel_sources() {
        let html = r#"<img src="https://example.org/a"><img src="https://example.org/b"><img src="https://example.org/a">"#;
        let doc = layout_markup(html, &[], &[]).unwrap();
        let picture = |id, color| super::super::RemotePicture {
            url: format!("https://example.org/{id}"),
            width: 1,
            height: 1,
            original_size: (1, 1),
            rgba: vec![color, 0, 0, 255],
        };
        let page = doc
            .offline_html(false, &[], &[picture("a", 0), picture("b", 255)])
            .unwrap();
        let urls: Vec<_> = page
            .split('"')
            .filter(|s| s.starts_with("data:image/"))
            .collect();
        assert_eq!(urls.len(), 3);
        assert_eq!(urls[0], urls[2]);
        assert_ne!(urls[0], urls[1]);
        for index in 0..3 {
            assert!(page.contains(&format!(r#"data-maru-image="{index}""#)));
        }
        assert_eq!(
            doc.offline_html(false, &[], &[])
                .unwrap()
                .matches("about:blank")
                .count(),
            3
        );
    }

    #[test]
    fn unstyled_html_and_plain_text_have_offline_pages() {
        let html =
            layout_markup("<custom-element><p>Simple</p></custom-element>", &[], &[]).unwrap();
        assert!(
            html.offline_html(false, &[], &[])
                .unwrap()
                .contains("<p>Simple</p>")
        );
        let text = LayoutMarkup::plain_text("<script>test</script>\n& next");
        let page = text.offline_html(true, &[], &[]).unwrap();
        assert!(page.contains("&lt;script&gt;test&lt;/script&gt;\n&amp; next"));
        assert!(page.contains("(min-width:0px)"));
    }

    #[test]
    fn offline_resources_are_scoped_to_decoded_pixels() {
        let html = r#"<style>@media(prefers-color-scheme:dark){p{background-image:url(https://example.org/a)}}</style>
        <p>maru-image-1</p><img src="https://example.org/a" srcset="https://example.org/b 2x">
        <table background="https://example.org/a"></table><script>alert(1)</script>"#;
        let doc = layout_markup(html, &[], &[]).unwrap();
        let blocked = doc.offline_html(true, &[], &[]).unwrap();
        assert!(blocked.contains("maru-image-1</p>"));
        assert!(blocked.contains("min-width:0px"));
        assert!(
            !blocked.contains("https://")
                && !blocked.contains("data:image")
                && !blocked.contains("alert")
        );
        let picture = super::super::RemotePicture {
            url: "https://example.org/a".into(),
            width: 1,
            height: 1,
            original_size: (1, 1),
            rgba: vec![0, 255, 0, 255],
        };
        let allowed = doc.offline_html(false, &[], &[picture]).unwrap();
        assert_eq!(allowed.matches("data:image/png;base64,").count(), 3);
        assert!(allowed.contains("about:blank 2x"));
        assert!(allowed.contains("max-width:0px"));
        assert_eq!(blocked, doc.offline_html(true, &[], &[]).unwrap());
    }

    #[test]
    fn semantic_text_keeps_selectors_and_inert_metadata() {
        let html = r#"<style>time[datetime]{color:red} data[value]{font-weight:bold}</style>
            <address>Customer support</address><time datetime="2026-12-08">Delivery</time>
            <abbr title="Tracking &amp; Status" onmouseover="run()">ID</abbr>
            <data value="42">42</data><del>Old</del><ins>New</ins>
            <kbd>Enter</kbd><mark>Important</mark><label for="danger">Label</label>
            <p>ABCDEFGHI<wbr>JKLMNOPQR</p>"#;
        let doc = layout_markup(html, &[], &[]).unwrap();
        assert!(doc.html.contains(r#"<time datetime="2026-12-08">"#));
        assert!(doc.html.contains(r#"<abbr title="Tracking &amp; Status">"#));
        assert!(doc.html.contains(r#"<data value="42">"#));
        assert!(doc.html.contains("<kbd>Enter</kbd><mark>Important</mark>"));
        assert!(doc.html.contains("<p>ABCDEFGHI<wbr>JKLMNOPQR</p>"));
        assert!(!doc.html.contains("run()") && !doc.html.contains("for="));
    }

    #[test]
    fn embedded_media_keeps_surrounding_css_and_has_no_active_sources() {
        let html = r#"<style>.card video{width:240px}.card svg{height:24px}</style>
          <div class="card"><video poster="https://example.org/poster.png" width="320"
          src="https://example.org/play.mp4" autoplay onplay="run()">
          <source src="https://example.org/other.mp4"></video>
          <svg width="24" aria-label="Brand"><script>run()</script>
          <image href="https://example.org/vector.png"/></svg>
          <p>News continues below</p></div>"#;
        let doc = layout_markup(html, &[], &[]).unwrap();
        assert!(doc.html.contains(".card video{width:240px}"));
        assert!(doc.html.contains(r#"<img width="320" src="maru-image-0">"#));
        assert!(doc.html.contains(r#"<img width="24" src="maru-image-1">"#));
        assert!(doc.html.contains("<p>News continues below</p>"));
        for stripped in [
            "https:", "run()", "autoplay", "<source", "<script", "<image",
        ] {
            assert!(!doc.html.contains(stripped));
        }
        assert_eq!(doc.images.len(), 2);
        assert_eq!(
            doc.images[0].remote.as_deref(),
            Some("https://example.org/poster.png")
        );
        assert_eq!(doc.images[1].alt, "Brand");
        assert!(doc.images[1].remote.is_none());
        assert!(doc.images[1].raster.is_none());
    }

    #[test]
    fn svg_raster_preserves_local_gradients_and_ignores_external_images() {
        let html = r##"<svg width="64" height="32" viewBox="0 0 64 32">
            <defs><linearGradient id="h"><stop stop-color="#f00"/>
            <stop offset="1" stop-color="#00f"/></linearGradient></defs>
            <rect width="48" height="32" fill="url(#h)"/>
            <image href="file:///private.png" x="48" width="16" height="32"/>
            </svg><p>Below the logo</p>"##;
        let doc = layout_markup(html, &[], &[]).unwrap();
        let image = &doc.images[0];
        assert_eq!(image.intrinsic, (64, 32));
        let raster = image.raster.as_ref().unwrap();
        assert_eq!((raster.width, raster.height), (128, 64));
        let pixel = |x: usize| {
            let offset = (32 * raster.width as usize + x) * 4;
            &raster.premultiplied_rgba[offset..offset + 4]
        };
        assert!(pixel(8)[0] > pixel(8)[2]);
        assert!(pixel(88)[2] > pixel(88)[0]);
        assert_eq!(pixel(112), [0, 0, 0, 0]);
        assert!(!doc.html.contains("private.png") && !doc.html.contains("linearGradient"));
    }

    #[test]
    fn svg_reuses_symbol_instances_and_keeps_references_inside_the_image() {
        let html = r##"<svg width="64" height="24" viewBox="0 0 64 24">
            <defs><symbol id="badge" viewBox="0 0 8 8"><rect width="8" height="8"/></symbol>
            <g id="pair"><use href="#badge" width="12" height="12" fill="#800040"/>
            <use xlink:href="#badge" x="14" width="12" height="12" fill="#204080"/></g></defs>
            <use href="#pair" xlink:href="#ignored" x="4" y="3"/>
            <use href="file:///tmp/image.svg#badge" x="32" y="3" width="12" height="12"/>
            </svg><p>Below the logo</p>"##;
        let doc = layout_markup(html, &[], &[]).unwrap();
        let raster = doc.images[0].raster.as_ref().unwrap();
        let pixel = |x: usize| {
            let offset = (12 * raster.width as usize + x) * 4;
            &raster.premultiplied_rgba[offset..offset + 4]
        };
        assert_eq!(pixel(16), [128, 0, 64, 255]);
        assert_eq!(pixel(45), [32, 64, 128, 255]);
        assert_eq!(pixel(75), [0, 0, 0, 0]);
        assert!(!doc.html.contains("<use") && !doc.html.contains("file:"));
    }

    #[test]
    fn svg_uses_its_own_aspect_ratio_rules_in_a_new_viewport() {
        let mut budget = vector::SvgRasterBudget::default();
        for (mode, top, bottom) in [
            ("xMidYMid meet", 0, 0),
            ("xMinYMin meet", 255, 0),
            ("xMaxYMax meet", 0, 255),
            ("xMidYMid slice", 255, 255),
            ("none", 255, 255),
        ] {
            let html = format!(
                r#"<svg height="20" width="40" viewBox="0 0 40 20" preserveAspectRatio="{mode}">
                <rect width="40" height="20" fill="red"/></svg>"#
            );
            let doc = layout_markup(&html, &[], &[]).unwrap();
            let svg = doc.images[0].svg.as_ref().unwrap();
            assert!(budget.render_viewport(svg, (40., 20.)).is_none());
            let bitmap = budget.render_viewport(svg, (40., 40.)).unwrap();
            assert_eq!((bitmap.width, bitmap.height), (80, 80));
            let alpha = |y: usize| bitmap.premultiplied_rgba[(y * 80 + 40) * 4 + 3];
            assert_eq!(alpha(10), top, "{mode}");
            assert_eq!(alpha(35).max(alpha(45)), 255, "{mode}");
            assert_eq!(alpha(70), bottom, "{mode}");
        }
    }

    #[test]
    fn cyclic_and_oversized_use_expansion_keep_the_surrounding_message() {
        let cyclic = r##"<svg width="32" height="32"><defs>
            <g id="a"><use href="#b"/></g><g id="b"><use href="#a"/></g>
            </defs><use href="#a"/></svg>"##
            .to_owned();
        let mut crowded =
            r#"<svg width="32" height="32"><defs><rect id="n0" width="2" height="2"/>"#.to_owned();
        for i in 1..7 {
            let previous = i - 1;
            let _ = write!(crowded, "<g id=\"n{i}\">");
            crowded.push_str(&format!("<use href=\"#n{previous}\"/>").repeat(4));
            crowded.push_str("</g>");
        }
        crowded.push_str(r##"</defs><use href="#n6"/></svg>"##);
        for svg in [cyclic, crowded] {
            let doc = layout_markup(&(svg + "<p>Message continues</p>"), &[], &[]).unwrap();
            assert!(doc.images[0].raster.is_none());
            assert!(doc.html.contains("<p>Message continues</p>"));
        }
    }

    #[test]
    fn svg_with_oversized_compositing_layer_keeps_the_rest_of_the_mail() {
        let html = r#"<svg width="512" height="512" viewBox="0 0 512 512">
            <g opacity=".5"><rect width="4000" height="4000" fill="red"/></g>
            </svg><p>Message continues</p>"#;
        let doc = layout_markup(html, &[], &[]).unwrap();
        assert!(doc.images[0].raster.is_none());
        assert!(doc.html.contains("<p>Message continues</p>"));
    }

    #[test]
    fn legacy_background_attributes_use_local_asset_ids() {
        let html = r#"<body background="https://example.org/paper.png">
          <table background="file:///private"><tr>
          <td background="https://example.org/cells.png">Visible text</td>
          </tr></table><span background="https://example.org/ignored.png">Text</span></body>"#;
        let doc = layout_markup(html, &[], &[]).unwrap();
        assert_eq!(doc.images.len(), 2);
        assert!(
            doc.html
                .contains(r#"<body background="maru-background-0">"#)
        );
        assert!(doc.html.contains(r#"<td background="maru-background-1">"#));
        assert!(!doc.html.contains("file:"));
        assert!(!doc.html.contains("ignored.png"));
    }

    #[test]
    fn stylesheet_urls_are_decoded_and_replaced_with_local_background_indices() {
        let html = r#"<style>@media(max-width:600px){.hero{background:url("https://example.org/a(1).png") center} .bad{background:url(file:///private)} }</style>
          <div class=hero style="background-image:u\72l(https://example.org/banner.png)">Newsletter</div>"#;
        let doc = layout_markup(html, &[], &[]).unwrap();
        assert_eq!(doc.images.len(), 2);
        assert_eq!(
            doc.images[0].remote.as_deref(),
            Some("https://example.org/a(1).png")
        );
        assert_eq!(
            doc.images[1].remote.as_deref(),
            Some("https://example.org/banner.png")
        );
        assert!(doc.html.contains("maru-background-0"));
        assert!(doc.html.contains("maru-background-1"));
        assert!(!doc.html.contains("file:"));
        assert!(!doc.html.contains("https:"));
    }

    #[test]
    fn markup_keeps_layout_and_replaces_interactive_resources_with_indices() {
        let html = r#"<style>.shell{width:90%}</style><table class=shell cellpadding=0><tr><td>
          <script>window.location='other'</script><img src='file:///private' onerror='other()'>
          <a href='https://example.org/news'><img src='https://example.org/asset.png' alt='Header'></a>
          <img width=1 src='https://example.org/tiny'></td></tr></table>"#;
        let links = super::super::mail_links(None, Some(html));
        let doc = layout_markup(html, &[], &links).unwrap();
        assert!(doc.html.contains(".shell{width:90%}") && doc.html.contains("cellpadding=\"0\""));
        assert!(
            !doc.html.contains("other")
                && !doc.html.contains("file:")
                && !doc.html.contains("https:")
        );
        assert_eq!(doc.links, [0]);
        assert_eq!(doc.images.len(), 2);
        assert!(doc.images[0].remote.is_none());
        assert_eq!(
            doc.images[1].remote.as_deref(),
            Some("https://example.org/asset.png")
        );
    }
}
