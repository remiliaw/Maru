//! Rasterize inert SVG geometry without resolving files or embedded images.
use super::layout::escape;
use markup5ever_rcdom::{Handle, NodeData};
use resvg::{
    tiny_skia,
    usvg::{self, roxmltree},
};
use std::{collections::HashMap, fmt::Write, ops::Range};

const MAX_SIDE: f32 = 512.;
const MAX_SVG_BYTES: usize = 64 * 1024;
const MAX_ELEMENTS: usize = 320;
const MAX_EXPANDED_ELEMENTS: usize = 1024;
const MAX_EXPANDED_BYTES: usize = 256 * 1024;
const MAX_EXPANSION_DEPTH: usize = 24;
const MAX_LAYER_PIXELS: f32 = 2_000_000.;
const SVG_NS: &str = "http://www.w3.org/2000/svg";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";

#[derive(Debug)]
pub struct Raster {
    pub width: u32,
    pub height: u32,
    pub premultiplied_rgba: Vec<u8>,
}

#[derive(Debug)]
pub struct ResponsiveSvg {
    markup: String,
    size: (f32, f32),
    dimensions: [Option<Range<usize>>; 2],
}

pub struct SvgRasterBudget {
    attempts: usize,
    pixels: u32,
}

impl Default for SvgRasterBudget {
    fn default() -> Self {
        Self {
            attempts: super::budget::MAX_SVG_RASTERS,
            pixels: super::budget::MAX_SVG_TOTAL_PIXELS,
        }
    }
}

impl SvgRasterBudget {
    pub(super) fn read_with_pixel_budget(
        &mut self,
        root: &Handle,
        msg_pixels: &mut super::budget::ImagePixelBudget,
    ) -> Option<((u32, u32), Raster, ResponsiveSvg)> {
        self.attempts = self.attempts.checked_sub(1)?;
        if self.pixels == 0 {
            return None;
        }
        let mut markup = String::new();
        let mut elements = 0;
        write_node(root, &mut markup, &mut elements, 0)?;

        let xml = roxmltree::Document::parse(&markup).ok()?;
        check_use_expansion(&xml)?;
        let node = xml.root_element();
        let mut dimensions =
            ["width", "height"].map(|name| node.attribute_node(name).map(|attr| attr.range()));
        // Remove from right to left when generating a new viewport.
        dimensions
            .sort_by_key(|range| std::cmp::Reverse(range.as_ref().map_or(0, |range| range.start)));
        let tree = Self::tree(&xml)?;
        let size = tree.size();
        let raster = self.rasterize(&tree, Some(msg_pixels))?;
        Some((
            (
                size.width().round().clamp(1., 8192.) as u32,
                size.height().round().clamp(1., 8192.) as u32,
            ),
            raster,
            ResponsiveSvg {
                markup,
                size: (size.width(), size.height()),
                dimensions,
            },
        ))
    }

    pub fn render_viewport(
        &mut self,
        source: &ResponsiveSvg,
        (width, height): (f32, f32),
    ) -> Option<Raster> {
        if !(1. ..=8192.).contains(&width)
            || !(1. ..=8192.).contains(&height)
            || ((width - source.size.0).abs() < 0.5 && (height - source.size.1).abs() < 0.5)
        {
            return None;
        }
        self.attempts = self.attempts.checked_sub(1)?;
        if self.pixels == 0 {
            return None;
        }
        let mut markup = source.markup.clone();
        for dimensions in source.dimensions.iter().flatten() {
            markup.replace_range(dimensions.clone(), "");
        }
        markup.insert_str(4, &format!(" width=\"{width}\" height=\"{height}\""));
        let xml = roxmltree::Document::parse(&markup).ok()?;
        // Only the validated root dimensions have changed. References are identical.
        let tree = Self::tree(&xml)?;
        self.rasterize(&tree, None)
    }

    fn tree(xml: &roxmltree::Document<'_>) -> Option<usvg::Tree> {
        let options = usvg::Options {
            default_size: usvg::Size::from_wh(300., 150.)?,
            image_href_resolver: usvg::ImageHrefResolver {
                resolve_data: Box::new(|_, _, _| None),
                resolve_string: Box::new(|_, _| None),
            },
            ..Default::default()
        };
        usvg::Tree::from_xmltree(xml, &options).ok()
    }

    fn rasterize(
        &mut self,
        tree: &usvg::Tree,
        msg_pixels: Option<&mut super::budget::ImagePixelBudget>,
    ) -> Option<Raster> {
        if tree.root().children().is_empty() {
            return None;
        }
        let size = tree.size();
        if size.width().min(size.height()) < 1. {
            return None;
        }
        let scale = (MAX_SIDE / size.width().max(size.height())).min(2.);
        let width = (size.width() * scale).ceil().clamp(1., MAX_SIDE) as u32;
        let height = (size.height() * scale).ceil().clamp(1., MAX_SIDE) as u32;
        let pixels = self.pixels.checked_sub(width * height)?;
        let mut pixmap = tiny_skia::Pixmap::new(width, height)?;
        let transform = tiny_skia::Transform::from_scale(
            width as f32 / size.width(),
            height as f32 / size.height(),
        );
        if tree
            .clip_paths()
            .iter()
            .any(|clip| clip.clip_path().is_some() || has_nested_clip(clip.root()))
        {
            return None;
        }
        let mut layer_budget = MAX_LAYER_PIXELS;
        budget_layers(
            tree.root(),
            transform,
            width as f32,
            height as f32,
            &mut layer_budget,
        )?;
        if let Some(budget) = msg_pixels
            && !budget.try_consume(u64::from(width) * u64::from(height))
        {
            return None;
        }
        resvg::render(tree, transform, &mut pixmap.as_mut());
        self.pixels = pixels;
        Some(Raster {
            width,
            height,
            premultiplied_rgba: pixmap.take(),
        })
    }
}

fn fragment_id(href: &str) -> Option<&str> {
    let id = href.strip_prefix('#')?;
    (!id.is_empty()
        && id.len() <= 256
        && id
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
    .then_some(id)
}

fn check_use_expansion(xml: &roxmltree::Document<'_>) -> Option<()> {
    if !xml
        .descendants()
        .any(|node| node.has_tag_name((SVG_NS, "use")))
    {
        return Some(());
    }
    let mut ids = HashMap::new();
    for node in xml.descendants() {
        if let Some(id) = node.attribute("id") {
            ids.entry(id).or_insert(node);
        }
    }
    let mut budget = (MAX_EXPANDED_ELEMENTS, MAX_EXPANDED_BYTES);
    check_expanded_node(xml.root_element(), &ids, &mut budget, 0)
}

fn check_expanded_node<'a, 'input: 'a>(
    node: roxmltree::Node<'a, 'input>,
    ids: &HashMap<&'a str, roxmltree::Node<'a, 'input>>,
    budget: &mut (usize, usize),
    depth: usize,
) -> Option<()> {
    if depth > MAX_EXPANSION_DEPTH {
        return None;
    }
    budget.0 = budget.0.checked_sub(1)?;
    let bytes = node.attributes().map(|attr| attr.value().len()).sum();
    budget.1 = budget.1.checked_sub(bytes)?;
    // Walk each instance as the renderer will, including references in definitions.
    if node.has_tag_name((SVG_NS, "use"))
        && let Some(target) = node
            .attribute("href")
            .and_then(fragment_id)
            .and_then(|id| ids.get(id))
    {
        check_expanded_node(*target, ids, budget, depth + 1)?;
    }
    for child in node.children().filter(roxmltree::Node::is_element) {
        check_expanded_node(child, ids, budget, depth + 1)?;
    }
    Some(())
}

fn has_nested_clip(group: &usvg::Group) -> bool {
    group.clip_path().is_some()
        || group
            .children()
            .iter()
            .any(|node| matches!(node, usvg::Node::Group(group) if has_nested_clip(group)))
}

fn budget_layers(
    group: &usvg::Group,
    scale: tiny_skia::Transform,
    width: f32,
    height: f32,
    available: &mut f32,
) -> Option<()> {
    if group.should_isolate() {
        let bounds = group.abs_layer_bounding_box();
        // resvg allows a layer to extend up to five times the output on either axis.
        let w = (bounds.width() * scale.sx + 6.).min(5. * width);
        let h = (bounds.height() * scale.sy + 6.).min(5. * height);
        let passes = if group.clip_path().is_some() { 3. } else { 1. };
        *available -= w * h * passes;
        if *available < 0. {
            return None;
        }
    }
    for node in group.children() {
        if let usvg::Node::Group(group) = node {
            budget_layers(group, scale, width, height, available)?;
        }
    }
    Some(())
}

fn write_node(node: &Handle, out: &mut String, elements: &mut usize, depth: usize) -> Option<()> {
    let NodeData::Element { name, attrs, .. } = &node.data else {
        return Some(());
    };
    let tag = name.local.as_ref();
    if &*name.ns != SVG_NS
        || !matches!(
            tag,
            "svg"
                | "g"
                | "defs"
                | "symbol"
                | "use"
                | "path"
                | "rect"
                | "circle"
                | "ellipse"
                | "line"
                | "polyline"
                | "polygon"
                | "linearGradient"
                | "radialGradient"
                | "stop"
                | "clipPath"
                | "style"
        )
    {
        return Some(());
    }
    *elements += 1;
    if depth > 12 || *elements > MAX_ELEMENTS || out.len() > MAX_SVG_BYTES {
        return None;
    }
    let _ = write!(out, "<{tag}");
    if depth == 0 {
        let _ = write!(out, " xmlns=\"{SVG_NS}\"");
    }
    let attrs = attrs.borrow();
    if matches!(tag, "use" | "linearGradient" | "radialGradient") {
        let attribute = |namespace| {
            attrs
                .iter()
                .find(|attr| &*attr.name.local == "href" && &*attr.name.ns == namespace)
        };
        if let Some(id) = attribute("")
            .or_else(|| attribute(XLINK_NS))
            .and_then(|attr| fragment_id(&attr.value))
        {
            out.push_str(" href=\"#");
            escape(out, id);
            out.push('"');
        }
    }
    for attr in attrs.iter() {
        let key = attr.name.local.as_ref();
        if attr.name.prefix.is_none()
            && matches!(
                key,
                "id" | "class"
                    | "style"
                    | "x"
                    | "y"
                    | "width"
                    | "height"
                    | "viewBox"
                    | "preserveAspectRatio"
                    | "d"
                    | "points"
                    | "transform"
                    | "x1"
                    | "x2"
                    | "y1"
                    | "y2"
                    | "cx"
                    | "cy"
                    | "r"
                    | "rx"
                    | "ry"
                    | "fx"
                    | "fy"
                    | "fr"
                    | "fill"
                    | "fill-rule"
                    | "fill-opacity"
                    | "stroke"
                    | "stroke-width"
                    | "stroke-opacity"
                    | "stroke-linecap"
                    | "stroke-linejoin"
                    | "stroke-miterlimit"
                    | "opacity"
                    | "display"
                    | "visibility"
                    | "color"
                    | "clip-path"
                    | "clip-rule"
                    | "clipPathUnits"
                    | "gradientUnits"
                    | "gradientTransform"
                    | "spreadMethod"
                    | "offset"
                    | "stop-color"
                    | "stop-opacity"
            )
        {
            if out.len() + attr.value.len() > MAX_SVG_BYTES {
                return None;
            }
            let _ = write!(out, " {key}=\"");
            escape(out, &attr.value);
            out.push('"');
        }
    }
    out.push('>');
    for child in node.children.borrow().iter() {
        if tag == "style" {
            if let NodeData::Text { contents } = &child.data {
                let text = contents.borrow();
                if out.len() + text.len() > MAX_SVG_BYTES {
                    return None;
                }
                escape(out, &text);
            }
        } else {
            write_node(child, out, elements, depth + 1)?;
        }
    }
    let _ = write!(out, "</{tag}>");
    (out.len() <= MAX_SVG_BYTES).then_some(())
}
