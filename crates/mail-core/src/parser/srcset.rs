/// The MIME decoder and layout serializer share the same bounded candidate list.
pub(super) fn candidates(mut input: &str) -> impl Iterator<Item = (&str, f32, char)> {
    std::iter::from_fn(move || {
        loop {
            input = input.trim_start_matches(|c: char| c == ',' || c.is_ascii_whitespace());
            if input.is_empty() {
                return None;
            }
            let end = input
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(input.len());
            let (url, rest) = input.split_at(end);
            input = rest;
            if url.ends_with(',') {
                return Some((url.trim_end_matches(','), 1., 'x'));
            }
            let (descriptor, rest) = input.split_once(',').unwrap_or((input, ""));
            input = rest;
            let descriptor = descriptor.trim();
            if descriptor.is_empty() {
                return Some((url, 1., 'x'));
            }
            if let Some(density) = descriptor
                .strip_suffix('x')
                .and_then(|value| value.parse::<f32>().ok())
                && (0.1..=16.).contains(&density)
            {
                return Some((url, density, 'x'));
            }
            if let Some(width) = descriptor
                .strip_suffix('w')
                .and_then(|value| value.parse::<u32>().ok())
                && (1..=16384).contains(&width)
            {
                return Some((url, width as f32, 'w'));
            }
        }
    })
    .take(16)
}

pub(super) fn supported_source_type(value: &str) -> bool {
    let mime = value.split(';').next().unwrap_or_default().trim();
    mime.is_empty()
        || ["image/png", "image/jpeg", "image/gif", "image/webp"]
            .iter()
            .any(|supported| mime.eq_ignore_ascii_case(supported))
}
use markup5ever_rcdom::{Handle, NodeData};

pub(super) fn picture_parent(node: &Handle) -> Option<Handle> {
    let parent = node.parent.take()?;
    let handle = parent.upgrade();
    node.parent.set(Some(parent));
    handle.filter(|parent| matches!(&parent.data, NodeData::Element { name, .. } if &*name.local == "picture"))
}
