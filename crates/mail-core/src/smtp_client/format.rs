use pulldown_cmark::{CowStr, Event, Options, Parser, Tag, TagEnd, html};

pub(super) fn markdown(body: &str) -> String {
    let events = Parser::new_ext(body, Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TABLES)
        .filter_map(|event| {
            Some(match event {
                Event::Html(raw) | Event::InlineHtml(raw) => Event::Text(raw),
                Event::Start(Tag::Image { .. }) | Event::End(TagEnd::Image) => return None,
                Event::Start(Tag::Link {
                    link_type,
                    dest_url,
                    title,
                    id,
                }) => {
                    let safe = url::Url::parse(&dest_url).is_ok_and(|url| {
                        matches!(url.scheme(), "http" | "https")
                            && url.host().is_some()
                            && url.username().is_empty()
                            && url.password().is_none()
                    });
                    Event::Start(Tag::Link {
                        link_type,
                        dest_url: if safe {
                            dest_url
                        } else {
                            CowStr::Borrowed("#")
                        },
                        title,
                        id,
                    })
                }
                event => event,
            })
        });
    let mut html = String::new();
    html::push_html(&mut html, events);
    let html = html
        .replace(
            "<pre>",
            "<pre style=\"white-space:pre-wrap;padding:12px;background:#f2f4f7\">",
        )
        .replace(
            "<blockquote>",
            "<blockquote style=\"margin:12px 0;padding-left:12px;border-left:3px solid #8194a6\">",
        )
        .replace("<table>", "<table style=\"border-collapse:collapse\">");
    format!(
        "<div style=\"font-family:system-ui,sans-serif;font-size:15px;line-height:1.55;overflow-wrap:anywhere\">{html}</div>"
    )
}
