//! One short-lived loopback capability per preview. Never export mail to disk.
use super::{
    InlineImage, LayoutMarkup, NodeData, ParseError, ParsedMail, RemotePicture, budget, css_urls,
    dom, invisible, layout, media, remote,
};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Weak},
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = budget::MAX_BROWSER_OUTPUT_BYTES;
const LIFETIME: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct PreviewLink {
    pub url: String,
    pub host: String,
    pub unicode_host: String,
    pub display_text: String,
    pub has_mismatch: bool,
    pub risk_label: String,
    pub risk_level: u8,
    pub reasons: Vec<String>,
}

impl From<super::MailLink> for PreviewLink {
    fn from(link: super::MailLink) -> Self {
        let has_mismatch = link.has_text_mismatch();
        let risk_label = link.badge_label().to_owned();
        let risk_level = link.risk_level();
        let reasons = link.warning_messages();
        Self {
            url: link.url,
            host: link.host,
            unicode_host: link.unicode_host,
            display_text: link.display_text,
            has_mismatch,
            risk_label,
            risk_level,
            reasons,
        }
    }
}

pub(super) struct Preview {
    markup: LayoutMarkup,
    inline: Vec<InlineImage>,
    links: Vec<PreviewLink>,
    scripts: String,
}

impl Preview {
    pub(super) fn image(image: &InlineImage) -> Result<Self, ParseError> {
        if !image.is_valid() {
            return Err(ParseError::InvalidMessage);
        }
        let mut image = image.clone();
        image.content_id = Some("preview".into());
        let inline = vec![image];
        let markup = layout::layout_markup("<img src='cid:preview'>", &inline, &[])
            .ok_or(ParseError::InvalidMessage)?;
        Ok(Self {
            markup,
            inline,
            links: vec![],
            scripts: String::new(),
        })
    }

    pub(super) fn mail(mail: &ParsedMail) -> Result<Self, ParseError> {
        let html = mail.html.as_deref().ok_or(ParseError::NoHtml)?;
        let fallback = || Self {
            markup: LayoutMarkup::plain_text(
                &mail.readable_text[..mail
                    .readable_text
                    .floor_char_boundary(layout::MAX_HTML_BYTES.min(mail.readable_text.len()))],
            ),
            inline: vec![],
            links: vec![],
            scripts: String::new(),
        };
        if html.len() > layout::MAX_HTML_BYTES {
            return Ok(fallback());
        }
        let tree = dom(html);
        let mut scripts = String::new();
        let mut pending = vec![(tree.document.clone(), 0usize)];
        let mut visited = 0usize;
        let mut css_budget = budget::CssBudget::default();
        while let Some((node, depth)) = pending.pop() {
            if depth > budget::MAX_DOM_DEPTH || visited >= budget::MAX_DOM_NODES {
                return Ok(fallback());
            }
            visited += 1;
            if let NodeData::Element { name, attrs, .. } = &node.data {
                if &*name.local == "script" {
                    if &*name.ns == "http://www.w3.org/1999/xhtml"
                        && !attrs.borrow().iter().any(|a| {
                            &*a.name.local == "src"
                                || (&*a.name.local == "type"
                                    && !matches!(
                                        a.value.trim().to_ascii_lowercase().as_str(),
                                        "" | "text/javascript" | "application/javascript"
                                    ))
                        })
                    {
                        for child in node.children.borrow().iter() {
                            if let NodeData::Text { contents } = &child.data {
                                let text = contents.borrow();
                                if scripts.len() + text.len() + 3
                                    <= budget::MAX_BROWSER_SCRIPT_BYTES
                                {
                                    scripts.push_str(&text);
                                    scripts.push_str("\n;\n");
                                }
                            }
                        }
                    }
                    continue;
                }
                if matches!(
                    &*name.local,
                    "svg" | "math" | "iframe" | "object" | "noscript" | "template"
                ) {
                    continue;
                }
                {
                    let mut attr_list = attrs.borrow_mut();
                    for attr in attr_list.iter() {
                        let key = attr.name.local.as_ref();
                        if matches!(key, "style" | "media" | "sizes")
                            && safe_css(&attr.value)
                            && css_urls::visit_values_budgeted(
                                &attr.value,
                                key == "style",
                                &mut css_budget,
                                |_, _| {},
                            )
                            .is_err()
                        {
                            return Ok(fallback());
                        }
                    }
                    attr_list.retain(|a| {
                        !matches!(&*a.name.local, "style" | "media" | "sizes") || safe_css(&a.value)
                    });
                }
                if &*name.local == "style" {
                    let mut style_children = node.children.borrow_mut();
                    for child in style_children.iter() {
                        if let NodeData::Text { contents } = &child.data {
                            let text = contents.borrow();
                            if safe_css(&text)
                                && css_urls::visit_values_budgeted(
                                    &text,
                                    false,
                                    &mut css_budget,
                                    |_, _| {},
                                )
                                .is_err()
                            {
                                return Ok(fallback());
                            }
                        }
                    }
                    style_children.retain(|child| {
                        matches!(&child.data, NodeData::Text { contents } if safe_css(&contents.borrow()))
                    });
                }
            }
            let mut children = node.children.borrow_mut();
            children.retain(|child| {
                matches!(&child.data,NodeData::Element{name,..} if &*name.local=="head")
                    || !invisible(child)
            });
            if visited.saturating_add(children.len()) > budget::MAX_DOM_NODES.saturating_add(64) {
                return Ok(fallback());
            }
            pending.extend(children.iter().rev().map(|c| (c.clone(), depth + 1)));
        }
        let links = media::links_from_tree(None, Some(&tree));
        let Some(markup) = layout::from_tree(&tree, &mail.inline_images, &links) else {
            return Ok(fallback());
        };
        Ok(Self {
            markup,
            inline: mail.inline_images.clone(),
            links: links.into_iter().map(PreviewLink::from).collect(),
            scripts,
        })
    }

    fn urls(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        self.markup
            .images
            .iter()
            .filter_map(|i| i.remote.as_ref())
            .filter(|url| seen.insert(url.as_str()))
            .take(remote::MAX_REMOTE_IMAGES)
            .cloned()
            .collect()
    }

    pub(super) fn render(&self, pictures: &[RemotePicture]) -> Option<String> {
        // Only the layout serializer can insert image references. No href, events,
        // arbitrary URL attributes or active elements survive this second pass.
        let html = self.markup.offline_html(false, &self.inline, pictures)?;
        if html.len() > MAX_OUTPUT {
            return None;
        }
        let mut cleaner = ammonia::Builder::default();
        cleaner
            .rm_clean_content_tags(["style"])
            .add_tags(["style", "picture", "source", "center", "font"])
            .generic_attributes(
                [
                    "style",
                    "class",
                    "id",
                    "align",
                    "valign",
                    "width",
                    "height",
                    "bgcolor",
                    "dir",
                    "color",
                    "face",
                    "size",
                    "border",
                    "cellpadding",
                    "cellspacing",
                    "background",
                ]
                .into(),
            )
            .tag_attributes(
                [
                    ("img", ["src", "alt", "srcset", "sizes"].into()),
                    ("source", ["srcset", "media", "type", "sizes"].into()),
                    ("td", ["colspan", "rowspan"].into()),
                    ("th", ["colspan", "rowspan"].into()),
                ]
                .into(),
            )
            .link_rel(None)
            .url_relative(ammonia::UrlRelative::Deny)
            .url_schemes(["data"].into())
            .attribute_filter(|_, key, value| {
                if matches!(key, "src" | "background")
                    && !value.starts_with("data:image/png;base64,")
                {
                    return None;
                }
                Some(value.into())
            });
        let clean = cleaner.clean(&html).to_string();
        (clean.len() <= MAX_OUTPUT).then_some(clean)
    }
}

// Drop ambiguous stylesheet constructs before layout rewrites url() tokens.
// The frame CSP independently disallows all network resources.
fn safe_css(css: &str) -> bool {
    let lower = css.to_ascii_lowercase();
    !css.contains(['<', '\\', '@'])
        && !["data:", "image-set(", "image(", "/*"]
            .iter()
            .any(|s| lower.contains(s))
}

#[derive(Default)]
pub struct HtmlExports {
    // Replacing or dropping the owner revokes the previous listener.
    current: Option<Arc<()>>,
}

impl HtmlExports {
    pub fn open_browser_preview(
        &mut self,
        mail: &ParsedMail,
        session: Weak<()>,
        cache: Arc<remote::SessionPictures>,
    ) -> Result<(), ParseError> {
        self.launch(Preview::mail(mail)?, session, cache)
    }

    pub fn open_image(&mut self, image: &InlineImage, session: Weak<()>) -> Result<(), ParseError> {
        self.launch(Preview::image(image)?, session, Arc::default())
    }

    fn launch(
        &mut self,
        preview: Preview,
        session: Weak<()>,
        cache: Arc<remote::SessionPictures>,
    ) -> Result<(), ParseError> {
        if session.strong_count() == 0 {
            return Err(ParseError::NoHtml);
        }
        let url = self.start_with(preview, session, move |urls, active| {
            cache.load(urls, active)
        })?;
        #[cfg(windows)]
        let result = super::browser_launch::open_preview(&url);
        #[cfg(not(windows))]
        let result = open::that_detached(&url);
        if result.is_err() {
            self.current = None;
        }
        result.map_err(ParseError::Browser)
    }

    fn start_with(
        &mut self,
        preview: Preview,
        session: Weak<()>,
        download: impl Fn(&[String], &dyn Fn() -> bool) -> Arc<Vec<RemotePicture>> + Send + 'static,
    ) -> io::Result<String> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let host = listener.local_addr()?.to_string();
        let key = random_key()?;
        let nonce = random_key()?;
        let url = format!("http://{host}/#{key}");
        let owner = Arc::new(());
        let live = Arc::downgrade(&owner);
        thread::Builder::new()
            .name("maru-preview".into())
            .spawn(move || {
                let expires = Instant::now() + LIFETIME;
                let active = || {
                    live.strong_count() != 0
                        && session.strong_count() != 0
                        && Instant::now() < expires
                };
                let mut server = Server {
                    host,
                    key,
                    nonce,
                    preview,
                    downloaded: false,
                    download: Box::new(download),
                };
                while active() {
                    match listener.accept() {
                        Ok((socket, peer)) if peer.ip().is_loopback() => {
                            let _ = server.serve(socket, &active);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(40))
                        }
                        _ => break,
                    }
                }
            })?;
        self.current = Some(owner);
        Ok(url)
    }
}

fn random_key() -> io::Result<String> {
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("预览初始化失败"))?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

type Download = Box<dyn Fn(&[String], &dyn Fn() -> bool) -> Arc<Vec<RemotePicture>> + Send>;

struct Server {
    download: Download,
    host: String,
    key: String,
    nonce: String,
    preview: Preview,
    downloaded: bool,
}

impl Server {
    fn route<'a>(&self, request: &'a str) -> Option<&'a str> {
        let mut lines = request.strip_suffix("\r\n\r\n")?.split("\r\n");
        let route = lines.next()?;
        let mut headers = std::collections::HashMap::new();
        for line in lines {
            let (name, value) = line.split_once(':')?;
            if headers
                .insert(name.to_ascii_lowercase(), value.trim())
                .is_some()
            {
                return None;
            }
        }
        if headers.get("host") != Some(&self.host.as_str())
            || headers.contains_key("transfer-encoding")
            || headers.get("content-length").is_some_and(|n| *n != "0")
        {
            return None;
        }
        if route == "GET / HTTP/1.1" {
            return Some("shell");
        }
        if headers.get("origin").copied()? != format!("http://{}", self.host)
            || headers.get("x-maru").copied()? != self.key
            || headers
                .get("sec-fetch-site")
                .is_some_and(|s| *s != "same-origin")
        {
            return None;
        }
        match route {
            "POST /read HTTP/1.1" => Some("read"),
            "POST /scripts HTTP/1.1" => Some("scripts"),
            "POST /images HTTP/1.1" if !self.downloaded => Some("images"),
            _ => None,
        }
    }

    fn serve(&mut self, mut socket: TcpStream, active: &impl Fn() -> bool) -> io::Result<()> {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_millis(800)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut buf = [0u8; 8192];
        let mut len = 0;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !buf[..len].ends_with(b"\r\n\r\n") {
            if !active() || Instant::now() >= deadline {
                return Ok(());
            }
            let n = socket.read(&mut buf[len..])?;
            if n == 0 {
                return Ok(());
            }
            len += n;
        }
        let Some(route) = std::str::from_utf8(&buf[..len])
            .ok()
            .and_then(|r| self.route(r))
        else {
            return socket.write_all(
                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
        };
        if !active() {
            return Ok(());
        }
        let nonce = &self.nonce;
        let (kind, body) = match route {
            "shell" => (
                "text/html",
                include_str!("browser_preview.html").replace("__NONCE__", nonce),
            ),
            "scripts" => ("text/plain", self.preview.scripts.clone()),
            _ => {
                if route == "read" {
                    self.downloaded = false;
                }
                let urls = self.preview.urls();
                let pictures = if route == "images" {
                    self.downloaded = true;
                    socket.set_nonblocking(true)?;
                    let connected = || {
                        active()
                            && matches!(socket.peek(&mut [0]), Err(e) if e.kind()==io::ErrorKind::WouldBlock)
                    };
                    let pictures = (self.download)(&urls, &connected);
                    socket.set_nonblocking(false)?;
                    pictures
                } else {
                    Arc::default()
                };
                if !active() {
                    return Ok(());
                }
                let html = self
                    .preview
                    .render(&pictures)
                    .ok_or_else(|| io::Error::other("预览过大"))?;
                let body = serde_json::to_string(&(
                    html,
                    &self.preview.links,
                    urls.len(),
                    pictures.len(),
                    !self.preview.scripts.is_empty(),
                ))?;
                ("application/json", body)
            }
        };
        if !active() || body.len() > MAX_OUTPUT {
            return Ok(());
        }
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\nX-DNS-Prefetch-Control: off\r\nContent-Security-Policy: default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; object-src 'none'; media-src 'none'; font-src 'none'; worker-src blob:; base-uri 'none'; form-action 'none'\r\n\r\n",
            body.len()
        )?;
        socket.write_all(body.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_mail;

    fn fixture() -> Preview {
        let mail=parse_mail(br#"Content-Type: text/html; charset=utf-8

        <meta http-equiv="refresh" content="0;url=http://127.0.0.1/refresh">
        <style>@import 'http://127.0.0.1/style';</style>
        <style>td{background:url(https://images.example.test/bg)}</style>
        <table><tr><td id="accept" onclick="bad()">Invoice</td></tr></table>
        <form action="https://example.test"><input autofocus></form>
        <object data="http://127.0.0.1/"></object><iframe src="http://127.0.0.1/"></iframe>
        <a href="https://example.test/doc">Read</a>
        <img src="https://images.example.test/photo" onerror="bad()" alt="Photo">
        <picture><source srcset="https://images.example.test/one 1x"><img src="http://example.test/no" srcset="https://images.example.test/two 2x"></picture>
        <script src="https://example.test/no">bad()</script>
        <script>document.write("WorkerOK"); try { importScripts("http://127.0.0.1:1/remote"); } catch { document.write("ImportDenied"); } fetch("http://127.0.0.1:1/").catch(()=>document.write("FetchDenied"));</script>"#).unwrap();
        Preview::mail(&mail).unwrap()
    }

    fn pixels(urls: &[String], active: &dyn Fn() -> bool) -> Arc<Vec<RemotePicture>> {
        assert!(active());
        urls.iter()
            .map(|url| RemotePicture {
                url: url.clone(),
                width: 2,
                height: 2,
                original_size: (2, 2),
                rgba: vec![255; 16],
            })
            .collect::<Vec<_>>()
            .into()
    }

    #[test]
    fn only_controlled_pixels_survive_and_scripts_are_separate() {
        let mut preview = fixture();
        let urls = preview.urls();
        assert_eq!(urls.len(), 4);
        assert_eq!(preview.links.len(), 1);
        assert_eq!(preview.links[0].url, "https://example.test/doc");
        assert_eq!(preview.links[0].host, "example.test");
        assert_eq!(preview.links[0].risk_level, 0);
        assert!(preview.scripts.contains("WorkerOK") && !preview.scripts.contains("bad()"));
        let offline = preview.render(&[]).unwrap();
        let online = preview.render(&pixels(&urls, &|| true)).unwrap();
        assert!(!offline.contains("data:image"));
        assert!(online.contains("data:image/png;base64,") && online.contains("srcset="));
        for html in [online, offline] {
            assert!(html.contains("<table>") && html.contains("Invoice"));
            for bad in [
                "http:", "https:", "<script", "WorkerOK", "bad()", "<form", "<iframe", "<object",
                "<meta", "@import",
            ] {
                assert!(!html.contains(bad), "{bad}");
            }
        }
        for i in 0..12 {
            preview.markup.images.push(layout::LayoutImage {
                remote: Some(format!("https://images.example.test/{i}")),
                alt: String::new(),
                part: None,
                intrinsic: (0, 0),
                raster: None,
                svg: None,
            });
        }
        assert_eq!(preview.urls().len(), remote::MAX_REMOTE_IMAGES);
    }

    fn post(url: &str, path: &str) -> io::Result<String> {
        let (host, key) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once("/#")
            .unwrap();
        let mut socket =
            TcpStream::connect_timeout(&host.parse().unwrap(), Duration::from_millis(300))?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        write!(
            socket,
            "POST /{path} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Maru: {key}\r\nContent-Length: 0\r\n\r\n"
        )?;
        let mut result = String::new();
        socket.read_to_string(&mut result)?;
        Ok(result)
    }

    #[test]
    fn endpoint_checks_origin_host_method_and_body() {
        let server = Server {
            host: "127.0.0.1:12345".into(),
            key: random_key().unwrap(),
            nonce: random_key().unwrap(),
            preview: fixture(),
            downloaded: false,
            download: Box::new(pixels),
        };
        let request = format!(
            "POST /images HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nX-Maru: {}\r\nContent-Length: 0\r\n\r\n",
            server.host, server.host, server.key
        );
        assert_eq!(server.route(&request), Some("images"));
        for bad in [
            request.replace("POST", "GET"),
            request.replace("Host: 127.0.0.1", "Host: localhost"),
            request.replace("Origin: http://127.0.0.1", "Origin: https://example.test"),
            request.replace("Content-Length: 0", "Content-Length: 1"),
            request.replace("Content-Length: 0", "Transfer-Encoding: chunked"),
            request.replace("Content-Length: 0", "Sec-Fetch-Site: cross-site"),
            request.replace("Content-Length: 0", "Origin: null"),
        ] {
            assert!(server.route(&bad).is_none());
        }
    }

    #[test]
    fn abrupt_exit_leaves_no_preview_files() {
        const CHILD: &str = "MARU_S2_EXIT_FIXTURE";
        if std::env::var_os(CHILD).is_some() {
            let reader = Arc::new(());
            let mut exports = HtmlExports::default();
            let url = exports
                .start_with(fixture(), Arc::downgrade(&reader), pixels)
                .unwrap();
            assert!(post(&url, "images").unwrap().contains("data:image/png"));
            // Deliberately skip Drop in this isolated subprocess.
            std::process::exit(42);
        }
        let sandbox = tempfile::tempdir().unwrap();
        let sentinel = sandbox.path().join("maru-mail-legacy.html");
        std::fs::write(&sentinel, b"unowned").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "parser::browser::tests::abrupt_exit_leaves_no_preview_files",
            ])
            .env(CHILD, "1")
            .env("TMP", sandbox.path())
            .env("TEMP", sandbox.path())
            .env("TMPDIR", sandbox.path())
            .current_dir(sandbox.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(42));
        assert_eq!(std::fs::read_dir(sandbox.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read(sentinel).unwrap(), b"unowned");
    }

    #[test]
    fn independent_instances_revoke_with_reader_or_owner_without_files() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let mut a = HtmlExports::default();
        let mut b = HtmlExports::default();
        let reader = Arc::new(());
        let session = Arc::downgrade(&reader);
        let first = a
            .start_with(fixture(), session.clone(), |urls, active| {
                CALLS.fetch_add(1, Ordering::SeqCst);
                pixels(urls, active)
            })
            .unwrap();
        let second = b.start_with(fixture(), session.clone(), pixels).unwrap();
        let blocked = post(&first, "read").unwrap();
        assert!(
            blocked.contains("Invoice")
                && !blocked.contains("WorkerOK")
                && !blocked.contains("data:image")
        );
        assert!(post(&first, "scripts").unwrap().contains("WorkerOK"));
        let wrong = format!(
            "{}#{}",
            first.split_once('#').unwrap().0,
            second.split_once('#').unwrap().1
        );
        for (url, path) in [
            (&wrong, "images"),
            (&first, "images?url=unknown"),
            (&first, "../file"),
        ] {
            assert!(post(url, path).unwrap().contains("403 Forbidden"));
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), 0);
        assert!(post(&first, "images").unwrap().contains("data:image/png"));
        assert!(post(&first, "images").unwrap().contains("403 Forbidden"));
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        let replacement = a.start_with(fixture(), session, pixels).unwrap();
        drop(b);
        thread::sleep(Duration::from_millis(100));
        let revoked = |url| !post(url, "read").is_ok_and(|body| body.contains("Invoice"));
        assert!(revoked(&first) && revoked(&second));
        assert!(post(&replacement, "read").unwrap().contains("Invoice"));
        drop(reader);
        thread::sleep(Duration::from_millis(100));
        assert!(revoked(&replacement));
    }

    #[test]
    fn preview_read_exposes_link_risk_metadata_and_canonical_hosts() {
        let mail = parse_mail(
            r#"Content-Type: text/html; charset=utf-8

            <a href="https://evil.example/x">https://paypal.com/login</a>
            <a href="https://你好.example.test/p">中文</a>"#
                .as_bytes(),
        )
        .unwrap();
        let preview = Preview::mail(&mail).unwrap();
        let reader = Arc::new(());
        let mut exports = HtmlExports::default();
        let url = exports
            .start_with(preview, Arc::downgrade(&reader), pixels)
            .unwrap();
        let response = post(&url, "read").unwrap();
        let (_, json_body) = response.split_once("\r\n\r\n").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(json_body).unwrap();
        let links = parsed[1].as_array().unwrap();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0]["host"], "evil.example");
        assert_eq!(links[0]["has_mismatch"], true);
        assert_eq!(links[0]["risk_level"], 2);
        assert_eq!(links[0]["risk_label"], "域名不符");
        assert_eq!(links[1]["host"], "xn--6qq79v.example.test");
        assert_eq!(links[1]["unicode_host"], "你好.example.test");
        assert_eq!(links[1]["risk_level"], 1);
    }

    #[test]
    fn preview_read_flags_psl_and_shared_tenant_link_mismatches() {
        let mail = parse_mail(
            r#"Content-Type: text/html; charset=utf-8

            <a href="https://evil.co.at/login">bank.co.at/login</a>
            <a href="https://bob.github.io/auth">https://alice.github.io/auth</a>
            <a href="https://docs.bank.co.at/help">https://bank.co.at</a>"#
                .as_bytes(),
        )
        .unwrap();
        let preview = Preview::mail(&mail).unwrap();
        let reader = Arc::new(());
        let mut exports = HtmlExports::default();
        let url = exports
            .start_with(preview, Arc::downgrade(&reader), pixels)
            .unwrap();
        let response = post(&url, "read").unwrap();
        let (_, json_body) = response.split_once("\r\n\r\n").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(json_body).unwrap();
        let links = parsed[1].as_array().unwrap();
        assert_eq!(links.len(), 3);
        assert_eq!(links[0]["has_mismatch"], true);
        assert_eq!(links[0]["risk_level"], 2);
        assert_eq!(links[0]["risk_label"], "域名不符");
        assert_eq!(links[1]["has_mismatch"], true);
        assert_eq!(links[1]["risk_level"], 2);
        assert_eq!(links[1]["risk_label"], "域名不符");
        assert_eq!(links[2]["has_mismatch"], false);
        assert_eq!(links[2]["risk_level"], 0);
    }

    #[test]
    #[ignore = "requires local Node.js and Chrome, uses only synthetic pixels"]
    fn chrome_preview() {
        use std::process::{Command, Stdio};
        let reader = Arc::new(());
        let mut exports = HtmlExports::default();
        let trap = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        trap.set_nonblocking(true).unwrap();
        let mut fixture = fixture();
        fixture.scripts = fixture
            .scripts
            .replace("127.0.0.1:1", &trap.local_addr().unwrap().to_string());
        let url = exports
            .start_with(fixture, Arc::downgrade(&reader), pixels)
            .unwrap();
        let profile = tempfile::tempdir().unwrap();
        let mut test = Command::new("node")
            .env("MARU_TEST_PROFILE", profile.path())
            .arg("tests/browser_preview.mjs")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        test.stdin
            .take()
            .unwrap()
            .write_all(url.as_bytes())
            .unwrap();
        assert!(test.wait().unwrap().success());
        assert!(matches!(trap.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock));
    }
}
