use std::{
    collections::HashSet,
    io::Read,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use ureq::{
    config::Config,
    http::Uri,
    tls::{RootCerts, TlsConfig, TlsProvider},
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};
use url::Url;

use super::{budget, media, web_url};

pub(super) const MAX_REMOTE_IMAGES: usize = budget::MAX_REMOTE_IMAGES;

const BATCH_BYTES: usize = budget::MAX_REMOTE_BATCH_BYTES;

fn public_name(host: &str) -> bool {
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    name.contains('.')
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && ![
            "local",
            "localhost",
            "internal",
            "home.arpa",
            "lan",
            "localdomain",
            "home",
            "corp",
            "onion",
        ]
        .iter()
        .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
}

#[derive(Debug, Clone)]
pub struct RemotePicture {
    pub url: String,
    pub width: u32,
    pub height: u32,
    pub original_size: (u32, u32),
    pub rgba: Vec<u8>,
}

pub(super) fn image_url(value: &str) -> Option<Url> {
    let mut url = web_url(value)?;
    if url.scheme() != "https" || url.port_or_known_default() != Some(443) {
        return None;
    }
    if let Some(url::Host::Ipv4(ip)) = url.host()
        && !public_ip(ip.into())
    {
        return None;
    }
    if let Some(url::Host::Ipv6(ip)) = url.host()
        && !public_ip(ip.into())
    {
        return None;
    }
    if let Some(url::Host::Domain(name)) = url.host()
        && !public_name(name)
    {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 168, ..]
                | [192, 88, 99, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && a != 0x3fff
                && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
        }
    }
}

fn allowed_resolution(uri: &Uri, ip: IpAddr) -> bool {
    if public_ip(ip) {
        return true;
    }
    // Some tunneling resolvers use benchmark-range virtual addresses for public
    // DNS names. Only permit those DNS results as TLS destinations, never as
    // literal URLs. HTTPS still verifies the original host before any GET.
    matches!(ip, IpAddr::V4(ip) if matches!(ip.octets(), [198, 18 | 19, ..]))
        && uri.scheme_str() == Some("https")
        && uri.host().is_some_and(|host| {
            let host = host.trim_end_matches('.');
            public_name(host) && host.parse::<IpAddr>().is_err()
        })
}

#[derive(Debug)]
struct PublicResolver;

impl Resolver for PublicResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let resolved = DefaultResolver::default().resolve(uri, config, timeout)?;
        let mut public = self.empty();
        for address in resolved
            .into_iter()
            .filter(|address| allowed_resolution(uri, address.ip()) && address.port() == 443)
        {
            public.push(*address);
        }
        if public.is_empty() {
            Err(ureq::Error::HostNotFound)
        } else {
            Ok(public)
        }
    }
}

/// Called only for URLs approved for the currently open message.
pub fn fetch_remote_pictures(urls: &[String]) -> Vec<RemotePicture> {
    fetch_remote_pictures_while(urls, || true)
}

/// Stop between blocking operations when the reader leaves this message.
pub fn fetch_remote_pictures_while(
    urls: &[String],
    active: impl Fn() -> bool,
) -> Vec<RemotePicture> {
    let mut remaining = BATCH_BYTES;
    let mut pixel_budget = budget::ImagePixelBudget::default();
    fetch_batch(urls, active, &mut remaining, &mut pixel_budget)
}

/// The two readers share bounded pixels and the remaining byte allowance,
/// never permission. Call only on a blocking worker after a fresh grant.
#[derive(Default)]
pub struct SessionPictures(Mutex<Cache>);

struct Cache {
    remaining: usize,
    pixel_budget: budget::ImagePixelBudget,
    requested: HashSet<String>,
    pictures: Arc<Vec<RemotePicture>>,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            remaining: BATCH_BYTES,
            pixel_budget: budget::ImagePixelBudget::default(),
            requested: HashSet::new(),
            pictures: Arc::default(),
        }
    }
}

impl SessionPictures {
    pub fn with_used_pixels(used_pixels: u64) -> Self {
        Self(Mutex::new(Cache {
            pixel_budget: budget::ImagePixelBudget::with_used(used_pixels),
            ..Cache::default()
        }))
    }

    pub fn pixel_budget_exceeded(&self) -> bool {
        self.0
            .lock()
            .is_ok_and(|cache| cache.pixel_budget.is_exceeded())
    }

    pub fn load(&self, urls: &[String], active: impl Fn() -> bool) -> Arc<Vec<RemotePicture>> {
        self.load_with(urls, &active, |missing, budget, pixel_budget| {
            fetch_batch(missing, &active, budget, pixel_budget)
        })
    }

    fn load_with(
        &self,
        urls: &[String],
        active: &impl Fn() -> bool,
        fetch: impl FnOnce(&[String], &mut usize, &mut budget::ImagePixelBudget) -> Vec<RemotePicture>,
    ) -> Arc<Vec<RemotePicture>> {
        // Serialize simultaneous grants from the native reader and the browser.
        // No async task or UI callback ever waits on this lock.
        let Ok(mut cache) = self.0.lock() else {
            return Arc::default();
        };
        if !active() {
            return Arc::default();
        }
        let mut missing = Vec::new();
        for url in urls.iter().take(MAX_REMOTE_IMAGES) {
            if cache.pictures.iter().any(|p| &p.url == url)
                || (cache.requested.len() >= MAX_REMOTE_IMAGES && !cache.requested.contains(url))
            {
                continue;
            }
            cache.requested.insert(url.clone());
            missing.push(url.clone());
        }
        if !missing.is_empty() && cache.remaining > 0 && cache.pixel_budget.remaining() > 0 {
            let Cache {
                remaining,
                pixel_budget,
                pictures,
                ..
            } = &mut *cache;
            let new = fetch(&missing, remaining, pixel_budget);
            if !new.is_empty() {
                Arc::make_mut(pictures).extend(new);
            }
        }
        if !active() {
            return Arc::default();
        }
        if cache.pictures.iter().all(|p| urls.contains(&p.url)) {
            return cache.pictures.clone();
        }
        Arc::new(
            cache
                .pictures
                .iter()
                .filter(|p| urls.contains(&p.url))
                .cloned()
                .collect(),
        )
    }
}

fn fetch_batch(
    urls: &[String],
    active: impl Fn() -> bool,
    budget: &mut usize,
    pixel_budget: &mut budget::ImagePixelBudget,
) -> Vec<RemotePicture> {
    if !active() || pixel_budget.remaining() == 0 {
        return Vec::new();
    }
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_connect(Some(Duration::from_secs(3)))
        .timeout_per_read(Some(Duration::from_secs(3)))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build();
    let agent = ureq::Agent::with_parts(config, DefaultConnector::new(), PublicResolver);
    let until = Instant::now() + Duration::from_secs(12);
    let mut seen = HashSet::new();
    urls.iter()
        .filter(|url| seen.insert(url.as_str()))
        .take(MAX_REMOTE_IMAGES)
        .take_while(|_| active())
        .filter_map(|url| {
            let (image, original_size) = fetch_one(
                &agent,
                image_url(url)?,
                until,
                &active,
                budget,
                pixel_budget,
            )?;
            Some(RemotePicture {
                url: url.clone(),
                width: image.width(),
                height: image.height(),
                original_size,
                rgba: image.into_raw(),
            })
        })
        .collect()
}

fn fetch_one(
    agent: &ureq::Agent,
    mut url: Url,
    until: Instant,
    active: &impl Fn() -> bool,
    budget: &mut usize,
    pixel_budget: &mut budget::ImagePixelBudget,
) -> Option<(image::RgbaImage, (u32, u32))> {
    for _ in 0..=3 {
        if !active() || *budget == 0 || pixel_budget.remaining() == 0 || Instant::now() >= until {
            return None;
        }
        let mut response = agent
            .get(url.as_str())
            .config()
            .timeout_global(Some(
                until
                    .checked_duration_since(Instant::now())?
                    .min(Duration::from_secs(4)),
            ))
            .build()
            .header("Accept", "image/png,image/jpeg,image/gif,image/webp")
            .call()
            .ok()?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            let target = response.headers().get("location")?.to_str().ok()?;
            url = redirect(&url, target)?;
            continue;
        }
        if !active() || !response.status().is_success() {
            return None;
        }
        let data = read_picture(response.body_mut().as_reader(), budget, || {
            active() && Instant::now() < until
        })?;
        if !active() || Instant::now() >= until {
            return None;
        }
        return media::bounded_image_with_budget(&data, 512, 320, pixel_budget);
    }
    None
}

fn redirect(base: &Url, target: &str) -> Option<Url> {
    image_url(base.join(target).ok()?.as_str())
}

// Charge even truncated or malformed responses. Stop at the batch ceiling
// without probing the network for another byte.
fn read_picture(
    mut input: impl Read,
    budget: &mut usize,
    active: impl Fn() -> bool,
) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0; 16384];
    while active() && *budget > 0 {
        let limit = buf
            .len()
            .min(*budget)
            .min(media::MAX_COMPRESSED + 1 - data.len());
        let count = input.read(&mut buf[..limit]).ok()?;
        *budget -= count;
        if count == 0 {
            return Some(data);
        }
        if data.len() + count > media::MAX_COMPRESSED {
            return None;
        }
        data.extend_from_slice(&buf[..count]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_shares_bytes_and_pixels_only_after_grant() {
        let session = SessionPictures::default();
        let urls: Vec<_> = (0..7)
            .map(|i| format!("https://example.test/{i}"))
            .collect();
        let first = session.load_with(&urls, &|| true, |missing, left, _| {
            assert_eq!(missing.len(), 6);
            *left -= 123;
            vec![RemotePicture {
                url: missing[0].clone(),
                width: 2,
                height: 2,
                original_size: (2, 2),
                rgba: vec![0; 16],
            }]
        });
        let second = session.load_with(&urls, &|| true, |missing, left, _| {
            assert_eq!(missing.len(), 5);
            assert_eq!(*left, BATCH_BYTES - 123);
            *left = 0;
            vec![]
        });
        assert!(Arc::ptr_eq(&first, &second));
        assert!(
            session
                .load_with(&urls[1..], &|| true, |_, _, _| unreachable!())
                .is_empty()
        );
        assert!(
            session
                .load_with(&urls, &|| false, |_, _, _| unreachable!())
                .is_empty()
        );
    }

    #[test]
    fn redirects_and_batch_limits() {
        let base = image_url("https://images.example.test/a").unwrap();
        for target in [
            "http://example.test",
            "//127.0.0.1",
            "//nas.local",
            "//single",
            "//example.test:80",
            "//a.localhost.",
        ] {
            assert!(redirect(&base, target).is_none());
        }
        assert_eq!(redirect(&base, "b").unwrap().path(), "/b");
        for ip in ["127.0.0.1", "::1", "10.0.0.2", "fc00::1", "169.254.169.254"] {
            assert!(!allowed_resolution(
                &base.as_str().parse().unwrap(),
                ip.parse().unwrap()
            ));
        }
        let mut left = BATCH_BYTES;
        assert!(read_picture(std::io::repeat(0), &mut left, || true).is_none());
        assert_eq!(left, BATCH_BYTES - media::MAX_COMPRESSED - 1);
        let mut left = 12;
        assert!(read_picture(std::io::repeat(0), &mut left, || true).is_none());
        assert_eq!(left, 0);
        assert!(media::bounded_image(b"broken", 512, 320).is_none());
    }

    #[test]
    fn cancelled_batch_stops_before_requests() {
        let checks = std::cell::Cell::new(0);
        let urls = [
            "https://example.test/a".into(),
            "https://example.test/b".into(),
        ];
        let pictures = fetch_remote_pictures_while(&urls, || {
            checks.set(checks.get() + 1);
            checks.get() == 1
        });
        assert!(pictures.is_empty());
        assert_eq!(checks.get(), 2);
    }

    #[test]
    fn only_public_https_image_endpoints_are_eligible() {
        for uri in [
            "http://example.test/a",
            "https://user@example.test/a",
            "https://example.test:8443/a",
            "https://127.1/a",
            "https://192.168.0.1/a",
            "https://169.254.169.254/a",
            "https://[::ffff:127.0.0.1]/a",
        ] {
            assert!(image_url(uri).is_none(), "{uri}");
        }
        assert!(image_url("https://example.test/a?token=sample").is_some());
        assert!(public_ip("1.1.1.1".parse().unwrap()));
        assert!(!public_ip("100.64.0.1".parse().unwrap()));
        assert!(!public_ip("2002:7f00:1::1".parse().unwrap()));
        let virtual_ip = "198.18.0.5".parse().unwrap();
        assert!(allowed_resolution(
            &"https://images.example.test/art".parse().unwrap(),
            virtual_ip
        ));
        assert!(!allowed_resolution(
            &"https://nas.local/art".parse().unwrap(),
            virtual_ip
        ));
        assert!(image_url("https://198.18.0.5/art").is_none());
    }
}
