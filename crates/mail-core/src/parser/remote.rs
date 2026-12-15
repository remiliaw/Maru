use std::{
    collections::HashSet,
    net::IpAddr,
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

use super::{media, web_url};

pub(super) const MAX_REMOTE_IMAGES: usize = 6;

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
            host.contains('.')
                && host.parse::<IpAddr>().is_err()
                && ![".local", ".localhost", ".internal", ".home.arpa", ".lan"]
                    .iter()
                    .any(|suffix| host.to_ascii_lowercase().ends_with(suffix))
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
    if !active() {
        return Vec::new();
    }
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_global(Some(Duration::from_secs(4)))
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
            let (image, original_size) = fetch_one(&agent, image_url(url)?, until, &active)?;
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
) -> Option<(image::RgbaImage, (u32, u32))> {
    for _ in 0..=3 {
        if !active() || Instant::now() >= until {
            return None;
        }
        let mut response = agent
            .get(url.as_str())
            .header("Accept", "image/png,image/jpeg,image/gif,image/webp")
            .call()
            .ok()?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            let target = response.headers().get("location")?.to_str().ok()?;
            url = image_url(url.join(target).ok()?.as_str())?;
            continue;
        }
        if !active() || !response.status().is_success() {
            return None;
        }
        let data = response
            .body_mut()
            .with_config()
            .limit(2 * 1024 * 1024)
            .read_to_vec()
            .ok()?;
        if !active() {
            return None;
        }
        return media::bounded_image(&data, 512, 320);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
