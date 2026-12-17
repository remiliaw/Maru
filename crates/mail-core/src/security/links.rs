//! External link phishing analysis: anchor-text/domain mismatch, IDN homographs, IP/port/HTTP checks.

use url::{Host, Url};

use super::{
    domain::{
        HomographRisk, SuffixKind, analyze_host, canonicalize_host, hosts_match_for_link,
        parse_domain,
    },
    sanitize_display_text,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkRisk {
    Normal,
    Caution,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkWarning {
    TextDomainMismatch {
        claimed_domain: String,
        actual_domain: String,
    },
    HomographIdn {
        ascii_host: String,
        unicode_host: String,
    },
    PunycodeIdn {
        ascii_host: String,
        unicode_host: String,
    },
    IpLiteralHost,
    InsecureHttp,
    NonStandardPort {
        port: u16,
    },
    SuspiciousSubdomain,
    HiddenOrBidiText,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkAnalysis {
    pub ascii_host: String,
    pub unicode_host: String,
    pub display_text: String,
    pub risk: LinkRisk,
    pub warnings: Vec<LinkWarning>,
}

pub fn analyze_link(url: &Url, raw_anchor_text: Option<&str>) -> Option<LinkAnalysis> {
    let raw_host = url.host_str()?;
    let is_ip = matches!(url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)));
    let domain = analyze_host(raw_host, is_ip);

    let mut risk = LinkRisk::Normal;
    let mut warnings = Vec::new();

    if domain.is_ip {
        risk = LinkRisk::High;
        warnings.push(LinkWarning::IpLiteralHost);
    } else if domain.homograph_risk == HomographRisk::High {
        risk = LinkRisk::High;
        warnings.push(LinkWarning::HomographIdn {
            ascii_host: domain.ascii_host.clone(),
            unicode_host: domain.unicode_host.clone(),
        });
    } else if domain.homograph_risk == HomographRisk::PunycodeIdn {
        risk = risk.max(LinkRisk::Caution);
        warnings.push(LinkWarning::PunycodeIdn {
            ascii_host: domain.ascii_host.clone(),
            unicode_host: domain.unicode_host.clone(),
        });
    }

    if domain.has_suspicious_subdomain {
        if domain.has_embedded_tld_subdomain {
            risk = LinkRisk::High;
        } else {
            risk = risk.max(LinkRisk::Caution);
        }
        warnings.push(LinkWarning::SuspiciousSubdomain);
    }

    if url.scheme().eq_ignore_ascii_case("http") {
        risk = risk.max(LinkRisk::Caution);
        warnings.push(LinkWarning::InsecureHttp);
    }

    if let Some(port) = url.port().filter(|&p| p != 80 && p != 443) {
        risk = risk.max(LinkRisk::Caution);
        warnings.push(LinkWarning::NonStandardPort { port });
    }

    let display_text = if let Some(raw_text) = raw_anchor_text {
        let (cleaned, had_bidi) = sanitize_display_text(raw_text, 256);
        if had_bidi {
            risk = LinkRisk::High;
            warnings.push(LinkWarning::HiddenOrBidiText);
        }
        if let Some(claimed) = extract_claimed_host(&cleaned)
            && !hosts_match_for_link(&claimed, &domain.ascii_host)
        {
            risk = LinkRisk::High;
            warnings.push(LinkWarning::TextDomainMismatch {
                claimed_domain: claimed,
                actual_domain: domain.ascii_host.clone(),
            });
        }
        cleaned
    } else {
        String::new()
    };

    Some(LinkAnalysis {
        ascii_host: domain.ascii_host,
        unicode_host: domain.unicode_host,
        display_text,
        risk,
        warnings,
    })
}

const KNOWN_TLDS: &[&str] = &[
    "ai", "app", "au", "bank", "biz", "ca", "cc", "cloud", "cn", "co", "com", "de", "dev", "edu",
    "eu", "example", "fr", "gov", "hk", "in", "info", "invalid", "io", "jp", "kr", "me", "net",
    "online", "org", "ru", "sg", "shop", "site", "store", "tech", "test", "top", "tv", "tw", "uk",
    "vip", "xyz",
];

fn extract_claimed_host(display_text: &str) -> Option<String> {
    let text = display_text.trim();
    if text.is_empty() {
        return None;
    }

    let lower = text.to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        if let Some(pos) = lower.find(scheme) {
            let slice = &text[pos..];
            let token = slice
                .split(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']')
                })
                .next()
                .unwrap_or_default()
                .trim_end_matches(['.', ',', ';', ':']);
            if let Ok(parsed) = Url::parse(token)
                && let Some(host) = parsed.host_str()
                && let Some((canon, _)) = canonicalize_host(host)
            {
                return Some(canon);
            }
        }
    }

    // Bare domain or `www.example.com/path` anchor text.
    let candidate = text.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '。' | '，' | ',' | '.' | ';' | ':'
        )
    });
    if candidate.is_empty() || candidate.contains(char::is_whitespace) || candidate.contains('@') {
        return None;
    }
    let host_and_port = candidate.split(['/', '?', '#']).next()?;
    let host_part = if host_and_port.starts_with('[') {
        host_and_port
    } else {
        host_and_port.split(':').next()?
    };
    if !host_part.contains('.') {
        return None;
    }
    let (canon, is_ip) = canonicalize_host(host_part)?;
    if is_ip {
        return Some(canon);
    }
    let tld = canon.rsplit('.').next()?;
    if canon.starts_with("www.")
        || KNOWN_TLDS.contains(&tld)
        || parse_domain(&canon)
            .is_some_and(|d| d.suffix_kind != SuffixKind::Unknown && d.public_suffix.contains('.'))
    {
        Some(canon)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_text_domain_mismatch_without_false_positives() {
        let spoof = analyze_link(
            &Url::parse("https://evil.example/a").unwrap(),
            Some("https://paypal.com/login"),
        )
        .unwrap();
        assert_eq!(spoof.risk, LinkRisk::High);
        assert!(matches!(
            spoof.warnings.as_slice(),
            [LinkWarning::TextDomainMismatch { claimed_domain, actual_domain }]
            if claimed_domain == "paypal.com" && actual_domain == "evil.example"
        ));

        let bare_domain = analyze_link(
            &Url::parse("https://evil.example/a").unwrap(),
            Some("www.bank.com/verify"),
        )
        .unwrap();
        assert_eq!(bare_domain.risk, LinkRisk::High);

        let prefix_spoof = analyze_link(
            &Url::parse("https://bank.com.evil.example/login").unwrap(),
            Some("https://bank.com"),
        )
        .unwrap();
        assert_eq!(prefix_spoof.risk, LinkRisk::High);
        assert!(
            prefix_spoof
                .warnings
                .iter()
                .any(|w| matches!(w, LinkWarning::TextDomainMismatch { .. }))
        );

        let www_ok = analyze_link(
            &Url::parse("https://www.example.com/p").unwrap(),
            Some("https://example.com"),
        )
        .unwrap();
        assert_eq!(www_ok.risk, LinkRisk::Normal);
        assert!(www_ok.warnings.is_empty());

        let prose_ok = analyze_link(
            &Url::parse("https://shop.example/1").unwrap(),
            Some("查看订单"),
        )
        .unwrap();
        assert_eq!(prose_ok.risk, LinkRisk::Normal);
        assert!(prose_ok.warnings.is_empty());
    }

    #[test]
    fn detects_ip_http_nonstandard_port_and_unicode_homographs() {
        let ip_http = analyze_link(
            &Url::parse("http://192.0.2.1:8443/login").unwrap(),
            Some("Login"),
        )
        .unwrap();
        assert_eq!(ip_http.risk, LinkRisk::High);
        assert!(ip_http.warnings.contains(&LinkWarning::IpLiteralHost));
        assert!(ip_http.warnings.contains(&LinkWarning::InsecureHttp));
        assert!(
            ip_http
                .warnings
                .contains(&LinkWarning::NonStandardPort { port: 8443 })
        );

        let homograph = analyze_link(
            &Url::parse("https://аpple.com/signin").unwrap(),
            Some("Sign in"),
        )
        .unwrap();
        assert_eq!(homograph.risk, LinkRisk::High);
        assert_eq!(homograph.ascii_host, "xn--pple-43d.com");
        assert!(matches!(
            homograph.warnings.as_slice(),
            [LinkWarning::HomographIdn { ascii_host, unicode_host }]
            if ascii_host == "xn--pple-43d.com" && unicode_host == "аpple.com"
        ));

        let cjk = analyze_link(
            &Url::parse("https://你好.example.test/p").unwrap(),
            Some("中文网站"),
        )
        .unwrap();
        assert_eq!(cjk.risk, LinkRisk::Caution);
        assert_eq!(cjk.ascii_host, "xn--6qq79v.example.test");
        assert!(matches!(
            cjk.warnings.as_slice(),
            [LinkWarning::PunycodeIdn { .. }]
        ));
    }

    #[test]
    fn enforces_psl_and_shared_tenant_isolation_without_false_positives_on_filenames() {
        for normal_text in ["README.md", "main.rs", "archive.zip"] {
            let normal = analyze_link(
                &Url::parse("https://docs.bank.co.at/guide").unwrap(),
                Some(normal_text),
            )
            .unwrap();
            assert_eq!(normal.risk, LinkRisk::Normal, "{normal_text}");
            assert!(normal.warnings.is_empty(), "{normal_text}");
        }

        let co_at_ok = analyze_link(
            &Url::parse("https://docs.bank.co.at/help").unwrap(),
            Some("https://bank.co.at"),
        )
        .unwrap();
        assert_eq!(co_at_ok.risk, LinkRisk::Normal);

        let shared_ok = analyze_link(
            &Url::parse("https://docs.alice.github.io/manual").unwrap(),
            Some("https://alice.github.io"),
        )
        .unwrap();
        assert_eq!(shared_ok.risk, LinkRisk::Normal);

        for (actual, claimed) in [
            ("https://evil.co.at/login", "https://bank.co.at"),
            ("https://evil.co.at/login", "bank.co.at/login"),
            ("https://bob.github.io/login", "https://alice.github.io"),
            ("https://evil.github.io/phish", "https://github.io"),
            ("https://evil.s3.amazonaws.com/x", "https://amazonaws.com"),
            ("https://www.co.at/x", "https://co.at"),
        ] {
            let res = analyze_link(&Url::parse(actual).unwrap(), Some(claimed)).unwrap();
            assert_eq!(res.risk, LinkRisk::High, "{claimed} -> {actual}");
            assert!(
                res.warnings
                    .iter()
                    .any(|w| matches!(w, LinkWarning::TextDomainMismatch { .. })),
                "{claimed} -> {actual}"
            );
        }
    }
}
