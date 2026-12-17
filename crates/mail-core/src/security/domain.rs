//! Domain canonicalization, RFC 3492 Punycode decoding, and IDN homograph checks.

use url::Host;

use super::is_hidden_or_bidi;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum HomographRisk {
    None,
    PunycodeIdn,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainAnalysis {
    pub ascii_host: String,
    pub unicode_host: String,
    pub is_idn: bool,
    pub is_ip: bool,
    pub homograph_risk: HomographRisk,
    pub has_suspicious_subdomain: bool,
    pub has_embedded_tld_subdomain: bool,
}

/// Canonicalizes a host name or IP literal via IDNA/WHATWG rules.
/// Returns `(canonical_ascii_host, is_ip)`.
pub fn canonicalize_host(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 255 || trimmed.chars().any(is_hidden_or_bidi) {
        return None;
    }
    match Host::parse(trimmed).ok()? {
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            (!domain.is_empty()).then_some((domain, false))
        }
        Host::Ipv4(ip) => Some((ip.to_string(), true)),
        Host::Ipv6(ip) => Some((format!("[{ip}]"), true)),
    }
}

/// Decodes a single RFC 3492 Punycode label (the part after `xn--`).
pub fn decode_punycode_label(encoded: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;
    const MAX_OUTPUT_CHARS: usize = 256;

    if encoded.is_empty() || !encoded.is_ascii() {
        return None;
    }

    let mut output: Vec<char> = Vec::new();
    let bytes = encoded.as_bytes();
    let mut idx = 0usize;

    if let Some(delim) = bytes.iter().rposition(|&b| b == b'-') {
        for &b in &bytes[..delim] {
            if !b.is_ascii() || b == 0 {
                return None;
            }
            output.push(char::from(b.to_ascii_lowercase()));
            if output.len() > MAX_OUTPUT_CHARS {
                return None;
            }
        }
        idx = delim + 1;
    }

    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;

    while idx < bytes.len() {
        let oldi = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            if idx >= bytes.len() {
                return None;
            }
            let digit = match bytes[idx] {
                b'a'..=b'z' => u32::from(bytes[idx] - b'a'),
                b'A'..=b'Z' => u32::from(bytes[idx] - b'A'),
                b'0'..=b'9' => u32::from(bytes[idx] - b'0') + 26,
                _ => return None,
            };
            idx += 1;
            let prod = digit.checked_mul(w)?;
            i = i.checked_add(prod)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k = k.checked_add(BASE)?;
        }

        let out_len = u32::try_from(output.len() + 1).ok()?;
        let mut delta = if oldi == 0 {
            (i - oldi) / DAMP
        } else {
            (i - oldi) / 2
        };
        delta += delta / out_len;
        let mut adapt_k = 0u32;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            adapt_k += BASE;
        }
        bias = adapt_k + ((BASE - TMIN + 1) * delta) / (delta + SKEW);

        n = n.checked_add(i / out_len)?;
        i %= out_len;
        let ch = char::from_u32(n)?;
        if ch.is_ascii() {
            return None;
        }
        output.insert(i as usize, ch);
        if output.len() > MAX_OUTPUT_CHARS {
            return None;
        }
        i += 1;
    }

    Some(output.into_iter().collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Script {
    Latin,
    Cyrillic,
    Greek,
    Cjk,
    Other,
}

fn char_script(c: char) -> Option<Script> {
    if !c.is_alphabetic() {
        return None;
    }
    let code = c as u32;
    Some(match code {
        0x0041..=0x005A | 0x0061..=0x007A | 0x00C0..=0x024F | 0x1E00..=0x1EFF => Script::Latin,
        0x0370..=0x03FF | 0x1F00..=0x1FFF => Script::Greek,
        0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => Script::Cyrillic,
        0x1100..=0x11FF
        | 0x3040..=0x309F
        | 0x30A0..=0x30FF
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xAC00..=0xD7AF
        | 0xF900..=0xFAFF => Script::Cjk,
        _ => Script::Other,
    })
}

fn is_cyrillic_latin_confusable(c: char) -> bool {
    matches!(
        c,
        'а' | 'А'
            | 'с'
            | 'С'
            | 'е'
            | 'Е'
            | 'і'
            | 'І'
            | 'ј'
            | 'Ј'
            | 'о'
            | 'О'
            | 'р'
            | 'Р'
            | 'ѕ'
            | 'Ѕ'
            | 'х'
            | 'Х'
            | 'у'
            | 'У'
            | 'ӏ'
            | 'Ӏ'
            | 'ԁ'
            | 'Ԁ'
            | 'ԛ'
            | 'Ԛ'
            | 'ԝ'
            | 'Ԝ'
            | 'ѵ'
            | 'Ѵ'
            | 'һ'
            | 'Һ'
    )
}

fn is_greek_latin_confusable(c: char) -> bool {
    matches!(
        c,
        'α' | 'Α'
            | 'β'
            | 'Β'
            | 'ε'
            | 'Ε'
            | 'ζ'
            | 'Ζ'
            | 'η'
            | 'Η'
            | 'ι'
            | 'Ι'
            | 'κ'
            | 'Κ'
            | 'μ'
            | 'Μ'
            | 'ν'
            | 'Ν'
            | 'ο'
            | 'Ο'
            | 'ρ'
            | 'Ρ'
            | 'τ'
            | 'Τ'
            | 'υ'
            | 'Υ'
            | 'χ'
            | 'Χ'
            | 'ς'
    )
}

fn analyze_label_homograph(decoded: &str, tld_is_ascii: bool) -> HomographRisk {
    if decoded.chars().any(is_hidden_or_bidi) {
        return HomographRisk::High;
    }

    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;
    let mut has_cjk = false;
    let mut has_other = false;
    let mut all_cyrillic_confusable = true;
    let mut all_greek_confusable = true;

    for ch in decoded.chars() {
        let Some(script) = char_script(ch) else {
            continue;
        };
        match script {
            Script::Latin => {
                has_latin = true;
                all_cyrillic_confusable = false;
                all_greek_confusable = false;
            }
            Script::Cyrillic => {
                has_cyrillic = true;
                all_greek_confusable = false;
                if !is_cyrillic_latin_confusable(ch) {
                    all_cyrillic_confusable = false;
                }
            }
            Script::Greek => {
                has_greek = true;
                all_cyrillic_confusable = false;
                if !is_greek_latin_confusable(ch) {
                    all_greek_confusable = false;
                }
            }
            Script::Cjk => {
                has_cjk = true;
                all_cyrillic_confusable = false;
                all_greek_confusable = false;
            }
            Script::Other => {
                has_other = true;
                all_cyrillic_confusable = false;
                all_greek_confusable = false;
            }
        }
    }

    let non_cjk_scripts = usize::from(has_latin)
        + usize::from(has_cyrillic)
        + usize::from(has_greek)
        + usize::from(has_other);

    // Mixed scripts involving Cyrillic/Greek/Other, or Cyrillic/Greek mixed with CJK, are high risk.
    if non_cjk_scripts > 1 || (has_cjk && (has_cyrillic || has_greek || has_other)) {
        return HomographRisk::High;
    }

    // Whole-label Cyrillic or Greek made exclusively of Latin lookalike letters under an ASCII TLD.
    if tld_is_ascii
        && ((has_cyrillic && all_cyrillic_confusable) || (has_greek && all_greek_confusable))
    {
        return HomographRisk::High;
    }

    HomographRisk::PunycodeIdn
}

/// Analyzes a canonical ASCII host (or IP literal) for IDN homographs and suspicious subdomains.
pub fn analyze_host(canonical_ascii_host: &str, is_ip: bool) -> DomainAnalysis {
    let ascii_host = canonical_ascii_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if is_ip {
        return DomainAnalysis {
            unicode_host: ascii_host.clone(),
            ascii_host,
            is_idn: false,
            is_ip: true,
            homograph_risk: HomographRisk::None,
            has_suspicious_subdomain: false,
            has_embedded_tld_subdomain: false,
        };
    }

    let labels: Vec<&str> = ascii_host
        .split('.')
        .filter(|label| !label.is_empty())
        .collect();
    let tld_is_ascii = labels
        .last()
        .is_some_and(|tld| !tld.to_ascii_lowercase().starts_with("xn--"));

    let mut is_idn = false;
    let mut homograph_risk = HomographRisk::None;
    let mut unicode_labels = Vec::with_capacity(labels.len());

    for &label in &labels {
        let lower = label.to_ascii_lowercase();
        if let Some(encoded) = lower.strip_prefix("xn--") {
            is_idn = true;
            if let Some(decoded) = decode_punycode_label(encoded) {
                homograph_risk =
                    homograph_risk.max(analyze_label_homograph(&decoded, tld_is_ascii));
                unicode_labels.push(decoded);
            } else {
                homograph_risk = HomographRisk::High;
                unicode_labels.push(lower);
            }
        } else if !label.is_ascii() {
            is_idn = true;
            homograph_risk = homograph_risk.max(analyze_label_homograph(label, tld_is_ascii));
            unicode_labels.push(label.to_owned());
        } else {
            unicode_labels.push(lower);
        }
    }

    let (has_suspicious_subdomain, has_embedded_tld_subdomain) =
        inspect_subdomains(&ascii_host, &labels);

    DomainAnalysis {
        unicode_host: unicode_labels.join("."),
        ascii_host,
        is_idn,
        is_ip: false,
        homograph_risk,
        has_suspicious_subdomain,
        has_embedded_tld_subdomain,
    }
}

const TWO_LABEL_SUFFIXES: &[&str] = &[
    "ac.uk", "co.uk", "gov.uk", "org.uk", "com.cn", "edu.cn", "gov.cn", "net.cn", "org.cn",
    "com.hk", "edu.hk", "gov.hk", "org.hk", "com.tw", "edu.tw", "org.tw", "co.jp", "ne.jp",
    "or.jp", "com.au", "net.au", "org.au", "co.kr", "com.sg", "com.br", "co.in", "co.nz", "com.my",
    "com.mx", "com.tr",
];

const EMBEDDED_TLD_MARKERS: &[&str] = &[
    "com", "net", "org", "cn", "gov", "edu", "co", "bank", "uk", "jp", "hk", "tw",
];

const SHARED_HOST_SUFFIXES: &[&str] = &[
    "github.io",
    "pages.dev",
    "netlify.app",
    "vercel.app",
    "appspot.com",
    "amazonaws.com",
    "azurewebsites.net",
    "workers.dev",
    "cloudfront.net",
    "herokuapp.com",
    "firebaseapp.com",
    "web.app",
    "blogspot.com",
    "wordpress.com",
];

/// Returns an approximate registrable domain (eTLD+1) using a compact offline suffix table.
pub fn registrable_domain(host: &str) -> &str {
    let host = host.trim().trim_end_matches('.');
    let Some((before_tld, _)) = host.rsplit_once('.') else {
        return host;
    };
    if let Some((prefix, two_label)) = split_last_two_labels(host)
        && TWO_LABEL_SUFFIXES
            .iter()
            .any(|suffix| two_label.eq_ignore_ascii_case(suffix))
        && !prefix.is_empty()
    {
        return prefix.rsplit_once('.').map_or(host, |(_, reg_prefix)| {
            &host[host.len() - reg_prefix.len() - 1 - two_label.len()..]
        });
    }
    before_tld.rsplit_once('.').map_or(host, |(_, second)| {
        &host[host.len() - (host.len() - before_tld.len()) - second.len()..]
    })
}

fn split_last_two_labels(host: &str) -> Option<(&str, &str)> {
    let (prefix_and_second, _) = host.rsplit_once('.')?;
    match prefix_and_second.rsplit_once('.') {
        Some((prefix, _)) => Some((prefix, &host[prefix.len() + 1..])),
        None => Some(("", host)),
    }
}

fn inspect_subdomains(ascii_host: &str, labels: &[&str]) -> (bool, bool) {
    let reg = registrable_domain(ascii_host);
    let reg_labels = reg.split('.').filter(|l| !l.is_empty()).count();
    let sub_count = labels.len().saturating_sub(reg_labels);
    let sub_labels = &labels[..sub_count];

    let embedded_tld = sub_count >= 2
        && sub_labels
            .iter()
            .skip(1)
            .any(|label| EMBEDDED_TLD_MARKERS.contains(label));
    let too_deep = labels.len() >= 6;
    (embedded_tld || too_deep, embedded_tld)
}

/// Checks whether `host` equals `suffix` or is a strict subdomain of `suffix`.
pub fn domain_matches_suffix(host: &str, suffix: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || suffix.is_empty() {
        return false;
    }
    if host == suffix {
        return true;
    }
    host.len() > suffix.len()
        && host.ends_with(&suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

fn is_public_or_shared_host(host: &str) -> bool {
    !host.contains('.')
        || TWO_LABEL_SUFFIXES
            .iter()
            .any(|suffix| host.eq_ignore_ascii_case(suffix))
        || SHARED_HOST_SUFFIXES
            .iter()
            .any(|suffix| host.eq_ignore_ascii_case(suffix))
}

/// Evaluates whether a URL/domain displayed as anchor text legitimately matches the actual link target host.
pub fn hosts_match_for_link(claimed_ascii: &str, actual_ascii: &str) -> bool {
    let claimed = claimed_ascii
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let actual = actual_ascii
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if claimed.is_empty() || actual.is_empty() {
        return false;
    }
    if claimed == actual {
        return true;
    }
    if actual == format!("www.{claimed}") || claimed == format!("www.{actual}") {
        return true;
    }
    if !is_public_or_shared_host(&claimed) && domain_matches_suffix(&actual, &claimed) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_punycode_labels_safely() {
        assert_eq!(decode_punycode_label("6qq79v").as_deref(), Some("你好"));
        assert_eq!(decode_punycode_label("pple-43d").as_deref(), Some("аpple"));
        assert_eq!(
            decode_punycode_label("80ak6aa92e").as_deref(),
            Some("аррӏе")
        );
        assert!(decode_punycode_label("invalid!").is_none());
        assert!(decode_punycode_label("").is_none());
    }

    #[test]
    fn distinguishes_homograph_attacks_from_legitimate_idn() {
        let (mixed_host, is_ip) = canonicalize_host("аpple.com").unwrap();
        assert!(!is_ip);
        let mixed = analyze_host(&mixed_host, false);
        assert!(mixed.is_idn);
        assert_eq!(mixed.homograph_risk, HomographRisk::High);
        assert_eq!(mixed.ascii_host, "xn--pple-43d.com");

        let whole_confusable = analyze_host("xn--80ak6aa92e.com", false);
        assert_eq!(whole_confusable.homograph_risk, HomographRisk::High);
        assert_eq!(whole_confusable.unicode_host, "аррӏе.com");

        let (greek_host, _) = canonicalize_host("gοogle.com").unwrap();
        let greek_mixed = analyze_host(&greek_host, false);
        assert_eq!(greek_mixed.homograph_risk, HomographRisk::High);

        let (cjk_host, _) = canonicalize_host("你好.example.test").unwrap();
        let cjk = analyze_host(&cjk_host, false);
        assert!(cjk.is_idn);
        assert_eq!(cjk.homograph_risk, HomographRisk::PunycodeIdn);
        assert_eq!(cjk.ascii_host, "xn--6qq79v.example.test");
        assert_eq!(cjk.unicode_host, "你好.example.test");
    }

    #[test]
    fn host_matching_prevents_prefix_and_subdomain_spoofing() {
        assert!(hosts_match_for_link("example.com", "www.example.com"));
        assert!(hosts_match_for_link("www.example.com", "example.com"));
        assert!(hosts_match_for_link("example.com", "docs.example.com"));
        assert!(!hosts_match_for_link("bank.com", "bank.com.evil.example"));
        assert!(!hosts_match_for_link("paypal.com", "evil.example"));
        assert!(!hosts_match_for_link("github.io", "evil.github.io"));

        let embedded = analyze_host("bank.com.evil.example", false);
        assert!(embedded.has_suspicious_subdomain);
        assert!(embedded.has_embedded_tld_subdomain);

        let normal = analyze_host("docs.example.test", false);
        assert!(!normal.has_suspicious_subdomain);
    }

    #[test]
    fn registrable_domain_handles_two_label_public_suffixes() {
        assert_eq!(registrable_domain("mail.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("login.bank.com.cn"), "bank.com.cn");
        assert_eq!(registrable_domain("sub.example.com"), "example.com");
    }
}
