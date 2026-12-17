//! Domain canonicalization, offline Public Suffix List analysis, RFC 3492 Punycode decoding,
//! and IDN homograph checks.

use psl::{List as PslList, Psl, Type as PslType};
use url::Host;

use super::is_hidden_or_bidi;

/// Classification of the matched Public Suffix List (PSL) rule for a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuffixKind {
    /// Matched a rule in the official ICANN section of the PSL.
    Icann,
    /// Matched a rule in the PRIVATE (multi-tenant shared hosting) section of the PSL.
    Private,
    /// Did not match any known PSL rule; organizational domain cannot be reliably inferred.
    Unknown,
}

/// Structured offline PSL analysis of a canonicalized DNS hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDomain {
    /// Canonical lowercase ASCII/Punycode hostname without a trailing root dot.
    pub full_host: String,
    /// Matched public suffix (or rightmost label when `suffix_kind == SuffixKind::Unknown`).
    pub public_suffix: String,
    /// PSL section that matched `public_suffix`.
    pub suffix_kind: SuffixKind,
    /// Reliable registrable domain (eTLD+1) when `suffix_kind` is `Icann` or `Private` and
    /// at least one label precedes `public_suffix`; `None` for bare public suffixes or unknown TLDs.
    pub registrable_domain: Option<String>,
    /// Labels to the left of `registrable_domain`, if present.
    pub subdomain: Option<String>,
}

impl ParsedDomain {
    /// Returns `true` when the hostname itself is a bare public suffix (or single-label host)
    /// and therefore cannot be treated as a registrable organizational domain.
    pub fn is_public_suffix(&self) -> bool {
        (self.suffix_kind != SuffixKind::Unknown && self.registrable_domain.is_none())
            || !self.full_host.contains('.')
    }

    /// Returns `true` when the matched suffix comes from the PSL PRIVATE section.
    pub fn is_private_suffix(&self) -> bool {
        self.suffix_kind == SuffixKind::Private
    }

    /// Returns the reliable organizational (eTLD+1) domain for security checks, if determinable.
    pub fn organizational_domain(&self) -> Option<&str> {
        self.registrable_domain.as_deref()
    }
}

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

fn strip_single_trailing_dot(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.strip_suffix('.').unwrap_or(trimmed)
}

fn is_valid_ascii_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn has_invalid_punycode_label(host: &str) -> bool {
    host.split('.').any(|label| {
        label
            .strip_prefix("xn--")
            .is_some_and(|encoded| decode_punycode_label(encoded).is_none())
    })
}

fn is_localhost_name(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || (host.len() > ".localhost".len()
            && host[host.len() - ".localhost".len()..].eq_ignore_ascii_case(".localhost"))
}

/// Canonicalizes a host name or IP literal via IDNA/WHATWG rules with strict DNS label validation.
/// Returns `(canonical_ascii_host, is_ip)`.
pub fn canonicalize_host(raw: &str) -> Option<(String, bool)> {
    let trimmed = strip_single_trailing_dot(raw);
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed
            .chars()
            .any(|c| is_hidden_or_bidi(c) || c.is_whitespace())
    {
        return None;
    }
    match Host::parse(trimmed).ok()? {
        Host::Domain(domain) => {
            let domain = domain.to_ascii_lowercase();
            if !is_valid_ascii_dns_host(&domain)
                || domain.parse::<std::net::IpAddr>().is_ok()
                || has_invalid_punycode_label(&domain)
            {
                return None;
            }
            Some((domain, false))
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

const EMBEDDED_TLD_MARKERS: &[&str] = &[
    "com", "net", "org", "cn", "gov", "edu", "co", "bank", "uk", "jp", "hk", "tw",
];

/// Parses a DNS hostname against the complete offline Mozilla Public Suffix List (ICANN + PRIVATE).
/// Returns `None` for IP literals, `localhost`, empty hosts, or malformed hostnames.
pub fn parse_domain(raw: &str) -> Option<ParsedDomain> {
    let (full_host, is_ip) = canonicalize_host(raw)?;
    if is_ip || is_localhost_name(&full_host) {
        return None;
    }
    let suffix = PslList.suffix(full_host.as_bytes())?;
    let public_suffix = std::str::from_utf8(suffix.trim().as_bytes())
        .ok()?
        .to_owned();
    let suffix_kind = match suffix.typ() {
        Some(PslType::Icann) => SuffixKind::Icann,
        Some(PslType::Private) => SuffixKind::Private,
        None => SuffixKind::Unknown,
    };
    let registrable_domain = if suffix_kind != SuffixKind::Unknown {
        PslList
            .domain(full_host.as_bytes())
            .and_then(|d| std::str::from_utf8(d.trim().as_bytes()).ok())
            .map(str::to_owned)
    } else {
        None
    };
    let subdomain = registrable_domain.as_deref().and_then(|reg| {
        (full_host.len() > reg.len() + 1)
            .then(|| full_host[..full_host.len() - reg.len() - 1].to_owned())
    });
    Some(ParsedDomain {
        full_host,
        public_suffix,
        suffix_kind,
        registrable_domain,
        subdomain,
    })
}

/// Returns `true` only when both inputs canonicalize to valid domains with a known PSL suffix
/// (ICANN or PRIVATE) and resolve to the exact same registrable organizational domain (eTLD+1).
pub fn same_organizational_domain(a: &str, b: &str) -> bool {
    matches!(
        (parse_domain(a), parse_domain(b)),
        (Some(pa), Some(pb))
            if pa.organizational_domain().is_some()
                && pa.organizational_domain() == pb.organizational_domain()
    )
}

/// Returns the organizational (registrable eTLD+1) domain when `host` is a valid DNS domain
/// above a known offline PSL suffix (ICANN or PRIVATE). Returns `None` for bare public suffixes,
/// unknown TLDs, single-label hosts, `localhost`, IP literals, or malformed hostnames.
pub fn organizational_domain(host: &str) -> Option<&str> {
    let trimmed = strip_single_trailing_dot(host);
    if trimmed.is_empty()
        || trimmed.starts_with('[')
        || trimmed
            .chars()
            .any(|c| is_hidden_or_bidi(c) || c.is_whitespace())
    {
        return None;
    }

    if trimmed.is_ascii() {
        if trimmed.len() > 253 {
            return None;
        }
        let mut lower_buf = [0u8; 253];
        for (dst, &src) in lower_buf.iter_mut().zip(trimmed.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        let lower = std::str::from_utf8(&lower_buf[..trimmed.len()]).ok()?;
        if is_localhost_name(lower)
            || !is_valid_ascii_dns_host(lower)
            || lower.parse::<std::net::IpAddr>().is_ok()
            || has_invalid_punycode_label(lower)
        {
            return None;
        }
        let dom = PslList.domain(lower.as_bytes())?;
        dom.suffix().typ()?;
        let reg_len = dom.trim().as_bytes().len();
        return trimmed.get(trimmed.len().checked_sub(reg_len)?..);
    }

    let parsed = parse_domain(trimmed)?;
    let reg = parsed.organizational_domain()?;
    let reg_labels = reg.split('.').count();
    let mut seen_dots = 0usize;
    for (idx, b) in trimmed.bytes().enumerate().rev() {
        if b == b'.' {
            seen_dots += 1;
            if seen_dots == reg_labels {
                return trimmed.get(idx + 1..);
            }
        }
    }
    (trimmed.split('.').count() == reg_labels).then_some(trimmed)
}

/// Display/heuristic fallback returning [`organizational_domain`] when known, or the trimmed host
/// otherwise. Do NOT use this fallback for high-trust authentication or green verification badges;
/// use [`organizational_domain`] or [`parse_domain`] instead.
pub fn registrable_domain(host: &str) -> &str {
    let trimmed = strip_single_trailing_dot(host);
    organizational_domain(trimmed).unwrap_or(trimmed)
}

fn inspect_subdomains(ascii_host: &str, labels: &[&str]) -> (bool, bool) {
    let reg_labels = match parse_domain(ascii_host) {
        Some(parsed) => {
            if let Some(reg) = parsed.organizational_domain() {
                reg.split('.').count()
            } else if parsed.suffix_kind == SuffixKind::Unknown {
                2.min(labels.len())
            } else {
                labels.len()
            }
        }
        None => labels.len(),
    };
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
    let host = strip_single_trailing_dot(host);
    let suffix = strip_single_trailing_dot(suffix);
    if host.is_empty()
        || suffix.is_empty()
        || host
            .chars()
            .any(|c| is_hidden_or_bidi(c) || c.is_whitespace())
        || suffix
            .chars()
            .any(|c| is_hidden_or_bidi(c) || c.is_whitespace())
        || host.ends_with('.')
        || suffix.ends_with('.')
    {
        return false;
    }
    let host = host.to_ascii_lowercase();
    let suffix = suffix.to_ascii_lowercase();
    if host == suffix {
        return true;
    }
    host.len() > suffix.len()
        && host.ends_with(&suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

/// Evaluates whether a URL/domain displayed as anchor text legitimately matches the actual link target host.
pub fn hosts_match_for_link(claimed_ascii: &str, actual_ascii: &str) -> bool {
    let Some((claimed, claimed_is_ip)) = canonicalize_host(claimed_ascii) else {
        return false;
    };
    let Some((actual, actual_is_ip)) = canonicalize_host(actual_ascii) else {
        return false;
    };
    if claimed == actual {
        return true;
    }
    if claimed_is_ip || actual_is_ip {
        return false;
    }
    let Some(claimed_parsed) = parse_domain(&claimed) else {
        return false;
    };
    let Some(actual_parsed) = parse_domain(&actual) else {
        return false;
    };
    if !claimed.contains('.') || claimed_parsed.is_public_suffix() {
        return false;
    }

    let same_registrable_if_known = || {
        if claimed_parsed.suffix_kind != SuffixKind::Unknown
            || actual_parsed.suffix_kind != SuffixKind::Unknown
        {
            claimed_parsed.organizational_domain().is_some()
                && claimed_parsed.organizational_domain() == actual_parsed.organizational_domain()
        } else {
            true
        }
    };

    if actual == format!("www.{claimed}") || claimed == format!("www.{actual}") {
        return !actual_parsed.is_public_suffix() && same_registrable_if_known();
    }
    if domain_matches_suffix(&actual, &claimed) {
        return !actual_parsed.is_public_suffix() && same_registrable_if_known();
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
        assert_eq!(
            organizational_domain("evil.github.io"),
            Some("evil.github.io")
        );
        assert_eq!(
            organizational_domain("sub.evil.github.io"),
            Some("evil.github.io")
        );
        assert_eq!(
            organizational_domain("bucket.s3.amazonaws.com"),
            Some("bucket.s3.amazonaws.com")
        );
        assert_eq!(organizational_domain("co.uk"), None);
        assert_eq!(organizational_domain("github.io"), None);
        assert_eq!(organizational_domain("127.0.0.1"), None);
        assert_eq!(organizational_domain("localhost"), None);
    }

    #[test]
    fn offline_psl_covers_icann_private_wildcards_exceptions_idn_and_invalid_inputs() {
        // 1. Standard TLDs & multi-label ccTLDs.
        for (host, expected_org, expected_suffix, expected_kind) in [
            (
                "www.example.com",
                Some("example.com"),
                "com",
                SuffixKind::Icann,
            ),
            (
                "a.b.bbc.co.uk",
                Some("bbc.co.uk"),
                "co.uk",
                SuffixKind::Icann,
            ),
            (
                "mail.bank.co.at",
                Some("bank.co.at"),
                "co.at",
                SuffixKind::Icann,
            ),
            (
                "login.bank.com.cn",
                Some("bank.com.cn"),
                "com.cn",
                SuffixKind::Icann,
            ),
            (
                "portal.gov.hk",
                Some("portal.gov.hk"),
                "gov.hk",
                SuffixKind::Icann,
            ),
            (
                "shop.example.com.au",
                Some("example.com.au"),
                "com.au",
                SuffixKind::Icann,
            ),
            (
                "mail.example.co.jp",
                Some("example.co.jp"),
                "co.jp",
                SuffixKind::Icann,
            ),
            // 3+ label suffixes.
            (
                "portal.school.nsw.edu.au",
                Some("school.nsw.edu.au"),
                "nsw.edu.au",
                SuffixKind::Icann,
            ),
            (
                "mail.uni.sth.ac.at",
                Some("uni.sth.ac.at"),
                "sth.ac.at",
                SuffixKind::Icann,
            ),
            // PSL wildcard rules (`*.ck`, `*.kawasaki.jp`).
            (
                "bar.foo.ck",
                Some("bar.foo.ck"),
                "foo.ck",
                SuffixKind::Icann,
            ),
            (
                "sub.bar.foo.ck",
                Some("bar.foo.ck"),
                "foo.ck",
                SuffixKind::Icann,
            ),
            (
                "dept.city.kawasaki.jp",
                Some("city.kawasaki.jp"),
                "kawasaki.jp",
                SuffixKind::Icann,
            ),
            // PSL exception rules (`!www.ck`, `!city.kawasaki.jp`).
            ("www.ck", Some("www.ck"), "ck", SuffixKind::Icann),
            ("sub.www.ck", Some("www.ck"), "ck", SuffixKind::Icann),
            // PRIVATE shared hosting suffixes.
            (
                "alice.github.io",
                Some("alice.github.io"),
                "github.io",
                SuffixKind::Private,
            ),
            (
                "docs.alice.github.io",
                Some("alice.github.io"),
                "github.io",
                SuffixKind::Private,
            ),
            (
                "tenant.pages.dev",
                Some("tenant.pages.dev"),
                "pages.dev",
                SuffixKind::Private,
            ),
            (
                "app.blogspot.com",
                Some("app.blogspot.com"),
                "blogspot.com",
                SuffixKind::Private,
            ),
            (
                "bucket.s3.amazonaws.com",
                Some("bucket.s3.amazonaws.com"),
                "s3.amazonaws.com",
                SuffixKind::Private,
            ),
            (
                "site.vercel.app",
                Some("site.vercel.app"),
                "vercel.app",
                SuffixKind::Private,
            ),
        ] {
            let parsed = parse_domain(host).unwrap_or_else(|| panic!("expected parse for {host}"));
            assert_eq!(parsed.organizational_domain(), expected_org, "{host}");
            assert_eq!(parsed.public_suffix, expected_suffix, "{host}");
            assert_eq!(parsed.suffix_kind, expected_kind, "{host}");
            assert_eq!(organizational_domain(host), expected_org, "{host}");
        }

        // 2. Bare public suffixes & wildcard public suffixes must NOT yield an organizational domain.
        for bare in [
            "com",
            "co.uk",
            "co.at",
            "com.cn",
            "com.hk",
            "com.au",
            "co.jp",
            "nsw.edu.au",
            "foo.ck",
            "foo.kawasaki.jp",
            "github.io",
            "pages.dev",
            "s3.amazonaws.com",
        ] {
            let parsed = parse_domain(bare).unwrap_or_else(|| panic!("expected parse for {bare}"));
            assert!(parsed.is_public_suffix(), "{bare}");
            assert_eq!(parsed.organizational_domain(), None, "{bare}");
            assert_eq!(organizational_domain(bare), None, "{bare}");
        }

        // 3. IDN Unicode vs Punycode equivalence, case insensitivity, single trailing root dot.
        let unicode_idn = parse_domain("WWW.食狮.公司.CN.").unwrap();
        let punycode_idn = parse_domain("www.xn--85x722f.xn--55qx5d.cn").unwrap();
        assert_eq!(unicode_idn.suffix_kind, SuffixKind::Icann);
        assert_eq!(unicode_idn.public_suffix, "xn--55qx5d.cn");
        assert_eq!(
            unicode_idn.organizational_domain(),
            Some("xn--85x722f.xn--55qx5d.cn")
        );
        assert_eq!(unicode_idn, punycode_idn);
        assert!(same_organizational_domain(
            "WWW.食狮.公司.CN.",
            "mail.xn--85x722f.xn--55qx5d.cn"
        ));
        assert_eq!(
            organizational_domain("www.食狮.公司.cn"),
            Some("食狮.公司.cn")
        );
        assert_eq!(
            organizational_domain("MAIL.BANK.CO.AT."),
            Some("BANK.CO.AT")
        );

        // 4. Unknown TLDs: conservative `SuffixKind::Unknown`, no `organizational_domain`,
        // while `registrable_domain` only acts as a display fallback.
        let unknown = parse_domain("sub.corp.unknownxyz").unwrap();
        assert_eq!(unknown.suffix_kind, SuffixKind::Unknown);
        assert_eq!(unknown.organizational_domain(), None);
        assert_eq!(organizational_domain("sub.corp.unknownxyz"), None);
        assert_eq!(
            registrable_domain("sub.corp.unknownxyz"),
            "sub.corp.unknownxyz"
        );

        // 5. Reject IP literals, localhost, empty/malformed/BiDi/double-dot hostnames.
        for bad in [
            "",
            "   ",
            ".",
            "localhost",
            "LOCALHOST.",
            "sub.localhost",
            "127.0.0.1",
            "[::1]",
            "example.com..",
            ".example.com",
            "a..b.com",
            "-bad.com",
            "bad-.com",
            "bad!host.com",
            "xn--",
            "bank\u{202e}.com",
        ] {
            assert_eq!(
                organizational_domain(bad),
                None,
                "expected None for {bad:?}"
            );
            assert!(
                parse_domain(bad).is_none(),
                "expected None parse for {bad:?}"
            );
        }
    }

    #[test]
    fn org_domain_comparison_isolates_public_suffixes_and_shared_tenants() {
        assert!(same_organizational_domain("bank.co.at", "mail.bank.co.at"));
        assert!(same_organizational_domain(
            "sub1.bbc.co.uk",
            "sub2.bbc.co.uk"
        ));
        assert!(same_organizational_domain("a.bank.com.cn", "b.bank.com.cn"));
        assert!(same_organizational_domain(
            "alice.github.io",
            "docs.alice.github.io"
        ));

        assert!(!same_organizational_domain("bank.com", "evil.com"));
        assert!(!same_organizational_domain("bank.co.uk", "evil.co.uk"));
        assert!(!same_organizational_domain("bank.co.at", "attacker.co.at"));
        assert!(!same_organizational_domain("bank.com.cn", "evil.com.cn"));
        assert!(!same_organizational_domain(
            "alice.github.io",
            "bob.github.io"
        ));
        assert!(!same_organizational_domain("notbank.com", "bank.com"));
        assert!(!same_organizational_domain(
            "bank.com.evil.co.at",
            "bank.com"
        ));
        assert!(!same_organizational_domain(
            "corp.unknownxyz",
            "corp.unknownxyz"
        ));
    }
}
