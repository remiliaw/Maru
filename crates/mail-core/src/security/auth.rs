//! Conservative, anti-spoofing Authentication-Results boundary evaluation (RFC 8601).

use mail_parser::{HeaderName, HeaderValue, Host as MailHost, Message};

use super::domain::{
    ParsedDomain, SuffixKind, canonicalize_host, domain_matches_suffix, organizational_domain,
    parse_domain, same_organizational_domain,
};
use crate::AccountConfig;

const MAX_TRACE_HEADERS: usize = 16;
const MAX_HEADER_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TraceHeader {
    Received {
        from: Option<String>,
        by: Option<String>,
    },
    AuthenticationResults {
        authserv_id: String,
        entries: Vec<AuthMethodResult>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AuthMechanism {
    Spf,
    Dkim,
    Dmarc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AuthStatus {
    Pass,
    Fail,
    Softfail,
    Neutral,
    None,
    Temperror,
    Permerror,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthMethodResult {
    pub mechanism: AuthMechanism,
    pub status: AuthStatus,
    pub domain: Option<String>,
    #[serde(default)]
    pub has_conflicting_fields: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthTrace {
    pub headers: Vec<TraceHeader>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustBoundary {
    trusted_suffixes: Vec<String>,
    trusted_exact_hosts: Vec<String>,
}

impl TrustBoundary {
    pub fn for_domains(domains: &[&str]) -> Self {
        let mut trusted_suffixes = Vec::new();
        for domain in domains {
            if let Some((canon, is_ip)) = canonicalize_host(domain)
                && !is_ip
                && canon.contains('.')
                && !parse_domain(&canon).is_none_or(|p| p.is_public_suffix())
                && !trusted_suffixes.contains(&canon)
            {
                trusted_suffixes.push(canon);
            }
        }
        Self {
            trusted_suffixes,
            trusted_exact_hosts: Vec::new(),
        }
    }

    pub fn from_account(config: &AccountConfig) -> Self {
        let mut domains: Vec<String> = Vec::new();
        let imap_host = config.imap.host.trim().to_ascii_lowercase();
        let provider = config.provider_id.as_deref().unwrap_or("");

        match provider {
            "gmail" => {
                domains.extend(["google.com", "gmail.com", "googlemail.com"].map(str::to_owned))
            }
            "qq" | "tencent-exmail" => {
                domains.extend(["qq.com", "foxmail.com", "exmail.qq.com"].map(str::to_owned))
            }
            "netease-163" | "netease-126" | "netease-yeah" => {
                domains.extend(["163.com", "126.com", "yeah.net", "netease.com"].map(str::to_owned))
            }
            "outlook" => domains.extend(
                [
                    "outlook.com",
                    "protection.outlook.com",
                    "office365.com",
                    "hotmail.com",
                    "live.com",
                    "microsoft.com",
                ]
                .map(str::to_owned),
            ),
            "icloud" => {
                domains.extend(["icloud.com", "me.com", "mac.com", "apple.com"].map(str::to_owned))
            }
            "aliyun" | "aliyun-enterprise" => {
                domains.extend(["aliyun.com", "alimail.com", "alibaba-inc.com"].map(str::to_owned))
            }
            "sina" | "sina-cn" => {
                domains.extend(["sina.com", "sina.cn", "sina.com.cn"].map(str::to_owned))
            }
            "139" => domains.push("139.com".into()),
            "yahoo" => {
                domains.extend(["yahoo.com", "yahoodns.net", "ymail.com"].map(str::to_owned))
            }
            "fastmail" => {
                domains.extend(["fastmail.com", "messagingengine.com"].map(str::to_owned))
            }
            _ => {}
        }

        if domains.is_empty() {
            match imap_host.as_str() {
                "imap.gmail.com" => {
                    domains.extend(["google.com", "gmail.com", "googlemail.com"].map(str::to_owned))
                }
                "imap.qq.com" | "imap.exmail.qq.com" => {
                    domains.extend(["qq.com", "foxmail.com", "exmail.qq.com"].map(str::to_owned))
                }
                "imap.163.com" | "imap.126.com" | "imap.yeah.net" => domains
                    .extend(["163.com", "126.com", "yeah.net", "netease.com"].map(str::to_owned)),
                "outlook.office365.com" => domains.extend(
                    [
                        "outlook.com",
                        "protection.outlook.com",
                        "office365.com",
                        "microsoft.com",
                    ]
                    .map(str::to_owned),
                ),
                "imap.mail.me.com" => domains
                    .extend(["icloud.com", "me.com", "mac.com", "apple.com"].map(str::to_owned)),
                "imap.aliyun.com" | "imap.qiye.aliyun.com" => domains
                    .extend(["aliyun.com", "alimail.com", "alibaba-inc.com"].map(str::to_owned)),
                _ => {
                    // For unknown/custom IMAP servers, never widen trust to the entire organizational
                    // domain or all subdomains; allow at most an exact match on a valid ICANN host.
                    return match parse_domain(&imap_host) {
                        Some(parsed)
                            if parsed.suffix_kind == SuffixKind::Icann
                                && parsed.registrable_domain.is_some() =>
                        {
                            Self {
                                trusted_suffixes: Vec::new(),
                                trusted_exact_hosts: vec![parsed.full_host],
                            }
                        }
                        _ => Self::default(),
                    };
                }
            }
        }

        let refs: Vec<&str> = domains.iter().map(String::as_str).collect();
        Self::for_domains(&refs)
    }

    pub fn is_empty(&self) -> bool {
        self.trusted_suffixes.is_empty() && self.trusted_exact_hosts.is_empty()
    }

    fn is_trusted_host(&self, host: &str) -> bool {
        let Some((canon, is_ip)) = canonicalize_host(host) else {
            return false;
        };
        if is_ip {
            return false;
        }
        self.trusted_exact_hosts.iter().any(|h| h == &canon)
            || self
                .trusted_suffixes
                .iter()
                .any(|suffix| domain_matches_suffix(&canon, suffix))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthVerdict {
    Unverified,
    Verified,
    Warning,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthAssessment {
    pub verdict: AuthVerdict,
    pub spf: Option<AuthStatus>,
    pub dkim: Option<AuthStatus>,
    pub dmarc: Option<AuthStatus>,
    pub trusted_authserv: Option<String>,
    pub summary_label: String,
    pub warning_detail: Option<String>,
}

impl AuthAssessment {
    pub fn unverified() -> Self {
        Self {
            verdict: AuthVerdict::Unverified,
            spf: None,
            dkim: None,
            dmarc: None,
            trusted_authserv: None,
            summary_label: String::new(),
            warning_detail: None,
        }
    }
}

/// Extracts bounded `Received` and `Authentication-Results` trace headers in document order.
pub fn extract_auth_trace(message: &Message<'_>) -> Option<AuthTrace> {
    let mut headers = Vec::new();
    let mut has_auth_results = false;

    for header in message.headers().iter() {
        if headers.len() >= MAX_TRACE_HEADERS {
            break;
        }
        match header.name() {
            HeaderName::Received => {
                if let HeaderValue::Received(received) = header.value() {
                    let from = received.from().and_then(format_mail_host);
                    let by = received.by().and_then(format_mail_host);
                    headers.push(TraceHeader::Received { from, by });
                } else {
                    headers.push(TraceHeader::Received {
                        from: None,
                        by: None,
                    });
                }
            }
            HeaderName::AuthenticationResults => {
                if let Some((authserv_id, entries)) =
                    parse_authentication_results(header.raw_value())
                {
                    has_auth_results = true;
                    headers.push(TraceHeader::AuthenticationResults {
                        authserv_id,
                        entries,
                    });
                }
            }
            _ => {}
        }
    }

    has_auth_results.then_some(AuthTrace { headers })
}

fn format_mail_host(host: MailHost<'_>) -> Option<String> {
    match host {
        MailHost::Name(name) => canonicalize_host(name).map(|(host, _)| host),
        MailHost::IpAddr(ip) => Some(ip.to_string()),
    }
}

fn parse_authentication_results(raw: &[u8]) -> Option<(String, Vec<AuthMethodResult>)> {
    let slice = &raw[..raw.len().min(MAX_HEADER_BYTES)];
    let text = String::from_utf8_lossy(slice);
    let unfolded = unfold_header(&text);
    let uncommented = strip_rfc5322_comments(&unfolded);
    let mut parts = split_unquoted(&uncommented, ';');
    let first = parts.next()?.trim();
    let authserv_token = first.split_whitespace().next()?;
    let (authserv_id, is_ip) = canonicalize_host(authserv_token)?;
    if is_ip || !authserv_id.contains('.') {
        return None;
    }

    let mut entries = Vec::new();
    for segment in parts {
        let segment = segment.trim();
        if segment.is_empty() || segment.eq_ignore_ascii_case("none") {
            continue;
        }
        if let Some(entry) = parse_method_segment(segment) {
            entries.push(entry);
        }
    }
    Some((authserv_id, entries))
}

fn unfold_header(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' || c == '\n' {
            while matches!(chars.peek(), Some('\r' | '\n' | ' ' | '\t')) {
                chars.next();
            }
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

fn strip_rfc5322_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for c in input.chars() {
        if escaped {
            if depth == 0 {
                out.push(c);
            }
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            if depth == 0 {
                out.push(c);
            }
            continue;
        }
        if depth == 0 && c == '"' {
            in_quotes = !in_quotes;
            out.push(c);
            continue;
        }
        if !in_quotes {
            if c == '(' {
                depth = depth.saturating_add(1).min(8);
                out.push(' ');
                continue;
            }
            if c == ')' && depth > 0 {
                depth -= 1;
                out.push(' ');
                continue;
            }
        }
        if depth == 0 {
            out.push(c);
        }
    }
    out
}

fn split_unquoted(input: &str, delimiter: char) -> impl Iterator<Item = &str> {
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut spans = Vec::new();

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && ch == delimiter {
            spans.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    spans.push(&input[start..]);
    spans.into_iter()
}

fn parse_method_segment(segment: &str) -> Option<AuthMethodResult> {
    let mut tokens = split_unquoted_whitespace(segment);
    let head = tokens.next()?;
    let (method_raw, status_raw) = head.split_once('=')?;
    // Ignore optional version suffix such as `dkim=pass` or `spf=pass` (strip `/version` if present).
    let method_name = method_raw.split('/').next()?.trim();
    let mechanism = match method_name.to_ascii_lowercase().as_str() {
        "spf" => AuthMechanism::Spf,
        "dkim" => AuthMechanism::Dkim,
        "dmarc" => AuthMechanism::Dmarc,
        _ => return None,
    };
    let status = match status_raw.trim().to_ascii_lowercase().as_str() {
        "pass" => AuthStatus::Pass,
        "fail" | "hardfail" | "policy" => AuthStatus::Fail,
        "softfail" => AuthStatus::Softfail,
        "neutral" => AuthStatus::Neutral,
        "none" => AuthStatus::None,
        "temperror" => AuthStatus::Temperror,
        "permerror" => AuthStatus::Permerror,
        _ => return None,
    };

    let mut dmarc_from = None;
    let mut seen_dmarc_from = false;
    let mut dkim_d = None;
    let mut seen_dkim_d = false;
    let mut dkim_i = None;
    let mut seen_dkim_i = false;
    let mut spf_mailfrom = None;
    let mut seen_spf_mailfrom = false;
    let mut spf_helo = None;
    let mut seen_spf_helo = false;
    let mut has_conflicting_fields = false;

    let record_field = |slot: &mut Option<String>,
                        seen: &mut bool,
                        new_val: Option<String>,
                        conflict: &mut bool| {
        if *seen {
            if *slot != new_val {
                *conflict = true;
                *slot = None;
            }
        } else {
            *seen = true;
            *slot = new_val;
        }
    };

    for token in tokens {
        let Some((key, raw_val)) = token.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = raw_val.trim().trim_matches('"').trim_matches(['<', '>']);
        let domain = val
            .rsplit_once('@')
            .map_or(val, |(_, d)| d)
            .trim_start_matches('@');
        let canon_opt =
            canonicalize_host(domain).and_then(|(canon, is_ip)| (!is_ip).then_some(canon));
        match (mechanism, key.as_str()) {
            (AuthMechanism::Dmarc, "header.from") => {
                record_field(
                    &mut dmarc_from,
                    &mut seen_dmarc_from,
                    canon_opt,
                    &mut has_conflicting_fields,
                );
            }
            (AuthMechanism::Dkim, "header.d") => {
                record_field(
                    &mut dkim_d,
                    &mut seen_dkim_d,
                    canon_opt,
                    &mut has_conflicting_fields,
                );
            }
            (AuthMechanism::Dkim, "header.i") => {
                record_field(
                    &mut dkim_i,
                    &mut seen_dkim_i,
                    canon_opt,
                    &mut has_conflicting_fields,
                );
            }
            (AuthMechanism::Spf, "smtp.mailfrom") => {
                record_field(
                    &mut spf_mailfrom,
                    &mut seen_spf_mailfrom,
                    canon_opt,
                    &mut has_conflicting_fields,
                );
            }
            (AuthMechanism::Spf, "smtp.helo") => {
                record_field(
                    &mut spf_helo,
                    &mut seen_spf_helo,
                    canon_opt,
                    &mut has_conflicting_fields,
                );
            }
            _ => {}
        }
    }

    if mechanism == AuthMechanism::Dkim
        && let (Some(d), Some(i)) = (dkim_d.as_deref(), dkim_i.as_deref())
    {
        let aligned = if organizational_domain(d).is_some() || organizational_domain(i).is_some() {
            same_organizational_domain(d, i)
        } else {
            d == i
        };
        if !aligned {
            has_conflicting_fields = true;
        }
    }

    let domain = if has_conflicting_fields {
        None
    } else {
        match mechanism {
            AuthMechanism::Dmarc => dmarc_from,
            AuthMechanism::Dkim => dkim_d.or(dkim_i),
            AuthMechanism::Spf => spf_mailfrom.or(spf_helo),
        }
    };

    Some(AuthMethodResult {
        mechanism,
        status,
        domain,
        has_conflicting_fields,
    })
}

fn split_unquoted_whitespace(input: &str) -> impl Iterator<Item = &str> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            if start.is_none() {
                start = Some(idx);
            }
            escaped = true;
            continue;
        }
        if ch == '"' {
            if start.is_none() {
                start = Some(idx);
            }
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && ch.is_whitespace() {
            if let Some(begin) = start.take() {
                tokens.push(&input[begin..idx]);
            }
        } else if start.is_none() {
            start = Some(idx);
        }
    }
    if let Some(begin) = start {
        tokens.push(&input[begin..]);
    }
    tokens.into_iter()
}

fn is_internal_hop(
    from: Option<&str>,
    by: Option<&str>,
    boundary: &TrustBoundary,
    before_auth: bool,
) -> bool {
    let Some(by) = by else {
        return false;
    };
    if boundary.is_trusted_host(by) {
        return match from {
            None => true,
            Some(from) => {
                boundary.is_trusted_host(from)
                    || from.eq_ignore_ascii_case("localhost")
                    || from == "127.0.0.1"
                    || from == "::1"
            }
        };
    }
    // Providers like Gmail prepend an internal delivery `Received: by <internal-ip>`
    // with no `from` clause above their `Authentication-Results`.
    before_auth && from.is_none() && by.parse::<std::net::IpAddr>().is_ok()
}

struct AuthServGroup {
    authserv_id: String,
    spf: Vec<(AuthStatus, Option<String>, bool)>,
    dkim: Vec<(AuthStatus, Option<String>, bool)>,
    dmarc: Vec<(AuthStatus, Option<String>, bool)>,
}

/// Evaluates `Authentication-Results` strictly inside the account's topmost trusted receiving boundary.
pub fn evaluate_authentication(
    trace: Option<&AuthTrace>,
    boundary: &TrustBoundary,
    sender_address: Option<&str>,
) -> AuthAssessment {
    let Some(trace) = trace else {
        return AuthAssessment::unverified();
    };
    if boundary.is_empty() {
        return AuthAssessment::unverified();
    }

    let mut groups: Vec<AuthServGroup> = Vec::new();
    let mut saw_trusted_receiving_hop = false;

    for item in &trace.headers {
        match item {
            TraceHeader::Received { from, by } => {
                if let Some(by_host) = by.as_deref()
                    && boundary.is_trusted_host(by_host)
                {
                    saw_trusted_receiving_hop = true;
                }
                if !is_internal_hop(from.as_deref(), by.as_deref(), boundary, groups.is_empty()) {
                    // Crossed out of the trusted receiving boundary into external/sender-controlled hops.
                    break;
                }
            }
            TraceHeader::AuthenticationResults {
                authserv_id,
                entries,
            } => {
                let Some((authserv_canon, is_ip)) = canonicalize_host(authserv_id) else {
                    if !groups.is_empty() {
                        break;
                    }
                    continue;
                };
                if is_ip || !boundary.is_trusted_host(&authserv_canon) {
                    if !groups.is_empty() {
                        break;
                    }
                    continue;
                }
                let group_idx = if let Some(pos) =
                    groups.iter().position(|g| g.authserv_id == authserv_canon)
                {
                    pos
                } else {
                    if groups.len() >= 8 {
                        continue;
                    }
                    groups.push(AuthServGroup {
                        authserv_id: authserv_canon,
                        spf: Vec::new(),
                        dkim: Vec::new(),
                        dmarc: Vec::new(),
                    });
                    groups.len() - 1
                };
                let group = &mut groups[group_idx];
                for entry in entries {
                    let item = (
                        entry.status,
                        entry.domain.clone(),
                        entry.has_conflicting_fields,
                    );
                    match entry.mechanism {
                        AuthMechanism::Spf if group.spf.len() < 16 => group.spf.push(item),
                        AuthMechanism::Dkim if group.dkim.len() < 16 => group.dkim.push(item),
                        AuthMechanism::Dmarc if group.dmarc.len() < 16 => group.dmarc.push(item),
                        _ => {}
                    }
                }
            }
        }
    }

    if !saw_trusted_receiving_hop || groups.is_empty() {
        return AuthAssessment::unverified();
    }
    let primary_authserv = groups[0].authserv_id.clone();

    let from_domain = sender_address
        .and_then(|addr| addr.rsplit_once('@'))
        .and_then(|(_, dom)| canonicalize_host(dom))
        .filter(|(_, is_ip)| !is_ip)
        .map(|(dom, _)| dom);
    let from_parsed = from_domain.as_deref().and_then(parse_domain);
    let from_org = from_parsed
        .as_ref()
        .and_then(ParsedDomain::organizational_domain);

    let aligns_verified = |entry_dom: Option<&str>, conflicting: bool| -> bool {
        !conflicting && from_org.is_some() && entry_dom.and_then(organizational_domain) == from_org
    };

    let is_misaligned = |entry_dom: Option<&str>| -> bool {
        let (Some(fd), Some(ed)) = (from_domain.as_deref(), entry_dom) else {
            return false;
        };
        if let (Some(fo), Some(eo)) = (from_org, organizational_domain(ed)) {
            fo != eo
        } else if from_parsed
            .as_ref()
            .is_some_and(ParsedDomain::is_public_suffix)
            || parse_domain(ed).is_some_and(|p| p.is_public_suffix())
        {
            true
        } else {
            !domain_matches_suffix(fd, ed) && !domain_matches_suffix(ed, fd)
        }
    };

    let spf_status = groups
        .iter()
        .find_map(|g| g.spf.first().map(|(s, _, _)| *s));
    let dkim_status = groups
        .iter()
        .find_map(|g| g.dkim.first().map(|(s, _, _)| *s));
    let dmarc_status = groups
        .iter()
        .find_map(|g| g.dmarc.first().map(|(s, _, _)| *s));

    let all_dmarc = || groups.iter().flat_map(|g| g.dmarc.iter());
    let all_dkim = || groups.iter().flat_map(|g| g.dkim.iter());
    let all_spf = || groups.iter().flat_map(|g| g.spf.iter());

    let dmarc_any_fail = all_dmarc().any(|(s, _, _)| *s == AuthStatus::Fail);
    let dmarc_any_pass = all_dmarc().any(|(s, _, _)| *s == AuthStatus::Pass);
    let dmarc_any_error =
        all_dmarc().any(|(s, _, _)| matches!(s, AuthStatus::Permerror | AuthStatus::Temperror));
    let dmarc_misaligned = all_dmarc().any(|(_, d, _)| is_misaligned(d.as_deref()));

    let mut dmarc_distinct_identities: Vec<String> = Vec::new();
    for (_, d, _) in all_dmarc() {
        if let Some(dom) = d.as_deref() {
            let key = organizational_domain(dom)
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| dom.to_ascii_lowercase());
            if !dmarc_distinct_identities.contains(&key) {
                dmarc_distinct_identities.push(key);
            }
        }
    }
    let dmarc_conflict = (dmarc_any_pass && all_dmarc().any(|(s, _, _)| *s != AuthStatus::Pass))
        || dmarc_distinct_identities.len() > 1;

    let any_conflicting_fields = all_dmarc().any(|(_, _, c)| *c)
        || all_dkim().any(|(_, _, c)| *c)
        || all_spf().any(|(_, _, c)| *c);

    let dkim_any_fail = all_dkim().any(|(s, _, _)| *s == AuthStatus::Fail);
    let dkim_aligned_pass =
        all_dkim().any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
    let dkim_aligned_fail =
        all_dkim().any(|(s, d, c)| *s == AuthStatus::Fail && aligns_verified(d.as_deref(), *c));
    let dkim_domainless_fail = all_dkim().any(|(s, d, _)| {
        *s == AuthStatus::Fail && d.as_deref().and_then(organizational_domain).is_none()
    });
    let dkim_conflict = dkim_aligned_pass && (dkim_aligned_fail || dkim_domainless_fail);

    let spf_any_pass = all_spf().any(|(s, _, _)| *s == AuthStatus::Pass);
    let spf_any_fail = all_spf().any(|(s, _, _)| *s == AuthStatus::Fail);
    let spf_any_softfail = all_spf().any(|(s, _, _)| *s == AuthStatus::Softfail);
    let spf_conflict = spf_any_pass
        && all_spf().any(|(s, _, _)| matches!(s, AuthStatus::Fail | AuthStatus::Softfail));

    let any_single_group_dmarc_verified = !dmarc_any_error
        && groups.iter().any(|g| {
            let g_dmarc_ok = g
                .dmarc
                .iter()
                .any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
            let g_spf_ok = g
                .spf
                .iter()
                .any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
            let g_dkim_ok = g
                .dkim
                .iter()
                .any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
            g_dmarc_ok && (g_spf_ok || g_dkim_ok)
        });

    if dmarc_any_fail {
        return AuthAssessment {
            verdict: AuthVerdict::Failed,
            spf: spf_status,
            dkim: dkim_status,
            dmarc: Some(AuthStatus::Fail),
            trusted_authserv: Some(primary_authserv),
            summary_label: "域名认证未通过（DMARC）".into(),
            warning_detail: Some(
                "可信收信服务器报告 DMARC 认证未通过，发件域名可能被伪造，请谨慎核实。".into(),
            ),
        };
    }

    if dmarc_misaligned {
        return AuthAssessment {
            verdict: AuthVerdict::Warning,
            spf: spf_status,
            dkim: dkim_status,
            dmarc: dmarc_status,
            trusted_authserv: Some(primary_authserv),
            summary_label: "发件域名不一致".into(),
            warning_detail: Some(
                "认证记录中的发件域名与邮件显示的 From 地址不一致，请核实发件人身份。".into(),
            ),
        };
    }

    if any_conflicting_fields
        || dmarc_conflict
        || dkim_conflict
        || (spf_conflict && !any_single_group_dmarc_verified)
    {
        return AuthAssessment {
            verdict: AuthVerdict::Warning,
            spf: spf_status,
            dkim: dkim_status,
            dmarc: dmarc_status,
            trusted_authserv: Some(primary_authserv),
            summary_label: "身份信息存疑".into(),
            warning_detail: Some(
                "可信收信服务器内存在相互冲突的认证结果，无法确认发件域名一致性，请核实发件人身份。"
                    .into(),
            ),
        };
    }

    if dkim_any_fail && !any_single_group_dmarc_verified && !dkim_aligned_pass {
        return AuthAssessment {
            verdict: AuthVerdict::Failed,
            spf: spf_status,
            dkim: Some(AuthStatus::Fail),
            dmarc: dmarc_status,
            trusted_authserv: Some(primary_authserv),
            summary_label: "域名认证未通过（DKIM）".into(),
            warning_detail: Some(
                "可信收信服务器报告 DKIM 签名验证失败，邮件内容或发件人可能被篡改或伪造。".into(),
            ),
        };
    }

    if spf_any_fail && !any_single_group_dmarc_verified && !dkim_aligned_pass {
        return AuthAssessment {
            verdict: AuthVerdict::Failed,
            spf: Some(AuthStatus::Fail),
            dkim: dkim_status,
            dmarc: dmarc_status,
            trusted_authserv: Some(primary_authserv),
            summary_label: "域名认证未通过（SPF）".into(),
            warning_detail: Some(
                "可信收信服务器报告发信服务器未通过 SPF 认证，来源与发件域名不符。".into(),
            ),
        };
    }

    if spf_any_softfail && !any_single_group_dmarc_verified && !dkim_aligned_pass {
        return AuthAssessment {
            verdict: AuthVerdict::Warning,
            spf: Some(AuthStatus::Softfail),
            dkim: dkim_status,
            dmarc: dmarc_status,
            trusted_authserv: Some(primary_authserv),
            summary_label: "身份信息存疑（SPF）".into(),
            warning_detail: Some(
                "可信收信服务器报告 SPF 认证为软失败（softfail），建议核实发件人身份。".into(),
            ),
        };
    }

    // Never stitch authentication results across distinct `authserv_id` servers to produce `Verified`.
    if from_org.is_some() && !dmarc_any_error {
        for group in &groups {
            let g_dmarc_ok = group
                .dmarc
                .iter()
                .any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
            let g_spf_ok = group
                .spf
                .iter()
                .any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
            let g_dkim_ok = group
                .dkim
                .iter()
                .any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
            if g_dmarc_ok && (g_spf_ok || g_dkim_ok) {
                let label = match (g_spf_ok, g_dkim_ok) {
                    (true, true) => "域名认证通过（SPF/DKIM/DMARC）",
                    (true, false) => "域名认证通过（SPF/DMARC）",
                    (false, true) => "域名认证通过（DKIM/DMARC）",
                    (false, false) => unreachable!(),
                };
                return AuthAssessment {
                    verdict: AuthVerdict::Verified,
                    spf: group.spf.first().map(|(s, _, _)| *s).or(spf_status),
                    dkim: group.dkim.first().map(|(s, _, _)| *s).or(dkim_status),
                    dmarc: Some(AuthStatus::Pass),
                    trusted_authserv: Some(group.authserv_id.clone()),
                    summary_label: label.into(),
                    warning_detail: None,
                };
            }
        }

        for group in &groups {
            let g_spf_fail = group.spf.iter().any(|(s, _, _)| *s == AuthStatus::Fail);
            let g_dkim_fail = group.dkim.iter().any(|(s, _, _)| *s == AuthStatus::Fail);
            let g_spf_any_pass = group.spf.iter().any(|(s, _, _)| *s == AuthStatus::Pass);
            let g_dkim_any_pass = group.dkim.iter().any(|(s, _, _)| *s == AuthStatus::Pass);
            let g_spf_ok = group
                .spf
                .iter()
                .any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
            let g_dkim_ok = group
                .dkim
                .iter()
                .any(|(s, d, c)| *s == AuthStatus::Pass && aligns_verified(d.as_deref(), *c));
            if !g_spf_fail
                && !g_dkim_fail
                && g_spf_any_pass
                && g_dkim_any_pass
                && (g_spf_ok || g_dkim_ok)
            {
                let label = match (g_spf_ok, g_dkim_ok) {
                    (true, true) => "域名认证通过（SPF/DKIM）",
                    (true, false) => "域名认证通过（SPF）",
                    (false, true) => "域名认证通过（DKIM）",
                    (false, false) => unreachable!(),
                };
                return AuthAssessment {
                    verdict: AuthVerdict::Verified,
                    spf: Some(AuthStatus::Pass),
                    dkim: Some(AuthStatus::Pass),
                    dmarc: group.dmarc.first().map(|(s, _, _)| *s).or(dmarc_status),
                    trusted_authserv: Some(group.authserv_id.clone()),
                    summary_label: label.into(),
                    warning_detail: None,
                };
            }
        }
    }

    AuthAssessment {
        verdict: AuthVerdict::Unverified,
        spf: spf_status,
        dkim: dkim_status,
        dmarc: dmarc_status,
        trusted_authserv: Some(primary_authserv),
        summary_label: String::new(),
        warning_detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_parser::MessageParser;

    fn parse_trace(raw: &[u8]) -> Option<AuthTrace> {
        let msg = MessageParser::default().parse(raw).unwrap();
        extract_auth_trace(&msg)
    }

    #[test]
    fn rejects_spoofed_lower_authentication_results_when_top_boundary_fails() {
        let raw = concat!(
            "Received: by 2002:a05:6000:1:: with SMTP id internal1.google.com;\r\n",
            "        Wed, 16 Dec 2026 10:00:00 +0000\r\n",
            "Authentication-Results: mx.google.com;\r\n",
            "        dkim=fail header.i=@bank.example header.s=s1;\r\n",
            "        spf=fail (google.com: domain of spoof@evil.test does not designate 198.51.100.1) smtp.mailfrom=spoof@evil.test;\r\n",
            "        dmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=bank.example\r\n",
            "Received: from mail.evil.test (mail.evil.test [198.51.100.1])\r\n",
            "        by mx.google.com with ESMTPS id ext1.google.com;\r\n",
            "        Wed, 16 Dec 2026 09:59:59 +0000\r\n",
            "Authentication-Results: mx.google.com;\r\n",
            "        spf=pass smtp.mailfrom=bank.example;\r\n",
            "        dkim=pass header.d=bank.example;\r\n",
            "        dmarc=pass header.from=bank.example\r\n",
            "From: Security <security@bank.example>\r\n",
            "Subject: Urgent\r\n\r\nBody",
        );
        let trace = parse_trace(raw.as_bytes());
        let boundary = TrustBoundary::for_domains(&["google.com", "gmail.com"]);
        let assessment =
            evaluate_authentication(trace.as_ref(), &boundary, Some("security@bank.example"));
        assert_eq!(assessment.verdict, AuthVerdict::Failed);
        assert_eq!(assessment.dmarc, Some(AuthStatus::Fail));
        assert!(assessment.warning_detail.is_some());
    }

    #[test]
    fn ignores_forged_auth_header_below_external_received_when_edge_has_no_header() {
        let raw = concat!(
            "Received: from attacker.example (198.51.100.99)\r\n",
            "        by mx.qq.com with ESMTP id edge1;\r\n",
            "        Wed, 16 Dec 2026 10:00:00 +0000\r\n",
            "Authentication-Results: mx.qq.com;\r\n",
            "        spf=pass smtp.mailfrom=corp.example;\r\n",
            "        dkim=pass header.d=corp.example;\r\n",
            "        dmarc=pass header.from=corp.example\r\n",
            "From: CEO <ceo@corp.example>\r\n",
            "Subject: Wire\r\n\r\nBody",
        );
        let trace = parse_trace(raw.as_bytes());
        let boundary = TrustBoundary::for_domains(&["qq.com"]);
        let assessment =
            evaluate_authentication(trace.as_ref(), &boundary, Some("ceo@corp.example"));
        assert_eq!(assessment.verdict, AuthVerdict::Unverified);
        assert_eq!(assessment.summary_label, "");
    }

    #[test]
    fn conservatively_marks_untrusted_or_bare_pass_headers_as_unverified() {
        for header in [
            "Authentication-Results: pass\r\n",
            "Authentication-Results: spf=pass dkim=pass dmarc=pass\r\n",
            "Authentication-Results: unknown-relay.attacker.test; spf=pass; dkim=pass; dmarc=pass\r\n",
        ] {
            let raw = format!("{header}From: a@example.com\r\nSubject: Hi\r\n\r\nBody");
            let trace = parse_trace(raw.as_bytes());
            let boundary = TrustBoundary::for_domains(&["qq.com"]);
            let assessment =
                evaluate_authentication(trace.as_ref(), &boundary, Some("a@example.com"));
            assert_eq!(assessment.verdict, AuthVerdict::Unverified, "{header}");
            assert_eq!(assessment.summary_label, "", "{header}");
        }
    }

    #[test]
    fn accepts_trusted_boundary_pass_and_flags_dmarc_from_mismatch() {
        let valid_raw = concat!(
            "Received: by 2002:a05:6000:2:: with SMTP id internal.google.com;\r\n",
            "        Wed, 16 Dec 2026 10:00:00 +0000\r\n",
            "Authentication-Results: mx.google.com;\r\n",
            "        dkim=pass header.d=example.com;\r\n",
            "        spf=pass smtp.mailfrom=bounce.example.com;\r\n",
            "        dmarc=pass header.from=example.com\r\n",
            "Received: from mail.example.com (mail.example.com [198.51.100.10])\r\n",
            "        by mx.google.com with ESMTPS id edge.google.com;\r\n",
            "        Wed, 16 Dec 2026 09:59:59 +0000\r\n",
            "From: Support <support@example.com>\r\n\r\nBody",
        );
        let boundary = TrustBoundary::for_domains(&["google.com"]);
        let ok = evaluate_authentication(
            parse_trace(valid_raw.as_bytes()).as_ref(),
            &boundary,
            Some("support@example.com"),
        );
        assert_eq!(ok.verdict, AuthVerdict::Verified);
        assert!(ok.summary_label.contains("域名认证通过"));
        assert!(ok.warning_detail.is_none());

        // Forwarding scenario: SPF fails due to forwarder, but aligned DKIM & DMARC pass.
        let forwarded_raw = concat!(
            "Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\r\n",
            "Received: from forwarder.example (forwarder.example [198.51.100.20])\r\n",
            "        by mx.google.com with ESMTPS id fwd.google.com;\r\n",
            "        Wed, 16 Dec 2026 10:00:00 +0000\r\n",
            "From: Support <support@example.com>\r\n\r\nBody",
        );
        let forwarded = evaluate_authentication(
            parse_trace(forwarded_raw.as_bytes()).as_ref(),
            &boundary,
            Some("support@example.com"),
        );
        assert_eq!(forwarded.verdict, AuthVerdict::Verified);
        assert_eq!(forwarded.summary_label, "域名认证通过（DKIM/DMARC）");

        // Domain alignment mismatch: DMARC header.from differs from From address.
        let misaligned = evaluate_authentication(
            parse_trace(valid_raw.as_bytes()).as_ref(),
            &boundary,
            Some("support@other.example"),
        );
        assert_eq!(misaligned.verdict, AuthVerdict::Warning);
        assert_eq!(misaligned.summary_label, "发件域名不一致");
        assert!(misaligned.warning_detail.is_some());
    }

    #[test]
    fn trust_boundary_derives_from_account_and_rejects_ip_or_localhost() {
        use crate::{ServerConfig, providers::SecurityMode};

        let make_cfg = |host: &str, provider: Option<&str>| AccountConfig {
            id: "acc".into(),
            display_name: "Test".into(),
            email: "u@example.test".into(),
            imap: ServerConfig {
                host: host.into(),
                port: 993,
                username: "u@example.test".into(),
                tls: SecurityMode::Tls,
            },
            smtp: ServerConfig {
                host: host.into(),
                port: 465,
                username: "u@example.test".into(),
                tls: SecurityMode::Tls,
            },
            provider_id: provider.map(str::to_owned),
            imap_security: SecurityMode::Tls,
            smtp_security: SecurityMode::Tls,
            requires_imap_id: false,
            smtp_auto_saves_sent: false,
            disable_sent_copy: false,
        };

        let gmail = TrustBoundary::from_account(&make_cfg("imap.gmail.com", Some("gmail")));
        assert!(gmail.is_trusted_host("mx.google.com"));
        assert!(!gmail.is_trusted_host("evil.example"));

        let custom = TrustBoundary::from_account(&make_cfg("imap.corp.example", None));
        assert!(custom.is_empty());
        assert!(!custom.is_trusted_host("mx.corp.example"));
        assert!(!custom.is_trusted_host("other.example"));

        let custom_icann = TrustBoundary::from_account(&make_cfg("imap.mailorg.co.uk", None));
        assert!(custom_icann.is_trusted_host("imap.mailorg.co.uk"));
        assert!(!custom_icann.is_trusted_host("mx.mailorg.co.uk"));
        assert!(!custom_icann.is_trusted_host("sub.imap.mailorg.co.uk"));

        let custom_shared = TrustBoundary::from_account(&make_cfg("imap.tenant.github.io", None));
        assert!(custom_shared.is_empty());

        let loopback = TrustBoundary::from_account(&make_cfg("127.0.0.1", None));
        assert!(loopback.is_empty());

        let local = TrustBoundary::from_account(&make_cfg("localhost", None));
        assert!(local.is_empty());
    }

    #[test]
    fn s8_repro_missing_alignment_evidence_must_be_unverified() {
        let trace = AuthTrace {
            headers: vec![
                TraceHeader::AuthenticationResults {
                    authserv_id: "mx.google.com".into(),
                    entries: vec![
                        AuthMethodResult {
                            mechanism: AuthMechanism::Spf,
                            status: AuthStatus::Pass,
                            domain: None,
                            has_conflicting_fields: false,
                        },
                        AuthMethodResult {
                            mechanism: AuthMechanism::Dkim,
                            status: AuthStatus::Pass,
                            domain: None,
                            has_conflicting_fields: false,
                        },
                    ],
                },
                TraceHeader::Received {
                    from: Some("mail.example.com".into()),
                    by: Some("mx.google.com".into()),
                },
            ],
        };
        let boundary = TrustBoundary::for_domains(&["google.com"]);
        let assessment = evaluate_authentication(Some(&trace), &boundary, Some("user@example.com"));
        assert_eq!(assessment.verdict, AuthVerdict::Unverified);
        assert_eq!(assessment.summary_label, "");
    }

    #[test]
    fn s8_comprehensive_auth_boundary_alignment_and_conflict_matrix() {
        let boundary = TrustBoundary::for_domains(&["google.com"]);
        let make_trace = |headers: Vec<TraceHeader>| AuthTrace { headers };

        // 1. Missing From domain -> Unverified even when SPF/DKIM/DMARC say pass.
        let complete = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    AuthMethodResult {
                        mechanism: AuthMechanism::Spf,
                        status: AuthStatus::Pass,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Pass,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dmarc,
                        status: AuthStatus::Pass,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                ],
            },
            TraceHeader::Received {
                from: Some("mail.example.com".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&complete), &boundary, None).verdict,
            AuthVerdict::Unverified
        );
        assert_eq!(
            evaluate_authentication(Some(&complete), &boundary, Some("invalid-no-at")).verdict,
            AuthVerdict::Unverified
        );

        // 2. Complete trusted aligned -> Verified with accurate non-overclaiming label.
        let ok = evaluate_authentication(Some(&complete), &boundary, Some("user@sub.example.com"));
        assert_eq!(ok.verdict, AuthVerdict::Verified);
        assert_eq!(ok.summary_label, "域名认证通过（SPF/DKIM/DMARC）");

        // 3. Missing Received hop (missing receiving boundary) -> Unverified.
        let no_received = make_trace(vec![TraceHeader::AuthenticationResults {
            authserv_id: "mx.google.com".into(),
            entries: vec![
                AuthMethodResult {
                    mechanism: AuthMechanism::Spf,
                    status: AuthStatus::Pass,
                    domain: Some("example.com".into()),
                    has_conflicting_fields: false,
                },
                AuthMethodResult {
                    mechanism: AuthMechanism::Dkim,
                    status: AuthStatus::Pass,
                    domain: Some("example.com".into()),
                    has_conflicting_fields: false,
                },
                AuthMethodResult {
                    mechanism: AuthMechanism::Dmarc,
                    status: AuthStatus::Pass,
                    domain: Some("example.com".into()),
                    has_conflicting_fields: false,
                },
            ],
        }]);
        assert_eq!(
            evaluate_authentication(Some(&no_received), &boundary, Some("user@example.com"))
                .verdict,
            AuthVerdict::Unverified
        );

        // 4. IP-only Received hop without trusted `by` domain -> Unverified.
        let ip_only_received = make_trace(vec![
            TraceHeader::Received {
                from: None,
                by: Some("10.0.0.1".into()),
            },
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![AuthMethodResult {
                    mechanism: AuthMechanism::Dmarc,
                    status: AuthStatus::Pass,
                    domain: Some("example.com".into()),
                    has_conflicting_fields: false,
                }],
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&ip_only_received), &boundary, Some("user@example.com"))
                .verdict,
            AuthVerdict::Unverified
        );

        // 5. Misaligned SPF + DKIM (no DMARC) -> Unverified.
        let misaligned_spf_dkim = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    AuthMethodResult {
                        mechanism: AuthMechanism::Spf,
                        status: AuthStatus::Pass,
                        domain: Some("other1.example".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Pass,
                        domain: Some("other2.example".into()),
                        has_conflicting_fields: false,
                    },
                ],
            },
            TraceHeader::Received {
                from: Some("other1.example".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(
                Some(&misaligned_spf_dkim),
                &boundary,
                Some("user@example.com")
            )
            .verdict,
            AuthVerdict::Unverified
        );

        // 6. Public-suffix / shared-host isolation: evil.github.io must NOT align with victim.github.io!
        let shared_host = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    AuthMethodResult {
                        mechanism: AuthMechanism::Spf,
                        status: AuthStatus::Pass,
                        domain: Some("evil.github.io".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Pass,
                        domain: Some("evil.github.io".into()),
                        has_conflicting_fields: false,
                    },
                ],
            },
            TraceHeader::Received {
                from: Some("evil.github.io".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&shared_host), &boundary, Some("a@victim.github.io"))
                .verdict,
            AuthVerdict::Unverified
        );

        // 7. Conflicting authentication results (dmarc=pass + dmarc=fail, spf=pass + spf=fail,
        //    dkim=pass + dkim=fail for same org) must NEVER be Verified.
        let dmarc_conflict = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dmarc,
                        status: AuthStatus::Pass,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dmarc,
                        status: AuthStatus::Fail,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Pass,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                ],
            },
            TraceHeader::Received {
                from: Some("mail.example.com".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&dmarc_conflict), &boundary, Some("a@example.com"))
                .verdict,
            AuthVerdict::Failed
        );

        let dkim_conflict = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Pass,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Fail,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Spf,
                        status: AuthStatus::Pass,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                ],
            },
            TraceHeader::Received {
                from: Some("mail.example.com".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&dkim_conflict), &boundary, Some("a@example.com")).verdict,
            AuthVerdict::Warning
        );

        // 8. Multi-DKIM + forwarding: unrelated third-party DKIM fail alongside aligned DKIM pass + DMARC pass -> Verified.
        let multi_dkim_forward = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    AuthMethodResult {
                        mechanism: AuthMechanism::Spf,
                        status: AuthStatus::Fail,
                        domain: Some("forwarder.net".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Fail,
                        domain: Some("forwarder.net".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Pass,
                        domain: Some("example.co.uk".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dmarc,
                        status: AuthStatus::Pass,
                        domain: Some("example.co.uk".into()),
                        has_conflicting_fields: false,
                    },
                ],
            },
            TraceHeader::Received {
                from: Some("forwarder.net".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        let fwd_res = evaluate_authentication(
            Some(&multi_dkim_forward),
            &boundary,
            Some("user@mail.example.co.uk"),
        );
        assert_eq!(fwd_res.verdict, AuthVerdict::Verified);
        assert_eq!(fwd_res.summary_label, "域名认证通过（DKIM/DMARC）");

        // 9. Forwarding with aligned DKIM pass & SPF fail without DMARC -> Unverified (no false failure!).
        let dkim_only_forward = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    AuthMethodResult {
                        mechanism: AuthMechanism::Spf,
                        status: AuthStatus::Fail,
                        domain: Some("forwarder.net".into()),
                        has_conflicting_fields: false,
                    },
                    AuthMethodResult {
                        mechanism: AuthMechanism::Dkim,
                        status: AuthStatus::Pass,
                        domain: Some("example.com".into()),
                        has_conflicting_fields: false,
                    },
                ],
            },
            TraceHeader::Received {
                from: Some("forwarder.net".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(
                Some(&dkim_only_forward),
                &boundary,
                Some("user@example.com")
            )
            .verdict,
            AuthVerdict::Unverified
        );

        // 10. TrustBoundary custom public-suffix host does NOT widen trust to bare co.uk!
        let make_custom = |host: &str| {
            let server = crate::ServerConfig {
                host: host.into(),
                port: 993,
                username: "u".into(),
                tls: crate::providers::SecurityMode::Tls,
            };
            AccountConfig {
                id: "c".into(),
                display_name: "C".into(),
                email: "u@sub.co.uk".into(),
                imap: server.clone(),
                smtp: server,
                provider_id: None,
                imap_security: crate::providers::SecurityMode::Tls,
                smtp_security: crate::providers::SecurityMode::Tls,
                requires_imap_id: false,
                smtp_auto_saves_sent: false,
                disable_sent_copy: false,
            }
        };
        let uk_boundary = TrustBoundary::from_account(&make_custom("imap.mailorg.co.uk"));
        assert!(uk_boundary.is_trusted_host("imap.mailorg.co.uk"));
        assert!(!uk_boundary.is_trusted_host("mx.mailorg.co.uk"));
        assert!(!uk_boundary.is_trusted_host("mx.attacker.co.uk"));
    }

    #[test]
    fn s8_1_repro_separate_co_at_domains_must_not_align_or_verify() {
        assert_eq!(organizational_domain("bank.co.at"), Some("bank.co.at"));
        assert_eq!(
            organizational_domain("attacker.co.at"),
            Some("attacker.co.at")
        );
        assert_eq!(organizational_domain("co.at"), None);

        let trace = AuthTrace {
            headers: vec![
                TraceHeader::AuthenticationResults {
                    authserv_id: "mx.google.com".into(),
                    entries: vec![
                        AuthMethodResult {
                            mechanism: AuthMechanism::Spf,
                            status: AuthStatus::Pass,
                            domain: Some("attacker.co.at".into()),
                            has_conflicting_fields: false,
                        },
                        AuthMethodResult {
                            mechanism: AuthMechanism::Dkim,
                            status: AuthStatus::Pass,
                            domain: Some("attacker.co.at".into()),
                            has_conflicting_fields: false,
                        },
                    ],
                },
                TraceHeader::Received {
                    from: Some("attacker.co.at".into()),
                    by: Some("mx.google.com".into()),
                },
            ],
        };
        let boundary = TrustBoundary::for_domains(&["google.com"]);
        let assessment =
            evaluate_authentication(Some(&trace), &boundary, Some("victim@bank.co.at"));
        assert_eq!(assessment.verdict, AuthVerdict::Unverified);
        assert_eq!(assessment.summary_label, "");
    }

    #[test]
    fn s8_1_auth_matrix_covers_psl_idn_conflicts_and_multi_authserv_isolation() {
        let boundary = TrustBoundary::for_domains(&["google.com"]);
        let make_result = |mechanism, status, domain: Option<&str>| AuthMethodResult {
            mechanism,
            status,
            domain: domain.map(str::to_owned),
            has_conflicting_fields: false,
        };
        let make_trace = |headers: Vec<TraceHeader>| AuthTrace { headers };

        // 1. Aligned co.at with trusted boundary -> Verified.
        let co_at_ok = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    make_result(AuthMechanism::Spf, AuthStatus::Pass, Some("bank.co.at")),
                    make_result(AuthMechanism::Dkim, AuthStatus::Pass, Some("bank.co.at")),
                    make_result(AuthMechanism::Dmarc, AuthStatus::Pass, Some("bank.co.at")),
                ],
            },
            TraceHeader::Received {
                from: Some("mail.bank.co.at".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        let res =
            evaluate_authentication(Some(&co_at_ok), &boundary, Some("security@mail.bank.co.at"));
        assert_eq!(res.verdict, AuthVerdict::Verified);
        assert_eq!(res.summary_label, "域名认证通过（SPF/DKIM/DMARC）");

        // 2. Separate PRIVATE shared-hosting tenants (pages.dev / s3.amazonaws.com) -> Unverified.
        let pages_sep = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    make_result(AuthMechanism::Spf, AuthStatus::Pass, Some("evil.pages.dev")),
                    make_result(
                        AuthMechanism::Dkim,
                        AuthStatus::Pass,
                        Some("evil.pages.dev"),
                    ),
                ],
            },
            TraceHeader::Received {
                from: Some("evil.pages.dev".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&pages_sep), &boundary, Some("a@victim.pages.dev"))
                .verdict,
            AuthVerdict::Unverified
        );

        // 3. PSL wildcard (`*.ck`) and exception (`!www.ck`) alignment.
        let wildcard_sep = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    make_result(AuthMechanism::Spf, AuthStatus::Pass, Some("two.foo.ck")),
                    make_result(AuthMechanism::Dkim, AuthStatus::Pass, Some("two.foo.ck")),
                ],
            },
            TraceHeader::Received {
                from: Some("two.foo.ck".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&wildcard_sep), &boundary, Some("a@one.foo.ck")).verdict,
            AuthVerdict::Unverified
        );
        let wildcard_ok = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    make_result(AuthMechanism::Spf, AuthStatus::Pass, Some("one.foo.ck")),
                    make_result(AuthMechanism::Dkim, AuthStatus::Pass, Some("one.foo.ck")),
                ],
            },
            TraceHeader::Received {
                from: Some("one.foo.ck".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&wildcard_ok), &boundary, Some("a@sub.one.foo.ck"))
                .verdict,
            AuthVerdict::Verified
        );
        let exception_ok = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    make_result(AuthMechanism::Spf, AuthStatus::Pass, Some("www.ck")),
                    make_result(AuthMechanism::Dkim, AuthStatus::Pass, Some("www.ck")),
                ],
            },
            TraceHeader::Received {
                from: Some("www.ck".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&exception_ok), &boundary, Some("a@www.ck")).verdict,
            AuthVerdict::Verified
        );
        assert_eq!(
            evaluate_authentication(Some(&exception_ok), &boundary, Some("a@other.ck")).verdict,
            AuthVerdict::Unverified
        );

        // 4. IDN Unicode vs Punycode alignment.
        let idn_ok = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    make_result(
                        AuthMechanism::Spf,
                        AuthStatus::Pass,
                        Some("xn--85x722f.xn--55qx5d.cn"),
                    ),
                    make_result(
                        AuthMechanism::Dkim,
                        AuthStatus::Pass,
                        Some("xn--85x722f.xn--55qx5d.cn"),
                    ),
                    make_result(
                        AuthMechanism::Dmarc,
                        AuthStatus::Pass,
                        Some("xn--85x722f.xn--55qx5d.cn"),
                    ),
                ],
            },
            TraceHeader::Received {
                from: Some("xn--85x722f.xn--55qx5d.cn".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&idn_ok), &boundary, Some("user@食狮.公司.cn")).verdict,
            AuthVerdict::Verified
        );

        // 5. Duplicate/conflicting fields in a single Authentication-Results segment -> Warning.
        let dup_raw = concat!(
            "Authentication-Results: mx.google.com; dmarc=pass header.from=evil.com header.from=bank.com; dkim=pass header.d=bank.com\r\n",
            "Received: from mail.bank.com by mx.google.com\r\n",
            "From: Bank <user@bank.com>\r\n\r\nBody",
        );
        let dup_res = evaluate_authentication(
            parse_trace(dup_raw.as_bytes()).as_ref(),
            &boundary,
            Some("user@bank.com"),
        );
        assert_eq!(dup_res.verdict, AuthVerdict::Warning);
        assert_eq!(dup_res.summary_label, "身份信息存疑");

        let dkim_di_mismatch_raw = concat!(
            "Authentication-Results: mx.google.com; dkim=pass header.d=bank.com header.i=@evil.com; spf=pass smtp.mailfrom=bank.com\r\n",
            "Received: from mail.bank.com by mx.google.com\r\n",
            "From: Bank <user@bank.com>\r\n\r\nBody",
        );
        let di_res = evaluate_authentication(
            parse_trace(dkim_di_mismatch_raw.as_bytes()).as_ref(),
            &boundary,
            Some("user@bank.com"),
        );
        assert_eq!(di_res.verdict, AuthVerdict::Warning);

        // 6. Multiple distinct authserv_id headers inside the same TrustBoundary MUST NOT stitch Verified.
        let split_authserv = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "filter1.google.com".into(),
                entries: vec![make_result(
                    AuthMechanism::Spf,
                    AuthStatus::Pass,
                    Some("example.com"),
                )],
            },
            TraceHeader::AuthenticationResults {
                authserv_id: "filter2.google.com".into(),
                entries: vec![make_result(
                    AuthMechanism::Dkim,
                    AuthStatus::Pass,
                    Some("example.com"),
                )],
            },
            TraceHeader::Received {
                from: Some("mail.example.com".into()),
                by: Some("filter2.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&split_authserv), &boundary, Some("a@example.com"))
                .verdict,
            AuthVerdict::Unverified
        );

        // Multi-authserv conflict: filter1 passes DMARC, filter2 reports DMARC fail -> Failed.
        let split_conflict = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "filter1.google.com".into(),
                entries: vec![
                    make_result(AuthMechanism::Dkim, AuthStatus::Pass, Some("example.com")),
                    make_result(AuthMechanism::Dmarc, AuthStatus::Pass, Some("example.com")),
                ],
            },
            TraceHeader::AuthenticationResults {
                authserv_id: "filter2.google.com".into(),
                entries: vec![make_result(
                    AuthMechanism::Dmarc,
                    AuthStatus::Fail,
                    Some("example.com"),
                )],
            },
            TraceHeader::Received {
                from: Some("mail.example.com".into()),
                by: Some("filter2.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&split_conflict), &boundary, Some("a@example.com"))
                .verdict,
            AuthVerdict::Failed
        );

        // 7. Unknown-TLD From domain -> conservative Unverified.
        let unknown_tld = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    make_result(
                        AuthMechanism::Spf,
                        AuthStatus::Pass,
                        Some("corp.unknownxyz"),
                    ),
                    make_result(
                        AuthMechanism::Dkim,
                        AuthStatus::Pass,
                        Some("corp.unknownxyz"),
                    ),
                    make_result(
                        AuthMechanism::Dmarc,
                        AuthStatus::Pass,
                        Some("corp.unknownxyz"),
                    ),
                ],
            },
            TraceHeader::Received {
                from: Some("corp.unknownxyz".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&unknown_tld), &boundary, Some("a@corp.unknownxyz"))
                .verdict,
            AuthVerdict::Unverified
        );

        // 8. DMARC permerror/temperror blocks Verified even when SPF & DKIM pass.
        let dmarc_err = make_trace(vec![
            TraceHeader::AuthenticationResults {
                authserv_id: "mx.google.com".into(),
                entries: vec![
                    make_result(AuthMechanism::Spf, AuthStatus::Pass, Some("example.com")),
                    make_result(AuthMechanism::Dkim, AuthStatus::Pass, Some("example.com")),
                    make_result(
                        AuthMechanism::Dmarc,
                        AuthStatus::Permerror,
                        Some("example.com"),
                    ),
                ],
            },
            TraceHeader::Received {
                from: Some("mail.example.com".into()),
                by: Some("mx.google.com".into()),
            },
        ]);
        assert_eq!(
            evaluate_authentication(Some(&dmarc_err), &boundary, Some("a@example.com")).verdict,
            AuthVerdict::Unverified
        );

        // 9. TrustBoundary never accepts bare public suffix via for_domains.
        let bare_psl_boundary = TrustBoundary::for_domains(&["co.at", "github.io"]);
        assert!(bare_psl_boundary.is_empty());
    }
}
