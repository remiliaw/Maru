//! Conservative, anti-spoofing Authentication-Results boundary evaluation (RFC 8601).

use mail_parser::{HeaderName, HeaderValue, Host as MailHost, Message};

use super::domain::{canonicalize_host, domain_matches_suffix, registrable_domain};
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthTrace {
    pub headers: Vec<TraceHeader>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustBoundary {
    trusted_suffixes: Vec<String>,
}

impl TrustBoundary {
    pub fn for_domains(domains: &[&str]) -> Self {
        let mut trusted_suffixes = Vec::new();
        for domain in domains {
            if let Some((canon, is_ip)) = canonicalize_host(domain)
                && !is_ip
                && canon.contains('.')
                && !trusted_suffixes.contains(&canon)
            {
                trusted_suffixes.push(canon);
            }
        }
        Self { trusted_suffixes }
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
                    if let Some((canon, is_ip)) = canonicalize_host(&imap_host)
                        && !is_ip
                        && canon.contains('.')
                        && !canon.eq_ignore_ascii_case("localhost")
                    {
                        domains.push(registrable_domain(&canon).to_owned());
                        domains.push(canon);
                    }
                }
            }
        }

        let refs: Vec<&str> = domains.iter().map(String::as_str).collect();
        Self::for_domains(&refs)
    }

    pub fn is_empty(&self) -> bool {
        self.trusted_suffixes.is_empty()
    }

    fn is_trusted_host(&self, host: &str) -> bool {
        let Some((canon, is_ip)) = canonicalize_host(host) else {
            return false;
        };
        if is_ip {
            return false;
        }
        self.trusted_suffixes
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
    let mut dkim_d = None;
    let mut dkim_i = None;
    let mut spf_mailfrom = None;
    let mut spf_helo = None;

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
        let Some((canon, is_ip)) = canonicalize_host(domain) else {
            continue;
        };
        if is_ip {
            continue;
        }
        match (mechanism, key.as_str()) {
            (AuthMechanism::Dmarc, "header.from") => dmarc_from = Some(canon),
            (AuthMechanism::Dkim, "header.d") => dkim_d = Some(canon),
            (AuthMechanism::Dkim, "header.i") => dkim_i = Some(canon),
            (AuthMechanism::Spf, "smtp.mailfrom") => spf_mailfrom = Some(canon),
            (AuthMechanism::Spf, "smtp.helo") => spf_helo = Some(canon),
            _ => {}
        }
    }

    let domain = match mechanism {
        AuthMechanism::Dmarc => dmarc_from,
        AuthMechanism::Dkim => dkim_d.or(dkim_i),
        AuthMechanism::Spf => spf_mailfrom.or(spf_helo),
    };

    Some(AuthMethodResult {
        mechanism,
        status,
        domain,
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

    let has_received = trace
        .headers
        .iter()
        .any(|h| matches!(h, TraceHeader::Received { .. }));

    let mut trusted_authserv: Option<String> = None;
    let mut spf: Option<(AuthStatus, Option<String>)> = None;
    let mut dkim: Option<(AuthStatus, Option<String>)> = None;
    let mut dmarc: Option<(AuthStatus, Option<String>)> = None;

    for item in &trace.headers {
        match item {
            TraceHeader::Received { from, by } => {
                if !is_internal_hop(
                    from.as_deref(),
                    by.as_deref(),
                    boundary,
                    trusted_authserv.is_none(),
                ) {
                    // Crossed out of the trusted receiving boundary into external/sender-controlled hops.
                    break;
                }
            }
            TraceHeader::AuthenticationResults {
                authserv_id,
                entries,
            } => {
                if !boundary.is_trusted_host(authserv_id) {
                    if trusted_authserv.is_some() {
                        break;
                    }
                    continue;
                }
                if trusted_authserv.is_none() {
                    trusted_authserv = Some(authserv_id.clone());
                }
                for entry in entries {
                    let pair = (entry.status, entry.domain.clone());
                    match entry.mechanism {
                        AuthMechanism::Spf if spf.is_none() => spf = Some(pair),
                        AuthMechanism::Dkim if dkim.is_none() => dkim = Some(pair),
                        AuthMechanism::Dmarc if dmarc.is_none() => dmarc = Some(pair),
                        _ => {}
                    }
                }
                if !has_received {
                    // Without Received hops to delineate the edge, only accept the very top header.
                    break;
                }
            }
        }
    }

    let Some(authserv) = trusted_authserv else {
        return AuthAssessment::unverified();
    };

    let from_domain = sender_address
        .and_then(|addr| addr.rsplit_once('@'))
        .and_then(|(_, dom)| canonicalize_host(dom))
        .filter(|(_, is_ip)| !is_ip)
        .map(|(dom, _)| dom);

    let spf_status = spf.as_ref().map(|(s, _)| *s);
    let dkim_status = dkim.as_ref().map(|(s, _)| *s);
    let dmarc_status = dmarc.as_ref().map(|(s, _)| *s);

    if dmarc_status == Some(AuthStatus::Fail) {
        return AuthAssessment {
            verdict: AuthVerdict::Failed,
            spf: spf_status,
            dkim: dkim_status,
            dmarc: dmarc_status,
            trusted_authserv: Some(authserv),
            summary_label: "发件域认证失败".into(),
            warning_detail: Some(
                "可信收信服务器报告 DMARC 认证未通过，发件域名可能被伪造，请谨慎核实。".into(),
            ),
        };
    }

    if dkim_status == Some(AuthStatus::Fail) && dmarc_status != Some(AuthStatus::Pass) {
        return AuthAssessment {
            verdict: AuthVerdict::Failed,
            spf: spf_status,
            dkim: dkim_status,
            dmarc: dmarc_status,
            trusted_authserv: Some(authserv),
            summary_label: "DKIM 验证失败".into(),
            warning_detail: Some(
                "可信收信服务器报告 DKIM 签名验证失败，邮件内容或发件人可能被篡改或伪造。".into(),
            ),
        };
    }

    if spf_status == Some(AuthStatus::Fail)
        && dmarc_status != Some(AuthStatus::Pass)
        && dkim_status != Some(AuthStatus::Pass)
    {
        return AuthAssessment {
            verdict: AuthVerdict::Failed,
            spf: spf_status,
            dkim: dkim_status,
            dmarc: dmarc_status,
            trusted_authserv: Some(authserv),
            summary_label: "SPF 验证失败".into(),
            warning_detail: Some(
                "可信收信服务器报告发信服务器未通过 SPF 认证，来源与发件域名不符。".into(),
            ),
        };
    }

    if spf_status == Some(AuthStatus::Softfail)
        && dmarc_status != Some(AuthStatus::Pass)
        && dkim_status != Some(AuthStatus::Pass)
    {
        return AuthAssessment {
            verdict: AuthVerdict::Warning,
            spf: spf_status,
            dkim: dkim_status,
            dmarc: dmarc_status,
            trusted_authserv: Some(authserv),
            summary_label: "SPF 存疑".into(),
            warning_detail: Some(
                "可信收信服务器报告 SPF 认证为软失败（softfail），建议核实发件人身份。".into(),
            ),
        };
    }

    if dmarc_status == Some(AuthStatus::Pass) {
        if let (Some(from_dom), Some((_, Some(dmarc_dom)))) = (&from_domain, &dmarc)
            && registrable_domain(from_dom) != registrable_domain(dmarc_dom)
        {
            return AuthAssessment {
                verdict: AuthVerdict::Warning,
                spf: spf_status,
                dkim: dkim_status,
                dmarc: dmarc_status,
                trusted_authserv: Some(authserv),
                summary_label: "域名对齐异常".into(),
                warning_detail: Some(
                    "认证记录中的发件域名与邮件显示的 From 地址不一致，请核实发件人身份。".into(),
                ),
            };
        }
        if spf_status == Some(AuthStatus::Pass) || dkim_status == Some(AuthStatus::Pass) {
            let label = match (spf_status, dkim_status) {
                (Some(AuthStatus::Pass), Some(AuthStatus::Pass)) => "已核验（SPF/DKIM/DMARC）",
                (Some(AuthStatus::Pass), _) => "已核验（SPF/DMARC）",
                _ => "已核验（DKIM/DMARC）",
            };
            return AuthAssessment {
                verdict: AuthVerdict::Verified,
                spf: spf_status,
                dkim: dkim_status,
                dmarc: dmarc_status,
                trusted_authserv: Some(authserv),
                summary_label: label.into(),
                warning_detail: None,
            };
        }
    }

    if spf_status == Some(AuthStatus::Pass) && dkim_status == Some(AuthStatus::Pass) {
        let aligned = match &from_domain {
            None => true,
            Some(from_dom) => {
                let reg_from = registrable_domain(from_dom);
                let dkim_ok = dkim
                    .as_ref()
                    .and_then(|(_, d)| d.as_deref())
                    .is_none_or(|d| registrable_domain(d) == reg_from);
                let spf_ok = spf
                    .as_ref()
                    .and_then(|(_, d)| d.as_deref())
                    .is_none_or(|d| registrable_domain(d) == reg_from);
                dkim_ok || spf_ok
            }
        };
        if aligned {
            return AuthAssessment {
                verdict: AuthVerdict::Verified,
                spf: spf_status,
                dkim: dkim_status,
                dmarc: dmarc_status,
                trusted_authserv: Some(authserv),
                summary_label: "已核验（SPF/DKIM）".into(),
                warning_detail: None,
            };
        }
    }

    AuthAssessment {
        verdict: AuthVerdict::Unverified,
        spf: spf_status,
        dkim: dkim_status,
        dmarc: dmarc_status,
        trusted_authserv: Some(authserv),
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
            "From: Support <support@example.com>\r\n\r\nBody",
        );
        let boundary = TrustBoundary::for_domains(&["google.com"]);
        let ok = evaluate_authentication(
            parse_trace(valid_raw.as_bytes()).as_ref(),
            &boundary,
            Some("support@example.com"),
        );
        assert_eq!(ok.verdict, AuthVerdict::Verified);
        assert!(ok.summary_label.contains("已核验"));
        assert!(ok.warning_detail.is_none());

        // Forwarding scenario: SPF fails due to forwarder, but DKIM & DMARC pass.
        let forwarded_raw = concat!(
            "Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\r\n",
            "From: Support <support@example.com>\r\n\r\nBody",
        );
        let forwarded = evaluate_authentication(
            parse_trace(forwarded_raw.as_bytes()).as_ref(),
            &boundary,
            Some("support@example.com"),
        );
        assert_eq!(forwarded.verdict, AuthVerdict::Verified);

        // Domain alignment mismatch: DMARC header.from differs from From address.
        let misaligned = evaluate_authentication(
            parse_trace(valid_raw.as_bytes()).as_ref(),
            &boundary,
            Some("support@other.example"),
        );
        assert_eq!(misaligned.verdict, AuthVerdict::Warning);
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
        assert!(custom.is_trusted_host("mx.corp.example"));
        assert!(!custom.is_trusted_host("other.example"));

        let loopback = TrustBoundary::from_account(&make_cfg("127.0.0.1", None));
        assert!(loopback.is_empty());

        let local = TrustBoundary::from_account(&make_cfg("localhost", None));
        assert!(local.is_empty());
    }
}
