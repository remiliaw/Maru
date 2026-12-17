//! Pure-Rust offline anti-phishing, sender identity, authentication boundary, and link analysis.

mod auth;
mod domain;
mod links;
mod sender;

pub use auth::{
    AuthAssessment, AuthMechanism, AuthMethodResult, AuthStatus, AuthTrace, AuthVerdict,
    TraceHeader, TrustBoundary, evaluate_authentication, extract_auth_trace,
};
pub use domain::{
    DomainAnalysis, HomographRisk, ParsedDomain, SuffixKind, analyze_host, canonicalize_host,
    decode_punycode_label, domain_matches_suffix, hosts_match_for_link, organizational_domain,
    parse_domain, registrable_domain, same_organizational_domain,
};
pub use links::{LinkAnalysis, LinkRisk, LinkWarning, analyze_link};
pub use sender::{ReplyMismatchKind, SenderAssessment, SenderWarning};

/// Returns true for control characters, BiDi direction overrides, and zero-width invisible characters.
pub fn is_hidden_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// Same as [`is_hidden_or_bidi`], except normal horizontal/line whitespace (`\t`, `\n`, `\r`)
/// is permitted in display text and folded headers without triggering a spoofing flag.
pub fn is_suspicious_invisible(c: char) -> bool {
    !matches!(c, '\t' | '\n' | '\r') && is_hidden_or_bidi(c)
}

/// Sanitizes untrusted display text (sender names, subjects, anchor text) by stripping
/// control, BiDi override, and zero-width characters, collapsing whitespace, and bounding length.
pub fn sanitize_display_text(raw: &str, max_chars: usize) -> (String, bool) {
    let mut had_suspicious = false;
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut pending_space = false;
    let mut count = 0usize;

    for ch in raw.chars() {
        if is_suspicious_invisible(ch) {
            had_suspicious = true;
            continue;
        }
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            if count >= max_chars {
                break;
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
    }

    (out, had_suspicious)
}

/// Sanitizes an email address by stripping all control, BiDi, zero-width, and whitespace chars.
pub fn sanitize_email_address(raw: &str) -> (String, bool) {
    let mut had_suspicious = false;
    let mut out = String::with_capacity(raw.len().min(320));
    for ch in raw.chars() {
        if is_suspicious_invisible(ch) {
            had_suspicious = true;
            continue;
        }
        if ch.is_control() || ch.is_whitespace() {
            continue;
        }
        out.push(ch);
        if out.len() >= 320 {
            break;
        }
    }
    (out, had_suspicious)
}

/// Sanitizes an email subject line for safe header/list display.
pub fn sanitize_subject(raw: &str) -> (String, bool) {
    sanitize_display_text(raw, 512)
}

/// Computes the SHA-256 digest of a byte stream using a bounded 64 KiB buffer.
#[cfg(feature = "mail-services")]
pub fn sha256_reader(mut reader: impl std::io::Read) -> std::io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Formats a SHA-256 digest as lowercase hexadecimal.
pub fn sha256_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_bidi_and_preserves_normal_whitespace() {
        let (clean, flagged) = sanitize_display_text("Alice \u{202e}Bob\u{200b} \n\t Corp", 64);
        assert!(flagged);
        assert_eq!(clean, "Alice Bob Corp");

        let (normal, flagged) = sanitize_display_text("  Hello\t\r\nWorld  ", 64);
        assert!(!flagged);
        assert_eq!(normal, "Hello World");

        let (email, flagged) = sanitize_email_address(" user\u{202e}@example.com ");
        assert!(flagged);
        assert_eq!(email, "user@example.com");
    }
}
