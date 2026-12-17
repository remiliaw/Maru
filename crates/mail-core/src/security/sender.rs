//! Sender display-name spoofing, BiDi sanitization, and Reply-To mismatch verification.

use super::{
    domain::{HomographRisk, analyze_host, canonicalize_host, organizational_domain, parse_domain},
    sanitize_display_text, sanitize_email_address,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyMismatchKind {
    None,
    SameDomainDifferentAddress,
    CrossDomain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SenderWarning {
    HiddenOrBidiCharacters,
    DisplayNameSpoofsEmail {
        claimed_email: String,
    },
    SenderDomainHomograph {
        ascii_domain: String,
        unicode_domain: String,
    },
    SenderDomainIdn {
        ascii_domain: String,
        unicode_domain: String,
    },
    ReplyToCrossDomain {
        reply_address: String,
        reply_domain: String,
    },
    ReplyToDifferentAddress {
        reply_address: String,
    },
    ReplyDomainHomograph {
        ascii_domain: String,
        unicode_domain: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderAssessment {
    pub display_name: String,
    pub address: String,
    pub ascii_domain: Option<String>,
    pub header_line: String,
    pub list_label: String,
    pub reply_address: Option<String>,
    pub reply_mismatch: ReplyMismatchKind,
    pub warnings: Vec<SenderWarning>,
}

impl SenderAssessment {
    pub fn assess(
        raw_name: Option<&str>,
        raw_address: Option<&str>,
        raw_reply: Option<&str>,
    ) -> Self {
        let (mut display_name, name_bidi) = raw_name
            .map(|name| sanitize_display_text(name, 64))
            .unwrap_or_default();
        let (address, addr_bidi) = raw_address.map(sanitize_email_address).unwrap_or_default();
        let (reply_clean, reply_bidi) = raw_reply.map(sanitize_email_address).unwrap_or_default();
        let reply_address = (!reply_clean.is_empty()).then_some(reply_clean);

        let mut warnings = Vec::new();
        if name_bidi || addr_bidi || reply_bidi {
            warnings.push(SenderWarning::HiddenOrBidiCharacters);
        }

        if !address.is_empty()
            && display_name
                .trim_matches(['"', '\'', '<', '>', ' '])
                .eq_ignore_ascii_case(&address)
        {
            display_name.clear();
        }

        if !address.is_empty()
            && let Some(claimed_email) = extract_spoofed_email(&display_name, &address)
        {
            warnings.push(SenderWarning::DisplayNameSpoofsEmail { claimed_email });
        }

        let sender_domain_info = address
            .rsplit_once('@')
            .and_then(|(_, dom)| canonicalize_host(dom))
            .map(|(canon, is_ip)| analyze_host(&canon, is_ip));

        let ascii_domain = sender_domain_info
            .as_ref()
            .filter(|info| info.is_idn)
            .map(|info| info.ascii_host.clone());

        if let Some(info) = &sender_domain_info {
            if info.homograph_risk == HomographRisk::High {
                warnings.push(SenderWarning::SenderDomainHomograph {
                    ascii_domain: info.ascii_host.clone(),
                    unicode_domain: info.unicode_host.clone(),
                });
            } else if info.is_idn {
                warnings.push(SenderWarning::SenderDomainIdn {
                    ascii_domain: info.ascii_host.clone(),
                    unicode_domain: info.unicode_host.clone(),
                });
            }
        }

        let mut reply_mismatch = ReplyMismatchKind::None;
        if let Some(reply) = &reply_address
            && !address.is_empty()
        {
            let from_norm = normalize_email_for_compare(&address);
            let reply_norm = normalize_email_for_compare(reply);
            if from_norm != reply_norm {
                let from_dom = from_norm
                    .as_ref()
                    .and_then(|(_, dom)| dom.as_deref())
                    .unwrap_or_default();
                let reply_dom = reply_norm
                    .as_ref()
                    .and_then(|(_, dom)| dom.as_deref())
                    .unwrap_or_default();

                let same_org = match (
                    organizational_domain(from_dom),
                    organizational_domain(reply_dom),
                ) {
                    (Some(from_org), Some(reply_org)) => from_org == reply_org,
                    (None, None) => {
                        !from_dom.is_empty()
                            && from_dom == reply_dom
                            && canonicalize_host(from_dom).is_some_and(|(_, is_ip)| !is_ip)
                            && !parse_domain(from_dom).is_some_and(|p| p.is_public_suffix())
                    }
                    _ => false,
                };
                if same_org {
                    reply_mismatch = ReplyMismatchKind::SameDomainDifferentAddress;
                    warnings.push(SenderWarning::ReplyToDifferentAddress {
                        reply_address: reply.clone(),
                    });
                } else {
                    reply_mismatch = ReplyMismatchKind::CrossDomain;
                    warnings.push(SenderWarning::ReplyToCrossDomain {
                        reply_address: reply.clone(),
                        reply_domain: reply_dom.to_owned(),
                    });
                }

                if let Some((_, raw_reply_dom)) = reply.rsplit_once('@')
                    && let Some((canon, is_ip)) = canonicalize_host(raw_reply_dom)
                {
                    let info = analyze_host(&canon, is_ip);
                    if info.homograph_risk == HomographRisk::High {
                        warnings.push(SenderWarning::ReplyDomainHomograph {
                            ascii_domain: info.ascii_host,
                            unicode_domain: info.unicode_host,
                        });
                    }
                }
            }
        }

        let header_line = match (display_name.is_empty(), address.is_empty()) {
            (false, false) => {
                if let Some(ascii) = &ascii_domain {
                    format!("{display_name} <{address}>（{ascii}）")
                } else {
                    format!("{display_name} <{address}>")
                }
            }
            (true, false) => {
                if let Some(ascii) = &ascii_domain {
                    format!("{address}（{ascii}）")
                } else {
                    address.clone()
                }
            }
            (false, true) => display_name.clone(),
            (true, true) => "未知发件人".into(),
        };

        let list_label = if !display_name.is_empty() {
            display_name.clone()
        } else if !address.is_empty() {
            address.clone()
        } else {
            "未知发件人".into()
        };

        Self {
            display_name,
            address,
            ascii_domain,
            header_line,
            list_label,
            reply_address,
            reply_mismatch,
            warnings,
        }
    }

    pub fn is_high_risk(&self) -> bool {
        self.warnings.iter().any(|warning| {
            matches!(
                warning,
                SenderWarning::HiddenOrBidiCharacters
                    | SenderWarning::DisplayNameSpoofsEmail { .. }
                    | SenderWarning::SenderDomainHomograph { .. }
                    | SenderWarning::ReplyDomainHomograph { .. }
                    | SenderWarning::ReplyToCrossDomain { .. }
            )
        })
    }

    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }

    pub fn warning_messages(&self) -> Vec<String> {
        self.warnings
            .iter()
            .map(|warning| match warning {
                SenderWarning::HiddenOrBidiCharacters => {
                    "发件人或回复地址中包含隐藏或方向控制字符（BiDi/RLO），已强制净化，请警惕视觉伪装。"
                        .into()
                }
                SenderWarning::DisplayNameSpoofsEmail { claimed_email } => format!(
                    "发件人显示名中包含另一邮箱地址（{claimed_email}），与真实发件人（{}）不一致，疑似冒充发件人。",
                    self.address
                ),
                SenderWarning::SenderDomainHomograph { ascii_domain, .. } => format!(
                    "发件人域名存在 Unicode 同形字符仿冒风险，规范 ASCII/Punycode 域名为 {ascii_domain}。"
                ),
                SenderWarning::SenderDomainIdn { ascii_domain, .. } => {
                    format!("发件人使用国际化域名，规范 ASCII/Punycode 域名为 {ascii_domain}。")
                }
                SenderWarning::ReplyToCrossDomain { reply_address, .. } => format!(
                    "此邮件的回复地址（{reply_address}）与发件人不在同一域名，请确认收件人身份后再回复敏感信息。"
                ),
                SenderWarning::ReplyToDifferentAddress { reply_address } => format!(
                    "此邮件的回复地址（{reply_address}）与发件人地址不同，请确认收件人身份后再回复。"
                ),
                SenderWarning::ReplyDomainHomograph { ascii_domain, .. } => format!(
                    "回复地址域名存在 Unicode 同形字符仿冒风险，规范 ASCII/Punycode 域名为 {ascii_domain}。"
                ),
            })
            .collect()
    }

    pub fn compose_reply_notice(&self) -> Option<String> {
        let reply = self.reply_address.as_deref()?;
        match self.reply_mismatch {
            ReplyMismatchKind::CrossDomain => Some(format!(
                "安全提示：此邮件设置了不同的跨域回复地址（{reply}），与原发件人（{}）不一致，发送前请确认收件人。",
                self.address
            )),
            ReplyMismatchKind::SameDomainDifferentAddress => Some(format!(
                "提示：此邮件的回复地址为 {reply}（与发件人 {} 不同），请注意核对收件人。",
                self.address
            )),
            ReplyMismatchKind::None => None,
        }
    }
}

fn normalize_email_for_compare(email: &str) -> Option<(String, Option<String>)> {
    let trimmed = email.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((local, domain)) = trimmed.rsplit_once('@') {
        let canon = canonicalize_host(domain)
            .map(|(host, _)| host)
            .unwrap_or_else(|| domain.to_ascii_lowercase());
        Some((local.to_ascii_lowercase(), Some(canon)))
    } else {
        Some((trimmed.to_ascii_lowercase(), None))
    }
}

fn extract_spoofed_email(display_name: &str, actual_address: &str) -> Option<String> {
    let actual_norm = normalize_email_for_compare(actual_address);
    for token in display_name.split(|c: char| {
        c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '(' | ')' | ',' | ';')
    }) {
        let candidate = token.trim_matches(|c: char| matches!(c, '.' | ':' | '[' | ']'));
        let Some((local, domain)) = candidate.rsplit_once('@') else {
            continue;
        };
        if local.is_empty()
            || domain.is_empty()
            || !domain.contains('.')
            || local.contains('@')
            || !local
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            continue;
        }
        if canonicalize_host(domain).is_none() {
            continue;
        }
        if normalize_email_for_compare(candidate) != actual_norm {
            return Some(candidate.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_both_name_and_address_and_deduplicates_identical_name() {
        let dual = SenderAssessment::assess(Some("Alice"), Some("alice@example.com"), None);
        assert_eq!(dual.header_line, "Alice <alice@example.com>");
        assert_eq!(dual.list_label, "Alice");
        assert!(!dual.has_warnings());

        let same =
            SenderAssessment::assess(Some("alice@example.com"), Some("ALICE@example.com"), None);
        assert_eq!(same.display_name, "");
        assert_eq!(same.header_line, "ALICE@example.com");
        assert!(!same.has_warnings());

        let only_addr = SenderAssessment::assess(None, Some("bob@example.com"), None);
        assert_eq!(only_addr.header_line, "bob@example.com");
        assert_eq!(only_addr.list_label, "bob@example.com");
    }

    #[test]
    fn sanitizes_bidi_rlo_and_detects_display_name_email_spoofing() {
        let rlo = SenderAssessment::assess(
            Some("财务部\u{202e}moc.knab@nimda"),
            Some("evil@attacker.test"),
            None,
        );
        assert!(rlo.is_high_risk());
        assert!(!rlo.header_line.contains('\u{202e}'));
        assert!(
            rlo.warnings
                .contains(&SenderWarning::HiddenOrBidiCharacters)
        );

        let spoof =
            SenderAssessment::assess(Some("boss@corp.com"), Some("evil@attacker.test"), None);
        assert!(spoof.is_high_risk());
        assert_eq!(spoof.header_line, "boss@corp.com <evil@attacker.test>");
        assert!(matches!(
            spoof.warnings.as_slice(),
            [SenderWarning::DisplayNameSpoofsEmail { claimed_email }] if claimed_email == "boss@corp.com"
        ));
    }

    #[test]
    fn checks_reply_to_case_insensitively_and_distinguishes_cross_domain() {
        let same = SenderAssessment::assess(
            Some("Support"),
            Some("support@example.com"),
            Some(" SUPPORT@Example.COM "),
        );
        assert_eq!(same.reply_mismatch, ReplyMismatchKind::None);
        assert!(!same.has_warnings());

        let same_domain = SenderAssessment::assess(
            Some("Support"),
            Some("noreply@example.com"),
            Some("reply@sub.example.com"),
        );
        assert_eq!(
            same_domain.reply_mismatch,
            ReplyMismatchKind::SameDomainDifferentAddress
        );
        assert!(!same_domain.is_high_risk());
        assert!(same_domain.has_warnings());
        assert!(same_domain.compose_reply_notice().is_some());

        let cross_domain = SenderAssessment::assess(
            Some("Support"),
            Some("support@bank.example"),
            Some("collect@evil.example"),
        );
        assert_eq!(cross_domain.reply_mismatch, ReplyMismatchKind::CrossDomain);
        assert!(cross_domain.is_high_risk());
        assert!(
            cross_domain
                .compose_reply_notice()
                .unwrap()
                .contains("collect@evil.example")
        );
    }

    #[test]
    fn flags_sender_homograph_and_exposes_punycode_domain() {
        let homograph =
            SenderAssessment::assess(Some("Apple Support"), Some("support@аpple.com"), None);
        assert!(homograph.is_high_risk());
        assert_eq!(homograph.ascii_domain.as_deref(), Some("xn--pple-43d.com"));
        assert!(homograph.header_line.contains("xn--pple-43d.com"));
    }

    #[test]
    fn isolates_public_suffix_and_shared_hosting_reply_to_domains() {
        let co_at_cross = SenderAssessment::assess(
            Some("Bank"),
            Some("support@bank.co.at"),
            Some("collect@attacker.co.at"),
        );
        assert_eq!(co_at_cross.reply_mismatch, ReplyMismatchKind::CrossDomain);
        assert!(co_at_cross.is_high_risk());

        let co_at_same_org = SenderAssessment::assess(
            Some("Bank"),
            Some("noreply@bank.co.at"),
            Some("reply@sub.bank.co.at"),
        );
        assert_eq!(
            co_at_same_org.reply_mismatch,
            ReplyMismatchKind::SameDomainDifferentAddress
        );
        assert!(!co_at_same_org.is_high_risk());

        let shared_cross = SenderAssessment::assess(
            Some("Tenant"),
            Some("user@alice.github.io"),
            Some("user@bob.github.io"),
        );
        assert_eq!(shared_cross.reply_mismatch, ReplyMismatchKind::CrossDomain);
        assert!(shared_cross.is_high_risk());

        let idn_same_org = SenderAssessment::assess(
            Some("Shop"),
            Some("noreply@食狮.公司.cn"),
            Some("reply@mail.xn--85x722f.xn--55qx5d.cn"),
        );
        assert_eq!(
            idn_same_org.reply_mismatch,
            ReplyMismatchKind::SameDomainDifferentAddress
        );
    }
}
