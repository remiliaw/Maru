//! Static protocol settings for common mailbox providers.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityMode {
    #[serde(alias = "Implicit")]
    Tls,
    #[serde(alias = "StartTlsRequired")]
    StartTls,
}

#[allow(non_upper_case_globals)]
impl SecurityMode {
    // Names used by the original ServerConfig API.
    pub const Implicit: Self = Self::Tls;
    pub const StartTlsRequired: Self = Self::StartTls;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethod {
    PasswordOrAppCode,
    OAuth2Required,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProviderPreset {
    pub id: &'static str,
    pub display_name: &'static str,
    pub domains: &'static [&'static str],
    pub imap_host: &'static str,
    pub imap_port: u16,
    pub imap_security: SecurityMode,
    pub smtp_host: &'static str,
    pub smtp_port: u16,
    pub smtp_security: SecurityMode,
    pub auth_method: AuthMethod,
    pub auth_hint: &'static str,
    pub requires_imap_id: bool,
    pub smtp_auto_saves_sent: bool,
}

impl ProviderPreset {
    pub fn is_custom(&self) -> bool {
        self.id == CUSTOM.id
    }
}

const WEB_AUTH_CODE: &str = "在网页版设置中开启 IMAP/SMTP，然后填写生成的客户端授权码。";

// The custom entry provides examples for a manual setup. They are never copied
// into the server fields as actual addresses.
const CUSTOM: ProviderPreset = ProviderPreset {
    id: "custom",
    display_name: "自定义",
    domains: &[],
    imap_host: "imap.example.com",
    imap_port: 993,
    imap_security: SecurityMode::Tls,
    smtp_host: "smtp.example.com",
    smtp_port: 465,
    smtp_security: SecurityMode::Tls,
    auth_method: AuthMethod::PasswordOrAppCode,
    auth_hint: "按服务商提供的设置填写服务器和应用密码或授权码。",
    requires_imap_id: false,
    smtp_auto_saves_sent: false,
};

static PRESETS: &[ProviderPreset] = &[
    ProviderPreset {
        id: "qq",
        display_name: "QQ 邮箱 / Foxmail",
        domains: &["qq.com", "foxmail.com"],
        imap_host: "imap.qq.com",
        smtp_host: "smtp.qq.com",
        auth_hint: WEB_AUTH_CODE,
        smtp_auto_saves_sent: true,
        ..CUSTOM
    },
    ProviderPreset {
        id: "netease-163",
        display_name: "网易 163 邮箱",
        domains: &["163.com"],
        imap_host: "imap.163.com",
        smtp_host: "smtp.163.com",
        auth_hint: WEB_AUTH_CODE,
        requires_imap_id: true,
        ..CUSTOM
    },
    ProviderPreset {
        id: "netease-126",
        display_name: "网易 126 邮箱",
        domains: &["126.com"],
        imap_host: "imap.126.com",
        smtp_host: "smtp.126.com",
        auth_hint: WEB_AUTH_CODE,
        requires_imap_id: true,
        ..CUSTOM
    },
    ProviderPreset {
        id: "netease-yeah",
        display_name: "网易 yeah.net 邮箱",
        domains: &["yeah.net"],
        imap_host: "imap.yeah.net",
        smtp_host: "smtp.yeah.net",
        auth_hint: WEB_AUTH_CODE,
        requires_imap_id: true,
        ..CUSTOM
    },
    ProviderPreset {
        id: "gmail",
        display_name: "Gmail",
        domains: &["gmail.com", "googlemail.com"],
        imap_host: "imap.gmail.com",
        smtp_host: "smtp.gmail.com",
        auth_hint: "先开启两步验证，再生成并填写 Google 应用专用密码（需账号允许）。",
        smtp_auto_saves_sent: true,
        ..CUSTOM
    },
    ProviderPreset {
        id: "outlook",
        display_name: "Outlook.com / Hotmail / Live",
        domains: &["outlook.com", "hotmail.com", "live.com", "msn.com"],
        imap_host: "outlook.office365.com",
        smtp_host: "smtp-mail.outlook.com",
        smtp_port: 587,
        smtp_security: SecurityMode::StartTls,
        auth_method: AuthMethod::OAuth2Required,
        auth_hint: "Outlook 个人邮箱要求 OAuth2 登录。当前版本暂不支持此登录方式。",
        smtp_auto_saves_sent: true,
        ..CUSTOM
    },
    ProviderPreset {
        id: "icloud",
        display_name: "iCloud 邮件",
        domains: &["icloud.com", "me.com", "mac.com"],
        imap_host: "imap.mail.me.com",
        smtp_host: "smtp.mail.me.com",
        smtp_port: 587,
        smtp_security: SecurityMode::StartTls,
        auth_hint: "在 Apple 账户的登录与安全设置中生成并填写 App 专用密码。",
        ..CUSTOM
    },
    ProviderPreset {
        id: "aliyun",
        display_name: "阿里云个人邮箱",
        domains: &["aliyun.com"],
        imap_host: "imap.aliyun.com",
        smtp_host: "smtp.aliyun.com",
        auth_hint: WEB_AUTH_CODE,
        ..CUSTOM
    },
    ProviderPreset {
        id: "sina",
        display_name: "新浪邮箱",
        domains: &["sina.com"],
        imap_host: "imap.sina.com",
        smtp_host: "smtp.sina.com",
        auth_hint: WEB_AUTH_CODE,
        ..CUSTOM
    },
    ProviderPreset {
        id: "sina-cn",
        display_name: "新浪邮箱（sina.cn）",
        domains: &["sina.cn"],
        imap_host: "imap.sina.cn",
        smtp_host: "smtp.sina.cn",
        auth_hint: WEB_AUTH_CODE,
        ..CUSTOM
    },
    ProviderPreset {
        id: "139",
        display_name: "139 邮箱",
        domains: &["139.com"],
        imap_host: "imap.139.com",
        smtp_host: "smtp.139.com",
        auth_hint: WEB_AUTH_CODE,
        ..CUSTOM
    },
    ProviderPreset {
        id: "yahoo",
        display_name: "Yahoo Mail",
        domains: &[
            "yahoo.com",
            "yahoo.com.hk",
            "yahoo.com.tw",
            "yahoo.co.uk",
            "ymail.com",
            "rocketmail.com",
        ],
        imap_host: "imap.mail.yahoo.com",
        smtp_host: "smtp.mail.yahoo.com",
        auth_hint: "在 Yahoo 账号安全设置中生成并填写应用密码。",
        smtp_auto_saves_sent: true,
        ..CUSTOM
    },
    ProviderPreset {
        id: "fastmail",
        display_name: "Fastmail",
        domains: &[
            "fastmail.com",
            "fastmail.fm",
            "fastmail.net",
            "fastmail.org",
            "fastmail.ca",
            "fastmail.cn",
            "fastmail.com.au",
            "fastmail.im",
            "fastmail.in",
            "fastmail.jp",
            "fastmail.mx",
            "fastmail.to",
            "fastmail.tw",
        ],
        imap_host: "imap.fastmail.com",
        smtp_host: "smtp.fastmail.com",
        auth_hint: "使用支持第三方客户端的 Fastmail 套餐，并在设置中创建应用密码。",
        ..CUSTOM
    },
    ProviderPreset {
        id: "tencent-exmail",
        display_name: "腾讯企业邮",
        imap_host: "imap.exmail.qq.com",
        smtp_host: "smtp.exmail.qq.com",
        auth_hint: "请确认企业已开放 IMAP/SMTP，再填写客户端专用密码。",
        ..CUSTOM
    },
    ProviderPreset {
        id: "aliyun-enterprise",
        display_name: "阿里企业邮",
        imap_host: "imap.qiye.aliyun.com",
        smtp_host: "smtp.qiye.aliyun.com",
        auth_hint: "请确认企业已开放 IMAP/SMTP，再填写客户端专用密码。",
        ..CUSTOM
    },
    CUSTOM,
];

pub fn list_all_presets() -> &'static [ProviderPreset] {
    PRESETS
}

pub fn detect_provider_by_email(email: &str) -> Option<&'static ProviderPreset> {
    let email = email.trim();
    let (local, domain) = email.split_once('@')?;
    if local.is_empty() || email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    PRESETS.iter().find(|preset| {
        preset
            .domains
            .iter()
            .any(|suffix| domain.eq_ignore_ascii_case(suffix))
    })
}

pub fn requires_imap_id_for_host(host: &str) -> bool {
    PRESETS.iter().any(|preset| {
        preset.requires_imap_id
            && host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(preset.imap_host)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn domain_detection_is_exact_case_insensitive_and_trimmed() {
        for preset in PRESETS {
            for domain in preset.domains {
                let email = format!("  User@{} \t", domain.to_ascii_uppercase());
                assert_eq!(detect_provider_by_email(&email), Some(preset));
            }
        }
        for email in [
            "user@unknown.test",
            "user@evilqq.com",
            "user@sub.qq.com",
            "@qq.com",
            "user@@qq.com",
            "user @qq.com",
            "user@exmail.qq.com",
        ] {
            assert_eq!(detect_provider_by_email(email), None, "{email}");
        }
    }

    #[test]
    fn all_presets_have_unique_ids_and_valid_protocol_settings() {
        let mut ids = HashSet::new();
        let mut domains = HashSet::new();
        for preset in list_all_presets() {
            assert!(ids.insert(preset.id));
            assert!(preset.domains.iter().all(|domain| domains.insert(domain)));
            assert!(!preset.display_name.is_empty() && !preset.auth_hint.is_empty());
            for (host, port) in [
                (preset.imap_host, preset.imap_port),
                (preset.smtp_host, preset.smtp_port),
            ] {
                assert!(host.contains('.') && !host.contains(char::is_whitespace));
                assert_ne!(port, 0);
            }
        }
        assert_eq!(ids.len(), 16);
        assert_eq!(PRESETS.iter().filter(|p| p.requires_imap_id).count(), 3);
        assert_eq!(
            detect_provider_by_email("user@outlook.com").map(|p| p.auth_method),
            Some(AuthMethod::OAuth2Required)
        );
    }
}
