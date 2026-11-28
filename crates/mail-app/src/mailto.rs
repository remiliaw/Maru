use anyhow::{Result, anyhow, ensure};
use percent_encoding::percent_decode_str;

pub const MAX_URI: usize = 32 * 1024;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Activation {
    pub to: String,
    pub cc: String,
    pub subject: String,
    pub body: String,
}

pub fn parse(uri: &str) -> Result<Activation> {
    ensure!(
        uri.len() <= MAX_URI && !uri.contains('#') && !uri.chars().any(char::is_control),
        "邮件链接格式无效"
    );
    let (scheme, target) = uri
        .split_once(':')
        .ok_or_else(|| anyhow!("邮件链接缺少协议"))?;
    ensure!(
        scheme.eq_ignore_ascii_case("mailto") && !target.starts_with("//"),
        "邮件链接协议无效"
    );
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut to = addresses(&decode(path)?)?;
    let mut cc = Vec::new();
    let mut subject = None;
    let mut body = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| anyhow!("邮件链接参数无效"))?;
        let key = decode(key)?.to_ascii_lowercase();
        let value = decode(value)?;
        match key.as_str() {
            "to" => to.extend(addresses(&value)?),
            "cc" => cc.extend(addresses(&value)?),
            "subject" => {
                ensure!(
                    !value.chars().any(char::is_control) && subject.is_none(),
                    "邮件链接主题无效"
                );
                subject = Some(value);
            }
            "body" => {
                ensure!(!value.contains('\0') && body.is_none(), "邮件链接正文无效");
                body = Some(value.replace("\r\n", "\n").replace('\r', "\n"));
            }
            _ => {}
        }
    }
    ensure!(to.len() + cc.len() <= 100, "邮件链接收件人过多");
    Ok(Activation {
        to: to.join(", "),
        cc: cc.join(", "),
        subject: subject.unwrap_or_default(),
        body: body.unwrap_or_default(),
    })
}

fn decode(input: &str) -> Result<String> {
    for (index, byte) in input.bytes().enumerate() {
        if byte == b'%' {
            ensure!(
                input
                    .as_bytes()
                    .get(index + 1..index + 3)
                    .is_some_and(|value| value.iter().all(u8::is_ascii_hexdigit)),
                "邮件链接百分号编码无效"
            );
        }
    }
    // RFC 6068 uses percent encoding. A literal '+' stays a plus sign.
    Ok(percent_decode_str(input).decode_utf8()?.into_owned())
}

fn addresses(value: &str) -> Result<Vec<String>> {
    ensure!(!value.chars().any(char::is_control), "邮件链接地址无效");
    if value.is_empty() {
        return Ok(vec![]);
    }
    value
        .split(',')
        .map(|address| {
            let address = address.trim();
            ensure!(
                !address.contains(['<', '>', ';', '，', '；'])
                    && address.parse::<lettre::Address>().is_ok(),
                "邮件链接地址无效"
            );
            Ok(address.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_unicode_addresses_plus_parameters_and_newlines() {
        let parsed=parse("MAILTO:info+test%40example.com,test%40example.net?to=more%40example.org&CC=copy%40example.test&subject=%E4%BD%A0%E5%A5%BD+a%2Bb%26c%3Dd&body=%E6%B5%8B%E8%AF%95%0D%0A%0A%3F%23%25").unwrap();
        assert_eq!(
            parsed.to,
            "info+test@example.com, test@example.net, more@example.org"
        );
        assert_eq!(parsed.cc, "copy@example.test");
        assert_eq!(parsed.subject, "你好+a+b&c=d");
        assert_eq!(parsed.body, "测试\n\n?#%");
        assert_eq!(parse("mailto:").unwrap(), Activation::default());
        assert_eq!(parse("mailto:?subject=x").unwrap().subject, "x");
        assert!(
            parse("mailto:a@example.test?bcc=b@example.test")
                .unwrap()
                .cc
                .is_empty()
        );
    }

    #[test]
    fn rejects_malformed_or_header_injecting_input() {
        for invalid in [
            "https://example.test",
            "mailto://a@example.test",
            "mailto:a@example.test#body",
            "mailto:a@example.test?subject=%0d%0aBcc%3Aevil",
            "mailto:a@example.test?to=b%0A%40example.test",
            "mailto:a@example.test?subject=x&subject=y",
            "mailto:a@example.test?subject=%EF",
            "mailto:a@example.test?subject=%",
            "mailto:a@example.test?subject=%XX",
            "mailto:a@example.test?body=%00",
            "mailto:?cc=invalid",
            "mailto:?body",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        assert!(parse(&format!("mailto:?body={}", "x".repeat(MAX_URI))).is_err());
    }
}
