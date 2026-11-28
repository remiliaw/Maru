use mail_parser::TextList;
use std::collections::HashSet;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ThreadHeaders {
    pub message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
}

pub fn normalize_id(value: &str) -> Option<String> {
    let value = value.trim().trim_start_matches('<').trim_end_matches('>');
    let (local, domain) = value.rsplit_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || value.len() > 512
        || !value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>'))
    {
        return None;
    }
    Some(format!("{local}@{}", domain.to_ascii_lowercase()))
}

impl ThreadHeaders {
    pub(crate) fn new(
        id: Option<&str>,
        parent: Option<TextList<'_>>,
        references: Option<TextList<'_>>,
    ) -> Self {
        let ids = |values: Option<TextList<'_>>| {
            values
                .into_iter()
                .flat_map(|list| list.iter())
                .filter_map(normalize_id)
                .take(50)
                .collect()
        };
        Self {
            message_id: id.and_then(normalize_id),
            in_reply_to: ids(parent),
            references: ids(references),
        }
    }

    pub fn reply_references(&self) -> Vec<String> {
        let parents = if self.references.is_empty() {
            &self.in_reply_to
        } else {
            &self.references
        };
        let mut seen = HashSet::new();
        parents
            .iter()
            .chain(self.message_id.iter())
            .filter(|id| seen.insert(*id))
            .cloned()
            .collect()
    }
}

/// Reply-To takes precedence. Keep the first occurrence and preserve To/Cc roles.
pub fn reply_all(
    sender: Option<&str>,
    to: &[String],
    cc: &[String],
    own: &str,
) -> (Vec<String>, Vec<String>) {
    let mut seen = HashSet::from([own.trim().to_ascii_lowercase()]);
    let mut collect = |items: &mut dyn Iterator<Item = &str>| -> Vec<String> {
        items
            .map(str::trim)
            .filter(|value| {
                value.parse::<lettre::Address>().is_ok() && seen.insert(value.to_ascii_lowercase())
            })
            .map(str::to_owned)
            .collect()
    };
    let to = collect(&mut sender.into_iter().chain(to.iter().map(String::as_str)));
    let cc = collect(&mut cc.iter().map(String::as_str));
    (to, cc)
}

#[cfg(test)]
#[test]
fn reply_all_deduplicates_addresses_and_omits_the_receiving_account() {
    let (to, cc) = reply_all(
        Some("sender@example.test"),
        &[
            "OWNER@example.test".into(),
            "Sender@example.test".into(),
            "to@example.test".into(),
        ],
        &[
            "TO@example.test".into(),
            "cc@example.test".into(),
            "owner@example.test".into(),
        ],
        "owner@example.test",
    );
    assert_eq!(to, ["sender@example.test", "to@example.test"]);
    assert_eq!(cc, ["cc@example.test"]);
}
