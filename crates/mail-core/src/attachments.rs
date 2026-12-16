//! Save a single decoded attachment under a caller-selected directory.
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

use mail_parser::MessageParser;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AttachmentError {
    #[error("找不到指定的邮件附件")]
    NotFound,
    #[error("无法为附件分配文件名")]
    NameUnavailable,
    #[error("保存附件失败")]
    Io(#[from] io::Error),
}

pub(crate) fn save(raw: &[u8], part_id: u32, directory: &Path) -> Result<PathBuf, AttachmentError> {
    let mail = MessageParser::default()
        .parse(raw)
        .ok_or(AttachmentError::NotFound)?;
    let attachment = mail
        .attachments()
        .find(|part| part.id() == part_id)
        .ok_or(AttachmentError::NotFound)?;
    let name = attachment.attachment_name().unwrap_or_default();
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&attachment.decoded())?;
    persist(file, directory, name)
}

pub(crate) fn persist(
    mut file: tempfile::NamedTempFile,
    directory: &Path,
    name: &str,
) -> Result<PathBuf, AttachmentError> {
    let name = safe_filename(name);
    let (stem, extension) = name
        .rsplit_once('.')
        .map_or((name.as_str(), String::new()), |(stem, extension)| {
            (stem, format!(".{extension}"))
        });
    file.flush()?;
    for counter in 0..1000 {
        let candidate = if counter == 0 {
            name.clone()
        } else {
            format!("{stem} ({counter}){extension}")
        };
        let path = directory.join(candidate);
        match file.persist_noclobber(&path) {
            Ok(_) => return Ok(path),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => file = error.file,
            Err(error) => return Err(error.error.into()),
        }
    }
    Err(AttachmentError::NameUnavailable)
}

pub fn safe_filename(name: &str) -> String {
    let cleaned: String = name.chars().map(|c| {
        if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            '_'
        } else { c }
    }).collect();
    let cleaned = cleaned.trim_matches(['.', ' ']);
    let limit = cleaned.floor_char_boundary(200);
    let cleaned = cleaned[..limit].trim_end_matches(['.', ' ']);
    if cleaned.is_empty() {
        return "attachment".into();
    }
    let device = cleaned
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(
        device.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || device
        .strip_prefix("COM")
        .or_else(|| device.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });
    if reserved {
        format!("_{cleaned}")
    } else {
        cleaned.into()
    }
}

/// Saves at the path chosen by the user, without overwriting an existing file.
pub(crate) fn save_as(raw: &[u8], part_id: u32, path: &Path) -> Result<PathBuf, AttachmentError> {
    let directory = validate_destination(path)?;
    let mail = MessageParser::default()
        .parse(raw)
        .ok_or(AttachmentError::NotFound)?;
    let attachment = mail
        .attachments()
        .find(|part| part.id() == part_id)
        .ok_or(AttachmentError::NotFound)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&attachment.decoded())?;
    persist_as(file, path)
}

pub(crate) fn validate_destination(path: &Path) -> Result<&Path, AttachmentError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(AttachmentError::NameUnavailable)?;
    if !path.is_absolute() || safe_filename(name) != name {
        return Err(AttachmentError::NameUnavailable);
    }
    let directory = path.parent().ok_or(AttachmentError::NameUnavailable)?;
    Ok(directory)
}

pub(crate) fn persist_as(
    mut file: tempfile::NamedTempFile,
    path: &Path,
) -> Result<PathBuf, AttachmentError> {
    validate_destination(path)?;
    file.flush()?;
    file.persist_noclobber(path).map_err(|error| error.error)?;
    Ok(path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prevents_traversal_reserved_names_and_overwrites() {
        assert_eq!(safe_filename("../../secret.txt"), "_.._secret.txt");
        assert_eq!(safe_filename("NUL.tar.gz"), "_NUL.tar.gz");
        assert_eq!(safe_filename("COM¹.txt"), "_COM¹.txt");
        assert_eq!(safe_filename("... "), "attachment");
        let raw = include_bytes!("../tests/fixtures/attachment.eml");
        let mail = MessageParser::default().parse(raw).unwrap();
        let part = mail.attachments().next().unwrap().id();
        let dir = tempfile::tempdir().unwrap();
        let first = save(raw, part, dir.path()).unwrap();
        let second = save(raw, part, dir.path()).unwrap();
        assert_eq!(first.file_name().unwrap(), "报告.bin");
        assert_eq!(second.file_name().unwrap(), "报告 (1).bin");
        assert_eq!(std::fs::read(first).unwrap(), [0, 1, 2, 255]);
        assert_eq!(std::fs::read(second).unwrap(), [0, 1, 2, 255]);
        let chosen = dir.path().join("另存.bin");
        assert_eq!(save_as(raw, part, &chosen).unwrap(), chosen);
        assert!(
            matches!(save_as(raw, part, &chosen), Err(AttachmentError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert!(matches!(
            save_as(raw, part, &dir.path().join("NUL.txt")),
            Err(AttachmentError::NameUnavailable)
        ));
    }
}
