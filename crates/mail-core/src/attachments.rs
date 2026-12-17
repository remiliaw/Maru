//! Save a single decoded attachment under a caller-selected directory.
mod origin;
mod risk;

use std::{
    io::{self, Write},
    path::{Component, Path},
};

use thiserror::Error;

use origin::PersistTarget;
pub use origin::{OriginMark, SavedAttachment};
pub use risk::{AttachmentAssessment, AttachmentRisk, AttachmentWarning, display_filename};

#[derive(Debug, Error)]
pub enum AttachmentError {
    #[error("找不到指定的邮件附件")]
    NotFound,
    #[error("无法为附件分配文件名")]
    NameUnavailable,
    #[error("目标保存目录无效或不可用")]
    InvalidDestination,
    #[error("系统安全策略或防病毒服务已拦截此附件，文件未保留")]
    BlockedBySecurity,
    #[error("无法完成系统附件安全检查，文件未保留")]
    SecurityCheckFailed,
    #[error("保存附件失败")]
    Io(#[from] io::Error),
}

#[cfg(test)]
pub(crate) fn save(
    raw: &[u8],
    part_id: u32,
    directory: &Path,
) -> Result<std::path::PathBuf, AttachmentError> {
    save_checked(raw, part_id, directory).map(|saved| saved.path)
}

pub(crate) fn save_checked(
    raw: &[u8],
    part_id: u32,
    directory: &Path,
) -> Result<SavedAttachment, AttachmentError> {
    validate_directory(directory)?;
    if raw.len() > crate::parser::budget::MAX_RAW_MIME_BYTES {
        return Err(AttachmentError::NotFound);
    }
    let mail = crate::parser::bounded_mime_parser()
        .parse(raw)
        .ok_or(AttachmentError::NotFound)?;
    let attachment = mail
        .attachments()
        .find(|part| part.id() == part_id)
        .ok_or(AttachmentError::NotFound)?;
    let name = attachment.attachment_name().unwrap_or_default();
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&attachment.decoded())?;
    persist_checked(file, directory, name)
}

#[cfg(test)]
pub(crate) fn persist(
    file: tempfile::NamedTempFile,
    directory: &Path,
    name: &str,
) -> Result<std::path::PathBuf, AttachmentError> {
    persist_checked(file, directory, name).map(|saved| saved.path)
}

pub(crate) fn persist_checked(
    file: tempfile::NamedTempFile,
    directory: &Path,
    name: &str,
) -> Result<SavedAttachment, AttachmentError> {
    let safe_name = safe_filename(name);
    origin::persist_secured(
        file,
        PersistTarget::Directory {
            dir: directory,
            safe_name: &safe_name,
        },
    )
}

pub fn safe_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if risk::is_hidden_or_bidi(c)
                || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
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
#[cfg(test)]
pub(crate) fn save_as(
    raw: &[u8],
    part_id: u32,
    path: &Path,
) -> Result<std::path::PathBuf, AttachmentError> {
    save_as_checked(raw, part_id, path).map(|saved| saved.path)
}

pub(crate) fn save_as_checked(
    raw: &[u8],
    part_id: u32,
    path: &Path,
) -> Result<SavedAttachment, AttachmentError> {
    let directory = validate_destination(path)?;
    if raw.len() > crate::parser::budget::MAX_RAW_MIME_BYTES {
        return Err(AttachmentError::NotFound);
    }
    let mail = crate::parser::bounded_mime_parser()
        .parse(raw)
        .ok_or(AttachmentError::NotFound)?;
    let attachment = mail
        .attachments()
        .find(|part| part.id() == part_id)
        .ok_or(AttachmentError::NotFound)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&attachment.decoded())?;
    persist_as_checked(file, path)
}

pub(crate) fn validate_directory(directory: &Path) -> Result<(), AttachmentError> {
    if directory
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AttachmentError::InvalidDestination);
    }
    match std::fs::metadata(directory) {
        Ok(meta) if meta.is_dir() => Ok(()),
        _ => Err(AttachmentError::InvalidDestination),
    }
}

pub(crate) fn validate_destination(path: &Path) -> Result<&Path, AttachmentError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AttachmentError::NameUnavailable);
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(AttachmentError::NameUnavailable)?;
    if name.is_empty() || safe_filename(name) != name {
        return Err(AttachmentError::NameUnavailable);
    }
    let directory = path.parent().ok_or(AttachmentError::InvalidDestination)?;
    validate_directory(directory)?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "destination exists").into());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(directory)
}

pub(crate) fn persist_as_checked(
    file: tempfile::NamedTempFile,
    path: &Path,
) -> Result<SavedAttachment, AttachmentError> {
    origin::persist_secured(file, PersistTarget::ExactPath(path))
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
        let mail = mail_parser::MessageParser::default().parse(raw).unwrap();
        let part = mail.attachments().next().unwrap().id();
        let dir = tempfile::tempdir().unwrap();
        let first = save(raw, part, dir.path()).unwrap();
        let second = save(raw, part, dir.path()).unwrap();
        assert_eq!(first.file_name().unwrap(), "报告.bin");
        assert_eq!(second.file_name().unwrap(), "报告 (1).bin");
        assert_eq!(std::fs::read(&first).unwrap(), [0, 1, 2, 255]);
        assert_eq!(std::fs::read(&second).unwrap(), [0, 1, 2, 255]);
        let chosen = dir.path().join("另存.bin");
        assert_eq!(save_as(raw, part, &chosen).unwrap(), chosen);
        assert!(
            matches!(save_as(raw, part, &chosen), Err(AttachmentError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert!(matches!(
            save_as(raw, part, &dir.path().join("NUL.txt")),
            Err(AttachmentError::NameUnavailable)
        ));
        assert!(matches!(
            validate_destination(&dir.path().join("..").join("escape.txt")),
            Err(AttachmentError::NameUnavailable)
        ));
        assert!(matches!(
            save_checked(raw, part, &dir.path().join("missing-dir")),
            Err(AttachmentError::InvalidDestination)
        ));
    }
}
