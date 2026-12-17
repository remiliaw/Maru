//! Selective IMAP reads. Keep the MIME tree and let mail-parser assign part
//! IDs; IMAP dotted section numbers are not interchangeable with those IDs.
use super::*;
use crate::storage::MessageLocation;
use async_imap::imap_proto::{BodyStructure, ContentEncoding};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const CHUNK: u32 = 512 * 1024;
const MAX_PREVIEW: usize = 8 * 1024 * 1024;
const MAX_HEADER: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct Section {
    pub path: String,
    pub octets: u32,
    pub base64: bool,
}

impl Section {
    pub fn estimated_size(&self) -> u64 {
        let n = u64::from(self.octets);
        if self.base64 {
            (n - 2 * (n / 78)) * 3 / 4
        } else {
            n
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Preview {
    pub raw: Vec<u8>,
    pub sections: BTreeMap<u32, Section>,
}

pub(crate) enum Payload {
    File(NamedTempFile),
    Bytes(Vec<u8>),
}

impl ImapClient {
    pub(crate) async fn preview(&self, folder: &str, uid: u32, validity: u32) -> Result<Preview> {
        validate_folder(folder)?;
        self.request(|reply| Request::Preview(folder.to_owned(), uid, validity, reply))
            .await
    }
    pub(crate) async fn download(
        &self,
        loc: &MessageLocation,
        part: Section,
        dir: Option<PathBuf>,
    ) -> Result<Payload> {
        validate_folder(&loc.remote_name)?;
        self.request(|reply| {
            Request::Download(
                loc.remote_name.clone(),
                loc.uid,
                loc.validity,
                part,
                dir,
                reply,
            )
        })
        .await
    }
}

pub(super) trait Transport: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send> Transport for T {}

struct Node {
    path: String,
    children: Vec<Node>,
    deferred: Option<Section>,
    size: usize,
}

impl Node {
    fn plan(
        body: &BodyStructure<'_>,
        path: String,
        depth: usize,
        count: &mut usize,
    ) -> Option<Self> {
        *count += 1;
        if depth > crate::parser::budget::MAX_MIME_DEPTH || *count > 48 || path.len() > 32 {
            return None;
        }
        let mut node = Self {
            path,
            children: vec![],
            deferred: None,
            size: 0,
        };
        match body {
            BodyStructure::Multipart { bodies, common, .. } => {
                if bodies.is_empty()
                    || !["mixed", "related", "alternative"]
                        .iter()
                        .any(|s| common.ty.subtype.eq_ignore_ascii_case(s))
                {
                    return None;
                }
                for (i, child) in bodies.iter().enumerate() {
                    let prefix = if node.path.is_empty() {
                        String::new()
                    } else {
                        format!("{}.", node.path)
                    };
                    node.children.push(Self::plan(
                        child,
                        format!("{prefix}{}", i + 1),
                        depth + 1,
                        count,
                    )?);
                }
            }
            BodyStructure::Text { common, other, .. }
            | BodyStructure::Basic { common, other, .. } => {
                if node.path.is_empty() {
                    return None;
                }
                node.size = other.octets as usize;
                let attachment = common
                    .disposition
                    .as_ref()
                    .is_some_and(|v| v.ty.eq_ignore_ascii_case("attachment"))
                    || (matches!(body, BodyStructure::Basic { .. })
                        && other.id.is_none()
                        && (!common.ty.ty.eq_ignore_ascii_case("image")
                            || other.octets > 3 * 1024 * 1024));
                if attachment
                    && other.octets > 0
                    && matches!(
                        other.transfer_encoding,
                        ContentEncoding::Base64
                            | ContentEncoding::Binary
                            | ContentEncoding::EightBit
                            | ContentEncoding::SevenBit
                    )
                {
                    node.deferred = Some(Section {
                        path: node.path.clone(),
                        octets: other.octets,
                        base64: matches!(other.transfer_encoding, ContentEncoding::Base64),
                    });
                }
            }
            _ => return None,
        }
        Some(node)
    }

    fn requests(&self, fields: &mut BTreeMap<String, usize>, lazy: &mut bool) {
        let key = if self.path.is_empty() {
            "HEADER".into()
        } else {
            format!("{}.MIME", self.path)
        };
        fields.insert(key, MAX_HEADER);
        if self.deferred.is_some() {
            *lazy = true
        } else if self.size > 0 {
            fields.insert(self.path.clone(), self.size);
        }
        for child in &self.children {
            child.requests(fields, lazy);
        }
    }

    fn append(
        self,
        data: &mut BTreeMap<String, Vec<u8>>,
        raw: &mut Vec<u8>,
        offsets: &mut BTreeMap<usize, Section>,
    ) -> Option<()> {
        let key = if self.path.is_empty() {
            "HEADER".into()
        } else {
            format!("{}.MIME", self.path)
        };
        let header = data.remove(&key)?;
        if !header.ends_with(b"\r\n\r\n") && header != b"\r\n" {
            return None;
        }
        raw.extend_from_slice(&header);
        if !self.children.is_empty() {
            let parsed = MessageParser::default().parse_headers(&header)?;
            let boundary = parsed.content_type()?.attribute("boundary")?;
            if boundary.is_empty() || boundary.len() > 70 || boundary.chars().any(char::is_control)
            {
                return None;
            }
            for child in self.children {
                raw.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                child.append(data, raw, offsets)?;
                raw.extend_from_slice(b"\r\n");
            }
            raw.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        } else if let Some(section) = self.deferred {
            offsets.insert(raw.len(), section);
        } else if self.size > 0 {
            let bytes = data.remove(&self.path)?;
            if bytes.len() != self.size {
                return None;
            }
            raw.extend_from_slice(&bytes);
        }
        Some(())
    }
}

fn assemble(tree: Node, mut data: BTreeMap<String, Vec<u8>>) -> Option<Preview> {
    let mut preview = Preview::default();
    let mut offsets = BTreeMap::new();
    tree.append(&mut data, &mut preview.raw, &mut offsets)?;
    let message = crate::parser::bounded_mime_parser().parse(&preview.raw)?;
    for part in message.attachments() {
        if let Some(section) = offsets.remove(&(part.offset_body() as usize)) {
            let expected = if section.base64 {
                mail_parser::Encoding::Base64
            } else {
                mail_parser::Encoding::None
            };
            if part.encoding() != expected {
                return None;
            }
            preview.sections.insert(part.id(), section);
        }
    }
    offsets.is_empty().then_some(preview)
}

fn label(section: &SectionPath) -> Option<String> {
    match section {
        SectionPath::Full(MessageSection::Header) => Some("HEADER".into()),
        SectionPath::Part(path, suffix) => {
            let mut name = path
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(".");
            match suffix {
                Some(MessageSection::Mime) => name.push_str(".MIME"),
                None => (),
                _ => return None,
            }
            Some(name)
        }
        _ => None,
    }
}

async fn selective<T: Transport>(session: &mut Session<T>, uid: u32) -> Result<Option<Preview>> {
    let mut tree = None;
    let mut size = 0;
    run_tagged(
        session,
        &format!("UID FETCH {uid} (UID RFC822.SIZE BODYSTRUCTURE)"),
        |response| {
            if let Response::Fetch(_, attrs) = response
                && fetch_uid(attrs) == Some(uid)
            {
                for attr in attrs {
                    if let AttributeValue::Rfc822Size(n) = attr {
                        size = *n;
                    }
                    if let AttributeValue::BodyStructure(body) = attr {
                        tree = Node::plan(body, String::new(), 0, &mut 0);
                    }
                }
            }
        },
    )
    .await?;
    let fallback = || {
        if size as usize > crate::parser::budget::MAX_RAW_MIME_BYTES {
            Err(ServiceError::MessageTooLarge)
        } else {
            Ok(None)
        }
    };
    let Some(tree) = tree else { return fallback() };
    let mut fields = BTreeMap::new();
    let mut lazy = false;
    tree.requests(&mut fields, &mut lazy);
    if !lazy || fields.values().map(|&n| n as u64).sum::<u64>() > MAX_PREVIEW as u64 {
        return fallback();
    }
    let query = fields
        .iter()
        .map(|(key, n)| format!("BODY.PEEK[{key}]<0.{}>", n + 1))
        .collect::<Vec<_>>()
        .join(" ");
    let mut data = BTreeMap::new();
    let response = run_tagged(
        session,
        &format!("UID FETCH {uid} (UID {query})"),
        |response| {
            if let Response::Fetch(_, attrs) = response
                && fetch_uid(attrs) == Some(uid)
            {
                for attr in attrs {
                    if let AttributeValue::BodySection {
                        section: Some(section),
                        index: Some(0) | None,
                        data: Some(bytes),
                    } = attr
                        && let Some(key) = label(section)
                        && fields.get(&key).is_some_and(|n| bytes.len() <= *n)
                    {
                        data.insert(key, bytes.to_vec());
                    }
                }
            }
        },
    )
    .await;
    if response == Err(ServiceError::Rejected) {
        return fallback();
    }
    response?;
    match assemble(tree, data) {
        Some(preview) => Ok(Some(preview)),
        None => fallback(),
    }
}

pub(super) async fn preview<T: Transport>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
    validity: u32,
) -> Result<Preview> {
    if examine(session, folder).await?.validity != Some(validity) {
        return Err(ServiceError::MailboxChanged);
    }
    match selective(session, uid).await {
        Ok(Some(preview)) => Ok(preview),
        Ok(None) | Err(ServiceError::Rejected) => Ok(Preview {
            raw: raw_selected(session, uid).await?,
            ..Default::default()
        }),
        Err(err) => Err(err),
    }
}

impl Payload {
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::File(file) => file
                .write_all(bytes)
                .map_err(|_| ServiceError::AttachmentWrite),
            Self::Bytes(buf) => {
                if (buf.len() + bytes.len()) as u64 > crate::smtp_client::MAX_ATTACHMENT_BYTES {
                    return Err(ServiceError::AttachmentLimit);
                }
                buf.extend_from_slice(bytes);
                Ok(())
            }
        }
    }
}

// Keep the last quartet until EOF: padding is only permitted at the end.
fn push_base64(carry: &mut Vec<u8>, bytes: &[u8], last: bool, out: &mut Payload) -> Result<()> {
    carry.extend(bytes.iter().copied().filter(|b| !b.is_ascii_whitespace()));
    let n = if last {
        carry.len()
    } else {
        carry.len().saturating_sub(1) / 4 * 4
    };
    if !last && carry[..n].contains(&b'=') {
        return Err(ServiceError::InvalidMessage);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&carry[..n])
        .map_err(|_| ServiceError::InvalidMessage)?;
    out.write(&decoded)?;
    carry.drain(..n);
    Ok(())
}

pub(super) async fn download<T: Transport>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
    validity: u32,
    part: &Section,
    dir: Option<&Path>,
) -> Result<Payload> {
    if part.path.len() > 32
        || !part
            .path
            .split('.')
            .all(|s| s.bytes().all(|c| c.is_ascii_digit()) && s.parse::<u32>().is_ok_and(|n| n > 0))
    {
        return Err(ServiceError::InvalidMessage);
    }
    if part.octets > 256 * 1024 * 1024
        || (dir.is_none() && part.estimated_size() > crate::smtp_client::MAX_ATTACHMENT_BYTES + 2)
    {
        return Err(ServiceError::AttachmentLimit);
    }
    if examine(session, folder).await?.validity != Some(validity) {
        return Err(ServiceError::MailboxChanged);
    }
    let mut out = match dir {
        Some(dir) => {
            Payload::File(NamedTempFile::new_in(dir).map_err(|_| ServiceError::AttachmentWrite)?)
        }
        None => Payload::Bytes(vec![]),
    };
    let mut carry = Vec::new();
    let mut offset = 0;
    while offset < part.octets {
        let count = (part.octets - offset).min(CHUNK);
        let command = format!(
            "UID FETCH {uid} (UID BODY.PEEK[{}]<{offset}.{count}>)",
            part.path
        );
        let mut block = None;
        run_tagged(session, &command, |response| {
            if let Response::Fetch(_, attrs) = response
                && fetch_uid(attrs) == Some(uid)
            {
                for attr in attrs {
                    if let AttributeValue::BodySection {
                        section: Some(section),
                        index,
                        data: Some(bytes),
                    } = attr
                        && index.unwrap_or(0) == offset
                        && label(section).as_ref() == Some(&part.path)
                        && bytes.len() == count as usize
                    {
                        block = Some(bytes.to_vec());
                    }
                }
            }
        })
        .await?;
        let block = block.ok_or(ServiceError::AttachmentChanged)?;
        offset += count;
        if part.base64 {
            push_base64(&mut carry, &block, offset == part.octets, &mut out)?;
        } else {
            out.write(&block)?;
        }
    }
    Ok(out)
}
