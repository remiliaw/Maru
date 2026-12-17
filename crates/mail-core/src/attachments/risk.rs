use super::safe_filename;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AttachmentRisk {
    Normal,
    Archive,
    Macro,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentWarning {
    ExecutableOrScript,
    MacroDocument,
    ArchiveContainer,
    DiskImage,
    HiddenOrBidiCharacters,
    DoubleExtensionSpoofing,
    WhitespacePaddingSpoofing,
    MimeExtensionMismatch,
    FilenameSanitized,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentAssessment {
    pub display_name: String,
    pub safe_name: String,
    pub real_extension: Option<String>,
    pub risk: AttachmentRisk,
    pub warnings: Vec<AttachmentWarning>,
}

const HIGH_RISK_EXTENSIONS: &[&str] = &[
    "ade",
    "adp",
    "application",
    "appref-ms",
    "appx",
    "bat",
    "chm",
    "cmd",
    "com",
    "command",
    "cpl",
    "dll",
    "dmg",
    "exe",
    "gadget",
    "hta",
    "inf",
    "jar",
    "js",
    "jse",
    "library-ms",
    "lnk",
    "msc",
    "msi",
    "msix",
    "msp",
    "ocx",
    "pif",
    "pkg",
    "ps1",
    "psd1",
    "psm1",
    "reg",
    "scf",
    "scr",
    "search-ms",
    "settingcontent-ms",
    "sh",
    "sys",
    "url",
    "vbe",
    "vbs",
    "wsf",
    "wsh",
];

const MACRO_EXTENSIONS: &[&str] = &[
    "docm", "dotm", "potm", "ppam", "pptm", "sldm", "xlam", "xlsb", "xlsm", "xltm",
];

const DISK_IMAGE_EXTENSIONS: &[&str] = &["img", "iso", "vhd", "vhdx", "vmdk", "wim"];

const ARCHIVE_EXTENSIONS: &[&str] = &[
    "7z", "arj", "bz2", "cab", "gz", "lz", "lzh", "rar", "tar", "tgz", "xz", "zip", "zst",
];

const DECOY_EXTENSIONS: &[&str] = &[
    "avi", "bmp", "csv", "doc", "docx", "gif", "htm", "html", "jpeg", "jpg", "md", "mov", "mp3",
    "mp4", "odp", "ods", "odt", "pdf", "png", "ppt", "pptx", "rtf", "svg", "tif", "tiff", "txt",
    "wav", "webp", "xls", "xlsx",
];

const BENIGN_MIMES: &[&str] = &[
    "application/msword",
    "application/pdf",
    "application/rtf",
    "application/vnd.oasis.opendocument.presentation",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
];

const TEXT_MIMES: &[&str] = &["text/csv", "text/html", "text/markdown", "text/plain"];

const BINARY_OR_CONTAINER_FOR_TEXT_MIME: &[&str] = &[
    "appx", "chm", "com", "cpl", "dll", "dmg", "exe", "img", "iso", "jar", "lnk", "msi", "msix",
    "msp", "ocx", "pif", "pkg", "scr", "sys", "vhd", "vhdx", "vmdk", "wim",
];

pub(crate) fn is_hidden_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// Returns a display-safe attachment filename immune to BiDi overrides and control characters.
pub fn display_filename(name: Option<&str>) -> String {
    let Some(raw) = name.filter(|raw| !raw.trim().is_empty()) else {
        return "未命名附件".into();
    };
    safe_filename(raw)
}

impl AttachmentAssessment {
    pub fn assess(raw_name: Option<&str>, mime_type: &str) -> Self {
        let safe_name = raw_name
            .map(safe_filename)
            .unwrap_or_else(|| "attachment".into());
        let display_name = display_filename(raw_name);
        let parts = split_extension(&safe_name);
        let real_extension = parts.map(|(_, ext)| ext.to_ascii_lowercase());

        let mut risk = AttachmentRisk::Normal;
        let mut warnings = Vec::new();

        if let Some(ext) = real_extension.as_deref() {
            if HIGH_RISK_EXTENSIONS.contains(&ext) {
                risk = AttachmentRisk::High;
                warnings.push(AttachmentWarning::ExecutableOrScript);
            } else if MACRO_EXTENSIONS.contains(&ext) {
                risk = risk.max(AttachmentRisk::Macro);
                warnings.push(AttachmentWarning::MacroDocument);
            } else if DISK_IMAGE_EXTENSIONS.contains(&ext) {
                risk = risk.max(AttachmentRisk::Archive);
                warnings.push(AttachmentWarning::DiskImage);
            } else if ARCHIVE_EXTENSIONS.contains(&ext) {
                risk = risk.max(AttachmentRisk::Archive);
                warnings.push(AttachmentWarning::ArchiveContainer);
            }
        }

        if let Some(raw) = raw_name {
            if raw.chars().any(is_hidden_or_bidi) {
                risk = AttachmentRisk::High;
                warnings.push(AttachmentWarning::HiddenOrBidiCharacters);
            }
            if !raw.is_empty() && safe_name != raw {
                warnings.push(AttachmentWarning::FilenameSanitized);
            }
        }

        if let Some((stem, ext)) = parts {
            let ext_lower = ext.to_ascii_lowercase();
            let sensitive_ext = is_sensitive_extension(&ext_lower);
            if has_whitespace_or_dot_padding(stem, sensitive_ext) {
                risk = AttachmentRisk::High;
                warnings.push(AttachmentWarning::WhitespacePaddingSpoofing);
            }
            if sensitive_ext && has_decoy_previous_extension(stem) {
                risk = AttachmentRisk::High;
                warnings.push(AttachmentWarning::DoubleExtensionSpoofing);
            }
            if is_mime_mismatch(mime_type, &ext_lower) {
                risk = AttachmentRisk::High;
                warnings.push(AttachmentWarning::MimeExtensionMismatch);
            }
        }

        Self {
            display_name,
            safe_name,
            real_extension,
            risk,
            warnings,
        }
    }

    pub fn requires_confirmation(&self) -> bool {
        self.risk != AttachmentRisk::Normal || !self.warnings.is_empty()
    }

    pub fn is_high_risk(&self) -> bool {
        self.risk == AttachmentRisk::High
    }

    pub fn badge_label(&self) -> &'static str {
        if self.warnings.iter().any(|warning| {
            matches!(
                warning,
                AttachmentWarning::HiddenOrBidiCharacters
                    | AttachmentWarning::DoubleExtensionSpoofing
                    | AttachmentWarning::WhitespacePaddingSpoofing
                    | AttachmentWarning::MimeExtensionMismatch
            )
        }) {
            return "文件名异常";
        }
        match self.risk {
            AttachmentRisk::High => "高风险",
            AttachmentRisk::Macro => "含宏文档",
            AttachmentRisk::Archive => {
                if self.warnings.contains(&AttachmentWarning::DiskImage) {
                    "容器镜像"
                } else {
                    "压缩包"
                }
            }
            AttachmentRisk::Normal => {
                if self
                    .warnings
                    .contains(&AttachmentWarning::FilenameSanitized)
                {
                    "文件名异常"
                } else {
                    ""
                }
            }
        }
    }

    pub fn warning_messages(&self) -> Vec<&'static str> {
        self.warnings
            .iter()
            .map(|warning| match warning {
                AttachmentWarning::ExecutableOrScript => {
                    "可执行文件、脚本或快捷方式，直接运行可能导致设备被控制或植入恶意软件。"
                }
                AttachmentWarning::MacroDocument => {
                    "含宏办公文档，打开后切勿轻易点击“启用宏”或“启用内容”。"
                }
                AttachmentWarning::ArchiveContainer => {
                    "压缩包可能包含隐藏的可执行文件或脚本，解压后请注意核对真实文件类型。"
                }
                AttachmentWarning::DiskImage => {
                    "磁盘或容器镜像文件挂载后可能绕过部分文件来源提示，请谨慎保存与挂载。"
                }
                AttachmentWarning::HiddenOrBidiCharacters => {
                    "原始文件名包含隐藏字符或文字方向控制符（BiDi/RLO），可能用于伪装真实后缀，已强制净化。"
                }
                AttachmentWarning::DoubleExtensionSpoofing => {
                    "文件名使用“常见文档后缀 + 高风险后缀”的双重扩展名伪装，请以最终真实扩展名为准。"
                }
                AttachmentWarning::WhitespacePaddingSpoofing => {
                    "扩展名前存在异常连续空格或多余点号，常用于遮挡或视觉隐藏真实文件后缀。"
                }
                AttachmentWarning::MimeExtensionMismatch => {
                    "邮件声明的 MIME 类型与附件真实扩展名明显不符，存在伪装风险。"
                }
                AttachmentWarning::FilenameSanitized => {
                    "原始文件名包含路径符、非法字符、超长片段或系统保留设备名，已自动改写为安全文件名。"
                }
            })
            .collect()
    }
}

fn split_extension(name: &str) -> Option<(&str, &str)> {
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then_some((stem, ext))
}

fn is_sensitive_extension(ext: &str) -> bool {
    HIGH_RISK_EXTENSIONS.contains(&ext)
        || MACRO_EXTENSIONS.contains(&ext)
        || DISK_IMAGE_EXTENSIONS.contains(&ext)
        || ARCHIVE_EXTENSIONS.contains(&ext)
}

fn has_whitespace_or_dot_padding(stem: &str, sensitive_ext: bool) -> bool {
    if stem.ends_with('.') || stem.contains("..") {
        return true;
    }
    if sensitive_ext && stem.chars().last().is_some_and(char::is_whitespace) {
        return true;
    }
    let mut consecutive_ws = 0usize;
    for ch in stem.chars() {
        if ch.is_whitespace() {
            consecutive_ws += 1;
            if consecutive_ws >= 3 {
                return true;
            }
        } else {
            consecutive_ws = 0;
        }
    }
    false
}

fn has_decoy_previous_extension(stem: &str) -> bool {
    let trimmed = stem.trim_end_matches([' ', '\t', '.']);
    let Some((inner_stem, prev_ext)) = trimmed.rsplit_once('.') else {
        return false;
    };
    !inner_stem.is_empty()
        && !prev_ext.is_empty()
        && DECOY_EXTENSIONS.contains(&prev_ext.to_ascii_lowercase().as_str())
}

fn is_mime_mismatch(mime_type: &str, ext: &str) -> bool {
    let normalized = mime_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if normalized.is_empty()
        || matches!(
            normalized.as_str(),
            "application/octet-stream"
                | "application/binary"
                | "application/unknown"
                | "binary/octet-stream"
        )
    {
        return false;
    }
    if (normalized.starts_with("image/")
        || normalized.starts_with("audio/")
        || normalized.starts_with("video/")
        || BENIGN_MIMES.contains(&normalized.as_str()))
        && is_sensitive_extension(ext)
    {
        return true;
    }
    TEXT_MIMES.contains(&normalized.as_str()) && BINARY_OR_CONTAINER_FOR_TEXT_MIME.contains(&ext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_normal_archive_macro_and_high_risk_extensions() {
        for (name, mime, expected_risk, expected_badge) in [
            ("photo.JPG", "image/jpeg", AttachmentRisk::Normal, ""),
            ("pic.png", "image/png", AttachmentRisk::Normal, ""),
            ("notes.txt", "text/plain", AttachmentRisk::Normal, ""),
            (
                "contract.pdf",
                "application/pdf",
                AttachmentRisk::Normal,
                "",
            ),
            (
                "report.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                AttachmentRisk::Normal,
                "",
            ),
            (
                "sheet.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                AttachmentRisk::Normal,
                "",
            ),
            (
                "deck.pptx",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                AttachmentRisk::Normal,
                "",
            ),
            (
                "bundle.zip",
                "application/zip",
                AttachmentRisk::Archive,
                "压缩包",
            ),
            (
                "backup.7Z",
                "application/x-7z-compressed",
                AttachmentRisk::Archive,
                "压缩包",
            ),
            (
                "files.rar",
                "application/vnd.rar",
                AttachmentRisk::Archive,
                "压缩包",
            ),
            (
                "archive.tar.gz",
                "application/gzip",
                AttachmentRisk::Archive,
                "压缩包",
            ),
            (
                "disk.iso",
                "application/octet-stream",
                AttachmentRisk::Archive,
                "容器镜像",
            ),
            (
                "vm.VhDx",
                "application/octet-stream",
                AttachmentRisk::Archive,
                "容器镜像",
            ),
            (
                "letter.DoCm",
                "application/vnd.ms-word.document.macroEnabled.12",
                AttachmentRisk::Macro,
                "含宏文档",
            ),
            (
                "budget.xlsm",
                "application/vnd.ms-excel.sheet.macroEnabled.12",
                AttachmentRisk::Macro,
                "含宏文档",
            ),
            (
                "slides.pptm",
                "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
                AttachmentRisk::Macro,
                "含宏文档",
            ),
            (
                "setup.EXE",
                "application/octet-stream",
                AttachmentRisk::High,
                "高风险",
            ),
            (
                "installer.msi",
                "application/x-msi",
                AttachmentRisk::High,
                "高风险",
            ),
            ("run.bat", "text/plain", AttachmentRisk::High, "高风险"),
            ("script.ps1", "text/plain", AttachmentRisk::High, "高风险"),
            ("app.js", "text/javascript", AttachmentRisk::High, "高风险"),
            (
                "shortcut.lnk",
                "application/octet-stream",
                AttachmentRisk::High,
                "高风险",
            ),
            (
                "dialog.hta",
                "application/hta",
                AttachmentRisk::High,
                "高风险",
            ),
            (
                "saver.scr",
                "application/octet-stream",
                AttachmentRisk::High,
                "高风险",
            ),
            (
                "help.chm",
                "application/vnd.ms-htmlhelp",
                AttachmentRisk::High,
                "高风险",
            ),
            (
                "settings.settingcontent-ms",
                "application/xml",
                AttachmentRisk::High,
                "高风险",
            ),
        ] {
            let assessed = AttachmentAssessment::assess(Some(name), mime);
            assert_eq!(assessed.risk, expected_risk, "risk mismatch for {name}");
            assert_eq!(
                assessed.badge_label(),
                expected_badge,
                "badge mismatch for {name}"
            );
            assert_eq!(
                assessed.requires_confirmation(),
                expected_risk != AttachmentRisk::Normal,
                "confirmation mismatch for {name}"
            );
        }
    }

    #[test]
    fn detects_double_extension_and_whitespace_padding_spoofing() {
        for spoof in [
            "invoice.pdf.exe",
            "合同.docx     .lnk",
            "report.pdf          .scr",
            "doc..exe",
            "photo.png .bat",
            "invoice.pdf.zip",
        ] {
            let assessed = AttachmentAssessment::assess(Some(spoof), "application/octet-stream");
            assert_eq!(
                assessed.risk,
                AttachmentRisk::High,
                "expected high risk for {spoof}"
            );
            assert_eq!(assessed.badge_label(), "文件名异常", "badge for {spoof}");
            assert!(assessed.requires_confirmation());
        }

        // Legitimate multi-dot or normal spaced filenames must not false-positive.
        for normal in [
            "report.v2.1.pdf",
            "项目 汇报 2026.docx",
            "中文说明（终稿）.txt",
        ] {
            let assessed = AttachmentAssessment::assess(Some(normal), "application/octet-stream");
            assert_eq!(
                assessed.risk,
                AttachmentRisk::Normal,
                "false positive on {normal}"
            );
            assert!(
                assessed.warnings.is_empty(),
                "unexpected warnings on {normal}"
            );
        }
    }

    #[test]
    fn sanitizes_and_flags_bidi_rlo_and_zero_width_characters() {
        let rlo = "invoice_\u{202e}fdp.exe";
        let assessed = AttachmentAssessment::assess(Some(rlo), "application/octet-stream");
        assert_eq!(assessed.risk, AttachmentRisk::High);
        assert_eq!(assessed.badge_label(), "文件名异常");
        assert_eq!(assessed.real_extension.as_deref(), Some("exe"));
        assert!(!assessed.display_name.chars().any(is_hidden_or_bidi));
        assert!(!assessed.safe_name.chars().any(is_hidden_or_bidi));
        assert_eq!(assessed.display_name, "invoice__fdp.exe");
        assert!(
            assessed
                .warnings
                .contains(&AttachmentWarning::HiddenOrBidiCharacters)
        );

        for tricky in [
            "doc\u{200f}.pdf",
            "a\u{200b}b.txt",
            "x\u{061c}y.pdf",
            "z\u{2066}w\u{2069}.docx",
            "\u{feff}readme.txt",
        ] {
            let a = AttachmentAssessment::assess(Some(tricky), "text/plain");
            assert_eq!(
                a.risk,
                AttachmentRisk::High,
                "expected high risk for {tricky:?}"
            );
            assert!(!a.display_name.chars().any(is_hidden_or_bidi));
            assert!(!safe_filename(tricky).chars().any(is_hidden_or_bidi));
        }
        assert_eq!(display_filename(None), "未命名附件");
        assert_eq!(display_filename(Some("   ")), "未命名附件");
    }

    #[test]
    fn detects_mime_and_extension_mismatch() {
        for (name, mime) in [
            ("payload.exe", "application/pdf"),
            ("script.ps1", "image/png"),
            ("evil.lnk", "text/plain"),
            ("disk.iso", "text/html"),
            ("macro.docm", "application/pdf"),
        ] {
            let assessed = AttachmentAssessment::assess(Some(name), mime);
            assert_eq!(assessed.risk, AttachmentRisk::High, "{name} + {mime}");
            assert!(
                assessed
                    .warnings
                    .contains(&AttachmentWarning::MimeExtensionMismatch),
                "missing mismatch warning for {name} + {mime}"
            );
            assert_eq!(assessed.badge_label(), "文件名异常");
        }

        // Generic octet-stream must not falsely warn about MIME mismatch.
        let generic = AttachmentAssessment::assess(Some("data.bin"), "application/octet-stream");
        assert_eq!(generic.risk, AttachmentRisk::Normal);
        assert!(generic.warnings.is_empty());

        // Reserved device name rewrite triggers FilenameSanitized confirmation.
        let reserved = AttachmentAssessment::assess(Some("NUL.txt"), "text/plain");
        assert_eq!(reserved.display_name, "_NUL.txt");
        assert_eq!(reserved.badge_label(), "文件名异常");
        assert!(reserved.requires_confirmation());
        assert!(
            reserved
                .warnings
                .contains(&AttachmentWarning::FilenameSanitized)
        );
    }
}
