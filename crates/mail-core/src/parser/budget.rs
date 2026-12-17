//! Centralized resource consumption budgets for untrusted MIME, HTML, CSS,
//! image, and SVG processing in `mail-core`.

/// Maximum raw RFC 5322 / MIME byte length accepted by `parse_mail` (64 MiB).
pub const MAX_RAW_MIME_BYTES: usize = 64 * 1024 * 1024;
/// Maximum MIME container nesting depth (aligned with IMAP BODYSTRUCTURE planning).
pub const MAX_MIME_DEPTH: usize = 16;
/// Maximum total MIME parts per message.
pub const MAX_MIME_PARTS: usize = 256;
/// Maximum nested transfer-encoded `message/rfc822` levels.
pub const MAX_MIME_ENCODED_NESTING: usize = 2;
/// Maximum attachment metadata entries extracted per message.
pub const MAX_ATTACHMENTS_META: usize = 128;
/// Maximum extracted plain-text body bytes (512 KiB).
pub const MAX_PLAIN_TEXT_BYTES: usize = 512 * 1024;
/// Maximum readable fallback text bytes (512 KiB).
pub const MAX_READABLE_TEXT_BYTES: usize = 512 * 1024;

/// Maximum HTML input size for rich parsing, layout, and preview (768 KiB).
pub const MAX_HTML_BYTES: usize = 768 * 1024;
/// Maximum DOM tree depth for sanitization, readable text, links, and preview.
pub const MAX_DOM_DEPTH: usize = 64;
/// Maximum DOM tree depth for Ultralight layout markup serialization.
pub const MAX_LAYOUT_DOM_DEPTH: usize = 48;
/// Maximum DOM nodes visited per pass across HTML trees.
pub const MAX_DOM_NODES: usize = 6_000;
/// Maximum nodes visited while extracting text inside a single `<a>` anchor.
pub const MAX_ANCHOR_TEXT_NODES: usize = 256;
/// Maximum DOM depth while extracting text inside a single `<a>` anchor.
pub const MAX_ANCHOR_TEXT_DEPTH: usize = 32;
/// Maximum serialized layout markup bytes before expanding data URLs (1 MiB).
pub const MAX_LAYOUT_OUTPUT_BYTES: usize = 1024 * 1024;
/// Maximum image/background/srcset asset slots in a layout document.
pub const MAX_LAYOUT_IMAGES: usize = 160;
/// Maximum anchor occurrences rewritten in a layout document.
pub const MAX_LAYOUT_ANCHORS: usize = 512;
/// Maximum distinct external links displayed per message.
pub const MAX_LINKS: usize = 64;
/// Maximum expanded offline HTML bytes passed to Ultralight (11 MiB).
pub const MAX_OFFLINE_HTML_BYTES: usize = 11 * 1024 * 1024;
/// Maximum browser preview HTML/JSON payload bytes (12 MiB).
pub const MAX_BROWSER_OUTPUT_BYTES: usize = 12 * 1024 * 1024;
/// Maximum inline classic script payload delivered to browser preview Worker (64 KiB).
pub const MAX_BROWSER_SCRIPT_BYTES: usize = 64 * 1024;

/// Maximum cumulative CSS bytes across `<style>` blocks and inline `style` attributes (128 KiB).
pub const MAX_CSS_TOTAL_BYTES: usize = 128 * 1024;
/// Maximum bytes for a single inline `style="..."` attribute (4 KiB).
pub const MAX_INLINE_STYLE_BYTES: usize = 4 * 1024;
/// Maximum CSS curly-bracket rule blocks per message.
pub const MAX_CSS_RULES: usize = 1_000;
/// Maximum CSS declarations per message.
pub const MAX_CSS_DECLARATIONS: usize = 6_000;
/// Maximum declarations inside a single rule block or inline `style` attribute.
pub const MAX_DECLARATIONS_PER_STYLE: usize = 128;
/// Maximum CSS parenthesis/bracket/function nesting depth.
pub const MAX_CSS_NESTING_DEPTH: usize = 16;
/// Maximum CSS tokens scanned per message.
pub const MAX_CSS_TOKENS: usize = 64_000;

/// Maximum inline CID thumbnails decoded per message.
pub const MAX_INLINE_IMAGES: usize = 6;
/// Maximum approved remote images fetched per reading session.
pub const MAX_REMOTE_IMAGES: usize = 6;
/// Maximum remote image compressed download budget per reading session (6 MiB).
pub const MAX_REMOTE_BATCH_BYTES: usize = 6 * 1024 * 1024;
/// Maximum compressed bytes for a single inline or remote image (2 MiB).
pub const MAX_IMAGE_COMPRESSED_BYTES: usize = 2 * 1024 * 1024;
/// Maximum width or height for a single decoded raster image.
pub const MAX_IMAGE_SIDE: u32 = 3072;
/// Maximum pixel count for a single decoded raster image (4M px).
pub const MAX_SINGLE_IMAGE_PIXELS: u64 = 4_000_000;
/// Maximum decoder allocation per image (32 MiB).
pub const MAX_IMAGE_DECODER_ALLOC_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum cumulative decoded pixels across inline images, SVGs, and remote images (12M px).
pub const MAX_MESSAGE_DECODED_PIXELS: u64 = 12_000_000;
/// Maximum inline SVG rasterizations per message.
pub const MAX_SVG_RASTERS: usize = 16;
/// Maximum cumulative SVG output pixels per message (`512 * 512`).
pub const MAX_SVG_TOTAL_PIXELS: u32 = 512 * 512;

/// Reason a message hit a resource budget and triggered safe degradation or truncation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetReason {
    RawMimeTooLarge,
    MimeDepthExceeded,
    MimePartCountExceeded,
    AttachmentCountTruncated,
    TextBodyTooLarge,
    HtmlBytesExceeded,
    HtmlDepthExceeded,
    HtmlNodeCountExceeded,
    CssBytesExceeded,
    CssComplexityExceeded,
    ImagePixelBudgetExceeded,
    LayoutOutputTooLarge,
}

impl BudgetReason {
    /// Whether hitting this budget forces safe bounded plain-text reading
    /// (bypassing rich HTML layout and Ultralight rendering).
    pub fn forces_plain_text(self) -> bool {
        matches!(
            self,
            Self::RawMimeTooLarge
                | Self::MimeDepthExceeded
                | Self::MimePartCountExceeded
                | Self::HtmlBytesExceeded
                | Self::HtmlDepthExceeded
                | Self::HtmlNodeCountExceeded
                | Self::CssBytesExceeded
                | Self::CssComplexityExceeded
                | Self::LayoutOutputTooLarge
        )
    }

    pub fn short_reason(self) -> &'static str {
        match self {
            Self::RawMimeTooLarge => "邮件体积超出 64 MiB 上限",
            Self::MimeDepthExceeded => "MIME 嵌套层级过深",
            Self::MimePartCountExceeded => "MIME 分段数量过多",
            Self::AttachmentCountTruncated => "附件条目数量超出上限",
            Self::TextBodyTooLarge => "正文过长已安全截断",
            Self::HtmlBytesExceeded => "HTML 正文体积超出安全上限",
            Self::HtmlDepthExceeded => "HTML 嵌套层级过深",
            Self::HtmlNodeCountExceeded => "HTML 节点超出安全上限",
            Self::CssBytesExceeded => "CSS 样式体积超出安全上限",
            Self::CssComplexityExceeded => "CSS 样式规则或嵌套超出安全上限",
            Self::ImagePixelBudgetExceeded => "邮件累计图片解码像素超出安全上限",
            Self::LayoutOutputTooLarge => "排版输出超出安全上限",
        }
    }

    pub fn user_notice(self) -> String {
        if self.forces_plain_text() {
            format!(
                "此邮件结构过于复杂（{}），已自动降级为安全纯文本阅读。",
                self.short_reason()
            )
        } else {
            match self {
                Self::ImagePixelBudgetExceeded => {
                    "部分图片因累计解码像素超出安全预算已省略。".to_owned()
                }
                Self::TextBodyTooLarge => "此邮件正文过长，已截断为安全可读长度。".to_owned(),
                Self::AttachmentCountTruncated => {
                    format!("此邮件附件条目过多，仅展示前 {MAX_ATTACHMENTS_META} 项。")
                }
                _ => self.short_reason().to_owned(),
            }
        }
    }
}

/// Cumulative pixel budget shared across inline thumbnails, SVG rasterizations,
/// and approved remote images for a single opened message.
#[derive(Debug, Clone)]
pub struct ImagePixelBudget {
    remaining: u64,
    used: u64,
    exceeded: bool,
}

impl Default for ImagePixelBudget {
    fn default() -> Self {
        Self::new(MAX_MESSAGE_DECODED_PIXELS)
    }
}

impl ImagePixelBudget {
    pub fn new(limit: u64) -> Self {
        Self {
            remaining: limit,
            used: 0,
            exceeded: false,
        }
    }

    pub fn with_used(used: u64) -> Self {
        Self {
            remaining: MAX_MESSAGE_DECODED_PIXELS.saturating_sub(used),
            used,
            exceeded: false,
        }
    }

    pub fn try_consume(&mut self, pixels: u64) -> bool {
        if pixels > self.remaining {
            self.exceeded = true;
            return false;
        }
        self.remaining -= pixels;
        self.used = self.used.saturating_add(pixels);
        true
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    pub fn is_exceeded(&self) -> bool {
        self.exceeded
    }
}

/// Cumulative CSS byte, token, rule, declaration, and nesting budget for a single message.
#[derive(Debug, Default)]
pub struct CssBudget {
    total_bytes: usize,
    rules: usize,
    declarations: usize,
    colons: usize,
    tokens: usize,
}

impl CssBudget {
    pub fn charge_bytes(&mut self, len: usize, inline: bool) -> Result<(), BudgetReason> {
        if inline && len > MAX_INLINE_STYLE_BYTES {
            return Err(BudgetReason::CssBytesExceeded);
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        if self.total_bytes > MAX_CSS_TOTAL_BYTES {
            return Err(BudgetReason::CssBytesExceeded);
        }
        Ok(())
    }

    pub fn charge_token(&mut self) -> Result<(), BudgetReason> {
        self.tokens = self.tokens.saturating_add(1);
        if self.tokens > MAX_CSS_TOKENS {
            return Err(BudgetReason::CssComplexityExceeded);
        }
        Ok(())
    }

    pub fn charge_rule(&mut self) -> Result<(), BudgetReason> {
        self.rules = self.rules.saturating_add(1);
        if self.rules > MAX_CSS_RULES {
            return Err(BudgetReason::CssComplexityExceeded);
        }
        Ok(())
    }

    pub fn charge_declaration(&mut self, local_count: &mut usize) -> Result<(), BudgetReason> {
        *local_count = local_count.saturating_add(1);
        self.declarations = self.declarations.saturating_add(1);
        if *local_count > MAX_DECLARATIONS_PER_STYLE || self.declarations > MAX_CSS_DECLARATIONS {
            return Err(BudgetReason::CssComplexityExceeded);
        }
        Ok(())
    }

    pub fn charge_colon(
        &mut self,
        inline_root: bool,
        local_count: &mut usize,
    ) -> Result<(), BudgetReason> {
        self.colons = self.colons.saturating_add(1);
        if self.colons > MAX_CSS_DECLARATIONS.saturating_mul(2) {
            return Err(BudgetReason::CssComplexityExceeded);
        }
        if inline_root {
            return self.charge_declaration(local_count);
        }
        Ok(())
    }

    pub fn check_depth(depth: usize) -> Result<(), BudgetReason> {
        if depth > MAX_CSS_NESTING_DEPTH {
            return Err(BudgetReason::CssComplexityExceeded);
        }
        Ok(())
    }
}

/// Truncate UTF-8 text safely at `max_bytes`, appending `marker` if truncated
/// while keeping the final string bounded to `max_bytes` when possible.
pub fn truncate_utf8_with_marker(text: &str, max_bytes: usize, marker: &str) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    (
        force_truncate_utf8_with_marker(text, max_bytes, marker),
        true,
    )
}

/// Truncate UTF-8 text at `max_bytes` and always append `marker` (used when upstream
/// collection already stopped early at the byte budget).
pub fn force_truncate_utf8_with_marker(text: &str, max_bytes: usize, marker: &str) -> String {
    let keep = max_bytes.saturating_sub(marker.len());
    let end = text.floor_char_boundary(keep.min(text.len()));
    let mut out = String::with_capacity(end + marker.len());
    out.push_str(&text[..end]);
    if out.len() + marker.len() <= max_bytes {
        out.push_str(marker);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_reason_and_pixel_budget_enforce_bounds() {
        assert!(BudgetReason::HtmlNodeCountExceeded.forces_plain_text());
        assert!(!BudgetReason::ImagePixelBudgetExceeded.forces_plain_text());
        assert!(
            BudgetReason::HtmlNodeCountExceeded
                .user_notice()
                .contains("纯文本")
        );

        let mut pixels = ImagePixelBudget::default();
        assert!(pixels.try_consume(4_000_000));
        assert!(pixels.try_consume(4_000_000));
        assert!(pixels.try_consume(4_000_000));
        assert!(!pixels.is_exceeded());
        assert!(!pixels.try_consume(1));
        assert!(pixels.is_exceeded());
        assert_eq!(pixels.used(), 12_000_000);
        assert_eq!(pixels.remaining(), 0);
    }

    #[test]
    fn utf8_truncation_respects_boundaries() {
        let s = "你好世界".repeat(10);
        let (out, truncated) = truncate_utf8_with_marker(&s, 32, "\n[截断]");
        assert!(truncated);
        assert!(out.len() <= 32);
        assert!(out.ends_with("\n[截断]"));
    }
}
