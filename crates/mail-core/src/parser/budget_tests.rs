//! Offline resource-bomb and safe-degradation tests for Goal S7.

use crate::parser::{
    BudgetReason, ImagePixelBudget, MailLink, budget, layout_markup, mail_links, parse_mail,
    prepare_reader_with_budget,
    remote::{RemotePicture, SessionPictures},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use image::ImageFormat;
use std::io::Cursor;

fn make_png(width: u32, height: u32) -> Vec<u8> {
    let img = image::RgbaImage::from_pixel(width, height, image::Rgba([24, 96, 180, 255]));
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, ImageFormat::Png).unwrap();
    out.into_inner()
}

#[test]
fn rejects_raw_mime_above_64_mib() {
    let oversized = vec![b'a'; budget::MAX_RAW_MIME_BYTES + 1];
    let err = parse_mail(&oversized).unwrap_err();
    assert!(matches!(err, crate::parser::ParseError::MessageTooLarge));
}

#[test]
fn degrades_40_level_nested_mime_bomb_without_oom_or_stack_overflow() {
    let mut raw = String::from("Subject: Nested Bomb\r\n");
    for level in 0..40 {
        raw.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=b{level}\r\n\r\n--b{level}\r\n"
        ));
    }
    raw.push_str("Content-Type: text/html; charset=utf-8\r\n\r\n<p>Deep payload</p>\r\n");
    for level in (0..40).rev() {
        raw.push_str(&format!("--b{level}--\r\n"));
    }

    let mail = parse_mail(raw.as_bytes()).unwrap();
    assert_eq!(
        mail.budget_degradation,
        Some(BudgetReason::MimeDepthExceeded)
    );
    assert!(!mail.has_rich_html);
    assert!(mail.html.is_none());
    assert!(!mail.readable_text.is_empty());
}

#[test]
fn degrades_300_part_mime_bomb_safely() {
    let mut raw =
        String::from("Subject: Many Parts\r\nContent-Type: multipart/mixed; boundary=many\r\n\r\n");
    raw.push_str("--many\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSummary text.\r\n");
    for i in 0..300 {
        raw.push_str(&format!(
            "--many\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"f{i}.bin\"\r\n\r\nx\r\n"
        ));
    }
    raw.push_str("--many--\r\n");

    let mail = parse_mail(raw.as_bytes()).unwrap();
    assert_eq!(
        mail.budget_degradation,
        Some(BudgetReason::MimePartCountExceeded)
    );
    assert!(!mail.has_rich_html);
    assert!(mail.html.is_none());
    assert!(mail.attachments.len() <= budget::MAX_ATTACHMENTS_META);
    assert!(mail.readable_text.contains("Summary text."));
}

#[test]
fn degrades_200_level_deeply_nested_html_bomb_across_all_paths() {
    let mut html = String::new();
    for _ in 0..200 {
        html.push_str("<div>");
    }
    html.push_str("<p>Deep visible text</p><a href=\"https://example.test/deep\">Deep Link</a>");
    for _ in 0..200 {
        html.push_str("</div>");
    }
    let raw = format!("Content-Type: text/html; charset=utf-8\r\n\r\n{html}");

    let mail = parse_mail(raw.as_bytes()).unwrap();
    assert_eq!(
        mail.budget_degradation,
        Some(BudgetReason::HtmlDepthExceeded)
    );
    assert!(!mail.has_rich_html);
    assert!(mail.html.is_none());
    assert!(mail.readable_text.contains("Deep visible text"));

    // Also test direct reader/layout/browser paths when given cached/raw deep HTML directly.
    let prep = prepare_reader_with_budget(None, Some(&html), &[]);
    assert!(prep.markup.is_none());
    assert_eq!(prep.degradation, Some(BudgetReason::HtmlDepthExceeded));
    assert!(layout_markup(&html, &[], &[]).is_none());

    let mut synthetic_mail = mail.clone();
    synthetic_mail.html = Some(html.clone());
    synthetic_mail.has_rich_html = true;
    let preview = super::browser::Preview::mail(&synthetic_mail).unwrap();
    let rendered = preview.render(&[]).unwrap();
    assert!(rendered.contains("Deep visible text"));
    assert!(!rendered.contains("<div><div><div><div><div>"));
}

#[test]
fn degrades_20000_node_html_bomb_with_links_and_images_quickly() {
    let mut html = String::from("<html><body>");
    for i in 0..7_000 {
        html.push_str(&format!(
            "<p><a href=\"https://example.test/{i}\">Link {i}</a><img src=\"https://img.example.test/{i}.png\"></p>"
        ));
    }
    html.push_str("</body></html>");
    assert!(html.len() < budget::MAX_HTML_BYTES);

    let raw = format!("Content-Type: text/html; charset=utf-8\r\n\r\n{html}");
    let mail = parse_mail(raw.as_bytes()).unwrap();
    assert_eq!(
        mail.budget_degradation,
        Some(BudgetReason::HtmlNodeCountExceeded)
    );
    assert!(!mail.has_rich_html);
    assert!(mail.html.is_none());
    assert!(mail.readable_text.contains("Link 0"));

    let links: Vec<MailLink> = mail_links(None, Some(&html));
    assert!(links.len() <= budget::MAX_LINKS);

    let prep = prepare_reader_with_budget(None, Some(&html), &[]);
    assert!(prep.markup.is_none());
    assert_eq!(prep.degradation, Some(BudgetReason::HtmlNodeCountExceeded));

    let mut synthetic_mail = mail.clone();
    synthetic_mail.html = Some(html);
    synthetic_mail.has_rich_html = true;
    let preview = super::browser::Preview::mail(&synthetic_mail).unwrap();
    let rendered = preview.render(&[]).unwrap();
    assert!(rendered.contains("Link 0"));
}

#[test]
fn rejects_css_bombs_while_preserving_normal_styled_mail() {
    // 1. > 1,000 CSS rules in <style>
    let mut many_rules = String::from("<style>");
    for i in 0..1_100 {
        many_rules.push_str(&format!(".c{i}{{color:#111}}"));
    }
    many_rules.push_str("</style><p>Rule bomb</p>");
    let prep_rules = prepare_reader_with_budget(None, Some(&many_rules), &[]);
    assert!(prep_rules.markup.is_none());
    assert_eq!(
        prep_rules.degradation,
        Some(BudgetReason::CssComplexityExceeded)
    );

    // 2. Oversized inline style attribute (> 4 KiB)
    let big_inline = format!("<p style=\"{}\">Inline bomb</p>", "color:red;".repeat(500));
    let prep_inline = prepare_reader_with_budget(None, Some(&big_inline), &[]);
    assert!(prep_inline.markup.is_none());
    assert_eq!(
        prep_inline.degradation,
        Some(BudgetReason::CssBytesExceeded)
    );

    // 3. Deeply nested CSS parentheses/functions (> 16 levels)
    let deep_parens = format!(
        "<style>.x{{width:calc({}1px{})}}</style><p>Deep CSS</p>",
        "(".repeat(32),
        ")".repeat(32)
    );
    let prep_deep = prepare_reader_with_budget(None, Some(&deep_parens), &[]);
    assert!(prep_deep.markup.is_none());
    assert_eq!(
        prep_deep.degradation,
        Some(BudgetReason::CssComplexityExceeded)
    );

    // 4. Browser preview also degrades on CSS bomb without crashing
    let raw = format!("Content-Type: text/html; charset=utf-8\r\n\r\n{many_rules}");
    let mail = parse_mail(raw.as_bytes()).unwrap();
    let preview = super::browser::Preview::mail(&mail).unwrap();
    let rendered = preview.render(&[]).unwrap();
    assert!(rendered.contains("Rule bomb"));
    assert!(!rendered.contains(".c1050"));

    // 5. Normal styled email remains 100% intact
    let normal = "<style>@media(prefers-color-scheme:dark){p{color:#eee}} .card{padding:8px}</style><p class=\"card\">Normal mail</p>";
    let prep_ok = prepare_reader_with_budget(None, Some(normal), &[]);
    assert!(prep_ok.markup.is_some());
    assert!(prep_ok.degradation.is_none());
}

#[test]
fn enforces_cumulative_decoded_pixel_budget_across_inline_svg_and_remote() {
    // 4 PNGs each 2000x2000 (= 4,000,000 px each, individually at MAX_SINGLE_IMAGE_PIXELS).
    // Total 16,000,000 px > 12,000,000 MAX_MESSAGE_DECODED_PIXELS -> 4th must be skipped!
    let big_png = STANDARD.encode(make_png(2000, 2000));
    let mut raw = String::from(
        "MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=px\r\n\r\n--px\r\nContent-Type: text/html\r\n\r\n",
    );
    for i in 0..4 {
        raw.push_str(&format!("<img src=\"cid:img{i}@example.test\">"));
    }
    raw.push_str("<svg width=\"256\" height=\"256\"><rect width=\"256\" height=\"256\" fill=\"#224466\"/></svg>\r\n");
    for i in 0..4 {
        raw.push_str(&format!(
            "--px\r\nContent-Type: image/png\r\nContent-ID: <img{i}@example.test>\r\nContent-Transfer-Encoding: base64\r\n\r\n{big_png}\r\n"
        ));
    }
    raw.push_str("--px--\r\n");

    let mail = parse_mail(raw.as_bytes()).unwrap();
    assert_eq!(mail.inline_images.len(), 3);
    assert_eq!(
        mail.budget_degradation,
        Some(BudgetReason::ImagePixelBudgetExceeded)
    );

    // Inline images already consumed 12M px, so SVG rasterization inside prepare_reader_with_budget
    // must be blocked by the shared pixel budget while keeping layout markup intact!
    let prep = prepare_reader_with_budget(
        mail.plain_text.as_deref(),
        mail.html.as_deref(),
        &mail.inline_images,
    );
    let markup = prep.markup.unwrap();
    assert_eq!(
        prep.degradation,
        Some(BudgetReason::ImagePixelBudgetExceeded)
    );
    assert!(markup.images.iter().all(|img| img.raster.is_none()));

    // Remote SessionPictures with 12M px already used must refuse decoding more remote pixels.
    let mut direct_budget = ImagePixelBudget::with_used(budget::MAX_MESSAGE_DECODED_PIXELS);
    assert!(!direct_budget.try_consume(4));
    assert!(direct_budget.is_exceeded());
    let session = SessionPictures::with_used_pixels(budget::MAX_MESSAGE_DECODED_PIXELS);
    let fetched = session.load(&["https://example.test/extra.png".into()], || true);
    assert!(fetched.is_empty());
    let _: Vec<RemotePicture> = fetched.as_ref().clone();
}

#[test]
fn truncates_oversized_plain_and_html_bodies_cleanly() {
    let huge_plain = "A".repeat(budget::MAX_PLAIN_TEXT_BYTES + 4096);
    let raw_plain = format!("Content-Type: text/plain; charset=utf-8\r\n\r\n{huge_plain}");
    let parsed_plain = parse_mail(raw_plain.as_bytes()).unwrap();
    assert_eq!(
        parsed_plain.budget_degradation,
        Some(BudgetReason::TextBodyTooLarge)
    );
    assert!(parsed_plain.readable_text.len() <= budget::MAX_READABLE_TEXT_BYTES);
    assert!(parsed_plain.readable_text.contains("已安全截断"));

    let huge_html = format!("<p>{}</p>", "B".repeat(budget::MAX_HTML_BYTES + 4096));
    let raw_html = format!("Content-Type: text/html; charset=utf-8\r\n\r\n{huge_html}");
    let parsed_html = parse_mail(raw_html.as_bytes()).unwrap();
    assert_eq!(
        parsed_html.budget_degradation,
        Some(BudgetReason::HtmlBytesExceeded)
    );
    assert!(parsed_html.html.is_none());
    assert!(!parsed_html.has_rich_html);
    assert!(!parsed_html.readable_text.is_empty());
}
