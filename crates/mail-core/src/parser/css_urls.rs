use cssparser::{ParseError, Parser, Token};
use std::ops::Range;

pub(super) enum CssValue<'a> {
    Url(&'a str),
    ColorScheme(bool),
}

/// Report complete URL tokens and color scheme conditions with CSS escaping decoded.
pub(super) fn visit_values(css: &str, mut visit: impl FnMut(Range<usize>, CssValue<'_>)) {
    fn scan(
        parser: &mut Parser<'_>,
        depth: usize,
        visit: &mut impl FnMut(Range<usize>, CssValue<'_>),
    ) -> Result<(), ParseError<()>> {
        while !parser.is_exhausted() {
            let start = parser.position().byte_index();
            match parser.next_including_whitespace_and_comments()?.clone() {
                Token::UnquotedUrl(url) => {
                    visit(start..parser.position().byte_index(), CssValue::Url(&url))
                }
                Token::Function(name) if name.eq_ignore_ascii_case("url") => {
                    let url = parser
                        .parse_nested_block::<_, _, ()>(|args| Ok(args.expect_string_cloned()?));
                    if let Ok(url) = url {
                        visit(start..parser.position().byte_index(), CssValue::Url(&url));
                    }
                }
                Token::ParenthesisBlock if depth < 24 => {
                    let scheme = parser.parse_nested_block(|nested| {
                        let scheme = nested.try_parse(|nested| {
                            nested.expect_ident_matching("prefers-color-scheme")?;
                            nested.expect_colon()?;
                            let value = nested.expect_ident_cloned()?;
                            nested.expect_exhausted()?;
                            Ok::<_, ParseError<()>>(value)
                        });
                        if let Ok(scheme) = scheme {
                            return Ok(Some(scheme));
                        }
                        scan(nested, depth + 1, visit)?;
                        Ok(None)
                    })?;
                    if let Some(scheme) = scheme {
                        let dark = scheme.eq_ignore_ascii_case("dark");
                        if dark || scheme.eq_ignore_ascii_case("light") {
                            visit(
                                start..parser.position().byte_index(),
                                CssValue::ColorScheme(dark),
                            );
                        }
                    }
                }
                Token::Function(_) | Token::SquareBracketBlock | Token::CurlyBracketBlock
                    if depth < 24 =>
                {
                    parser.parse_nested_block(|nested| scan(nested, depth + 1, visit))?;
                }
                _ => {}
            }
        }
        Ok(())
    }
    let _ = scan(&mut Parser::new(css), 0, &mut visit);
}

pub(super) fn visit(css: &str, mut url: impl FnMut(Range<usize>, &str)) {
    visit_values(css, |span, value| {
        if let CssValue::Url(value) = value {
            url(span, value);
        }
    });
}
