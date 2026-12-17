use super::budget::{self, BudgetReason, CssBudget};
use cssparser::{BasicParseError, ParseError, ParseErrorKind, Parser, Token};
use std::ops::Range;

pub(super) enum CssValue<'a> {
    Url(&'a str),
    ColorScheme(bool),
}

/// Report complete URL tokens and color scheme conditions with CSS escaping decoded,
/// enforcing cumulative byte, token, rule, declaration, and nesting budgets.
pub(super) fn visit_values_budgeted(
    css: &str,
    inline: bool,
    budget: &mut CssBudget,
    mut visit: impl FnMut(Range<usize>, CssValue<'_>),
) -> Result<(), BudgetReason> {
    budget.charge_bytes(css.len(), inline)?;

    #[derive(Clone, Copy)]
    enum ScanErr {
        Parse,
        Budget(BudgetReason),
    }

    impl From<BasicParseError> for ScanErr {
        fn from(_: BasicParseError) -> Self {
            Self::Parse
        }
    }

    impl From<ParseError<()>> for ScanErr {
        fn from(_: ParseError<()>) -> Self {
            Self::Parse
        }
    }

    fn scan(
        parser: &mut Parser<'_>,
        depth: usize,
        inline_root: bool,
        in_curly: bool,
        budget: &mut CssBudget,
        visit: &mut impl FnMut(Range<usize>, CssValue<'_>),
    ) -> Result<(), ScanErr> {
        let mut local_decls = 0usize;
        while !parser.is_exhausted() {
            budget.charge_token().map_err(ScanErr::Budget)?;
            let start = parser.position().byte_index();
            match parser.next_including_whitespace_and_comments()?.clone() {
                Token::UnquotedUrl(url) => {
                    visit(start..parser.position().byte_index(), CssValue::Url(&url))
                }
                Token::Function(name) if name.eq_ignore_ascii_case("url") => {
                    CssBudget::check_depth(depth + 1).map_err(ScanErr::Budget)?;
                    let url = parser
                        .parse_nested_block::<_, _, ()>(|args| Ok(args.expect_string_cloned()?));
                    if let Ok(url) = url {
                        visit(start..parser.position().byte_index(), CssValue::Url(&url));
                    }
                }
                Token::Colon => {
                    budget
                        .charge_colon(inline_root && depth == 0, &mut local_decls)
                        .map_err(ScanErr::Budget)?;
                }
                Token::Semicolon => {
                    if in_curly || (inline_root && depth == 0) {
                        budget
                            .charge_declaration(&mut local_decls)
                            .map_err(ScanErr::Budget)?;
                    }
                }
                Token::ParenthesisBlock => {
                    CssBudget::check_depth(depth + 1).map_err(ScanErr::Budget)?;
                    let scheme = parser.parse_nested_block(|nested| {
                        let scheme = nested.try_parse(|nested| {
                            nested.expect_ident_matching("prefers-color-scheme")?;
                            nested.expect_colon()?;
                            let value = nested.expect_ident_cloned()?;
                            nested.expect_exhausted()?;
                            Ok::<_, ParseError<()>>(value)
                        });
                        if let Ok(scheme) = scheme {
                            return Ok::<_, ParseError<ScanErr>>(Some(scheme));
                        }
                        scan(nested, depth + 1, false, false, budget, visit)
                            .map_err(ParseError::custom)?;
                        Ok(None)
                    });
                    match scheme {
                        Ok(Some(scheme)) => {
                            let dark = scheme.eq_ignore_ascii_case("dark");
                            if dark || scheme.eq_ignore_ascii_case("light") {
                                visit(
                                    start..parser.position().byte_index(),
                                    CssValue::ColorScheme(dark),
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(err) => match err.kind {
                            ParseErrorKind::Custom(reason) => return Err(reason),
                            ParseErrorKind::Basic(_) => return Err(ScanErr::Parse),
                        },
                    }
                }
                Token::CurlyBracketBlock => {
                    CssBudget::check_depth(depth + 1).map_err(ScanErr::Budget)?;
                    budget.charge_rule().map_err(ScanErr::Budget)?;
                    let res = parser.parse_nested_block(|nested| {
                        scan(nested, depth + 1, false, true, budget, visit)
                            .map_err(ParseError::custom)
                    });
                    if let Err(err) = res {
                        match err.kind {
                            ParseErrorKind::Custom(reason) => return Err(reason),
                            ParseErrorKind::Basic(_) => return Err(ScanErr::Parse),
                        }
                    }
                }
                Token::Function(_) | Token::SquareBracketBlock => {
                    CssBudget::check_depth(depth + 1).map_err(ScanErr::Budget)?;
                    let res = parser.parse_nested_block(|nested| {
                        scan(nested, depth + 1, false, false, budget, visit)
                            .map_err(ParseError::custom)
                    });
                    if let Err(err) = res {
                        match err.kind {
                            ParseErrorKind::Custom(reason) => return Err(reason),
                            ParseErrorKind::Basic(_) => return Err(ScanErr::Parse),
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    let mut parser = Parser::new(css);
    parser.set_nested_block_limit((budget::MAX_CSS_NESTING_DEPTH + 2) as u8);
    match scan(&mut parser, 0, inline, false, budget, &mut visit) {
        Ok(()) | Err(ScanErr::Parse) => Ok(()),
        Err(ScanErr::Budget(reason)) => Err(reason),
    }
}
