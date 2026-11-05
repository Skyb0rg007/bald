//! Logical DEF statements retain token locations across physical lines.
use crate::{STATEMENTS, Token, is_keyword, lex_line};
use anyhow::Result;
use bstr::ByteSlice;

type Located<'a> = (usize, Token<'a>);

/// The block that continuation lines belong to: the one the last
/// statement keyword opened.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Block {
    /// No block takes continuation lines.
    Other,
    Exports,
    Sections,
    Imports,
    Excludes,
}

impl Block {
    /// The block a statement keyword opens.
    pub(crate) fn opened_by(token: &Token) -> Self {
        if is_keyword(token, "EXPORTS") {
            Self::Exports
        } else if is_keyword(token, "SECTIONS") || is_keyword(token, "SEGMENTS") {
            Self::Sections
        } else if is_keyword(token, "IMPORTS") {
            Self::Imports
        } else if is_keyword(token, "EXCLUDE_SYMBOLS") {
            Self::Excludes
        } else {
            Self::Other
        }
    }

    /// Whether `token` starts a new statement inside this block. DATA is an
    /// attribute inside an EXPORTS block.
    pub(crate) fn starts_statement(self, token: &Token) -> bool {
        STATEMENTS.iter().any(|&k| is_keyword(token, k)) && !(self == Self::Exports && is_keyword(token, "DATA"))
    }
}

pub(super) fn read<'a>(source: &str, text: &'a [u8], gnu: bool) -> Result<Vec<Vec<Located<'a>>>> {
    let mut statements = Vec::new();
    let mut current = Vec::new();
    let mut block = Block::Other;
    let mut remaining = text;
    let mut line_number = 1;
    while !remaining.is_empty() {
        let (tokens, consumed, next_line) = if gnu {
            // Try one physical line first; retry against the full byte input
            // when a quoted identifier needs its closing quote on a later line.
            let end = remaining.find_byte(b'\n').map_or(remaining.len(), |n| n + 1);
            match lex_line(source, line_number, remaining[..end].trim_ascii(), true) {
                Ok((tokens, _, _)) => (tokens, end, line_number + 1),
                Err(_) => lex_line(source, line_number, remaining, true)?,
            }
        } else {
            lex_line(source, line_number, remaining, false)?
        };
        line_number = next_line;
        remaining = &remaining[consumed..];
        if tokens.is_empty() {
            continue;
        }
        if gnu {
            if block == Block::Excludes || is_keyword(&tokens[0].1, "EXCLUDE_SYMBOLS") {
                for located in tokens {
                    if block.starts_statement(&located.1) {
                        if !current.is_empty() {
                            statements.push(std::mem::take(&mut current));
                        }
                        block = Block::opened_by(&located.1);
                    }
                    current.push(located);
                }
                continue;
            }
            // Preserve GNU's statement boundaries, but gather its complete
            // EXPORTS block directly instead of allocating a row per export.
            let statement = block.starts_statement(&tokens[0].1);
            if (block != Block::Exports || statement) && !current.is_empty() {
                statements.push(std::mem::take(&mut current));
            }
            if statement {
                block = Block::opened_by(&tokens[0].1);
            }
            current.extend(tokens);
            continue;
        }
        // Section entries retain physical-line boundaries in LLVM mode.
        if block == Block::Sections && !current.is_empty() {
            statements.push(std::mem::take(&mut current));
        }
        for (line_number, token) in tokens {
            if block.starts_statement(&token) {
                if !current.is_empty() {
                    statements.push(std::mem::take(&mut current));
                }
                block = Block::opened_by(&token);
            }
            current.push((line_number, token));
        }
    }
    if !current.is_empty() {
        statements.push(current);
    }
    Ok(statements)
}
