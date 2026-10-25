//! Logical DEF statements retain token locations across physical lines.
use crate::{STATEMENTS, Token, is_keyword, lex_line};
use anyhow::Result;

type Located<'a> = (usize, Token<'a>);

pub(super) fn read<'a>(source: &str, text: &'a str, gnu: bool) -> Result<Vec<Vec<Located<'a>>>> {
    let mut statements = Vec::new();
    let mut current = Vec::new();
    let (mut exports, mut sections) = (false, false);
    let mut remaining = text;
    let mut line_number = 1;
    while !remaining.is_empty() {
        let (tokens, consumed, next_line) = if gnu {
            // Retain GNU's established line-edge normalization. A quoted
            // identifier spanning lines is uncommon: retry against the full
            // input only when the single-line lexer needs its closing quote.
            let end = remaining.find('\n').map_or(remaining.len(), |n| n + 1);
            match lex_line(source, line_number, remaining[..end].trim(), true) {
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
            // Preserve GNU's statement boundaries, but gather its complete
            // EXPORTS block directly instead of allocating a row per export.
            let statement = STATEMENTS.iter().any(|&k| is_keyword(&tokens[0].1, k))
                && !(exports && is_keyword(&tokens[0].1, "DATA"));
            if (!exports || statement) && !current.is_empty() {
                statements.push(std::mem::take(&mut current));
            }
            if statement {
                exports = is_keyword(&tokens[0].1, "EXPORTS");
            }
            current.extend(tokens);
            continue;
        }
        // Section entries retain physical-line boundaries in LLVM mode.
        if sections && !current.is_empty() {
            statements.push(std::mem::take(&mut current));
        }
        for (line_number, token) in tokens {
            if STATEMENTS.iter().any(|&k| is_keyword(&token, k))
                && !(exports && is_keyword(&token, "DATA"))
            {
                if !current.is_empty() {
                    statements.push(std::mem::take(&mut current));
                }
                exports = is_keyword(&token, "EXPORTS");
                sections = is_keyword(&token, "SECTIONS") || is_keyword(&token, "SEGMENTS");
            }
            current.push((line_number, token));
        }
    }
    if !current.is_empty() {
        statements.push(current);
    }
    Ok(statements)
}
