//! Logical DEF statements retain token locations across physical lines.
use crate::{STATEMENTS, Token, is_keyword, lex_line};
use anyhow::Result;
use bstr::ByteSlice;

type Located<'a> = (usize, Token<'a>);

pub(super) fn read<'a>(source: &str, text: &'a [u8], gnu: bool) -> Result<Vec<Vec<Located<'a>>>> {
    let mut statements = Vec::new();
    let mut current = Vec::new();
    let (mut exports, mut sections) = (false, false);
    let mut remaining = text;
    let mut line_number = 1;
    while !remaining.is_empty() {
        let (input, physical_size) = if gnu {
            let end = remaining
                .find_byte(b'\n')
                .map_or(remaining.len(), |n| n + 1);
            (remaining[..end].trim_ascii(), end)
        } else {
            (remaining, 0)
        };
        let (tokens, consumed, next_line) = lex_line(source, line_number, input, gnu)?;
        line_number = if gnu { line_number + 1 } else { next_line };
        remaining = &remaining[if gnu { physical_size } else { consumed }..];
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
