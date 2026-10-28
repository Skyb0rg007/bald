//! Logical DEF statements retain token locations across physical lines.
use crate::{STATEMENTS, Token, is_keyword, lex_line};
use anyhow::Result;
use bstr::ByteSlice;

type Located<'a> = (usize, Token<'a>);

pub(super) fn read<'a>(source: &str, text: &'a [u8], gnu: bool) -> Result<Vec<Vec<Located<'a>>>> {
    let mut statements = Vec::new();
    let mut current = Vec::new();
    let (mut exports, mut sections) = (false, false);
    let mut excludes = false;
    let mut remaining = text;
    let mut line_number = 1;
    while !remaining.is_empty() {
        let (tokens, consumed, next_line) = if gnu {
            // Try one physical line first; retry against the full byte input
            // when a quoted identifier needs its closing quote on a later line.
            let end = remaining
                .find_byte(b'\n')
                .map_or(remaining.len(), |n| n + 1);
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
            if excludes || is_keyword(&tokens[0].1, "EXCLUDE_SYMBOLS") {
                for located in tokens {
                    if STATEMENTS.iter().any(|&k| is_keyword(&located.1, k))
                        && !(exports && is_keyword(&located.1, "DATA"))
                    {
                        if !current.is_empty() {
                            statements.push(std::mem::take(&mut current));
                        }
                        excludes = is_keyword(&located.1, "EXCLUDE_SYMBOLS");
                        exports = is_keyword(&located.1, "EXPORTS");
                    }
                    current.push(located);
                }
                continue;
            }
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
