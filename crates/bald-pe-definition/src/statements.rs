//! Logical DEF statements retain token locations across physical lines.
use crate::{STATEMENTS, Token, is_keyword, lex_line};
use anyhow::Result;

type Located<'a> = (usize, Token<'a>);

pub(super) fn read<'a>(source: &str, text: &'a str, gnu: bool) -> Result<Vec<Vec<Located<'a>>>> {
    let mut statements = Vec::new();
    let mut current = Vec::new();
    let (mut exports, mut sections) = (false, false);
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        let tokens = lex_line(
            source,
            line_number,
            if gnu { line.trim() } else { line },
            gnu,
        )?;
        if tokens.is_empty() {
            continue;
        }
        if gnu {
            // Preserve GNU's statement boundaries, but gather its complete
            // EXPORTS block directly instead of allocating a row per export.
            let statement = STATEMENTS.iter().any(|&k| is_keyword(&tokens[0], k))
                && !(exports && is_keyword(&tokens[0], "DATA"));
            if (!exports || statement) && !current.is_empty() {
                statements.push(std::mem::take(&mut current));
            }
            if statement {
                exports = is_keyword(&tokens[0], "EXPORTS");
            }
            current.extend(tokens.into_iter().map(|token| (line_number, token)));
            continue;
        }
        // Section entries retain physical-line boundaries in LLVM mode.
        if sections && !current.is_empty() {
            statements.push(std::mem::take(&mut current));
        }
        for token in tokens {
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
