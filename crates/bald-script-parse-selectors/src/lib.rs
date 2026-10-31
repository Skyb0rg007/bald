//! Selector group boundaries and exclusion scope, separate from expressions.
use bald_script_file_match::FilePattern;
use bald_script_name::Name;
use bald_script_parse_state::{Parser, Result};
use bald_script_sections::InputSpec;

pub struct SortPattern {
    pub name: Name,
    pub exclude: Vec<FilePattern>,
    pub start: bool,
}

pub fn take_exclusions(exclude: &mut Vec<FilePattern>, lld: bool) -> Vec<FilePattern> {
    if lld {
        exclude.clone()
    } else {
        std::mem::take(exclude)
    }
}

pub fn record_group(spec: &mut InputSpec, start: &mut usize, lld: bool) {
    let end = spec.sections.len();
    if lld && end > *start + 1 {
        spec.file.scopes_mut().add_group(*start, end);
    }
    *start = end;
}

fn is_sort_keyword(word: &str) -> bool {
    matches!(
        word,
        "SORT"
            | "SORT_BY_NAME"
            | "SORT_BY_ALIGNMENT"
            | "SORT_BY_INIT_PRIORITY"
            | "SORT_NONE"
            | "REVERSE"
    )
}

pub fn exclusions(p: &mut Parser<'_>) -> Result<Vec<FilePattern>> {
    p.expect("(")?;
    let mut exclude = Vec::new();
    loop {
        p.skip_ws();
        if p.eat(")") {
            return Ok(exclude);
        }
        if !p.eat(",") {
            let quoted = p.peek() == Some(b'"');
            let bytes = filename_token(p)?;
            exclude.push(FilePattern::parse_exclusion(bytes, p.st.lld, quoted)?);
        }
    }
}

pub fn sort_group(p: &mut Parser<'_>, outer: String, filename: bool) -> Result<SortGroup> {
    let mut chain = vec![outer];
    p.expect("(")?;
    let mut depth = 1usize;
    let mut names = Vec::new();
    let mut exclude = Vec::new();
    let mut closed_inner = false;
    let mut start = true;
    let mut pending_exclusion = false;
    loop {
        p.skip_ws();
        if p.eat(")") {
            depth -= 1;
            if depth == 0 {
                if pending_exclusion {
                    return Err(
                        format!("EXCLUDE_FILE without a pattern after it {}", p.here()).into(),
                    );
                }
                return Ok((chain, names));
            }
            closed_inner = true;
            continue;
        }
        if closed_inner {
            return Err("patterns after a nested sort are not permitted".into());
        }
        if p.eat(",") {
            continue;
        }
        let quoted = p.peek() == Some(b'"');
        let word = if filename {
            filename_token(p)?.into()
        } else {
            p.pattern_bytes()?
        };
        if !quoted && word == "EXCLUDE_FILE" {
            if pending_exclusion {
                return Err("EXCLUDE_FILE requires a section pattern".into());
            }
            exclude = exclusions(p)?;
            pending_exclusion = true;
            start = true;
            continue;
        }
        if !quoted
            && is_sort_keyword(std::str::from_utf8(&word).unwrap_or(""))
            && p.peek() == Some(b'(')
        {
            if !names.is_empty() || !exclude.is_empty() || pending_exclusion {
                return Err(format!("`{word}(` after a pattern {}", p.here()).into());
            }
            p.expect("(")?;
            depth += 1;
            chain.push(std::str::from_utf8(&word).unwrap().to_owned());
            continue;
        }
        names.push(SortPattern {
            name: word,
            exclude: take_exclusions(&mut exclude, p.st.lld),
            start,
        });
        start = false;
        pending_exclusion = false;
    }
}

pub type SortGroup = (Vec<String>, Vec<SortPattern>);

/// Filename wildcard token; quoted names preserve every original byte.
pub fn filename_token<'a>(p: &mut Parser<'a>) -> Result<&'a [u8]> {
    let mut first = p.peek();
    // The ubiquitous standalone wildcard needs no byte-class scan. Only
    // proven token boundaries take this path; continuations keep normal lexing.
    if first == Some(b'*')
        && p.src
            .get(p.pos + 1)
            .is_none_or(|byte| byte.is_ascii_whitespace() || matches!(*byte, b'(' | b')'))
    {
        let start = p.pos;
        p.pos += 1;
        return Ok(&p.src[start..p.pos]);
    }
    let lld = p.st.lld;
    if !lld && first.is_some_and(|byte| !byte.is_ascii()) {
        p.skip_file_noise();
        first = p.src.get(p.pos).copied();
    }
    if first == Some(b'"') {
        return p.quoted_bytes();
    }
    let start = p.pos;
    while let Some(&byte) = p.src.get(p.pos) {
        // GNU ld and LLD both keep `/*` inside a token: `a.o/*x*/` is one.
        if !filename_byte(byte, lld) {
            break;
        }
        p.pos += 1;
    }
    if start == p.pos {
        if p.st.lld && p.src.get(start).is_some() {
            p.pos += 1;
        } else {
            return Err(format!("expected a filename pattern {}", p.here()).into());
        }
    }
    Ok(&p.src[start..p.pos])
}

/// The bytes of an unquoted filename token; GNU ld's also take `,`.
fn filename_byte(byte: u8, lld: bool) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'_' | b'.'
                | b'/'
                | b'\\'
                | b'$'
                | b'~'
                | b'-'
                | b'+'
                | b':'
                | b'['
                | b']'
                | b'='
                | b'*'
                | b'?'
                | b'^'
                | b'!'
        )
        || !lld && byte == b','
}

/// Whether an output section's `name op ...`, read as an assignment with
/// its name ending at `p.pos`, is one to the reference linker, whose lexer
/// starts a statement there with a filename token. That token runs on
/// through `=`, `+`, `*`, `/`, `^`, `!` and `~`: an unspaced `sym=.;` is the
/// filename `sym=.` (GNU ld cannot find it; ld.lld matches no file). GNU ld
/// reads `=`, `+=`, `-=`, `*=`, `/=` and `^=` as filename tokens too, so
/// they must end there: `sym =.;` and `"sym"=.;` name the file `sym`, while
/// ld.lld assigns both. Leaves `p.pos` where it was.
pub fn assignment_boundaries(p: &mut Parser<'_>) -> bool {
    let (lld, name_end) = (p.st.lld, p.pos);
    let quoted = name_end > 0 && p.src[name_end - 1] == b'"';
    if !quoted
        && p.src
            .get(name_end)
            .is_some_and(|&byte| filename_byte(byte, lld))
    {
        return false;
    }
    if lld {
        return true;
    }
    p.skip_ws();
    let op = p.pos;
    while p
        .src
        .get(p.pos)
        .is_some_and(|&byte| filename_byte(byte, lld))
    {
        p.pos += 1;
    }
    let token = &p.src[op..p.pos];
    p.pos = name_end;
    token.is_empty() || matches!(token, b"=" | b"+=" | b"-=" | b"*=" | b"/=" | b"^=")
}

#[cfg(test)]
mod tests {
    use super::filename_token;
    use bald_script_parse_state::{Parser, State};
    #[test]
    fn star_tokens_preserve_boundaries_continuations_quotes_and_comments() {
        for lld in [false, true] {
            for (text, expected) in [
                (b"*(.text)".as_slice(), b"*".as_slice()),
                (b"* (.text)", b"*"),
                (b"*\t", b"*"),
                (b"*\n", b"*"),
                (b"*\x0b", b"*"),
                (b"*)", b"*"),
                (b"*", b"*"),
                (b"*.o(.text)", b"*.o"),
                (b"**(.text)", b"**"),
                (b"*?.o(.text)", b"*?.o"),
                (b"*:[a-z](.text)", b"*:[a-z]"),
                (br"*\?.o(.text)", br"*\?.o"),
                (b"*/* comment */(.text)", b"*/*"),
                (b"*/ordinary(.text)", b"*/ordinary"),
                (b"\"*\xff.o\"(.text)", b"*\xff.o"),
            ] {
                let mut state = State {
                    lld,
                    ..State::default()
                };
                let mut p = Parser {
                    src: text,
                    pos: 0,
                    st: &mut state,
                    load: None,
                    include_eof: false,
                    output_address: false,
                };
                let token = filename_token(&mut p).unwrap();
                assert_eq!(token, expected, "{lld}: {text:?}");
                assert!(
                    (text.as_ptr().addr()..text.as_ptr().addr() + text.len())
                        .contains(&token.as_ptr().addr())
                );
                if text.starts_with(b"*/*") {
                    assert_eq!(p.peek(), Some(b'c'));
                }
            }
        }
    }
    #[test]
    fn filename_tokens_keep_quoted_bytes_and_split_unquoted_noise() {
        for (lld, expected) in [
            (false, vec![b"a".as_slice(), b".o", b"a\xff.o"]),
            (true, vec![b"a".as_slice(), b"\xff", b".o", b"a\xff.o"]),
        ] {
            let mut state = State {
                lld,
                ..State::default()
            };
            let mut p = Parser {
                src: b"a\xff.o \"a\xff.o\"",
                pos: 0,
                st: &mut state,
                load: None,
                include_eof: false,
                output_address: false,
            };
            for want in expected {
                let bytes = filename_token(&mut p).unwrap();
                assert_eq!(bytes, want);
                assert!(
                    (p.src.as_ptr().addr()..p.src.as_ptr().addr() + p.src.len())
                        .contains(&bytes.as_ptr().addr())
                );
            }
            assert!(p.eof());
        }
    }
}

/// LLD reads assignments before command keywords, using complete name tokens.
pub fn assignment_name(p: &mut Parser<'_>) -> Result<Option<Name>> {
    if !p.st.lld { return Ok(None); }
    let save = p.pos;
    if let Some(name) = p.optional_statement_name()? {
        if name != "ASSERT" && assignment_boundaries(p) {
            p.skip_ws();
            let rest = &p.src[p.pos..];
            if rest.starts_with(b"=") && !rest.starts_with(b"==") || [b"+=".as_slice(), b"-=", b"*=", b"/=", b"%=", b"&=", b"|=", b"^=", b"<<=", b">>="].iter().any(|op| rest.starts_with(op)) { return Ok(Some(name)); }
        }
    }
    p.pos = save;
    Ok(None)
}
