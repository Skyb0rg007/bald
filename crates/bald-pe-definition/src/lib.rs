//! Parser for the export-bearing subset of Windows module-definition files.
//!
//! The image writer already has one `/EXPORT:` grammar. This module translates
//! `.def` export lines into that grammar so aliases, forwarders, ordinals and
//! attributes have exactly one implementation.

use anyhow::{Context, Result, bail, ensure};

#[derive(Debug, Default, Eq, PartialEq)]
pub struct ModuleDefinition {
    /// `LIBRARY` or `NAME` argument, used as the export-directory/import name.
    pub name: Option<String>,
    /// Whether `name` is a `LIBRARY`'s (a DLL's) rather than a `NAME`'s.
    pub library: bool,
    /// Nonzero values override command-line/default PE settings, matching
    /// lld-link's field-by-field application of module definitions.
    pub image_base: Option<u64>,
    pub stack: Option<(u64, Option<u64>)>,
    pub heap: Option<(u64, Option<u64>)>,
    pub image_version: Option<(u16, u16)>,
    /// `/EXPORT:`-compatible specifications.
    pub exports: Vec<String>,
    /// Section attributes translated to the shared /SECTION grammar.
    pub directives: Vec<String>,
}

impl ModuleDefinition {
    /// The output lld-link names after `name` when the command line has no
    /// `/OUT`: `name` itself, directory included, with `.dll` for a
    /// `LIBRARY` or `.exe` for a `NAME` unless its file name has an
    /// extension.
    pub fn output_name(&self) -> Option<String> {
        let name = self.name.as_deref()?;
        let base = name.rsplit(std::path::is_separator).next().unwrap_or(name);
        if base.contains('.') {
            return Some(name.to_owned());
        }
        Some(format!(
            "{name}{}",
            if self.library { ".dll" } else { ".exe" }
        ))
    }

    /// The DLL name `name` gives the import library, without its
    /// directory. lld-link's takes `.dll` (for a DLL) or `.exe` without an
    /// extension, and drops the directory as the host's paths do
    /// (`sys::path::filename`, so `\\` only on Windows); GNU ld's, which
    /// names the export directory too, drops a directory after either
    /// separator and takes `.dll` for a `LIBRARY` or `.exe` for a `NAME`
    /// (def_image_name).
    pub fn image_name(&self, gnu: bool, dll: bool) -> Option<String> {
        let name = self.name.as_deref()?;
        let separator = |c| {
            if gnu {
                matches!(c, '/' | '\\')
            } else {
                std::path::is_separator(c)
            }
        };
        let base = name.rsplit(separator).next().unwrap_or(name);
        if base.contains('.') {
            return Some(base.to_owned());
        }
        let dll = if gnu { self.library } else { dll };
        Some(format!("{base}{}", if dll { ".dll" } else { ".exe" }))
    }
}

#[derive(Debug)]
enum Token {
    Word {
        text: String,
        quoted: bool,
    },
    Equal,
    /// `==`, as LLVM's and GNU ld's lexers read two adjacent `=`.
    EqualEqual,
    Comma,
}

impl Token {
    fn word(&self) -> Option<(&str, bool)> {
        match self {
            Token::Word { text, quoted } => Some((text, *quoted)),
            _ => None,
        }
    }

    /// The token as written, a quoted word without its quotes.
    fn text(&self) -> &str {
        match self {
            Token::Word { text, .. } => text,
            Token::Equal => "=",
            Token::EqualEqual => "==",
            Token::Comma => ",",
        }
    }
}

fn lex_line(source: &str, line_number: usize, line: &str) -> Result<Vec<Token>> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at].is_ascii_whitespace() {
            at += 1;
            continue;
        }
        match bytes[at] {
            b';' => break,
            b'=' if bytes.get(at + 1) == Some(&b'=') => {
                tokens.push(Token::EqualEqual);
                at += 2;
            }
            b'=' => {
                tokens.push(Token::Equal);
                at += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                at += 1;
            }
            b'"' => {
                at += 1;
                let start = at;
                while at < bytes.len() && bytes[at] != b'"' {
                    at += 1;
                }
                if at == bytes.len() {
                    bail!("{source}:{line_number}: unterminated quoted identifier");
                }
                tokens.push(Token::Word {
                    text: line[start..at].to_string(),
                    quoted: true,
                });
                at += 1;
            }
            _ => {
                let start = at;
                while at < bytes.len()
                    && !bytes[at].is_ascii_whitespace()
                    && !matches!(bytes[at], b'=' | b',' | b';')
                {
                    at += 1;
                }
                tokens.push(Token::Word {
                    text: line[start..at].to_string(),
                    quoted: false,
                });
            }
        }
    }
    Ok(tokens)
}

/// Whether `token` is `keyword`. Statement keywords are case sensitive in
/// MSVC's, LLVM's and GNU's grammars: `name` or `data` in an EXPORTS block
/// is an export.
fn is_keyword(token: &Token, keyword: &str) -> bool {
    token
        .word()
        .is_some_and(|(word, quoted)| !quoted && word == keyword)
}

fn parse_number(source: &str, line: usize, what: &str, text: &str) -> Result<u64> {
    let parsed = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        text.parse::<u64>()
    };
    parsed.with_context(|| format!("{source}:{line}: invalid {what} `{text}`"))
}

fn size_pair(
    source: &str,
    line: usize,
    directive: &str,
    tokens: &[Token],
) -> Result<(u64, Option<u64>)> {
    let Some((reserve, _)) = tokens.first().and_then(Token::word) else {
        bail!("{source}:{line}: {directive} reserve size expected");
    };
    let reserve = parse_number(source, line, &format!("{directive} reserve size"), reserve)?;
    let commit = match tokens.get(1) {
        None => None,
        Some(Token::Comma) => {
            let Some((commit, _)) = tokens.get(2).and_then(Token::word) else {
                bail!("{source}:{line}: {directive} commit size expected after comma");
            };
            if tokens.len() != 3 {
                bail!("{source}:{line}: unexpected tokens after {directive} commit size");
            }
            Some(parse_number(
                source,
                line,
                &format!("{directive} commit size"),
                commit,
            )?)
        }
        Some(_) => bail!("{source}:{line}: comma expected before {directive} commit size"),
    };
    Ok((reserve, commit))
}

fn image_version(source: &str, line: usize, tokens: &[Token]) -> Result<(u16, u16)> {
    let Some((version, _)) = tokens.first().and_then(Token::word) else {
        bail!("{source}:{line}: VERSION number expected");
    };
    if tokens.len() != 1 {
        bail!("{source}:{line}: unexpected tokens after VERSION");
    }
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    let parse = |part: &str| {
        part.parse::<u16>()
            .with_context(|| format!("{source}:{line}: invalid VERSION `{version}`"))
    };
    Ok((parse(major)?, parse(minor)?))
}

/// The keywords that start a statement.
const STATEMENTS: [&str; 14] = [
    "SECTIONS",
    "SEGMENTS",
    "EXPORTS",
    "LIBRARY",
    "NAME",
    "STACKSIZE",
    "HEAPSIZE",
    "VERSION",
    "IMPORTS",
    "DESCRIPTION",
    "CODE",
    "DATA",
    "STUB",
    "EXETYPE",
];

/// Whether `token` is the export attribute `keyword`: lld-link reads only
/// the upper-case spelling, GNU ld that or the lower-case one; any other
/// spelling is the next export's name.
#[inline]
fn is_attribute(token: &Token, keyword: &str, gnu: bool) -> bool {
    token.word().is_some_and(|(word, quoted)| {
        !quoted && (word == keyword || (gnu && word == keyword.to_ascii_lowercase()))
    })
}

/// The export statements of an EXPORTS block, each line's tokens with its
/// number. As in lld-link and GNU ld, an export may span lines and a line
/// may hold several: a word that is no attribute starts the next export.
fn export_specs(source: &str, tokens: &[(usize, Token)], gnu: bool) -> Result<Vec<String>> {
    let mut specs = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        specs.push(export_spec(source, tokens, &mut at, gnu)?);
    }
    Ok(specs)
}

/// Whether GNU ld's lexer reads `word` as an ordinal's: `@` alone or before
/// a digit. Any other `@` word, a fastcall `@name@N`, is a name.
fn gnu_ordinal(word: &str) -> bool {
    word.strip_prefix('@')
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// GNU ld's reading of a number: its lexer's digits (hex digits and `x`)
/// through `strtoul(digits, 0, 0)`, so `0x10` is 16 and `010` is 8, and
/// reading stops at the first character the base has no digit for.
/// `None` for a word with other characters, or past `u64`.
fn gnu_number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'x') {
        return None;
    }
    let (radix, digits) = match text.strip_prefix("0x") {
        Some(hex) if hex.starts_with(|c: char| c.is_ascii_hexdigit()) => (16, hex),
        _ if text.starts_with('0') => (8, text),
        _ => (10, text),
    };
    let end = digits
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(digits.len());
    if end == 0 {
        return Some(0);
    }
    u64::from_str_radix(&digits[..end], radix).ok()
}

/// Only the next export follows GNU ld's `== name`: an ordinal, attribute
/// or comma is its syntax error.
#[cold]
fn follows_gnu_rename(source: &str, line: usize, next: &Token) -> Result<()> {
    if matches!(next, Token::Comma)
        || next.word().is_some_and(|(word, quoted)| {
            !quoted
                && (gnu_ordinal(word)
                    || ["NONAME", "DATA", "PRIVATE", "CONSTANT"]
                        .iter()
                        .any(|keyword| is_attribute(next, keyword, true)))
        })
    {
        bail!(
            "{source}:{line}: `{}` after an export's `==` name",
            next.text()
        );
    }
    Ok(())
}

fn export_spec(
    source: &str,
    tokens: &[(usize, Token)],
    at: &mut usize,
    gnu: bool,
) -> Result<String> {
    let line = tokens[*at].0;
    let token = |at: usize| tokens.get(at).map(|(_, token)| token);
    let Some((public, _)) = token(*at).and_then(Token::word) else {
        bail!("{source}:{line}: export name expected");
    };
    if ["NONAME", "DATA", "PRIVATE", "CONSTANT"]
        .iter()
        .any(|keyword| is_attribute(&tokens[*at].1, keyword, gnu))
        || (!gnu && is_keyword(&tokens[*at].1, "EXPORTAS"))
    {
        bail!("{source}:{line}: export name expected before `{public}`");
    }
    if public.is_empty() {
        bail!("{source}:{line}: export name is empty");
    }
    if public.contains(',') || public.contains('=') {
        bail!("{source}:{line}: export name contains a reserved delimiter");
    }
    let mut out = public.to_string();
    *at += 1;
    if matches!(token(*at), Some(Token::Equal)) {
        *at += 1;
        let Some((target, _)) = token(*at).and_then(Token::word) else {
            bail!("{source}:{line}: export target expected after `=`");
        };
        if target.is_empty() {
            bail!("{source}:{line}: export target is empty");
        }
        if target.contains(',') {
            bail!("{source}:{line}: export target contains a reserved delimiter");
        }
        if target.contains('.') && (target.starts_with('.') || target.ends_with('.')) {
            bail!("{source}:{line}: export forwarder has an empty module or symbol");
        }
        out.push('=');
        out.push_str(target);
        *at += 1;
    }
    let mut ordinal = None;
    let mut attributes = Vec::new();
    // GNU ld's grammar: the ordinal comes before any attribute or comma.
    let mut attributed = false;
    // `name == other`: lld-link's import name, or GNU ld's name for the
    // export table, which ends GNU ld's export.
    let (mut import_name, mut export_as) = (None, None);
    while let Some(next) = token(*at) {
        let line = tokens[*at].0;
        if matches!(next, Token::EqualEqual) {
            let value = token(*at + 1);
            *at += 1 + usize::from(value.is_some());
            if gnu {
                let Some((name, _)) = value.and_then(Token::word) else {
                    bail!("{source}:{line}: export name expected after `==`");
                };
                export_as = Some(name);
                continue;
            }
            // lld-link reads the next token whatever it is, and none as
            // an empty name; the last one counts.
            import_name = value.map(Token::text).filter(|name| !name.is_empty());
            continue;
        }
        if is_keyword(next, "EXPORTAS") {
            // lld-link 23's, which ends the export (ld.lld's in GNU-style
            // links: GNU ld has none).
            let Some(value) = token(*at + 1) else {
                bail!("{source}:{line}: unexpected end of file, EXPORTAS identifier expected");
            };
            export_as = Some(value.text());
            *at += 2;
            break;
        }
        if gnu && export_as.is_some() {
            follows_gnu_rename(source, line, next)?;
            break;
        }
        if matches!(next, Token::Comma) {
            // lld-link reads no comma in an export statement.
            if !gnu {
                bail!("{source}:{line}: unknown directive `,`");
            }
            attributed = true;
            *at += 1;
            continue;
        }
        let Some((option, quoted)) = next.word() else {
            bail!("{source}:{line}: unexpected `=` in export definition");
        };
        if !gnu && option.starts_with('@') {
            // lld-link reads `@N`, or `@` and whatever token follows, as
            // an ordinal, keeping the last one; 0 or a number it cannot
            // read is none. An `@` word that is no number is the next
            // export.
            let number = |text: &str| {
                (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| text.parse::<u16>().ok())
                    .flatten()
            };
            if option == "@" {
                if let Some(value) = token(*at + 1) {
                    *at += 1;
                    ordinal = value.word().and_then(|(text, _)| number(text)).or(ordinal);
                }
            } else if let Some(value) = number(&option[1..]) {
                ordinal = Some(value);
            } else {
                break;
            }
            *at += 1;
            // NONAME only straight after the ordinal.
            if token(*at).is_some_and(|next| is_attribute(next, "NONAME", false)) {
                attributes.push("NONAME");
                *at += 1;
            }
            continue;
        }
        let keyword = ["NONAME", "DATA", "PRIVATE"]
            .into_iter()
            .find(|keyword| is_attribute(next, keyword, gnu));
        // An `@` word GNU ld reads as a name, a fastcall `@name@N`, starts
        // the next export, as in lld-link.
        if quoted || !(gnu_ordinal(option) || keyword.is_some()) {
            if is_attribute(next, "CONSTANT", gnu) {
                return Err(bald_error::unsupported(format!(
                    "{source}:{line}: unsupported export attribute `{option}`"
                )));
            }
            // The next export.
            break;
        }
        if keyword == Some("NONAME") && !gnu {
            bail!("{source}:{line}: NONAME must follow an export ordinal");
        }
        // `@ 7`, the ordinal apart from its `@`, is `@7`.
        let spaced = match (option, token(*at + 1).and_then(Token::word)) {
            ("@", Some((number, false))) => Some(format!("@{number}")),
            _ => None,
        };
        let option = spaced.as_deref().unwrap_or(option);
        *at += usize::from(spaced.is_some());
        if let Some(number) = option.strip_prefix('@') {
            if attributed {
                bail!("{source}:{line}: export ordinal `{option}` after an attribute");
            }
            let parsed = gnu_number(number)
                .and_then(|value| u16::try_from(value).ok())
                .with_context(|| format!("{source}:{line}: invalid export ordinal `{option}`"))?;
            if parsed == 0 {
                bail!("{source}:{line}: export ordinal must be from 1 through 65535");
            }
            if ordinal.replace(parsed).is_some() {
                bail!("{source}:{line}: export specifies multiple ordinals");
            }
        } else if let Some(keyword) = keyword {
            attributed = true;
            attributes.push(keyword);
        }
        *at += 1;
    }
    let ordinal = ordinal.filter(|&ordinal| ordinal != 0);
    if !gnu && attributes.contains(&"NONAME") && ordinal.is_none() {
        bail!("{source}:{line}: a NONAME export requires an explicit ordinal");
    }
    if let Some(ordinal) = ordinal {
        out.push_str(&format!(",@{ordinal}"));
    }
    for attribute in attributes {
        out.push(',');
        out.push_str(attribute);
    }
    // The shared grammar's spellings: `==name` for lld-link's import name
    // (a translated `.def` file's own), and EXPORTAS, which comes last.
    for (prefix, name) in [(",==", import_name), (",EXPORTAS,", export_as)] {
        if let Some(name) = name {
            if name.contains(',') {
                bail!("{source}:{line}: export name `{name}` contains a reserved delimiter");
            }
            out.push_str(prefix);
            out.push_str(name);
        }
    }
    Ok(out)
}

fn section_spec(source: &str, line: usize, tokens: &[Token]) -> Result<String> {
    let (name, _) = tokens
        .first()
        .and_then(Token::word)
        .context("section name expected")?;
    ensure!(
        !name.is_empty() && !name.contains(','),
        "{source}:{line}: invalid section name"
    );
    let mut at = 1;
    if tokens.get(at).is_some_and(|t| is_keyword(t, "CLASS")) {
        at += 1;
        ensure!(
            tokens.get(at).and_then(Token::word).is_some(),
            "{source}:{line}: class name expected"
        );
        at += 1;
    }
    let mut flags = String::new();
    for token in &tokens[at..] {
        let (word, _) = token
            .word()
            .with_context(|| format!("{source}:{line}: section attribute expected"))?;
        flags.push(match word.to_ascii_uppercase().as_str() {
            "READ" => 'R',
            "WRITE" => 'W',
            "EXECUTE" => 'E',
            "SHARED" => 'S',
            _ => bail!("{source}:{line}: unsupported section attribute {word}"),
        });
    }
    ensure!(
        !flags.is_empty(),
        "{source}:{line}: section attributes expected"
    );
    Ok(format!("/section:{name},{flags}"))
}

/// Parse the `.def` constructs whose semantics the PE backend can currently
/// preserve. Unsupported image-setting directives are diagnosed rather than
/// silently ignored.
///
/// `gnu`: read export attributes as GNU ld does rather than lld-link.
pub fn parse_module_definition(source: &str, data: &[u8], gnu: bool) -> Result<ModuleDefinition> {
    let text = std::str::from_utf8(data).with_context(|| format!("{source}: not UTF-8"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.as_bytes().contains(&0) {
        bail!("{source}: module-definition file contains a NUL byte");
    }
    let mut result = ModuleDefinition::default();
    // Which block continuation lines belong to.
    let (mut in_exports, mut in_sections) = (false, false);
    // The current EXPORTS block's tokens, each with its line.
    let mut exports: Vec<(usize, Token)> = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let tokens = lex_line(source, line_number, line)?;
        if tokens.is_empty() {
            continue;
        }
        // Lines that start no statement continue an EXPORTS block, where
        // DATA is an attribute.
        let statement = STATEMENTS.iter().any(|&k| is_keyword(&tokens[0], k))
            && !(in_exports && is_keyword(&tokens[0], "DATA"));
        if in_exports && !statement {
            exports.extend(tokens.into_iter().map(|token| (line_number, token)));
            continue;
        }
        let block = std::mem::take(&mut exports);
        result.exports.extend(export_specs(source, &block, gnu)?);
        if is_keyword(&tokens[0], "SECTIONS") || is_keyword(&tokens[0], "SEGMENTS") {
            (in_exports, in_sections) = (false, true);
            if tokens.len() > 1 {
                result
                    .directives
                    .push(section_spec(source, line_number, &tokens[1..])?);
            }
            continue;
        }
        if is_keyword(&tokens[0], "EXPORTS") {
            (in_exports, in_sections) = (true, false);
            exports.extend(tokens.into_iter().skip(1).map(|token| (line_number, token)));
            continue;
        }
        if is_keyword(&tokens[0], "LIBRARY") || is_keyword(&tokens[0], "NAME") {
            (in_exports, in_sections) = (false, false);
            let name = match tokens.get(1).and_then(Token::word) {
                Some((name, _)) if !name.is_empty() => Some(name.to_string()),
                Some(_) => bail!("{source}:{line_number}: module name is empty"),
                None => None,
            };
            let mut at = usize::from(name.is_some()) + 1;
            if at < tokens.len() {
                if !is_keyword(&tokens[at], "BASE") {
                    return Err(bald_error::unsupported(format!(
                        "{source}:{line_number}: unsupported module-name attribute"
                    )));
                }
                at += 1;
                if !matches!(tokens.get(at), Some(Token::Equal)) {
                    bail!("{source}:{line_number}: `=` expected after BASE");
                }
                at += 1;
                let Some((base, _)) = tokens.get(at).and_then(Token::word) else {
                    bail!("{source}:{line_number}: image base expected after BASE=");
                };
                result.image_base = Some(parse_number(source, line_number, "image base", base)?);
                at += 1;
                if at != tokens.len() {
                    bail!("{source}:{line_number}: unexpected tokens after image base");
                }
            }
            if let Some(name) = name {
                if let Some(previous) = &result.name
                    && previous != &name
                {
                    bail!(
                        "{source}:{line_number}: conflicting module names `{previous}` and `{name}`"
                    );
                }
                result.name = Some(name);
                result.library = is_keyword(&tokens[0], "LIBRARY");
            }
            continue;
        }
        if is_keyword(&tokens[0], "STACKSIZE") {
            (in_exports, in_sections) = (false, false);
            result.stack = Some(size_pair(source, line_number, "STACKSIZE", &tokens[1..])?);
            continue;
        }
        if is_keyword(&tokens[0], "HEAPSIZE") {
            (in_exports, in_sections) = (false, false);
            result.heap = Some(size_pair(source, line_number, "HEAPSIZE", &tokens[1..])?);
            continue;
        }
        if is_keyword(&tokens[0], "VERSION") {
            (in_exports, in_sections) = (false, false);
            result.image_version = Some(image_version(source, line_number, &tokens[1..])?);
            continue;
        }
        for directive in ["IMPORTS", "DESCRIPTION", "CODE", "DATA", "STUB", "EXETYPE"] {
            if is_keyword(&tokens[0], directive) {
                return Err(bald_error::unsupported(format!(
                    "{source}:{line_number}: {directive} is not implemented in .def inputs"
                )));
            }
        }
        if in_sections {
            result
                .directives
                .push(section_spec(source, line_number, &tokens)?);
            continue;
        }
        let word = tokens[0].word().map(|value| value.0).unwrap_or("=");
        bail!("{source}:{line_number}: unknown module-definition directive `{word}`");
    }
    result.exports.extend(export_specs(source, &exports, gnu)?);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_names_exports_aliases_and_attributes() {
        let parsed = parse_module_definition(
            "api.def",
            b"; comment\nLIBRARY \"api name.dll\" BASE=0x1a0000000\n\
              STACKSIZE 0x300000,0x8000\n\
              HEAPSIZE 4194304,36864\n\
              VERSION 7.5\n\
              EXPORTS first=internal @7 NONAME PRIVATE\n\
              forwarded = KERNEL32.GetCurrentProcessId\n\
              value DATA\n",
            false,
        )
        .unwrap();
        assert_eq!(parsed.name.as_deref(), Some("api name.dll"));
        assert_eq!(parsed.image_base, Some(0x1a0000000));
        assert_eq!(parsed.stack, Some((0x300000, Some(0x8000))));
        assert_eq!(parsed.heap, Some((4_194_304, Some(36_864))));
        assert_eq!(parsed.image_version, Some((7, 5)));
        assert_eq!(
            parsed.exports,
            [
                "first=internal,@7,NONAME,PRIVATE",
                "forwarded=KERNEL32.GetCurrentProcessId",
                "value,DATA",
            ]
        );
    }

    /// The import name lld-link and GNU ld give `LIBRARY mylib` and the like.
    #[test]
    fn image_names_take_each_linkers_default_extension() {
        let name = |text: &str, gnu, dll| {
            parse_module_definition("api.def", text.as_bytes(), false)
                .unwrap()
                .image_name(gnu, dll)
        };
        assert_eq!(name("LIBRARY mylib\n", false, true).unwrap(), "mylib.dll");
        assert_eq!(name("NAME prog\n", false, false).unwrap(), "prog.exe");
        assert_eq!(name("LIBRARY a.b\n", false, true).unwrap(), "a.b");
        assert_eq!(name("LIBRARY \"d/x\"\n", false, true).unwrap(), "x.dll");
        assert_eq!(name("LIBRARY d/x.y/z\n", false, true).unwrap(), "z.dll");
        assert_eq!(name("NAME d/x.y/z\n", false, false).unwrap(), "z.exe");
        assert_eq!(name("LIBRARY d/x\n", true, false).unwrap(), "x.dll");
        assert_eq!(name("NAME d\\x\n", true, true).unwrap(), "x.exe");
        assert_eq!(name("EXPORTS f\n", true, true), None);
        let output = |text: &str| {
            parse_module_definition("api.def", text.as_bytes(), false)
                .unwrap()
                .output_name()
        };
        assert_eq!(output("LIBRARY mylib\n").unwrap(), "mylib.dll");
        assert_eq!(output("NAME prog\n").unwrap(), "prog.exe");
        assert_eq!(output("LIBRARY \"d/x\"\n").unwrap(), "d/x.dll");
        assert_eq!(output("LIBRARY my.lib2\n").unwrap(), "my.lib2");
        assert_eq!(output("EXPORTS f\n"), None);
    }

    #[test]
    fn accepts_an_export_on_the_exports_line_and_rejects_ignored_state() {
        let parsed =
            parse_module_definition("api.def", "\u{feff}EXPORTS answer @1\n".as_bytes(), false)
                .unwrap();
        assert_eq!(parsed.exports, ["answer,@1"]);
        // As lld-link reads it, an ordinal may stand apart from its `@`.
        let parsed =
            parse_module_definition("api.def", b"EXPORTS\nanswer @ 2 NONAME\n", false).unwrap();
        assert_eq!(parsed.exports, ["answer,@2,NONAME"]);
        assert_eq!(
            parse_module_definition("api.def", b"STACKSIZE 4096\n", false)
                .unwrap()
                .stack,
            Some((4096, None))
        );
        assert!(parse_module_definition("api.def", b"STACKSIZE 4096,\n", false).is_err());
        assert!(parse_module_definition("api.def", b"LIBRARY api BASE=oops\n", false).is_err());
    }

    #[test]
    fn rejects_exports_the_shared_export_grammar_would_reject() {
        for (definition, gnu) in [
            ("EXPORTS\nfoo @0\n", true),
            ("EXPORTS\nfoo @1 @2\n", true),
            ("EXPORTS\nfoo @70000\n", true),
            ("EXPORTS\nfoo NONAME\n", false),
            ("EXPORTS\nfoo, bar\n", false),
            ("EXPORTS\nfoo @3, NONAME\n", false),
            ("EXPORTS\nfoo , @3\n", true),
            ("EXPORTS\nfoo DATA @3\n", true),
            ("EXPORTS\nfoo PRIVATE NONAME\n", false),
            ("EXPORTS\nfoo=.target\n", false),
            ("EXPORTS\nfoo=target.\n", false),
            ("EXPORTS\n\"foo,bar\"\n", false),
            ("EXPORTS\n\"foo=bar\"\n", false),
            ("EXPORTS\nfoo=\"bar,baz\"\n", false),
        ] {
            assert!(
                parse_module_definition("api.def", definition.as_bytes(), gnu).is_err(),
                "accepted {definition:?}"
            );
        }
    }

    /// lld-link 23's ordinals: `@` takes the next token whatever it is, a
    /// number it cannot read or 0 is no ordinal, the last one counts, and
    /// an `@` word that is no number is the next export.
    #[test]
    fn ordinals_read_as_lld_link_reads_them() {
        for (definition, exports) in [
            ("EXPORTS\nf1 @ \"3\"\n", &["f1,@3"][..]),
            ("EXPORTS\nf1 @\n3\n", &["f1,@3"]),
            ("EXPORTS\nf1 @", &["f1"]),
            ("EXPORTS\nf1 @ NONAME\n", &["f1"]),
            ("EXPORTS\nf1 @ 70000\n", &["f1"]),
            ("EXPORTS\nf1 @0\n", &["f1"]),
            ("EXPORTS\nf1 @1 @2\n", &["f1,@2"]),
            ("EXPORTS\nf1 @\nf2\nf3\n", &["f1", "f3"]),
            ("EXPORTS\nf1 @70000\n", &["f1", "@70000"]),
            ("EXPORTS\nf1 PRIVATE DATA @4\n", &["f1,@4,PRIVATE,DATA"]),
            ("EXPORTS\nf1 @3\nNONAME f2\n", &["f1,@3,NONAME", "f2"]),
            ("EXPORTS\n_std@4\n@fst@4\n", &["_std@4", "@fst@4"]),
            ("EXPORTS\nf1 DATA @fst@4 @3\n", &["f1,DATA", "@fst@4,@3"]),
        ] {
            let parsed = parse_module_definition("api.def", definition.as_bytes(), false).unwrap();
            assert_eq!(parsed.exports, exports, "{definition:?}");
        }
    }

    /// GNU ld's lexer reads `@` alone or before a digit as an ordinal's,
    /// and any other `@` word, a fastcall name, as the next export, as
    /// ld.bfd and ld.lld both do.
    #[test]
    fn gnu_fastcall_exports_follow_other_exports() {
        for (definition, exports) in [
            ("EXPORTS\nstd@4\n@fst@4\n", &["std@4", "@fst@4"][..]),
            ("EXPORTS\nfoo @f1\n", &["foo", "@f1"]),
            ("EXPORTS\nf1 @fst@4=@fst@4\n", &["f1", "@fst@4=@fst@4"]),
            ("EXPORTS\nf1 @5 @fst@4 @3\n", &["f1,@5", "@fst@4,@3"]),
            ("EXPORTS\nf1 DATA\n@fst@4\n", &["f1,DATA", "@fst@4"]),
            ("EXPORTS\nf1\n@5\n", &["f1,@5"]),
            ("EXPORTS\nf1\n@ 5 NONAME\n", &["f1,@5,NONAME"]),
            // strtoul's bases, as GNU ld reads ordinals.
            ("EXPORTS\nf1 @0x1F\n", &["f1,@31"]),
            ("EXPORTS\nf1 @ 0x10\n", &["f1,@16"]),
            ("EXPORTS\nf1 @010\n", &["f1,@8"]),
            ("EXPORTS\nf1 @1a\n", &["f1,@1"]),
        ] {
            let parsed = parse_module_definition("api.def", definition.as_bytes(), true).unwrap();
            assert_eq!(parsed.exports, exports, "{definition:?}");
        }
        for definition in [
            "EXPORTS\nf1 @08\n",
            "EXPORTS\nf1 @0x10000\n",
            "EXPORTS\nf1 @0X10\n",
        ] {
            assert!(
                parse_module_definition("api.def", definition.as_bytes(), true).is_err(),
                "accepted {definition:?}"
            );
        }
        let error = parse_module_definition("api.def", b"EXPORTS\nf1 DATA\n@5\n", true);
        assert!(
            error
                .unwrap_err()
                .to_string()
                .contains("after an attribute")
        );
    }

    #[test]
    fn trailing_comments_are_ignored_after_every_directive() {
        let parsed = parse_module_definition("comments.def", b"LIBRARY api ; module\nVERSION 2.3 ; version\nSTACKSIZE 4096,512 ; stack\nEXPORTS answer @1 ; export\nSECTIONS .data READ WRITE ; section\n", false).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("api"));
        assert_eq!(parsed.image_version, Some((2, 3)));
        assert_eq!(parsed.stack, Some((4096, Some(512))));
        assert_eq!(parsed.exports, ["answer,@1"]);
        assert_eq!(parsed.directives, ["/section:.data,RW"]);
    }

    #[test]
    fn statement_keywords_are_case_sensitive() {
        let parsed = parse_module_definition(
            "names.def",
            b"LIBRARY api\nEXPORTS\n  data\n  version\n  name\n  Code\n  library\n  exports @7\n",
            false,
        )
        .unwrap();
        assert_eq!(parsed.name.as_deref(), Some("api"));
        assert_eq!(
            parsed.exports,
            ["data", "version", "name", "Code", "library", "exports,@7"]
        );
        assert_eq!(parsed.image_version, None);
        assert!(parse_module_definition("names.def", b"library api\n", false).is_err());
    }

    #[test]
    fn comments_can_start_immediately_after_a_token() {
        let parsed =
            parse_module_definition("comments.def", b"EXPORTS\nanswer;comment\n", false).unwrap();
        assert_eq!(parsed.exports, ["answer"]);
    }

    #[test]
    fn semicolons_in_quoted_identifiers_are_preserved() {
        let parsed = parse_module_definition(
            "quotes.def",
            b"LIBRARY \"api;name\" ; comment\nEXPORTS \"answer;name\" ; comment\n",
            false,
        )
        .unwrap();
        assert_eq!(parsed.name.as_deref(), Some("api;name"));
        assert_eq!(parsed.exports, ["answer;name"]);
    }

    /// lld-link 23 reads `== name` anywhere among an export's attributes,
    /// the last one counting, and takes whatever token follows; EXPORTAS
    /// takes the next token and ends the export.
    #[test]
    fn import_names_and_exportas_read_as_lld_link_reads_them() {
        for (definition, exports) in [
            ("EXPORTS\nfoo == bar\n", &["foo,==bar"][..]),
            ("EXPORTS\nfoo==bar\n", &["foo,==bar"]),
            (
                "EXPORTS\nfoo=int @3 NONAME == bar DATA\n",
                &["foo=int,@3,NONAME,DATA,==bar"],
            ),
            (
                "EXPORTS\nfoo == a == \"b c\" PRIVATE\n",
                &["foo,PRIVATE,==b c"],
            ),
            ("EXPORTS\nfoo == DATA\n", &["foo,==DATA"]),
            ("EXPORTS\nfoo ==\nbar\n", &["foo,==bar"]),
            ("EXPORTS\nfoo ==", &["foo"]),
            (
                "EXPORTS\nfoo EXPORTAS bar baz\n",
                &["foo,EXPORTAS,bar", "baz"],
            ),
            (
                "EXPORTS\nfoo @2 EXPORTAS\nNONAME\n",
                &["foo,@2,EXPORTAS,NONAME"],
            ),
            ("EXPORTS\nfoo == x EXPORTAS y\n", &["foo,==x,EXPORTAS,y"]),
            ("EXPORTS\nfoo exportas bar\n", &["foo", "exportas", "bar"]),
        ] {
            let parsed = parse_module_definition("api.def", definition.as_bytes(), false).unwrap();
            assert_eq!(parsed.exports, exports, "{definition:?}");
        }
        for definition in [
            "EXPORTS\nfoo EXPORTAS\n",
            "EXPORTS\nEXPORTAS foo\n",
            "EXPORTS\nfoo EXPORTAS y == x\n",
            "EXPORTS\nfoo == \"a,b\"\n",
        ] {
            assert!(
                parse_module_definition("api.def", definition.as_bytes(), false).is_err(),
                "accepted {definition:?}"
            );
        }
    }

    /// GNU ld's `== name` names the export in the table; it ends the
    /// export, after the ordinal, attributes and commas. EXPORTAS is
    /// ld.lld's, which GNU ld lacks.
    #[test]
    fn gnu_import_names_rename_the_export() {
        for (definition, exports) in [
            ("EXPORTS\nfoo == bar\n", &["foo,EXPORTAS,bar"][..]),
            (
                "EXPORTS\nfoo=int @3, data, == bar baz\n",
                &["foo=int,@3,DATA,EXPORTAS,bar", "baz"],
            ),
            (
                "EXPORTS\nfoo == bar\n@fast@8\n",
                &["foo,EXPORTAS,bar", "@fast@8"],
            ),
            ("EXPORTS\nfoo == bar EXPORTAS baz\n", &["foo,EXPORTAS,baz"]),
            ("EXPORTS\nfoo EXPORTAS baz\n", &["foo,EXPORTAS,baz"]),
        ] {
            let parsed = parse_module_definition("api.def", definition.as_bytes(), true).unwrap();
            assert_eq!(parsed.exports, exports, "{definition:?}");
        }
        for definition in [
            "EXPORTS\nfoo == bar @3\n",
            "EXPORTS\nfoo == bar DATA\n",
            "EXPORTS\nfoo == bar, baz\n",
            "EXPORTS\nfoo ==\n",
            "EXPORTS\nfoo == ,\n",
        ] {
            assert!(
                parse_module_definition("api.def", definition.as_bytes(), true).is_err(),
                "accepted {definition:?}"
            );
        }
    }
}
