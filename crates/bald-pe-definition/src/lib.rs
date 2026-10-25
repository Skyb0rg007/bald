//! Parser for the export-bearing subset of Windows module-definition files.
//!
//! The image writer already has one `/EXPORT:` grammar. This module translates
//! `.def` export lines into that grammar so aliases, forwarders, ordinals and
//! attributes have exactly one implementation.

use anyhow::{Context, Result, bail, ensure};

mod statements;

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
    /// Explicit export specifications. Ordinary names use `/EXPORT:` syntax;
    /// delimiter-bearing names use the private NUL-separated representation
    /// consumed by `bald_pe_export_request::parse_explicit_export`.
    pub exports: Vec<String>,
    /// Section attributes translated to the shared /SECTION grammar.
    pub directives: Vec<String>,
    /// GNU ld's `IMPORTS`.
    pub imports: Vec<DefImport>,
}

/// One `IMPORTS` entry, as GNU ld's deffilep.y reads it:
/// `[internal =] module[.ext].(name | ordinal) [== its_name]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefImport {
    /// The name the link refers to it by; the import's own name if none.
    pub internal: Option<String>,
    /// The DLL, with `.dll` unless the entry named an extension.
    pub module: String,
    /// The name to import, or `None` for `ordinal`.
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    /// `== its_name`: the name the DLL exports it by, if not `name`.
    pub its_name: Option<String>,
}

impl DefImport {
    /// The symbol name the link resolves, without i386's `_`.
    pub fn symbol(&self) -> &str {
        (self.internal.as_deref())
            .or(self.name.as_deref())
            .unwrap_or_default()
    }
}

/// The `IMPORTS` entries of one line.
fn import_specs(source: &str, line: usize, tokens: &[Token]) -> Result<Vec<DefImport>> {
    let mut imports = Vec::new();
    let mut at = 0;
    let word = |at: usize| tokens.get(at).and_then(Token::word).map(|(word, _)| word);
    while at < tokens.len() {
        let mut import = DefImport::default();
        if matches!(tokens.get(at + 1), Some(Token::Equal)) {
            import.internal = Some(
                word(at)
                    .with_context(|| format!("{source}:{line}: import name expected"))?
                    .to_owned(),
            );
            at += 2;
        }
        let target = word(at).with_context(|| format!("{source}:{line}: import expected"))?;
        at += 1;
        let parts: Vec<&str> = target.split('.').collect();
        let (module, ext, last) = match parts[..] {
            [module, ext, last] => (module, ext, last),
            [module, last] => (module, "dll", last),
            _ => bail!("{source}:{line}: `{target}` is not module.name or module.ext.name"),
        };
        ensure!(
            !module.is_empty() && !last.is_empty(),
            "{source}:{line}: `{target}` is not module.name or module.ext.name"
        );
        import.module = format!("{module}.{ext}");
        if last.bytes().all(|b| b.is_ascii_digit()) {
            let ordinal = last
                .parse()
                .with_context(|| format!("{source}:{line}: bad ordinal {last}"))?;
            import.ordinal = Some(ordinal);
            ensure!(
                import.internal.is_some(),
                "{source}:{line}: an import by ordinal needs `name =`"
            );
        } else {
            import.name = Some(last.to_owned());
        }
        if matches!(tokens.get(at), Some(Token::EqualEqual)) {
            let its =
                word(at + 1).with_context(|| format!("{source}:{line}: name expected after =="))?;
            import.its_name = Some(its.to_owned());
            at += 2;
        }
        imports.push(import);
    }
    Ok(imports)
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

#[derive(Clone, Copy, Debug)]
enum Token<'a> {
    Word {
        text: &'a str,
        quoted: bool,
    },
    Equal,
    /// `==`, as LLVM's and GNU ld's lexers read two adjacent `=`.
    EqualEqual,
    Comma,
}

impl Token<'_> {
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

// LLVM's DEF lexer treats VT as a separator and FF as identity content.
const fn separator(byte: u8, gnu: bool) -> bool {
    if gnu {
        byte.is_ascii_whitespace() || byte == 0x0b
    } else {
        matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0b)
    }
}

const WORD_END: [[bool; 256]; 2] = {
    let mut table = [[false; 256]; 2];
    let mut frontend = 0;
    while frontend < 2 {
        let mut byte = 0;
        while byte < 256 {
            table[frontend][byte] =
                separator(byte as u8, frontend == 1) || matches!(byte as u8, b'=' | b',' | b';');
            byte += 1;
        }
        frontend += 1;
    }
    table
};
type LexedLine<'a> = (Vec<(usize, Token<'a>)>, usize, usize);

fn lex_line<'a>(
    source: &str,
    mut line_number: usize,
    line: &'a str,
    gnu: bool,
) -> Result<LexedLine<'a>> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\n' {
            line_number += 1;
            at += 1;
            break;
        }
        if separator(bytes[at], gnu) || bytes[at] == 0x0c {
            at += 1;
            continue;
        }
        match bytes[at] {
            b';' => {
                at = line[at..].find('\n').map_or(bytes.len(), |n| {
                    line_number += 1;
                    at + n + 1
                });
                break;
            }
            b'=' if bytes.get(at + 1) == Some(&b'=') => {
                tokens.push((line_number, Token::EqualEqual));
                at += 2;
            }
            b'=' => {
                tokens.push((line_number, Token::Equal));
                at += 1;
            }
            b',' => {
                tokens.push((line_number, Token::Comma));
                at += 1;
            }
            quote @ b'"' | quote @ b'\'' if quote == b'"' || gnu => {
                at += 1;
                let start = at;
                while at < bytes.len() && bytes[at] != quote {
                    at += 1;
                }
                if at == bytes.len() {
                    bail!("{source}:{line_number}: unterminated quoted identifier");
                }
                tokens.push((
                    line_number,
                    Token::Word {
                        text: &line[start..at],
                        quoted: true,
                    },
                ));
                line_number += bytes[start..at].iter().filter(|&&b| b == b'\n').count();
                at += 1;
            }
            _ => {
                let start = at;
                while at < bytes.len() && !WORD_END[usize::from(gnu)][bytes[at] as usize] {
                    at += 1;
                }
                tokens.push((
                    line_number,
                    Token::Word {
                        text: &line[start..at],
                        quoted: false,
                    },
                ));
            }
        }
    }
    Ok((tokens, at, line_number))
}

/// Whether `token` is `keyword`. Statement keywords are case sensitive in
/// MSVC's, LLVM's and GNU's grammars: `name` or `data` in an EXPORTS block
/// is an export.
fn is_keyword(token: &Token, keyword: &str) -> bool {
    token
        .word()
        .is_some_and(|(word, quoted)| !quoted && word == keyword)
}

/// A `.def` number as its reader takes it: GNU ld's through `strtoul(n,
/// 0, 0)` ([`gnu_number`]), lld-link 23's through LLVM's auto-sensed radix
/// (`0x`, `0b`, `0o`, or `0` for octal), so `010` is 8 in both.
fn parse_number(source: &str, line: usize, what: &str, text: &str, gnu: bool) -> Result<u64> {
    let parsed = if gnu {
        gnu_number(text)
    } else {
        let (radix, digits) = bald_args_spelling::auto_radix_digits(text);
        // from_str_radix takes a sign; LLVM's reading does not.
        (!digits.starts_with(['+', '-']))
            .then(|| u64::from_str_radix(digits, radix).ok())
            .flatten()
    };
    parsed.with_context(|| format!("{source}:{line}: invalid {what} `{text}`"))
}

fn size_pair(
    source: &str,
    line: usize,
    directive: &str,
    tokens: &[Token],
    gnu: bool,
) -> Result<(u64, Option<u64>)> {
    let Some((reserve, _)) = tokens.first().and_then(Token::word) else {
        bail!("{source}:{line}: {directive} reserve size expected");
    };
    let reserve = parse_number(
        source,
        line,
        &format!("{directive} reserve size"),
        reserve,
        gnu,
    )?;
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
                gnu,
            )?)
        }
        Some(_) => bail!("{source}:{line}: comma expected before {directive} commit size"),
    };
    Ok((reserve, commit))
}

fn image_version(source: &str, line: usize, tokens: &[Token], gnu: bool) -> Result<(u16, u16)> {
    let Some((version, _)) = tokens.first().and_then(Token::word) else {
        bail!("{source}:{line}: VERSION number expected");
    };
    if tokens.len() != 1 {
        bail!("{source}:{line}: unexpected tokens after VERSION");
    }
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    let parse = |part: &str| {
        let value = if gnu {
            // Preserve the existing GNU policy independently of LLVM's reader.
            part.parse::<u16>().ok()
        } else {
            // LLVM reads unsigned decimal u32, then narrows the PE fields.
            (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse::<u32>().ok().map(|n| n as u16))
                .flatten()
        };
        value.with_context(|| format!("{source}:{line}: invalid VERSION `{version}`"))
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
        !quoted
            && (word == keyword
                || (gnu
                    && word.len() == keyword.len()
                    && word
                        .bytes()
                        .eq(keyword.bytes().map(|byte| byte.to_ascii_lowercase()))))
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
    let mut alias = None;
    *at += 1;
    if matches!(token(*at), Some(Token::Equal)) {
        *at += 1;
        let Some((target, _)) = token(*at).and_then(Token::word) else {
            bail!("{source}:{line}: export target expected after `=`");
        };
        if target.is_empty() {
            bail!("{source}:{line}: export target is empty");
        }
        if target.contains('.') && (target.starts_with('.') || target.ends_with('.')) {
            bail!("{source}:{line}: export forwarder has an empty module or symbol");
        }
        alias = Some(target);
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
        // CONSTANT: lld-link's import library makes the member
        // IMPORT_OBJECT_CONST; GNU ld only lists it in `--output-def`.
        let keyword = ["NONAME", "DATA", "PRIVATE", "CONSTANT"]
            .into_iter()
            .find(|keyword| is_attribute(next, keyword, gnu));
        // An `@` word GNU ld reads as a name, a fastcall `@name@N`, starts
        // the next export, as in lld-link.
        if quoted || !(gnu_ordinal(option) || keyword.is_some()) {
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
    // Size the request once after parsing attributes, so ordinary definitions
    // do not repeatedly grow their strings for ordinal and attribute suffixes.
    let suffix: usize = attributes.iter().map(|name| name.len() + 1).sum();
    let mut out = String::with_capacity(
        public.len()
            + alias.map_or(0, |target| target.len() + 1)
            + suffix
            + usize::from(ordinal.is_some()) * 8,
    );
    out.push_str(public);
    if let Some(target) = alias {
        out.push('=');
        out.push_str(target);
    }
    let options_start = out.len();
    if let Some(ordinal) = ordinal {
        out.push_str(&format!(",@{ordinal}"));
    }
    for attribute in attributes {
        out.push(',');
        out.push_str(attribute);
    }
    // DEF identifiers can contain the command-line grammar's separators.
    // NUL is rejected in the input and cannot occur in argv: frame those
    // rare identities separately, retaining the ordinary allocation path.
    if memchr::memchr2(b',', b'=', public.as_bytes()).is_some()
        || alias.is_some_and(|name| memchr::memchr(b',', name.as_bytes()).is_some())
        || import_name.is_some_and(|name| name.contains(','))
        || export_as.is_some_and(|name| name.contains(','))
    {
        let mut framed = format!(
            "\0{public}\0{}\0{}{}\0",
            alias.unwrap_or(public),
            if alias.is_some() { "x=x" } else { "x" },
            &out[options_start..]
        );
        for name in [import_name, export_as] {
            if let Some(name) = name {
                framed.push('1');
                framed.push_str(name);
            }
            framed.push('\0');
        }
        return Ok(framed);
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
        // GNU ld's `attr_list opt_comma attr`: a comma may part two.
        if matches!(token, Token::Comma) && !flags.is_empty() {
            continue;
        }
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
    // LLVM trims file-ending whitespace before lexing. FF remains part of
    // interior or quoted identifiers, but not an unquoted final token.
    let text = if gnu {
        text
    } else {
        text.trim_end_matches([' ', '\t', '\r', '\n', '\u{b}', '\u{c}'])
    };
    if text.as_bytes().contains(&0) {
        bail!("{source}: module-definition file contains a NUL byte");
    }
    let mut result = ModuleDefinition::default();
    // Which block continuation lines belong to.
    let (mut in_exports, mut in_sections) = (false, false);
    let mut in_imports = false;
    // The current EXPORTS block's tokens, each with its line.
    let mut exports: Vec<(usize, Token)> = Vec::new();
    for block in statements::read(source, text, gnu)? {
        let line_number = block[0].0;
        if is_keyword(&block[0].1, "EXPORTS") {
            // The logical block is already complete: consume its located
            // tokens directly instead of copying every export token twice.
            result
                .exports
                .extend(export_specs(source, &block[1..], gnu)?);
            (in_exports, in_sections, in_imports) = (true, false, false);
            continue;
        }
        let tokens: Vec<Token> = block.iter().map(|&(_, token)| token).collect();
        // Lines that start no statement continue an EXPORTS block, where
        // DATA is an attribute.
        let statement = STATEMENTS.iter().any(|&k| is_keyword(&tokens[0], k))
            && !(in_exports && is_keyword(&tokens[0], "DATA"));
        if in_exports && !statement {
            exports.extend(block);
            continue;
        }
        if in_imports && !statement {
            result
                .imports
                .extend(import_specs(source, line_number, &tokens)?);
            continue;
        }
        in_imports = false;
        let previous = std::mem::take(&mut exports);
        result.exports.extend(export_specs(source, &previous, gnu)?);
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
            exports.extend(block.into_iter().skip(1));
            continue;
        }
        if is_keyword(&tokens[0], "LIBRARY") || is_keyword(&tokens[0], "NAME") {
            (in_exports, in_sections) = (false, false);
            let name = match tokens.get(1).and_then(Token::word) {
                // GNU ld's `LIBRARY BASE=...`: BASE is its keyword, the
                // name optional.
                Some(_) if gnu && is_keyword(&tokens[1], "BASE") => None,
                Some((name, _)) if !name.is_empty() => Some(name.to_string()),
                Some(_) if gnu => bail!("{source}:{line_number}: module name is empty"),
                Some(_) => None,
                None => None,
            };
            let mut at = usize::from(
                tokens.get(1).and_then(Token::word).is_some()
                    && !(gnu && is_keyword(&tokens[1], "BASE")),
            ) + 1;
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
                result.image_base =
                    Some(parse_number(source, line_number, "image base", base, gnu)?);
                at += 1;
                if at != tokens.len() {
                    bail!("{source}:{line_number}: unexpected tokens after image base");
                }
            }
            if gnu && name.is_none() && tokens.len() == 1 {
                bail!("{source}:{line_number}: module name expected");
            }
            if !gnu || name.is_some() {
                result.name = name;
                result.library = is_keyword(&tokens[0], "LIBRARY");
            }
            continue;
        }
        if is_keyword(&tokens[0], "STACKSIZE") {
            (in_exports, in_sections) = (false, false);
            result.stack = Some(size_pair(
                source,
                line_number,
                "STACKSIZE",
                &tokens[1..],
                gnu,
            )?);
            continue;
        }
        if is_keyword(&tokens[0], "HEAPSIZE") {
            (in_exports, in_sections) = (false, false);
            result.heap = Some(size_pair(
                source,
                line_number,
                "HEAPSIZE",
                &tokens[1..],
                gnu,
            )?);
            continue;
        }
        if is_keyword(&tokens[0], "VERSION") {
            (in_exports, in_sections) = (false, false);
            result.image_version = Some(image_version(source, line_number, &tokens[1..], gnu)?);
            continue;
        }
        if gnu && is_keyword(&tokens[0], "DESCRIPTION") {
            // GNU ld reads `DESCRIPTION text` and writes it nowhere.
            (in_exports, in_sections) = (false, false);
            ensure!(
                tokens.len() == 2 && tokens[1].word().is_some(),
                "{source}:{line_number}: DESCRIPTION takes one name or string"
            );
            continue;
        }
        if is_keyword(&tokens[0], "DESCRIPTION") {
            // lld-link 23 has no DESCRIPTION.
            bail!("{source}:{line_number}: unknown directive `DESCRIPTION`");
        }
        if gnu && is_keyword(&tokens[0], "IMPORTS") {
            (in_exports, in_sections, in_imports) = (false, false, true);
            let entries = import_specs(source, line_number, &tokens[1..])?;
            result.imports.extend(entries);
            continue;
        }
        if gnu && (is_keyword(&tokens[0], "CODE") || is_keyword(&tokens[0], "DATA")) {
            (in_exports, in_sections) = (false, false);
            // GNU ld records these in its .def metadata but never applies
            // them to PE output sections. Validate the grammar only.
            section_spec(source, line_number, &tokens)?;
            continue;
        }
        for directive in ["IMPORTS", "CODE", "DATA", "STUB", "EXETYPE"] {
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
