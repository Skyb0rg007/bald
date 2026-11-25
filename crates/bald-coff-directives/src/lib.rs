//! Tokenizing a COFF `.drectve` section into its linker options.

use std::borrow::Cow;

/// An option's name and its `:`-separated value, if any. Both borrow the
/// section unless quoting had to be undone.
pub type Directive<'a> = (Cow<'a, [u8]>, Option<Cow<'a, [u8]>>);

/// A parsed option with its producer syntax retained for GNU compatibility.
#[derive(Clone)]
pub struct SourceDirective<'a> {
    value: Directive<'a>,
    gnu_export: bool,
    source_section: u32,
    raw_tail: &'a [u8],
}

impl<'a> SourceDirective<'a> {
    /// The parsed option name and optional value.
    #[inline]
    pub const fn value(&self) -> &Directive<'a> {
        &self.value
    }

    /// Whether the export uses GNU's exact lowercase dash spelling.
    #[inline]
    pub const fn gnu_export(&self) -> bool {
        self.gnu_export
    }

    /// The source section identifier supplied to `append_section`.
    #[inline]
    pub const fn source_section(&self) -> u32 {
        self.source_section
    }

    /// The original section bytes from this option's start to the section's end.
    #[inline]
    pub const fn raw_tail(&self) -> &'a [u8] {
        self.raw_tail
    }
}

/// Cache the allocation-free common case; multiple sections use a lazy scan.
#[derive(Clone, Default)]
pub struct RawSectionsCache<'a> {
    first: Option<&'a [u8]>,
    multiple: bool,
}
impl<'a> RawSectionsCache<'a> {
    pub fn push(&mut self, data: &'a [u8]) {
        self.multiple |= self.first.replace(data).is_some();
    }
    pub fn iter<I: Iterator<Item = &'a [u8]>>(&self, fallback: I) -> RawSections<'a, I> {
        if self.multiple { RawSections::Multiple(fallback) } else { RawSections::Single(self.first.into_iter()) }
    }
}
pub enum RawSections<'a, I> {
    Single(std::option::IntoIter<&'a [u8]>),
    Multiple(I),
}
impl<'a, I: Iterator<Item = &'a [u8]>> Iterator for RawSections<'a, I> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Single(one) => one.next(),
            Self::Multiple(many) => many.next(),
        }
    }
}

/// Append the options `data` holds, in order.
pub fn append<'a>(data: &'a [u8], directives: &mut Vec<Directive<'a>>) {
    parse(data, |directive, _, _| directives.push(directive));
}

/// Retain whether an export used GNU's exact lowercase dash spelling.
pub fn append_sources<'a>(data: &'a [u8], directives: &mut Vec<SourceDirective<'a>>) {
    append_section(data, 0, directives);
}

pub fn append_section<'a>(data: &'a [u8], source_section: u32, directives: &mut Vec<SourceDirective<'a>>) {
    parse(data, |value, gnu_export, raw_tail| {
        directives.push(SourceDirective { value, gnu_export, source_section, raw_tail })
    });
}

fn parse<'a>(data: &'a [u8], mut push: impl FnMut(Directive<'a>, bool, &'a [u8])) {
    // `.drectve` is a command-line fragment, split as lld-link's
    // TokenizeWindowsCommandLine splits one: whitespace separates options
    // only outside quotes, and the quotes themselves are dropped wherever
    // they sit. clang emits `/FAILIFMISMATCH:"name=a value with spaces"`,
    // GCC `-export:"dval",data`.
    let mut at = 0;
    while at < data.len() {
        while at < data.len() && separator(data[at]) {
            at += 1;
        }
        let start = at;
        let (end, token) = token(data, at);
        at = end;
        if !token.is_empty() && split(&token).is_none() {
            // A bare token (an input, or an option behind a byte-order
            // mark), which lld-link refuses: an empty name with the token
            // as its value.
            push((Cow::Borrowed(b""), Some(token)), false, &data[start..]);
            continue;
        }
        let raw = &data[start..end];
        let gnu_export = raw.starts_with(b"-export:") || raw == b"-export";
        let directive = match token {
            Cow::Borrowed(token) => split(token).map(|(name, value)| (Cow::Borrowed(name), value.map(Cow::Borrowed))),
            Cow::Owned(token) => split(&token)
                .map(|(name, value)| (Cow::Owned(name.to_vec()), value.map(|value| Cow::Owned(value.to_vec())))),
        };
        if let Some(directive) = directive {
            push(directive, gnu_export, &data[start..]);
        }
    }
}

/// An option token's name and value, or None for a bare token.
fn split(token: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let rest = token.strip_prefix(b"/").or_else(|| token.strip_prefix(b"-"))?;
    Some(match rest.iter().position(|&byte| byte == b':') {
        Some(colon) => (&rest[..colon], Some(&rest[colon + 1..])),
        None => (rest, None),
    })
}

/// lld's (LLVM's TokenizeWindowsCommandLine) separators.
fn separator(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0)
}

// The caller has checked the first byte is ordinary. Probe nearby delimiters
// inline, reserving the dispatched search for longer plain spans.
fn quoted_run(data: &[u8]) -> usize {
    let prefix = data.len().min(16);
    if let Some(end) = data[1..prefix].iter().position(|&b| matches!(b, b'\\' | b'"')) {
        return end + 1;
    }
    if prefix == data.len() {
        return prefix;
    }
    prefix + memchr::memchr2(b'\\', b'"', &data[prefix..]).unwrap_or(data.len() - prefix)
}

// Keep quote-state work out of the common borrowed-token scan.
#[inline(never)]
fn quoted(data: &[u8], mut at: usize, out: &mut Vec<u8>) -> usize {
    while at < data.len() {
        let byte = data[at];
        if byte == b'\\' {
            let run = data[at..].iter().take_while(|&&b| b == b'\\').count();
            if data.get(at + run) == Some(&b'"') {
                out.resize(out.len() + run / 2, b'\\');
                at += run;
                if run % 2 == 1 {
                    out.push(b'"');
                    at += 1;
                }
            } else {
                out.extend_from_slice(&data[at..at + run]);
                at += run;
            }
            continue;
        }
        if byte == b'"' {
            if data.get(at + 1) == Some(&b'"') {
                out.push(b'"');
                at += 2;
                continue;
            }
            return at + 1;
        }
        let run = quoted_run(&data[at..]);
        // Fixed short copies stay inline instead of calling memcpy per span.
        match &data[at..at + run] {
            [a] => out.push(*a),
            [a, b] => out.extend_from_slice(&[*a, *b]),
            [a, b, c] => out.extend_from_slice(&[*a, *b, *c]),
            bytes => out.extend_from_slice(bytes),
        }
        at += run;
    }
    at
}

/// The token starting at `start` and where it ends, Windows command-line
/// quoting undone as LLVM's TokenizeWindowsCommandLine undoes it: quotes
/// toggle and vanish, `""` inside quotes is one literal quote, an odd run of
/// backslashes before a quote makes it literal, and backslashes before a
/// quote halve. Most tokens hold no quote and borrow; the rest are copied.
fn token(data: &[u8], start: usize) -> (usize, Cow<'_, [u8]>) {
    let mut out: Option<Vec<u8>> = None;
    let mut at = start;
    while at < data.len() {
        let byte = data[at];
        if separator(byte) {
            break;
        }
        if byte == b'\\' {
            let run = data[at..].iter().take_while(|&&b| b == b'\\').count();
            if data.get(at + run) == Some(&b'"') {
                let out = out.get_or_insert_with(|| data[start..at].to_vec());
                out.resize(out.len() + run / 2, b'\\');
                at += run;
                if run % 2 == 1 {
                    out.push(b'"');
                    at += 1;
                }
                continue;
            }
            if let Some(out) = &mut out {
                out.extend_from_slice(&data[at..at + run]);
            }
            at += run;
            continue;
        }
        if byte == b'"' {
            let out = out.get_or_insert_with(|| data[start..at].to_vec());
            at = quoted(data, at + 1, out);
            continue;
        } else if let Some(out) = &mut out {
            out.push(byte);
        }
        at += 1;
    }
    match out {
        Some(out) => (at, Cow::Owned(out)),
        None => (at, Cow::Borrowed(&data[start..at])),
    }
}

/// The dash directives understood by BFD's PE DEF/common-alignment readers.
pub fn gnu_supported(source: &SourceDirective<'_>) -> bool {
    source.raw_tail.first() == Some(&b'-')
        && matches!(
            source.value.0.as_ref(),
            b"export" | b"aligncomm" | b"exclude-symbols" | b"heap" | b"stack" | b"attr"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: &[u8]) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        append(data, &mut out);
        out.into_iter().map(|(name, value)| (name.into_owned(), value.map(Cow::into_owned))).collect()
    }

    fn owned(expected: &[(&[u8], Option<&[u8]>)]) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        (expected.iter()).map(|&(name, value)| (name.to_vec(), value.map(<[u8]>::to_vec))).collect()
    }

    #[test]
    fn quotes_vanish_wherever_they_sit() {
        assert_eq!(
            parse(b" -export:\"dval\",data /FAILIFMISMATCH:\"k=a b\"\0/include:x"),
            owned(&[
                (b"export".as_slice(), Some(b"dval,data".as_slice())),
                (b"FAILIFMISMATCH", Some(b"k=a b")),
                (b"include", Some(b"x")),
            ])
        );
        assert_eq!(
            parse(b"\"/export:a b\" /x:\\\"q\\\\\"r\" -y"),
            owned(&[(b"export".as_slice(), Some(b"a b".as_slice())), (b"x", Some(b"\"q\\r")), (b"y", None),])
        );
    }

    #[test]
    fn export_producer_syntax_is_retained_without_changing_tokens() {
        let mut parsed = Vec::new();
        append_sources(b"-export:a,@3 /EXPORT:b,@4 /export:c -EXPORT:d", &mut parsed);
        assert_eq!(parsed.iter().map(|d| d.gnu_export).collect::<Vec<_>>(), [true, false, false, false]);
        assert_eq!(
            parsed.iter().map(|d| d.value.0.as_ref()).collect::<Vec<_>>(),
            [b"export".as_slice(), b"EXPORT", b"export", b"EXPORT"]
        );
    }

    #[test]
    fn raw_provenance_respects_quoted_spelling_and_corrupt_fragments() {
        for data in [
            b"\"-export:a,@3\" -ex\"port\":b /EXPORT:c".as_slice(),
            b" -export:\"unterminated",
            b"\0\0",
            b"/export:\"a\\\"b\" -x:",
        ] {
            let mut plain = Vec::new();
            append(data, &mut plain);
            let mut sources = Vec::new();
            append_sources(data, &mut sources);
            assert_eq!(plain.len(), sources.len());
            for (plain, source) in plain.iter().zip(&sources) {
                assert_eq!(plain, &source.value);
            }
        }
        let mut sources = Vec::new();
        append_sources(b"\"-export:a,@3\" -ex\"port\":b /EXPORT:c", &mut sources);
        assert!(sources.iter().all(|s| !s.gnu_export));
    }

    #[test]
    fn raw_section_cache_only_visits_fallback_for_multiples() {
        for count in 0..=2 {
            let mut cache = RawSectionsCache::default();
            for _ in 0..count {
                cache.push(b"x");
            }
            let visited = std::cell::Cell::new(false);
            let fallback = [b"a".as_slice(), b"b"].into_iter().inspect(|_| visited.set(true));
            let values: Vec<_> = cache.iter(fallback).collect();
            assert_eq!(visited.get(), count > 1);
            assert_eq!(values.len(), count);
        }
    }

    #[test]
    fn bare_tokens_keep_their_text_under_an_empty_name() {
        assert_eq!(
            parse(b"foo.lib /EXPORT:bar \xEF\xBB\xBF/x"),
            owned(&[
                (b"".as_slice(), Some(b"foo.lib".as_slice())),
                (b"EXPORT", Some(b"bar")),
                (b"", Some(b"\xEF\xBB\xBF/x")),
            ])
        );
    }

    /// As LLVM's TokenizeWindowsCommandLine: `""` inside quotes is a quote,
    /// outside them an empty quoted run; a form feed separates nothing.
    #[test]
    fn doubled_quotes_inside_quotes_are_literal() {
        assert_eq!(
            parse(b"/export:\"a\"\"b\"=f -x:\"\"c\"\"\"\" /y:d\x0ce"),
            owned(
                &[(b"export".as_slice(), Some(b"a\"b=f".as_slice())), (b"x", Some(b"c\"")), (b"y", Some(b"d\x0ce")),]
            )
        );
        assert_eq!(
            parse(b"/defaultlib:\"x\\\\\" /include:y"),
            owned(&[(b"defaultlib".as_slice(), Some(b"x\\".as_slice())), (b"include", Some(b"y")),])
        );
    }
}
