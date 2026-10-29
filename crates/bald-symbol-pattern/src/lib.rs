//! Shell-style symbol-name patterns, as version scripts, dynamic lists and
//! linker scripts spell them: `*`, `?` and `[...]` classes.

pub mod bytes;
pub mod raw;
pub mod set;

/// A symbol-name pattern from a `global:`/`local:` list.
#[derive(Debug, Clone)]
pub enum Pattern {
    /// Byte expressions use the existing UTF-8 variants whenever possible.
    Raw(Box<raw::RawPattern>),
    /// A literal name, matched exactly (the common case).
    Exact(String),
    /// `prefix*`: the shape almost every real pattern has — `.text.*`,
    /// `_ZTS*`, `crtbegin*`. Matching it is a `starts_with`, where running
    /// the general matcher over it measured 8.6% of a link whose script was
    /// GNU ld's own.
    Prefix(String),
    /// `*suffix`.
    Suffix(String),
    /// `*` alone: everything.
    Any,
    /// Literal runs separated only by stars; searched with byte substrings.
    StarGlob(StarGlob),
    /// Anything else: `?` or character classes.
    Glob(String),
    /// LLVM character classes and question marks consume bytes in every locale.
    LlvmGlob(String),
}

impl Pattern {
    /// Only GNU question marks/classes can consume locale-dependent characters.
    pub fn needs_locale(&self) -> bool {
        cfg!(unix)
            && match self {
                Self::Glob(text) => locale_syntax(text.as_bytes()),
                Self::Raw(raw) => raw.needs_locale(),
                Self::Exact(_)
                | Self::Prefix(_)
                | Self::Suffix(_)
                | Self::Any
                | Self::StarGlob(_)
                | Self::LlvmGlob(_) => false,
            }
    }

    /// The exact name this pattern matches, or the pattern itself when it
    /// can match more than one name.
    pub fn into_exact(self) -> Result<Vec<u8>, Self> {
        match self {
            Pattern::Exact(name) => Ok(name.into_bytes()),
            Pattern::Raw(raw) if raw.exact => Ok(raw.bytes),
            Pattern::Raw(_)
            | Pattern::Prefix(_)
            | Pattern::Suffix(_)
            | Pattern::Any
            | Pattern::StarGlob(_)
            | Pattern::Glob(_)
            | Pattern::LlvmGlob(_) => Err(self),
        }
    }
    #[inline]
    pub fn parse_bytes(bytes: &[u8], lld: bool) -> Result<Self, &'static str> {
        if let Ok(text) = std::str::from_utf8(bytes) {
            return if lld {
                Self::parse_lld(text)
            } else {
                Ok(Self::parse(text))
            };
        }
        Ok(Self::Raw(Box::new(raw::RawPattern::new(
            bytes.to_vec(),
            lld,
            false,
        )?)))
    }
    /// GNU section selectors use FNM_NOESCAPE; LLVM selectors unescape even
    /// literal patterns, unlike version/symbol names.
    pub fn parse_section_bytes(bytes: &[u8], lld: bool) -> Result<Self, &'static str> {
        if lld && bytes.contains(&b'\\') && !bald_llvm_glob::has_wildcards(bytes) {
            let mut literal = Vec::with_capacity(bytes.len());
            let mut at = 0;
            while at < bytes.len() {
                if bytes[at] == b'\\' {
                    at += 1;
                    if at == bytes.len() {
                        return Err("invalid glob pattern: trailing backslash");
                    }
                }
                literal.push(bytes[at]);
                at += 1;
            }
            return Ok(Self::exact_bytes(&literal));
        }
        if lld || !bytes.contains(&b'\\') {
            return Self::parse_bytes(bytes, lld);
        }
        let mut literal = Vec::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            literal.push(byte);
            if byte == b'\\' {
                literal.push(byte);
            }
        }
        Self::parse_bytes(&literal, false)
    }
    pub fn exact_bytes(bytes: &[u8]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(text) => Self::Exact(text.to_owned()),
            Err(_) => Self::Raw(Box::new(
                raw::RawPattern::new(bytes.to_vec(), false, true).unwrap(),
            )),
        }
    }
    pub fn exact_name(&self) -> Option<&[u8]> {
        match self {
            Self::Exact(text) => Some(text.as_bytes()),
            Self::Raw(raw) if raw.exact => Some(&raw.bytes),
            Self::Raw(_)
            | Self::Prefix(_)
            | Self::Suffix(_)
            | Self::Any
            | Self::StarGlob(_)
            | Self::Glob(_)
            | Self::LlvmGlob(_) => None,
        }
    }
    pub fn expression_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        match self {
            Self::Raw(raw) => raw.bytes.as_slice().into(),
            Self::Exact(_)
            | Self::Prefix(_)
            | Self::Suffix(_)
            | Self::Any
            | Self::StarGlob(_)
            | Self::Glob(_)
            | Self::LlvmGlob(_) => match self.expression() {
                std::borrow::Cow::Borrowed(text) => text.as_bytes().into(),
                std::borrow::Cow::Owned(text) => text.into_bytes().into(),
            },
        }
    }

    /// LLVM keeps non-glob identities exact and uses its own bracket grammar.
    pub fn parse_lld(s: &str) -> Result<Pattern, &'static str> {
        if s.as_bytes().contains(&b'[') || s.ends_with('\\') {
            let normalized = bald_llvm_glob::normalize(s.as_bytes())?;
            if let Some(bytes) = normalized {
                let text =
                    std::str::from_utf8(&bytes).expect("ASCII glob escaping preserves UTF-8");
                return Ok(Self::parse_impl::<true>(text));
            }
        }
        Ok(Self::parse_impl::<true>(s))
    }

    pub fn parse(s: &str) -> Pattern {
        Self::parse_impl::<false>(s)
    }
    fn parse_impl<const LLVM: bool>(s: &str) -> Pattern {
        let b = s.as_bytes();
        if !b
            .iter()
            .any(|c| matches!(c, b'*' | b'?' | b'[') || (!LLVM && *c == b'\\'))
        {
            return Pattern::Exact(s.to_string());
        }
        if !LLVM && let Some(name) = escaped_literal(b) {
            return Pattern::Exact(name);
        }
        if b == b"*" {
            return Pattern::Any;
        }
        // One trailing or leading `*` and no other metacharacter: the two
        // shapes worth special-casing, and between them nearly every
        // pattern a script or version script contains.
        let plain = |part: &[u8]| !part.iter().any(|c| matches!(c, b'*' | b'?' | b'[' | b'\\'));
        if b[b.len() - 1] == b'*' && plain(&b[..b.len() - 1]) {
            return Pattern::Prefix(s[..s.len() - 1].to_string());
        }
        if b[0] == b'*' && plain(&b[1..]) {
            return Pattern::Suffix(s[1..].to_string());
        }
        if !b.iter().any(|c| matches!(c, b'?' | b'[' | b'\\')) {
            return Pattern::StarGlob(StarGlob::new(s));
        }
        if LLVM {
            Pattern::LlvmGlob(s.to_string())
        } else {
            Pattern::Glob(s.to_string())
        }
    }
    pub fn matches(&self, name: &[u8]) -> bool {
        match self {
            Pattern::Raw(raw) => raw.matches(name),
            Pattern::Exact(s) => s.as_bytes() == name,
            Pattern::Prefix(p) => name.starts_with(p.as_bytes()),
            Pattern::Suffix(p) => name.ends_with(p.as_bytes()),
            Pattern::Any => true,
            Pattern::StarGlob(g) => g.matches(name),
            Pattern::Glob(g) => gnu_match(g.as_bytes(), name),
            Pattern::LlvmGlob(g) => glob_match(g.as_bytes(), name),
        }
    }

    /// Is this a wildcard rather than a literal name? The exact names are
    /// answered by hash lookup elsewhere; these are the ones scanned.
    pub fn is_wildcard(&self) -> bool {
        self.exact_name().is_none()
    }

    /// The pattern's literal text, for callers indexing on its prefix.
    pub fn text(&self) -> &str {
        match self {
            Pattern::Exact(s)
            | Pattern::Prefix(s)
            | Pattern::Suffix(s)
            | Pattern::Glob(s)
            | Pattern::LlvmGlob(s) => s,
            Pattern::Raw(raw) => &raw.display,
            Pattern::StarGlob(g) => &g.text,
            Pattern::Any => "*",
        }
    }

    /// The complete expression, including stars removed by prefix/suffix
    /// optimizations. Use this for identity checks and diagnostics.
    pub fn expression(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Pattern::Prefix(s) => format!("{s}*").into(),
            Pattern::Suffix(s) => format!("*{s}").into(),
            Pattern::Raw(_)
            | Pattern::Exact(_)
            | Pattern::Any
            | Pattern::StarGlob(_)
            | Pattern::Glob(_)
            | Pattern::LlvmGlob(_) => self.text().into(),
        }
    }
}

/// `a\*b` or `fo\o`: backslashes but no wildcard they leave unescaped. GNU
/// ld's `realsymbol` reads such a pattern as the one name it spells, with
/// the escapes removed (a trailing backslash stays), and so gives it an
/// exact name's priority.
fn escaped_literal(b: &[u8]) -> Option<String> {
    let mut name = Vec::with_capacity(b.len());
    let mut escaped = false;
    for &c in b {
        if escaped {
            *name.last_mut()? = c;
            escaped = false;
            continue;
        }
        if matches!(c, b'*' | b'?' | b'[') {
            return None;
        }
        name.push(c);
        escaped = c == b'\\';
    }
    String::from_utf8(name).ok()
}

/// A star-only glob with its middle runs' substring searchers built once:
/// every exported name is tested against every such pattern, and building a
/// searcher per test dominated classification (TensorFlow: 1.5M names, 24
/// `*literal*` patterns).
#[derive(Debug, Clone)]
pub struct StarGlob {
    text: String,
    prefix: usize,
    suffix: usize,
    pieces: Vec<memchr::memmem::Finder<'static>>,
}

impl StarGlob {
    fn new(text: &str) -> StarGlob {
        let mut pieces = text.as_bytes().split(|&byte| byte == b'*');
        let prefix = pieces.next().unwrap_or_default().len();
        let suffix = pieces.next_back().unwrap_or_default().len();
        StarGlob {
            text: text.to_string(),
            prefix,
            suffix,
            pieces: pieces
                .filter(|piece| !piece.is_empty())
                .map(|piece| memchr::memmem::Finder::new(piece).into_owned())
                .collect(),
        }
    }

    /// Stars cannot consume bytes needed by the anchored prefix or suffix.
    /// Within that remaining range, the earliest match of each literal leaves
    /// the most room for all later literals, so no backtracking is needed.
    fn matches(&self, name: &[u8]) -> bool {
        let text = self.text.as_bytes();
        let Some(mut remaining) = name
            .strip_prefix(&text[..self.prefix])
            .and_then(|s| s.strip_suffix(&text[text.len() - self.suffix..]))
        else {
            return false;
        };
        for piece in &self.pieces {
            let Some(at) = piece.find(remaining) else {
                return false;
            };
            remaining = &remaining[at + piece.needle().len()..];
        }
        true
    }
}

/// Match one pattern string without building a [`Pattern`]: a name with no
/// metacharacter compares directly, anything else runs the glob matcher.
pub fn matches_glob(pattern: &str, name: &[u8]) -> bool {
    matches_glob_bytes(pattern.as_bytes(), name)
}

/// Match a byte-oriented pattern without UTF-8 conversion.
pub fn matches_glob_bytes(pattern: &[u8], name: &[u8]) -> bool {
    if pattern
        .iter()
        .any(|c| matches!(c, b'*' | b'?' | b'[' | b'\\'))
    {
        gnu_match(pattern, name)
    } else {
        pattern == name
    }
}

/// Match wildcard syntax whose caller already distinguished exact identities.
/// This skips a second metacharacter scan in compiled byte-policy consumers.
#[inline]
pub fn matches_wildcard_bytes(pattern: &[u8], name: &[u8]) -> bool {
    glob_match(pattern, name)
}

fn locale_syntax(bytes: &[u8]) -> bool {
    let mut bytes = bytes.iter();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => {
                bytes.next();
            }
            b'?' | b'[' => return true,
            _ => {}
        }
    }
    false
}

/// GNU's locale fallback stays cold; ordinary ASCII/prefix/star patterns keep
/// the allocation-free matcher, while LLVM always uses byte semantics.
pub(crate) fn gnu_match(pattern: &[u8], name: &[u8]) -> bool {
    #[cfg(unix)]
    if !name.is_ascii()
        && locale_syntax(pattern)
        && let Ok(matched) = bald_locale_fnmatch::matches_symbols(pattern, name)
    {
        return matched;
    }
    glob_match(pattern, name)
}

/// Shell-style glob match supporting `*`, `?`, and `[...]` classes.
#[inline(always)]
fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    // Iterative backtracking matcher (handles `*` without recursion blowups).
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s): (Option<usize>, usize) = (None, 0);
    while si < s.len() {
        if pi < pat.len()
            && (pat[pi] == b'?' || (!matches!(pat[pi], b'*' | b'[' | b'\\') && pat[pi] == s[si]))
        {
            pi += 1;
            si += 1;
        } else if pi + 1 < pat.len() && pat[pi] == b'\\' && pat[pi + 1] == s[si] {
            pi += 2;
            si += 1;
        } else if pi < pat.len() && pat[pi] == b'[' {
            let class = match_class(&pat[pi..], s[si]);
            if matches!(class, ClassMatch::UnclosedRange) {
                return false;
            }
            if let ClassMatch::Set(matched, next) = class {
                if matched {
                    pi += next;
                    si += 1;
                } else if let Some(sp) = star_p {
                    pi = sp + 1;
                    star_s += 1;
                    si = star_s;
                } else {
                    return false;
                }
            } else if s[si] == b'[' {
                pi += 1;
                si += 1;
            } else if let Some(sp) = star_p {
                pi = sp + 1;
                star_s += 1;
                si = star_s;
            } else {
                return false;
            }
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            star_s = si;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Match a `[...]` class at the front of `pat` against byte `c`. Returns
/// `(matched, bytes_consumed)` or None if the class is malformed.
enum ClassMatch {
    Set(bool, usize),
    UnclosedRange,
    Malformed,
}
fn match_class(pat: &[u8], c: u8) -> ClassMatch {
    debug_assert_eq!(pat[0], b'[');
    let mut i = 1;
    let negate = pat.get(i) == Some(&b'!') || pat.get(i) == Some(&b'^');
    if negate {
        i += 1;
    }
    let mut matched = false;
    let start = i;
    while i < pat.len() && (pat[i] != b']' || i == start) {
        if pat[i..].starts_with(b"[:")
            && let Some(end) = pat[i + 2..].windows(2).position(|w| w == b":]")
        {
            let class = &pat[i + 2..i + 2 + end];
            matched |= match class {
                b"alnum" => c.is_ascii_alphanumeric(),
                b"alpha" => c.is_ascii_alphabetic(),
                b"blank" => matches!(c, b' ' | b'\t'),
                b"cntrl" => c.is_ascii_control(),
                b"digit" => c.is_ascii_digit(),
                b"graph" => c.is_ascii_graphic(),
                b"lower" => c.is_ascii_lowercase(),
                b"print" => c.is_ascii_graphic() || c == b' ',
                b"punct" => c.is_ascii_punctuation(),
                b"space" => c.is_ascii_whitespace() || c == 0x0b,
                b"upper" => c.is_ascii_uppercase(),
                b"xdigit" => c.is_ascii_hexdigit(),
                _ => return ClassMatch::Malformed,
            };
            i += end + 4;
            continue;
        }
        let Some((first, width)) = class_byte(&pat[i..]) else {
            return ClassMatch::Malformed;
        };
        i += width;
        if pat.get(i) == Some(&b'-') && i + 1 == pat.len() {
            return ClassMatch::UnclosedRange;
        }
        if pat.get(i) == Some(&b'-') && pat.get(i + 1).is_some_and(|&b| b != b']') {
            let Some((last, width)) = class_byte(&pat[i + 1..]) else {
                return ClassMatch::Malformed;
            };
            matched |= first <= c && c <= last;
            i += 1 + width;
        } else {
            matched |= first == c;
        }
    }
    if i >= pat.len() {
        return ClassMatch::Malformed; // unterminated class
    }
    ClassMatch::Set(matched ^ negate, i + 1)
}

/// Length of a valid bracket expression, including POSIX named classes.
/// Script scanners use this to keep punctuation inside a class in its token.
pub fn character_class_len(pattern: &[u8]) -> Option<usize> {
    if pattern.first() != Some(&b'[') {
        return None;
    }
    match match_class(pattern, 0) {
        ClassMatch::Set(_, len) => Some(len),
        ClassMatch::UnclosedRange | ClassMatch::Malformed => None,
    }
}

fn class_byte(pat: &[u8]) -> Option<(u8, usize)> {
    if pat.first() == Some(&b'\\') {
        Some((*pat.get(1)?, 2))
    } else {
        Some((*pat.first()?, 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metacharacters_in_names_do_not_change_pattern_semantics() {
        for (pattern, name, expected) in [
            ("*?a", &b"*bca"[..], true),
            ("*?a", b"**a", true),
            ("[a]", b"[a]", false),
            ("[!a]", b"[!a]", false),
            ("[[]", b"[", true),
            ("*[[]", b"prefix[", true),
            ("[a-c]", b"b", true),
            ("[!a]", b"[", true),
            ("?", b"*", true),
            ("*?a", b"*a", true),
            ("*?a", b"*b", false),
        ] {
            assert_eq!(
                Pattern::parse(pattern).matches(name),
                expected,
                "pattern {pattern:?}, name {name:?}"
            );
        }
    }

    #[test]
    fn literal_star_patterns_match_general_globs() {
        // Exhaustive short patterns and arbitrary-byte names cover anchoring,
        // empty/repeated stars, overlapping literal runs and non-UTF-8 names.
        let words = |alphabet: &[u8], limit: usize| {
            let mut all = vec![Vec::new()];
            let mut layer = vec![Vec::new()];
            for _ in 0..limit {
                layer = layer
                    .iter()
                    .flat_map(|word| {
                        alphabet.iter().map(move |&b| {
                            let mut next = word.clone();
                            next.push(b);
                            next
                        })
                    })
                    .collect();
                all.extend(layer.clone());
            }
            all
        };
        for pat in words(b"ab*", 5) {
            let pattern = Pattern::parse(std::str::from_utf8(&pat).unwrap());
            for name in words(&[b'a', b'b', b'*', b'[', 0xff], 4) {
                assert_eq!(
                    pattern.matches(&name),
                    glob_match(&pat, &name),
                    "pattern {pat:?}, name {name:?}"
                );
            }
        }
    }

    #[test]
    fn escapes_without_wildcards_are_exact_names() {
        for (pattern, name) in [
            (r"a\*b", "a*b"),
            (r"fo\o", "foo"),
            (r"x\\y", r"x\y"),
            (r"z\", r"z\"),
        ] {
            assert!(
                matches!(Pattern::parse(pattern), Pattern::Exact(ref n) if n == name),
                "{pattern}"
            );
        }
        assert!(Pattern::parse(r"a\**").is_wildcard());
        assert!(Pattern::parse(r"a\**").matches(b"a*bc"));
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match(b"*", b"anything"));
        assert!(glob_match(b"foo_*", b"foo_bar"));
        assert!(!glob_match(b"foo_*", b"bar_foo"));
        assert!(glob_match(b"a?c", b"abc"));
        assert!(glob_match(b"[a-c]x", b"bx"));
        assert!(!glob_match(b"[a-c]x", b"dx"));
        assert!(glob_match(b"_ZN*", b"_ZN3fooEv"));
    }
}
