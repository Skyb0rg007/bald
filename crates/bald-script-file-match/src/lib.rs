//! Compiled input-file selectors, including GNU archive:member qualifications.

pub mod lld;
mod locale_glob;

use bald_input_origin::Source;
use bald_symbol_pattern::Pattern;

type RegisteredPattern = (FilePattern, std::sync::Arc<[(usize, usize)]>);

#[derive(Clone)]
pub enum FilePattern {
    Name(Pattern),
    Lld(Box<lld::LldPattern>),
    Archive(Box<(Pattern, Pattern)>),
    Scoped(Box<(FilePattern, ScopedExclusions)>),
    Registered(Box<RegisteredPattern>),
}
// Registration addresses are invocation-local accelerators. Debug-based stable
// proofs describe the logical pattern; script/argv/dependency proofs guard its
// current registration graph.
impl std::fmt::Debug for FilePattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Name(pattern) => f.debug_tuple("Name").field(pattern).finish(),
            Self::Lld(pattern) => f.debug_tuple("Lld").field(pattern).finish(),
            Self::Archive(patterns) => f.debug_tuple("Archive").field(patterns).finish(),
            Self::Scoped(scoped) => f.debug_tuple("Scoped").field(scoped).finish(),
            Self::Registered(registered) => std::fmt::Debug::fmt(&registered.0, f),
        }
    }
}

impl FilePattern {
    pub fn parse(text: &str) -> Self {
        Self::parse_text(text)
    }

    pub fn parse_bytes(bytes: &[u8]) -> Self {
        if bytes == b"*" {
            return Self::Name(Pattern::Any);
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            return Self::parse_text(text);
        }
        Self::parse_raw(bytes)
    }
    fn parse_text(text: &str) -> Self {
        if text == "*" {
            return Self::Name(Pattern::Any);
        }
        match archive_separator(text.as_bytes()) {
            Some(at) => Self::Archive(Box::new((
                file_name_pattern_text(&text[..at]),
                file_name_pattern_text(&text[at + 1..]),
            ))),
            None => Self::Name(file_name_pattern_text(text)),
        }
    }
    #[cold]
    fn parse_raw(bytes: &[u8]) -> Self {
        match archive_separator(bytes) {
            Some(at) => Self::Archive(Box::new((
                file_name_pattern(&bytes[..at]),
                file_name_pattern(&bytes[at + 1..]),
            ))),
            None => Self::Name(file_name_pattern(bytes)),
        }
    }

    pub fn parse_bytes_for(bytes: &[u8], lld: bool, quoted: bool) -> Result<Self, &'static str> {
        if !lld {
            return Ok(Self::parse_bytes(bytes));
        }
        if !quoted && bytes == b"*" {
            return Ok(Self::Name(Pattern::Any));
        }
        Ok(Self::Lld(Box::new(lld::LldPattern::new(
            bytes, quoted, true,
        )?)))
    }
    pub fn parse_exclusion(bytes: &[u8], lld: bool, quoted: bool) -> Result<Self, &'static str> {
        if !lld {
            return Ok(Self::parse_bytes(bytes));
        }
        if !quoted && bytes == b"*" {
            return Ok(Self::Name(Pattern::Any));
        }
        Ok(Self::Lld(Box::new(lld::LldPattern::new(
            bytes, quoted, false,
        )?)))
    }

    pub fn named_identity(&self) -> Option<std::borrow::Cow<'_, str>> {
        match self {
            Self::Name(Pattern::Exact(name)) if !name.starts_with('\0') => {
                Some(name.as_str().into())
            }
            Self::Name(pattern) => pattern.exact_name().map(bald_input_file_name::encode),
            Self::Lld(pattern) => pattern.named().map(bald_input_file_name::encode),
            Self::Scoped(scoped) => scoped.0.named_identity(),
            Self::Registered(registered) => registered.0.named_identity(),
            Self::Archive(_) => None,
        }
    }

    #[inline]
    pub fn is_any(&self) -> bool {
        match self {
            Self::Scoped(scoped) => scoped.0.is_any(),
            Self::Registered(_) => false,
            Self::Name(_) | Self::Lld(_) | Self::Archive(_) => {
                matches!(self, Self::Name(Pattern::Any))
            }
        }
    }

    pub fn named_file(&self) -> Option<&str> {
        match self {
            Self::Name(Pattern::Exact(name)) => Some(name),
            Self::Scoped(scoped) => scoped.0.named_file(),
            Self::Registered(registered) => registered.0.named_file(),
            Self::Name(_) | Self::Lld(_) | Self::Archive(_) => None,
        }
    }

    pub fn named_file_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Name(pattern) => pattern.exact_name(),
            Self::Lld(pattern) => pattern.named(),
            Self::Scoped(scoped) => scoped.0.named_file_bytes(),
            Self::Registered(registered) => registered.0.named_file_bytes(),
            Self::Archive(_) => None,
        }
    }
    pub fn rename_named_file_bytes(&mut self, path: &[u8]) {
        match self {
            Self::Name(pattern) if pattern.exact_name().is_some() => {
                *pattern = Pattern::exact_bytes(path)
            }
            Self::Lld(pattern) => pattern.rename_named(path),
            Self::Scoped(scoped) => scoped.0.rename_named_file_bytes(path),
            Self::Registered(registered) => registered.0.rename_named_file_bytes(path),
            Self::Name(_) | Self::Archive(_) => {}
        }
    }

    pub fn scopes(&self) -> Option<&ScopedExclusions> {
        match self {
            Self::Scoped(scoped) => Some(&scoped.1),
            Self::Name(_) | Self::Lld(_) | Self::Archive(_) | Self::Registered(_) => None,
        }
    }

    pub fn scopes_mut(&mut self) -> &mut ScopedExclusions {
        if !matches!(self, Self::Scoped(_)) {
            let pattern = std::mem::replace(self, Self::Name(Pattern::Any));
            *self = Self::Scoped(Box::new((pattern, ScopedExclusions::default())));
        }
        match self {
            Self::Scoped(scoped) => &mut scoped.1,
            Self::Name(_) | Self::Lld(_) | Self::Archive(_) | Self::Registered(_) => unreachable!(),
        }
    }

    /// Bind a GNU literal selector to exact registrations after all scripts
    /// supply their inputs. Shared immutable identities keep repeated specs
    /// cheap and distinguish aliases without touching hot source records.
    pub fn bind_registration(&mut self, sources: std::sync::Arc<[(usize, usize)]>) {
        if let Self::Scoped(scoped) = self {
            scoped.0.bind_registration(sources);
        } else if let Self::Registered(registered) = self {
            registered.1 = sources;
        } else {
            let pattern = std::mem::replace(self, Self::Name(Pattern::Any));
            *self = Self::Registered(Box::new((pattern, sources)));
        }
    }

    #[inline]
    pub fn matches(&self, file: Source<'_>) -> bool {
        if self.is_any() {
            return true;
        }
        if let Self::Scoped(scoped) = self {
            return scoped.0.matches(file);
        }
        if let Self::Registered(registered) = self {
            return registered
                .1
                .binary_search(&(file.name.as_ptr() as usize, file.name.len()))
                .is_ok();
        }
        if let Self::Lld(pattern) = self {
            return pattern.matches(file);
        }
        let native = file.origin.native(file.name);
        let decoded_archive;
        let decoded_member;
        let (archive, member) = if let Some(native) = &native {
            native.parts()
        } else {
            let (archive, member) = file.origin.file_names(file.name);
            decoded_archive = bald_input_file_name::decode(archive);
            decoded_member = member.map(bald_input_file_name::decode);
            (decoded_archive.as_ref(), decoded_member.as_deref())
        };
        match self {
            Self::Name(pattern) => {
                matches_name(pattern, archive)
                    || member.is_some_and(|member| matches_name(pattern, member))
            }
            Self::Lld(_) | Self::Scoped(_) | Self::Registered(_) => unreachable!(),
            // GNU: an empty member half takes every member, and an empty
            // archive half (`:file`) a file in no archive.
            Self::Archive(patterns) => match member {
                Some(member) => {
                    !is_empty(&patterns.0)
                        && matches_name(&patterns.0, archive)
                        && (is_empty(&patterns.1) || matches_name(&patterns.1, member))
                }
                None => {
                    is_empty(&patterns.0)
                        && (is_empty(&patterns.1) || matches_name(&patterns.1, archive))
                }
            },
        }
    }
}

// GNU archive qualification uses the first colon, even inside a class.
fn archive_separator(bytes: &[u8]) -> Option<usize> {
    if !bytes.contains(&b':') {
        return None;
    }
    bytes.iter().position(|&byte| byte == b':')
}

// Non-wildcard file components use literal spelling; only wildcard components
// interpret backslash escapes, as GNU's literal loading and selector matching do.
// An escaped wildcard (`file\?.o`) stays a glob: GNU matches it, never loads it.
#[expect(clippy::wildcard_enum_match_arm)]
fn file_name_pattern_text(text: &str) -> Pattern {
    if !text.contains('\\') {
        return Pattern::parse(text);
    }
    if !text.bytes().any(|b| matches!(b, b'*' | b'?' | b'[')) {
        return Pattern::Exact(text.to_owned());
    }
    match Pattern::parse(text) {
        Pattern::Exact(_) => Pattern::Glob(text.to_owned()),
        pattern => pattern,
    }
}
fn file_name_pattern(bytes: &[u8]) -> Pattern {
    if !bytes.contains(&b'\\') {
        return Pattern::parse_bytes(bytes, false).expect("GNU file glob accepts byte patterns");
    }
    if !bytes.iter().any(|b| matches!(b, b'*' | b'?' | b'[')) {
        return Pattern::exact_bytes(bytes);
    }
    let pattern = Pattern::parse_bytes(bytes, false).expect("GNU file glob accepts byte patterns");
    if pattern.exact_name().is_some() {
        match std::str::from_utf8(bytes) {
            Ok(text) => Pattern::Glob(text.to_owned()),
            Err(_) => {
                let Pattern::Raw(mut raw) = pattern else {
                    unreachable!()
                };
                raw.bytes = bytes.to_vec();
                raw.exact = false;
                Pattern::Raw(raw)
            }
        }
    } else {
        pattern
    }
}

fn is_empty(pattern: &Pattern) -> bool {
    pattern.exact_name() == Some(b"".as_slice())
}

#[inline]
fn matches_name(pattern: &Pattern, name: &[u8]) -> bool {
    let locale = match pattern {
        Pattern::Raw(raw) => !raw.exact,
        Pattern::Glob(text) => {
            !name.is_ascii()
                || text.as_bytes().contains(&b'[') && !literal_ascii_classes(text.as_bytes())
        }
        Pattern::Exact(_)
        | Pattern::Prefix(_)
        | Pattern::Suffix(_)
        | Pattern::Any
        | Pattern::StarGlob(_) => false,
    };
    if locale && let Some(result) = locale_glob::matches(&pattern.expression_bytes(), name) {
        return result;
    }
    pattern.matches(name)
}

// Positive literal ASCII classes have identical byte/character semantics on
// ASCII names. Keep ranges, negation, collation, escapes and Unicode on fnmatch.
fn literal_ascii_classes(pattern: &[u8]) -> bool {
    if !pattern.is_ascii() || pattern.contains(&b'\\') {
        return false;
    }
    let mut at = 0;
    while at < pattern.len() {
        if pattern[at] != b'[' {
            at += 1;
            continue;
        }
        let start = at + 1;
        at = start;
        while pattern
            .get(at)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            at += 1;
        }
        if at == start || pattern.get(at) != Some(&b']') {
            return false;
        }
        at += 1;
    }
    true
}

const _: () = assert!(std::mem::size_of::<FilePattern>() == std::mem::size_of::<Pattern>());

/// A dependency only after GNU filename matching actually used a locale.
pub fn observed_locale_dependency() -> Option<String> {
    locale_glob::observed_dependency()
}

#[cfg(test)]
mod tests {
    use super::FilePattern;

    #[test]
    fn literal_registration_distinguishes_equal_opened_names() {
        let first = String::from("./a.o");
        let alias = first.clone();
        let mut literal = FilePattern::parse("a.o");
        let logical = format!("{literal:?}");
        literal.bind_registration(std::sync::Arc::from([(
            first.as_ptr() as usize,
            first.len(),
        )]));
        assert!(literal.matches(first.as_str().into()));
        assert!(!literal.matches(alias.as_str().into()));
        assert!(FilePattern::parse("./a.o").matches(alias.as_str().into()));
        assert_eq!(format!("{literal:?}"), logical);
    }
    use bald_input_origin::Origin;

    #[test]
    fn literal_backslashes_and_raw_archive_delimiters() {
        for (pattern, name) in [
            ("file[0-9].o", "file7.o"),
            (r"file\?.o", "file?.o"),
            (r"weird\name.o", r"weird\name.o"),
        ] {
            assert!(
                FilePattern::parse(pattern).matches(name.into()),
                "{pattern}"
            );
        }
        assert!(!FilePattern::parse(r"file\:name.o").matches("file:name.o".into()));
        assert!(!FilePattern::parse("file[[:digit:]].o").matches("file7.o".into()));
        assert!(!FilePattern::parse("file[a:b].o").matches("fileb.o".into()));
        assert_eq!(
            FilePattern::parse(r"weird\name.o").named_file(),
            Some(r"weird\name.o")
        );
        let file = Origin::default()
            .with_archive_name_len(6)
            .source("lib7.a(member9.o)");
        assert!(FilePattern::parse("lib[0-9].a:member[0-9].o").matches(file));
    }
}

/// Inner EXCLUDE_FILE belongs to the following section expression only.
#[derive(Clone, Debug, Default)]
pub struct ScopedExclusions {
    sections: Vec<(usize, Vec<FilePattern>)>,
    common: Option<Vec<Vec<FilePattern>>>,
    groups: Vec<(usize, usize)>,
}

impl ScopedExclusions {
    /// Section groups affect ordering, but do not constrain the source file.
    #[inline]
    pub fn has_file_exclusions(&self) -> bool {
        !self.sections.is_empty() || self.common.is_some()
    }

    pub fn add_group(&mut self, start: usize, end: usize) {
        self.groups.push((start, end));
    }
    pub fn group(&self, index: usize) -> usize {
        self.groups
            .iter()
            .find(|&&(start, end)| (start..end).contains(&index))
            .map_or(index, |&(start, _)| start)
    }

    pub fn add_section(&mut self, index: usize, exclusions: Vec<FilePattern>) {
        if !exclusions.is_empty() {
            self.sections.push((index, exclusions));
        }
    }

    pub fn add_common(&mut self, existed: bool, exclusions: Vec<FilePattern>) {
        if existed && self.common.is_none() {
            return;
        }
        if exclusions.is_empty() {
            self.common = None;
        } else {
            self.common.get_or_insert_with(Vec::new).push(exclusions);
        }
    }

    pub fn section_matches(&self, index: usize, file: Source<'_>) -> bool {
        self.sections
            .iter()
            .find(|(at, _)| *at == index)
            .is_none_or(|(_, patterns)| !patterns.iter().any(|p| p.matches(file)))
    }

    pub fn common_matches(&self, file: Source<'_>) -> bool {
        self.common.as_ref().is_none_or(|alternatives| {
            alternatives
                .iter()
                .any(|patterns| !patterns.iter().any(|p| p.matches(file)))
        })
    }

    pub fn common_is_selected(&self) -> bool {
        self.common.is_some()
    }
}

#[cfg(test)]
mod native_tests {
    use super::FilePattern;
    use bald_input_origin::Origin;

    #[test]
    fn raw_file_archive_and_exclusion_patterns_preserve_distinct_bytes() {
        let raw = bald_input_file_name::encode(b"a\xff.o");
        let raw2 = bald_input_file_name::encode(b"a\xc3.o");
        let replacement = "a\u{fffd}.o";
        let pattern = FilePattern::parse_bytes(b"a\xff.o");
        assert!(pattern.matches(raw.as_ref().into()));
        assert!(!pattern.matches(raw2.as_ref().into()));
        assert!(!pattern.matches(replacement.into()));
        assert!(FilePattern::parse_bytes(b"a?.o").matches(raw.as_ref().into()));
        assert_eq!(pattern.named_identity().unwrap(), raw);
        let source = format!("lib.a({raw})");
        let source = Origin::default().with_archive_name_len(5).source(&source);
        assert!(FilePattern::parse_bytes(b"lib.a:a\xff.o").matches(source));
        assert!(!FilePattern::parse_bytes("lib.a:a\u{fffd}.o".as_bytes()).matches(source));
    }

    #[test]
    fn escaped_raw_wildcards_are_globs_not_implicitly_loaded_files() {
        let pattern = FilePattern::parse_bytes(b"a\xff\\?.o");
        assert!(pattern.named_identity().is_none());
        let name = bald_input_file_name::encode(b"a\xff?.o");
        assert!(pattern.matches(name.as_ref().into()));
    }
}

#[cfg(test)]
mod frontend_tests {
    use super::FilePattern;
    use bald_input_origin::Origin;
    #[test]
    fn lld_quotes_are_literals_and_archive_names_are_joined() {
        let source = Origin::default()
            .with_archive_name_len(5)
            .source("lib.a(member.o)");
        assert!(
            !FilePattern::parse_bytes_for(b"member.o", true, false)
                .unwrap()
                .matches(source)
        );
        assert!(
            FilePattern::parse_bytes_for(b"lib.a:member.o", true, false)
                .unwrap()
                .matches(source)
        );
        assert!(
            FilePattern::parse_bytes_for(b"lib.a:", true, false)
                .unwrap()
                .matches(source)
        );
        assert!(
            !FilePattern::parse_bytes_for(b"lib.a:", true, true)
                .unwrap()
                .matches(source)
        );
        assert!(
            !FilePattern::parse_exclusion(b"lib.a:", true, false)
                .unwrap()
                .matches(source)
        );
        assert!(
            !FilePattern::parse_bytes_for(b"a*.o", true, true)
                .unwrap()
                .matches("abc.o".into())
        );
        assert!(
            FilePattern::parse_bytes_for(b"a*.o", true, false)
                .unwrap()
                .matches("abc.o".into())
        );
        assert!(
            FilePattern::parse_bytes_for(b"a:b.o", true, true)
                .unwrap()
                .matches("a:b.o".into())
        );
    }
    #[test]
    fn gnu_question_mark_uses_the_environment_character_locale() {
        // The independent Linux oracle runs in C.UTF-8. Locale initialization
        // stays thread-local; the production process locale is never mutated.
        let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
            .into_iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|value| !value.is_empty())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(locale.as_str(), "c.utf-8" | "c.utf8") {
            assert!(FilePattern::parse("a?.o").matches("a\u{fffd}.o".into()));
        }
        assert!(
            !FilePattern::parse_bytes_for(b"a?.o", true, false)
                .unwrap()
                .matches("a\u{fffd}.o".into())
        );
    }
}

#[cfg(test)]
mod literal_class_tests {
    #[test]
    fn ascii_literal_file_classes_do_not_create_locale_cache_dependencies() {
        const CHILD: &str = "BALD_TEST_LITERAL_FILE_CLASS_CHILD";
        let Some(case) = std::env::var_os(CHILD) else {
            for case in ["literal", "range", "unicode", "collation"] {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "literal_class_tests::ascii_literal_file_classes_do_not_create_locale_cache_dependencies"])
                    .env(CHILD, case).status().unwrap();
                assert!(status.success(), "{case}");
            }
            return;
        };
        let (pattern, name) = match case.to_str().unwrap() {
            "literal" => ("*.[o]", "input.o"),
            "range" => ("*.[a-z]", "input.o"),
            "unicode" => ("*.[o]", "entrée.o"),
            _ => ("*.[[=o=]]", "input.o"),
        };
        let pattern = super::FilePattern::parse(pattern);
        assert!(pattern.matches(name.into()));
        assert!(!pattern.matches("input.X".into()));
        assert_eq!(
            super::observed_locale_dependency().is_none(),
            case == "literal"
        );
    }
}
