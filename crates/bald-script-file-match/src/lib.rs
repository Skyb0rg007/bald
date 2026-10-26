//! Compiled input-file selectors, including GNU archive:member qualifications.

use bald_input_origin::Source;
use bald_symbol_pattern::{Pattern, character_class_len};

type RegisteredPattern = (FilePattern, std::sync::Arc<[(usize, usize)]>);

#[derive(Clone)]
pub enum FilePattern {
    Name(Pattern),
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
            Self::Archive(patterns) => f.debug_tuple("Archive").field(patterns).finish(),
            Self::Scoped(scoped) => f.debug_tuple("Scoped").field(scoped).finish(),
            Self::Registered(registered) => std::fmt::Debug::fmt(&registered.0, f),
        }
    }
}

impl FilePattern {
    pub fn parse(text: &str) -> Self {
        Self::parse_text_for(text, false)
    }
    pub fn parse_bytes(bytes: &[u8]) -> Self {
        Self::parse_bytes_for(bytes, false)
    }
    /// LLD quoted file patterns remain literal, including wildcard bytes.
    pub fn parse_bytes_for(bytes: &[u8], literal: bool) -> Self {
        if !literal && bytes == b"*" {
            return Self::Name(Pattern::Any);
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            return Self::parse_text_for(text, literal);
        }
        Self::parse_raw(bytes, literal)
    }
    fn parse_text_for(text: &str, literal: bool) -> Self {
        if !literal && text == "*" {
            return Self::Name(Pattern::Any);
        }
        match archive_separator(text.as_bytes()) {
            Some(at) => Self::Archive(Box::new((
                file_name_pattern_text(&text[..at], literal),
                file_name_pattern_text(&text[at + 1..], literal),
            ))),
            None => Self::Name(file_name_pattern_text(text, literal)),
        }
    }
    #[cold]
    fn parse_raw(bytes: &[u8], literal: bool) -> Self {
        if !literal && bytes == b"*" {
            return Self::Name(Pattern::Any);
        }
        match archive_separator(bytes) {
            Some(at) => Self::Archive(Box::new((
                file_name_pattern(&bytes[..at], literal),
                file_name_pattern(&bytes[at + 1..], literal),
            ))),
            None => Self::Name(file_name_pattern(bytes, literal)),
        }
    }

    #[inline]
    pub fn is_any(&self) -> bool {
        match self {
            Self::Scoped(scoped) => scoped.0.is_any(),
            Self::Registered(_) => false,
            _ => matches!(self, Self::Name(Pattern::Any)),
        }
    }

    pub fn named_file(&self) -> Option<&str> {
        match self {
            Self::Name(Pattern::Exact(name)) => Some(name),
            Self::Scoped(scoped) => scoped.0.named_file(),
            Self::Registered(registered) => registered.0.named_file(),
            _ => None,
        }
    }

    pub fn named_file_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Name(pattern) => pattern.exact_name(),
            Self::Scoped(scoped) => scoped.0.named_file_bytes(),
            Self::Registered(registered) => registered.0.named_file_bytes(),
            _ => None,
        }
    }
    pub fn rename_named_file_bytes(&mut self, path: &[u8]) {
        match self {
            Self::Name(pattern) if pattern.exact_name().is_some() => {
                *pattern = Pattern::exact_bytes(path)
            }
            Self::Scoped(scoped) => scoped.0.rename_named_file_bytes(path),
            Self::Registered(registered) => registered.0.rename_named_file_bytes(path),
            _ => {}
        }
    }
    /// Select the named file by the path its search opened it by.
    pub fn rename_named_file(&mut self, path: &str) {
        match self {
            Self::Name(pattern @ Pattern::Exact(_)) => *pattern = Pattern::Exact(path.to_owned()),
            Self::Scoped(scoped) => scoped.0.rename_named_file(path),
            Self::Registered(registered) => registered.0.rename_named_file(path),
            _ => {}
        }
    }

    pub fn scopes(&self) -> Option<&ScopedExclusions> {
        match self {
            Self::Scoped(scoped) => Some(&scoped.1),
            _ => None,
        }
    }

    pub fn scopes_mut(&mut self) -> &mut ScopedExclusions {
        if !matches!(self, Self::Scoped(_)) {
            let pattern = std::mem::replace(self, Self::Name(Pattern::Any));
            *self = Self::Scoped(Box::new((pattern, ScopedExclusions::default())));
        }
        match self {
            Self::Scoped(scoped) => &mut scoped.1,
            _ => unreachable!(),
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
        let native = file.origin.native(file.name);
        let (archive, member) = if let Some(native) = &native {
            native.parts()
        } else {
            let (archive, member) = file.origin.file_names(file.name);
            (archive.as_bytes(), member.map(str::as_bytes))
        };
        match self {
            Self::Name(pattern) => {
                matches_name(pattern, archive)
                    || member.is_some_and(|member| matches_name(pattern, member))
            }
            Self::Scoped(_) | Self::Registered(_) => unreachable!(),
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

// Keep Bald's established filename character classes intact. Outside a class,
// a backslash does not prevent GNU's archive:member qualification.
fn archive_separator(bytes: &[u8]) -> Option<usize> {
    if !bytes.contains(&b':') {
        return None;
    }
    let mut at = 0;
    let mut classes = true;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' if bytes.get(at + 1) != Some(&b':') => at += 2,
            b'[' if classes => {
                if let Some(len) = character_class_len(&bytes[at..]) {
                    at += len;
                } else {
                    classes = false;
                    at += 1;
                }
            }
            b':' => return Some(at),
            _ => at += 1,
        }
    }
    None
}

// Non-wildcard file components use literal spelling; only wildcard components
// interpret backslash escapes, as GNU's literal loading and selector matching do.
// An escaped wildcard (`file\?.o`) stays a glob: GNU matches it, never loads it.
fn file_name_pattern_text(text: &str, literal: bool) -> Pattern {
    if literal {
        return Pattern::Exact(text.to_owned());
    }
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

fn file_name_pattern(bytes: &[u8], literal: bool) -> Pattern {
    if !literal && !bytes.contains(&b'\\') {
        return Pattern::parse_bytes(bytes, false).expect("GNU file glob accepts byte patterns");
    }
    if literal || !bytes.iter().any(|byte| matches!(byte, b'*' | b'?' | b'[')) {
        return Pattern::exact_bytes(bytes);
    }
    let pattern = Pattern::parse_bytes(bytes, false).expect("GNU file glob accepts byte patterns");
    // An escaped wildcard stays a glob, rather than becoming a named input.
    if pattern.exact_name().is_some() {
        match std::str::from_utf8(bytes) {
            Ok(text) => Pattern::Glob(text.to_owned()),
            Err(_) => Pattern::Raw(Box::new(bald_symbol_pattern::raw::RawPattern {
                bytes: bytes.to_vec(),
                exact: false,
                display: String::from_utf8_lossy(bytes).into_owned(),
            })),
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
    pattern.matches(name)
}

const _: () = assert!(std::mem::size_of::<FilePattern>() == std::mem::size_of::<Pattern>());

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
            ("file[[:digit:]].o", "file7.o"),
            ("file[a:b].o", "fileb.o"),
        ] {
            assert!(
                FilePattern::parse(pattern).matches(name.into()),
                "{pattern}"
            );
        }
        assert!(!FilePattern::parse(r"file\:name.o").matches("file:name.o".into()));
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
}

impl ScopedExclusions {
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
