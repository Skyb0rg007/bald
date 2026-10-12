//! Compiled input-file selectors, including GNU archive:member qualifications.

use bald_input_origin::Source;
use bald_symbol_pattern::Pattern;

#[derive(Clone, Debug)]
pub enum FilePattern {
    Name(Pattern),
    Archive(Box<(Pattern, Pattern)>),
}

impl FilePattern {
    pub fn parse(text: &str) -> Self {
        match text.split_once(':') {
            Some((archive, member)) => {
                Self::Archive(Box::new((Pattern::parse(archive), Pattern::parse(member))))
            }
            None => Self::Name(Pattern::parse(text)),
        }
    }

    #[inline]
    pub fn is_any(&self) -> bool {
        matches!(self, Self::Name(Pattern::Any))
    }

    pub fn named_file(&self) -> Option<&str> {
        match self {
            Self::Name(Pattern::Exact(name)) => Some(name),
            _ => None,
        }
    }

    #[inline]
    pub fn matches(&self, file: Source<'_>) -> bool {
        if self.is_any() {
            return true;
        }
        let (archive, member) = file.origin.file_names(file.name);
        match self {
            Self::Name(pattern) => {
                matches_name(pattern, archive)
                    || member.is_some_and(|member| matches_name(pattern, member))
            }
            Self::Archive(patterns) => member.is_some_and(|member| {
                matches_name(&patterns.0, archive) && matches_name(&patterns.1, member)
            }),
        }
    }
}

#[inline]
fn matches_name(pattern: &Pattern, name: &str) -> bool {
    pattern.matches(name.as_bytes())
}

const _: () = assert!(std::mem::size_of::<FilePattern>() == std::mem::size_of::<Pattern>());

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
