//! Per-pattern sorting policy for a script input description.
pub mod gnu_tree;
use bald_input_origin::Source;
use bald_script_sections::{Command, InputSpec, SecCommand, Sections};
use bald_script_sort_kind::SortKind;

pub fn specs(sections: &Sections) -> Vec<Option<&InputSpec>> {
    let mut specs = vec![None; sections.spec_count()];
    for command in sections.commands().iter() {
        match command {
            Command::Output(output) => {
                for item in &output.body {
                    if let SecCommand::Input(spec) = item {
                        specs[spec.rank.index()] = Some(spec);
                    }
                }
            }
            Command::Discard(inputs) => {
                for spec in inputs {
                    specs[spec.rank.index()] = Some(spec);
                }
            }
            Command::Assign(_) | Command::Assert(..) => {}
        }
    }
    specs
}

pub fn mixed(spec: &InputSpec) -> bool {
    spec.pattern_sorts
        .iter()
        .any(|&(kind, _)| kind != spec.sort)
}

pub fn index(spec: &InputSpec, source: Source<'_>, name: &[u8]) -> Option<usize> {
    spec.sections
        .iter()
        .enumerate()
        .find(|(index, pattern)| {
            pattern.matches(name)
                && spec
                    .file
                    .scopes()
                    .is_none_or(|scope| scope.section_matches(*index, source))
        })
        .map(|(index, _)| spec.file.scopes().map_or(index, |scope| scope.group(index)))
}

pub fn kind(spec: &InputSpec, source: Source<'_>, name: &[u8]) -> SortKind {
    index(spec, source, name)
        .and_then(|index| spec.pattern_sorts.get(index))
        .map_or(spec.sort, |&(kind, _)| kind)
}

/// A uniform first-pattern bucket needs neither partition storage nor a search
/// through the other patterns. Cache short prefix bytes once for the whole run.
pub fn first_matches_all<'a>(spec: &InputSpec, names: impl Iterator<Item = &'a [u8]>) -> bool {
    let Some(first) = spec.sections.first() else {
        return false;
    };
    let mut names = names;
    match first {
        bald_symbol_pattern::Pattern::Any => true,
        bald_symbol_pattern::Pattern::Prefix(prefix) if prefix.len() <= 8 => {
            let prefix = prefix.as_bytes();
            let mut key = [0; 8];
            key[..prefix.len()].copy_from_slice(prefix);
            let key = u64::from_le_bytes(key);
            let mask = u64::MAX
                .checked_shr(((8 - prefix.len()) * 8) as u32)
                .unwrap_or(0);
            names.all(|name| match name.get(..8) {
                Some(bytes) => u64::from_le_bytes(bytes.try_into().unwrap()) & mask == key,
                None => name.starts_with(prefix),
            })
        }
        bald_symbol_pattern::Pattern::Raw(_)
        | bald_symbol_pattern::Pattern::Exact(_)
        | bald_symbol_pattern::Pattern::Prefix(_)
        | bald_symbol_pattern::Pattern::Suffix(_)
        | bald_symbol_pattern::Pattern::StarGlob(_)
        | bald_symbol_pattern::Pattern::Glob(_)
        | bald_symbol_pattern::Pattern::LlvmGlob(_) => names.all(|name| first.matches(name)),
    }
}

/// GNU builds one tree for a whole input statement: a sorted match has
/// precedence over an unsorted overlapping pattern within that statement.
pub fn gnu_kind(spec: &InputSpec, source: Source<'_>, name: &[u8]) -> SortKind {
    spec.sections
        .iter()
        .zip(&spec.pattern_sorts)
        .find(|(pattern, (kind, _))| *kind != SortKind::None && pattern.matches(name))
        .map_or_else(|| kind(spec, source, name), |(_, &(kind, _))| kind)
}
