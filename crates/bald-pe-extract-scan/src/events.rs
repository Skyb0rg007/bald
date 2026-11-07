//! Eager definitions and references become visible at their actual input read.
use crate::providers::Providers;
use bald_archive_providers::Symbols;
use bald_pe_extract_types::{ArchiveSymbols, ParsedCoff};
use std::sync::Arc;

pub struct Reads {
    pub definitions: Vec<(u64, usize)>,
    pub references: Vec<(u64, usize, bool)>,
}
impl Reads {
    pub fn new(
        providers: &Providers,
        initial: &[Arc<ArchiveSymbols>],
        (slots, objects, definition_slots, eager_count): (&[usize], &[ParsedCoff<'_>], &[usize], usize),
        eager: &Symbols<usize>,
        command_line: &[(usize, bool)],
        timed: &[(u64, usize, bool)],
    ) -> Self {
        let mut definitions = Vec::new();
        for (index, symbols) in initial.iter().enumerate() {
            let event = if index < eager_count {
                providers.event(definition_slots[index])
            } else {
                providers.key(slots[index], objects[index].origin.load_order()).0
            };
            definitions.extend(symbols.defined.iter().map(|&id| (event, id)));
        }
        definitions.extend(eager.defined.iter().map(|&id| (0, id)));
        let mut references = Vec::with_capacity(command_line.len() + eager.undefined.len() + timed.len());
        references.extend(command_line.iter().map(|&(id, force)| (providers.reference(id), id, force)));
        for symbols in initial.iter().skip(eager_count) {
            references.extend(symbols.undefined.iter().map(|&id| (providers.reference(id), id, false)));
        }
        references.extend(eager.undefined.iter().map(|&id| (0, id, false)));
        references.extend_from_slice(timed);
        definitions.sort_unstable_by_key(|read| std::cmp::Reverse(read.0));
        references.sort_by_key(|read| read.0);
        references.reverse();
        Self { definitions, references }
    }
}
