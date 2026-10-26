//! Per-link GNU definition visibility before an explicit script's argv position.
use bald_args_elf::LinkArgs;
use bald_elf_driver_state::PreparedLink;
#[inline]
pub(super) fn record(
    args: &LinkArgs<'_, '_>,
    prepared: &mut PreparedLink<'_>,
    definitions: &[(Vec<u8>, usize, bool)],
) {
    let Some(sections) = args
        .elf
        .script
        .script_sections
        .as_deref()
        .filter(|sections| sections.check_assignment_arithmetic && !args.elf.linking.ld_lld)
    else {
        return;
    };
    let mut facts = bald_script_early::observe_definitions(sections, definitions, &|_, _| false);
    let queries: rustc_hash::FxHashSet<_> = facts
        .iter()
        .filter(|fact| !fact.value)
        .map(|fact| fact.name.clone())
        .collect();
    let boundary = facts
        .iter()
        .filter(|fact| !fact.value)
        .map(|fact| fact.boundary)
        .max()
        .unwrap_or(0);
    let mut first: rustc_hash::FxHashMap<Vec<u8>, usize> = rustc_hash::FxHashMap::default();
    // One pass over selected, preceding object definitions, regardless of the
    // number of DEFINED queries. Unused archive members are absent from files.
    if boundary != 0 && !queries.is_empty() {
        for (file, &at) in prepared
            .files
            .iter()
            .zip(&prepared.file_indices)
            .filter(|(_, at)| **at < boundary)
        {
            for (index, symbol) in file.symbols.iter().enumerate().skip(file.first_global) {
                let name = file.sym_name(symbol);
                if file.sym_shndx(index) != 0 && queries.contains(name) {
                    first
                        .entry(name.to_vec())
                        .and_modify(|prior| *prior = (*prior).min(at))
                        .or_insert(at);
                }
            }
        }
        for (dso, &at) in prepared
            .dsos
            .iter()
            .zip(&prepared.dso_indices)
            .filter(|(_, at)| **at < boundary)
        {
            for name in &queries {
                if dso.defs.contains_key(name.as_slice()) {
                    first
                        .entry(name.clone())
                        .and_modify(|prior| *prior = (*prior).min(at))
                        .or_insert(at);
                }
            }
        }
    }
    for fact in &mut facts {
        fact.value |= first.get(&fact.name).is_some_and(|&at| at < fact.boundary);
    }
    if !facts.is_empty() {
        prepared.early_defined = Some(Box::new(facts));
    }
}
