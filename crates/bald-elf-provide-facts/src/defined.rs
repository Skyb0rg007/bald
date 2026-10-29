//! GNU DEFINED observations from selected definitions before script boundaries.
use bald_args_elf::LinkArgs;
use bald_elf_driver_state::PreparedLink;
#[inline]
pub fn record(
    args: &LinkArgs<'_, '_>,
    prepared: &mut PreparedLink<'_>,
    definitions: &[(Vec<u8>, usize, bool)],
    input_positions: &[u32],
) {
    let Some(sections) = args
        .elf
        .script
        .script_sections
        .as_deref()
        .filter(|sections| sections.check_assignment_arithmetic || args.elf.linking.ld_lld)
    else {
        return;
    };
    if args.elf.linking.ld_lld
        && (sections.cli_defined.positions().is_none()
            || !bald_script_early::needs_definitions(sections))
    {
        return;
    }
    let lld_definitions: Vec<_> =
        sections
            .cli_defined
            .positions()
            .map_or_else(Vec::new, |positions| {
                sections
                    .commands()
                    .iter()
                    .zip(positions)
                    .flat_map(|(command, &position)| {
                        let position = input_positions
                            .get(position)
                            .map_or(usize::MAX, |&p| p as usize);
                        let assignments: Vec<_> = match command {
                            bald_script_sections::Command::Assign(assign) => vec![assign],
                            bald_script_sections::Command::Output(output) => output
                                .body
                                .iter()
                                .filter_map(|item| {
                                    if let bald_script_sections::SecCommand::Assign(assign) = item {
                                        Some(assign)
                                    } else {
                                        None
                                    }
                                })
                                .collect(),
                            bald_script_sections::Command::Discard(_)
                            | bald_script_sections::Command::Assert(..) => Vec::new(),
                        };
                        assignments.into_iter().map(move |assign| {
                            (assign.name.as_bytes().to_vec(), position, assign.provide)
                        })
                    })
                    .collect()
            });
    let definitions = if args.elf.linking.ld_lld {
        lld_definitions.as_slice()
    } else {
        definitions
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
    if (args.elf.linking.ld_lld || boundary != 0) && !queries.is_empty() {
        for (file, &at) in prepared
            .files
            .iter()
            .zip(&prepared.file_indices)
            .filter(|(_, at)| args.elf.linking.ld_lld || **at < boundary)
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
    }
    for fact in &mut facts {
        fact.value |= first
            .get(&fact.name)
            .is_some_and(|&at| args.elf.linking.ld_lld || at < fact.boundary);
    }
    if !facts.is_empty() {
        prepared.early_defined = Some(Box::new(facts));
    }
}
