//! Cold activation of GNU positional PROVIDEs by earlier selected inputs.
use bald_args_elf::LinkArgs;
use bald_elf_driver_state::PreparedLink;
use bald_input_script::PositionalProvide;
use bald_script_early::{Defined, FactKind};
use rustc_hash::{FxHashMap, FxHashSet};

fn bound(name: &[u8]) -> bool {
    matches!(
        name,
        b"_end"
            | b"end"
            | b"_edata"
            | b"edata"
            | b"__bss_start"
            | b"_etext"
            | b"etext"
            | b"__etext"
    )
}
pub(super) fn record(
    args: &LinkArgs<'_, '_>,
    prepared: &mut PreparedLink<'_>,
    positions: &[PositionalProvide],
) {
    let Some(script) = args
        .elf
        .script
        .script_sections
        .as_deref()
        .filter(|script| script.default_precedes && !script.lld && !args.common.relocatable)
    else {
        return;
    };
    if !positions
        .iter()
        .any(|position| bound(&position.name) && position.position != 0)
    {
        return;
    }
    let effective: FxHashSet<_> = script
        .effective_assignments()
        .filter(|a| a.provide && bound(&a.name))
        .map(|a| a.id)
        .collect();
    let candidates = || {
        positions
            .iter()
            .filter(|position| effective.contains(&position.assignment))
    };
    let boundary = candidates()
        .map(|position| position.position)
        .max()
        .unwrap_or(0);
    if boundary == 0 {
        return;
    }
    let queries: FxHashSet<&[u8]> = candidates()
        .map(|position| position.name.as_slice())
        .collect();
    let mut first: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    for (file, &at) in prepared
        .files
        .iter()
        .zip(&prepared.file_indices)
        .filter(|(_, at)| **at < boundary)
    {
        for (index, symbol) in file.symbols.iter().enumerate().skip(file.first_global) {
            let name = file.sym_name(symbol);
            if file.sym_shndx(index) == 0 && queries.contains(name) {
                first
                    .entry(name.to_vec())
                    .and_modify(|prior| *prior = (*prior).min(at))
                    .or_insert(at);
            }
        }
    }
    for position in candidates() {
        if first
            .get(&position.name)
            .is_some_and(|&at| at < position.position)
        {
            prepared
                .early_defined
                .get_or_insert_with(|| Box::new(Vec::new()))
                .push(Defined {
                    kind: FactKind::Provide,
                    boundary: position.position,
                    assignment: position.assignment,
                    name: position.name.clone(),
                    value: true,
                });
        }
    }
    if let Some(facts) = &mut prepared.early_defined {
        facts.sort_unstable_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.assignment.cmp(&b.assignment))
                .then_with(|| a.name.cmp(&b.name))
        });
    }
}
