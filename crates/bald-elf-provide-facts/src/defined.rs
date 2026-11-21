//! GNU DEFINED observations from selected definitions before script boundaries.
use bald_args_elf::LinkArgs;
use bald_elf_driver_state::PreparedLink;
#[inline]
pub fn record(
    args: &LinkArgs<'_, '_>,
    prepared: &mut PreparedLink<'_>,
    definitions: &[(Vec<u8>, usize, bool)],
    input_positions: &[u32],
    ir_references: &rustc_hash::FxHashSet<bald_script_expr::AssignId>,
) {
    let Some(sections) = args.elf.script.script_sections.as_deref().filter(|sections| {
        sections.check_assignment_arithmetic
            || bald_script_early::needs_definitions(sections)
            || args.elf.linking.ld_lld
            || sections.effective_assignments().any(|a| a.provide)
    }) else {
        return;
    };
    if args.elf.linking.ld_lld
        && (sections.cli_defined.positions().is_none() || !bald_script_early::needs_definitions(sections))
    {
        return;
    }
    let lld_definitions: Vec<_> = sections.cli_defined.positions().map_or_else(Vec::new, |positions| {
        sections
            .commands()
            .iter()
            .zip(positions)
            .flat_map(|(command, &position)| {
                let position = input_positions.get(position).map_or(usize::MAX, |&p| p as usize);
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
                    bald_script_sections::Command::Discard(_) | bald_script_sections::Command::Assert(..) => Vec::new(),
                };
                assignments.into_iter().map(move |assign| (assign.name.as_bytes().to_vec(), position, assign.provide))
            })
            .collect()
    });
    let definitions = if args.elf.linking.ld_lld
        || sections.cli_defined.positions().is_some() && bald_script_early::needs_definitions(sections)
    {
        lld_definitions.as_slice()
    } else {
        definitions
    };
    let mut facts = bald_script_early::observe_definitions(sections, definitions, &|_, _| false);
    if !args.elf.linking.ld_lld {
        let queried: rustc_hash::FxHashSet<_> =
            sections.effective_assignments().filter(|a| a.provide).map(|a| a.name.as_bytes()).collect();
        let roots = if queried.is_empty() { &[][..] } else { args.elf.dynamic.undefined.as_slice() };
        let forced: rustc_hash::FxHashSet<_> = roots.iter().map(|name| name.as_bytes()).collect();
        let renames: rustc_hash::FxHashMap<Vec<u8>, Vec<u8>> = args
            .elf
            .dynamic
            .wrap
            .iter()
            .flat_map(|name| {
                [
                    (name.as_bytes().to_vec(), format!("__wrap_{name}").into_bytes()),
                    (format!("__real_{name}").into_bytes(), name.as_bytes().to_vec()),
                ]
            })
            .collect();
        let mut first = rustc_hash::FxHashMap::<Vec<u8>, usize>::default();
        for (file, &at) in prepared.files.iter().zip(&prepared.file_indices).filter(|_| !queried.is_empty()) {
            for (i, sym) in file.symbols.iter().enumerate().skip(file.first_global) {
                if file.sym_shndx(i) != 0 {
                    continue;
                }
                let raw = file.sym_name(sym);
                let name = renames.get(raw).map_or(raw, Vec::as_slice);
                if queried.contains(name) {
                    first.entry(name.to_vec()).and_modify(|p| *p = (*p).min(at)).or_insert(at);
                }
            }
        }
        let mut records = rustc_hash::FxHashMap::<&[u8], Vec<usize>>::default();
        for (name, boundary, _) in definitions.iter().rev() {
            records.entry(name).or_default().push(*boundary);
        }
        for a in sections.symbol_assignments() {
            let Some(boundary) = records.get_mut(a.name.as_bytes()).and_then(Vec::pop) else {
                continue;
            };
            if !a.provide {
                continue;
            }
            facts.push(bald_script_early::Defined {
                kind: bald_script_early::FactKind::Reference,
                // Reference facts retain forced roots and first object position,
                // including inputs after the opening walk's boundary.
                boundary: first.get(a.name.as_bytes()).copied().unwrap_or(usize::MAX),
                assignment: Some(a.id),
                name: a.name.as_bytes().to_vec(),
                value: ir_references.contains(&a.id)
                    || forced.contains(a.name.as_bytes())
                    || first.get(a.name.as_bytes()).is_some_and(|&at| at < boundary),
            });
        }
    }
    let queries: rustc_hash::FxHashSet<_> = facts
        .iter()
        .filter(|fact| fact.kind == bald_script_early::FactKind::Defined && !fact.value)
        .map(|fact| fact.name.clone())
        .collect();
    let boundary = facts
        .iter()
        .filter(|fact| fact.kind == bald_script_early::FactKind::Defined && !fact.value)
        .map(|fact| fact.boundary)
        .max()
        .unwrap_or(0);
    let mut first: rustc_hash::FxHashMap<Vec<u8>, (usize, bool)> = rustc_hash::FxHashMap::default();
    // Native absolute and COMMON definitions remain visible after resolution.
    // COMMON may already have been replaced by a script assignment, so retain
    // its native origin separately from CLI and script definitions.
    if !queries.is_empty() {
        for (file, &at) in prepared.files.iter().zip(&prepared.file_indices) {
            for (index, symbol) in file.symbols.iter().enumerate().skip(file.first_global) {
                let section = file.sym_shndx(index);
                let native = matches!(section, n if n == u32::from(bald_elf_types::SHN_ABS)
                    || n == u32::from(bald_elf_types::SHN_COMMON));
                let name = file.sym_name(symbol);
                if section != 0 && (native || args.elf.linking.ld_lld || at < boundary) && queries.contains(name) {
                    first
                        .entry(name.to_vec())
                        .and_modify(|prior| {
                            prior.0 = prior.0.min(at);
                            prior.1 |= native;
                        })
                        .or_insert((at, native));
                }
            }
        }
    }
    for fact in facts.iter_mut().filter(|f| f.kind == bald_script_early::FactKind::Defined) {
        fact.value |=
            first.get(&fact.name).is_some_and(|&(at, native)| native || args.elf.linking.ld_lld || at < fact.boundary);
    }
    if !facts.is_empty() {
        facts.sort_unstable_by(|a, b| {
            a.kind.cmp(&b.kind).then_with(|| a.assignment.cmp(&b.assignment)).then_with(|| a.name.cmp(&b.name))
        });
        prepared.early_defined = Some(Box::new(facts));
    }
}
