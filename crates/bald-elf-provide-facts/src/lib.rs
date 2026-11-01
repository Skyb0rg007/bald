//! Cold activation of GNU positional PROVIDEs by earlier selected inputs.
pub mod defined;
use bald_args_elf::LinkArgs;
use bald_elf_driver_state::PreparedLink;
use bald_input_script::{PositionalProvide, ProvidePhase};
use bald_script_early::{DefaultPhase, Defined, FactKind};
use bald_script_linker_made::gnu_bound as bound;
use rustc_hash::{FxHashMap, FxHashSet};

pub fn record(
    storage: &bald_input_storage::LinkStorage,
    args: &LinkArgs<'_, '_>,
    prepared: &mut PreparedLink<'_>,
    positions: &[PositionalProvide],
) {
    if positions.is_empty()
        && args
            .elf
            .script
            .cli_script_order
            .as_ref()
            .is_none_or(|order| order.gnu_defaults.is_empty())
    {
        return;
    }
    let Some(script) = args
        .elf
        .script
        .script_sections
        .as_deref()
        .filter(|script| !script.lld && !args.common.relocatable)
    else {
        return;
    };
    let effective: FxHashSet<_> = script
        .effective_assignments()
        .filter(|a| a.provide && bound(&a.name))
        .map(|a| a.id)
        .collect();
    let explicit: FxHashSet<_> = script
        .effective_assignments()
        .filter(|a| !a.provide && bound(&a.name))
        .map(|a| a.name.as_bytes())
        .collect();
    let mut opened = Vec::new();
    if let Some(order) = &args.elf.script.cli_script_order {
        let mut openings: Vec<_> = order
            .gnu_defaults
            .iter()
            .filter(|opening| bound(&opening.name))
            .collect();
        openings.sort_unstable_by_key(|opening| opening.command);
        let mut phases: FxHashMap<&[u8], DefaultPhase> = FxHashMap::default();
        for opening in openings {
            let next = phase(opening.phase);
            if phases
                .get(opening.name.as_slice())
                .copied()
                .unwrap_or(DefaultPhase::Before)
                == next
            {
                continue;
            }
            phases.insert(opening.name.as_slice(), next);
            opened.push(Defined {
                kind: FactKind::Default {
                    command: opening.command,
                    phase: phase(opening.phase),
                },
                assignment: None,
                boundary: 0,
                name: opening.name.clone(),
                value: true,
            });
        }
    }
    for provider in positions.iter().filter(|provider| {
        effective.contains(&provider.assignment) && provider.phase == ProvidePhase::AfterDefault
    }) {
        let command = script.commands().iter().position(|command| match command {
            bald_script_sections::Command::Assign(assign) => assign.id == provider.assignment,
            bald_script_sections::Command::Output(output) => output.body.iter().any(|command| matches!(command, bald_script_sections::SecCommand::Assign(assign) if assign.id == provider.assignment)),
            bald_script_sections::Command::Discard(_) | bald_script_sections::Command::Assert(..) => false,
        }).expect("provider has a final command");
        opened.push(Defined {
            kind: FactKind::Default {
                command,
                phase: DefaultPhase::After,
            },
            assignment: Some(provider.assignment),
            boundary: provider.position,
            name: provider.name.clone(),
            value: true,
        });
    }
    if !opened.is_empty() {
        prepared
            .early_defined
            .get_or_insert_with(|| Box::new(Vec::new()))
            .extend(opened);
    }
    let candidates = || {
        positions.iter().filter(|position| {
            position.phase == ProvidePhase::BeforeDefault
                && !explicit.contains(position.name.as_slice())
        })
    };
    let boundary = candidates()
        .map(|position| position.position)
        .max()
        .unwrap_or(0);
    if boundary == 0 {
        sort(prepared);
        return;
    }
    let queries: FxHashSet<&[u8]> = candidates()
        .map(|position| position.name.as_slice())
        .collect();
    let renames = bald_resolve_types::wrap_rename::build_wrap_rename_mode(
        storage,
        &args.elf.dynamic.wrap,
        args.elf.linking.ld_lld,
    );
    let mut first: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut definitions: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    for (file, &at) in prepared
        .files
        .iter()
        .zip(&prepared.file_indices)
        .filter(|(_, at)| **at < boundary)
    {
        for (index, symbol) in file.symbols.iter().enumerate().skip(file.first_global) {
            let raw_name = file.sym_name(symbol);
            let name = if symbol.is_undef() {
                renames.get(raw_name).copied().unwrap_or(raw_name)
            } else {
                raw_name
            };
            if file.sym_shndx(index) != 0 && queries.contains(name) {
                definitions
                    .entry(name.to_vec())
                    .and_modify(|prior| *prior = (*prior).min(at))
                    .or_insert(at);
            }
            if file.sym_shndx(index) == 0 && queries.contains(name) {
                first
                    .entry(name.to_vec())
                    .and_modify(|prior| *prior = (*prior).min(at))
                    .or_insert(at);
            }
        }
    }
    let mut activated = FxHashSet::default();
    for position in candidates() {
        if first
            .get(&position.name)
            .is_some_and(|&at| at < position.position)
            && definitions
                .get(&position.name)
                .is_none_or(|&at| at >= position.position)
            && activated.insert(position.name.as_slice())
        {
            prepared
                .early_defined
                .get_or_insert_with(|| Box::new(Vec::new()))
                .push(Defined {
                    kind: FactKind::Provide,
                    boundary: position.position,
                    assignment: Some(position.assignment),
                    name: position.name.clone(),
                    value: true,
                });
        }
    }
    sort(prepared);
}
fn phase(phase: ProvidePhase) -> DefaultPhase {
    match phase {
        ProvidePhase::BeforeDefault => DefaultPhase::Before,
        ProvidePhase::AfterDefault => DefaultPhase::After,
    }
}
fn sort(prepared: &mut PreparedLink<'_>) {
    if let Some(facts) = &mut prepared.early_defined {
        facts.sort_unstable_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.assignment.cmp(&b.assignment))
                .then_with(|| a.name.cmp(&b.name))
        });
    }
}

/// Preserve positional definitions and LLD symbol-table wrapping at resolution.
pub fn adjusted(
    args: &LinkArgs<'_, '_>,
    files: &[bald_input_types::FileRef],
    dsos: &[bald_dynamic::SharedObject],
    early_defined: Option<&Vec<Defined>>,
) -> Option<bald_args_elf::ElfArgs> {
    let mut wrap_args = None;
    if args.elf.linking.ld_lld && !args.elf.dynamic.wrap.is_empty() {
        let mut elf = args.elf.clone();
        elf.dynamic.wrap.retain(|name| {
            files.iter().any(|file| {
                file.symbols[file.first_global..].iter().any(|sym| {
                    let raw = file.sym_name(sym);
                    raw == name.as_bytes()
                        || !sym.is_undef()
                            && raw
                                .strip_prefix(name.as_bytes())
                                .is_some_and(|suffix| suffix.starts_with(b"@@"))
                })
            }) || dsos.iter().any(|dso| {
                dso.defs.contains_key(name.as_bytes())
                    || dso.refs.iter().any(|r| r.name == name.as_bytes())
            })
        });
        if let Some(names) = &elf.dynamic.wrap_assignment_names {
            names.restore(
                elf.script
                    .script_sections
                    .as_mut()
                    .map(std::sync::Arc::make_mut),
                &mut elf.dynamic.defsyms,
                &mut elf.dynamic.defsym_aliases,
                &elf.dynamic.wrap,
            );
        }
        for name in &elf.dynamic.wrap {
            let wrapper = format!("__wrap_{name}");
            let assigned = elf.dynamic.defsyms.iter().any(|(n, _)| *n == wrapper)
                || elf
                    .dynamic
                    .defsym_aliases
                    .iter()
                    .any(|(n, _)| *n == wrapper)
                || elf.script.script_sections.as_ref().is_some_and(|script| {
                    script
                        .symbols()
                        .iter()
                        .any(|(n, ..)| *n == wrapper.as_bytes())
                });
            let defined = files.iter().any(|file| {
                file.symbols[file.first_global..]
                    .iter()
                    .any(|sym| !sym.is_undef() && file.sym_name(sym) == name.as_bytes())
            });
            if let Some(script) = &mut elf.script.script_sections {
                std::sync::Arc::make_mut(script).edit_commands(|commands| {
                    for command in commands {
                        if let bald_script_sections::Command::Assign(a) = command
                            && a.provide
                            && a.name.as_bytes() == wrapper.as_bytes()
                        {
                            if defined {
                                a.name = name.as_str().into();
                            } else {
                                a.provide = false;
                            }
                        }
                    }
                });
            }
            if assigned
                && !defined
                && !dsos
                    .iter()
                    .any(|dso| dso.defs.contains_key(name.as_bytes()))
            {
                elf.dynamic.defsyms.push((name.clone(), 0));
            }
        }
        wrap_args = Some(elf);
    }
    if !args.elf.linking.ld_lld
        && early_defined.is_some_and(|facts| {
            facts
                .iter()
                .any(|f| f.kind == bald_script_early::FactKind::Provide && f.value)
        })
    {
        let elf = wrap_args.get_or_insert_with(|| args.elf.clone());
        if let Some(script) = &mut elf.script.script_sections {
            std::sync::Arc::make_mut(script).edit_commands(|commands| {
                for command in commands {
                    if let bald_script_sections::Command::Assign(a) = command
                        && bald_script_early::input_provided(early_defined, a.id)
                    {
                        a.provide = false;
                    }
                }
            });
        }
    }
    wrap_args
}
