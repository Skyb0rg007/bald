//! Cold activation of GNU positional PROVIDEs by earlier selected inputs.
pub mod defined;
pub mod positional;
use bald_args_elf::LinkArgs;
use bald_elf_driver_state::PreparedLink;
use bald_input_script::{PositionalProvide, ProvidePhase};
use bald_script_early::{DefaultPhase, Defined, FactKind};
use bald_script_linker_made::gnu_bound as bound;
use rustc_hash::{FxHashMap, FxHashSet};

/// Version validation may know lazy IR names that never define the output.
/// Only selected IR definitions can suppress LLD's conditional assignments.
pub fn selected_lto_definitions<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    provided: &FxHashSet<&[u8]>,
    (lld, selected, versions): (bool, &[(Vec<u8>, u8)], &[&'link [u8]]),
) -> Vec<&'link [u8]> {
    if provided.is_empty() {
        Vec::new()
    } else if lld {
        selected
            .iter()
            .filter(|(name, _)| provided.contains(name.as_slice()))
            .map(|(name, _)| storage.retain(name.clone()).as_slice())
            .collect()
    } else {
        versions.iter().copied().filter(|name| provided.contains(name)).collect()
    }
}

pub fn record(
    storage: &bald_input_storage::LinkStorage,
    args: &LinkArgs<'_, '_>,
    prepared: &mut PreparedLink<'_>,
    positions: &[PositionalProvide],
    extraction: &[(Vec<u8>, usize, bool)],
    ir_references: &FxHashSet<bald_script_expr::AssignId>,
) {
    // This function appends unsorted events; preserve the original sorted
    // prefix produced by defined::record for assignment-specific queries.
    let observed = prepared.early_defined.as_ref().map_or(0, |facts| facts.len());
    if positions.is_empty()
        && args.elf.script.cli_script_order.as_ref().is_none_or(|order| order.gnu_defaults.is_empty())
    {
        return;
    }
    let Some(script) =
        args.elf.script.script_sections.as_deref().filter(|script| !script.lld && !args.common.relocatable)
    else {
        return;
    };
    // These sets only distinguish reserved default-script names at positional
    // providers. Ordinary user defaults cannot observe either classification.
    let mut bound_before = false;
    let mut bound_after = false;
    for provider in positions.iter().filter(|provider| bound(&provider.name)) {
        match provider.phase {
            ProvidePhase::BeforeDefault => bound_before = true,
            ProvidePhase::AfterDefault => bound_after = true,
        }
    }
    let (mut effective, mut explicit) = (FxHashSet::default(), FxHashSet::default());
    if bound_before || bound_after {
        for assignment in script.effective_assignments().filter(|assignment| bound(&assignment.name)) {
            if assignment.provide && bound_after {
                effective.insert(assignment.id);
            } else if !assignment.provide && bound_before {
                explicit.insert(assignment.name.as_bytes());
            }
        }
    }
    let grouped = args
        .elf
        .script
        .cli_script_order
        .as_ref()
        .and_then(|order| order.opening.as_ref())
        .is_some_and(|opening| opening.positions.iter().any(|position| position.group));
    let read_positions: FxHashMap<_, _> = if grouped {
        let mut boundaries: FxHashMap<&[u8], Vec<usize>> = FxHashMap::default();
        for (name, position, _) in extraction.iter().rev() {
            boundaries.entry(name).or_default().push(*position);
        }
        script
            .symbol_assignments()
            .filter_map(|assignment| {
                boundaries
                    .get_mut(assignment.name.as_bytes())
                    .and_then(Vec::pop)
                    .map(|position| (assignment.id, position))
            })
            .collect()
    } else {
        FxHashMap::default()
    };
    let read_at =
        |provider: &PositionalProvide| read_positions.get(&provider.assignment).copied().unwrap_or(provider.position);
    let mut opened = Vec::new();
    if let Some(order) = &args.elf.script.cli_script_order {
        let mut openings: Vec<_> = order.gnu_defaults.iter().filter(|opening| bound(&opening.name)).collect();
        openings.sort_unstable_by_key(|opening| opening.command);
        let mut phases: FxHashMap<&[u8], DefaultPhase> = FxHashMap::default();
        for opening in openings {
            let next = phase(opening.phase);
            if phases.get(opening.name.as_slice()).copied().unwrap_or(DefaultPhase::Before) == next {
                continue;
            }
            phases.insert(opening.name.as_slice(), next);
            opened.push(Defined {
                kind: FactKind::Default { command: opening.command, phase: phase(opening.phase) },
                assignment: None,
                boundary: 0,
                name: opening.name.clone(),
                value: true,
            });
        }
    }
    for provider in positions
        .iter()
        .filter(|provider| effective.contains(&provider.assignment) && provider.phase == ProvidePhase::AfterDefault)
    {
        let command = script.commands().iter().position(|command| match command {
            bald_script_sections::Command::Assign(assign) => assign.id == provider.assignment,
            bald_script_sections::Command::Output(output) => output.body.iter().any(|command| matches!(command, bald_script_sections::SecCommand::Assign(assign) if assign.id == provider.assignment)),
            bald_script_sections::Command::Discard(_) | bald_script_sections::Command::Assert(..) => false,
        }).expect("provider has a final command");
        opened.push(Defined {
            kind: FactKind::Default { command, phase: DefaultPhase::After },
            assignment: Some(provider.assignment),
            boundary: provider.position,
            name: provider.name.clone(),
            value: true,
        });
    }
    if !opened.is_empty() {
        prepared.early_defined.get_or_insert_with(|| Box::new(Vec::new())).extend(opened);
    }
    let candidates = || {
        positions.iter().filter(|position| {
            position.phase == ProvidePhase::BeforeDefault && !explicit.contains(position.name.as_slice())
        })
    };
    let boundary = candidates().map(read_at).max().unwrap_or(0);
    if boundary == 0 && ir_references.is_empty() {
        sort(prepared);
        return;
    }
    // Readiness adds only dynamic-retention events. Without a shared LHS
    // definition, the existing activation/reference facts are sufficient.
    let mut operands: FxHashMap<_, _> = candidates()
        .filter(|provider| prepared.dsos.iter().any(|dso| dso.definition(&provider.name).is_some()))
        .map(|provider| (provider.assignment, None))
        .collect();
    if !operands.is_empty() {
        for assignment in script.effective_assignments().filter(|assignment| assignment.provide) {
            if let Some(operands) = operands.get_mut(&assignment.id) {
                *operands = positional::guarded_arithmetic_reads(&assignment.expr);
            }
        }
    }
    let mut queries: FxHashSet<&[u8]> = candidates()
        .map(|position| position.name.as_slice())
        .chain(operands.values().flatten().flatten().map(|(name, _)| *name))
        .collect();
    for guard in operands.values().flatten().flatten().filter_map(|(_, guard)| guard.as_deref()) {
        let mut names = Vec::new();
        guard.symbol_refs(&mut names);
        queries.extend(names);
    }
    let renames = bald_resolve_types::wrap_rename::build_wrap_rename_mode(
        storage,
        &args.elf.dynamic.wrap,
        args.elf.linking.ld_lld,
    );
    let mut first: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut definitions: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    for (file, &at) in prepared.files.iter().zip(&prepared.file_indices).filter(|(_, at)| **at < boundary) {
        for (index, symbol) in file.symbols.iter().enumerate().skip(file.first_global) {
            let raw_name = file.sym_name(symbol);
            let name = if symbol.is_undef() { renames.get(raw_name).copied().unwrap_or(raw_name) } else { raw_name };
            if file.sym_shndx(index) != 0 && queries.contains(name) {
                definitions.entry(name.to_vec()).and_modify(|prior| *prior = (*prior).min(at)).or_insert(at);
            }
            if file.sym_shndx(index) == 0 && queries.contains(name) {
                first.entry(name.to_vec()).and_modify(|prior| *prior = (*prior).min(at)).or_insert(at);
            }
        }
    }

    let forced: FxHashSet<_> = args.elf.dynamic.undefined.iter().map(|name| name.as_bytes()).collect();
    let mut activated = FxHashSet::default();
    for position in candidates() {
        let boundary = read_at(position);
        let accepted = prepared
            .script_provided
            .as_ref()
            .map(|provided| provided.iter().any(|(name, at)| *name == position.name && *at == boundary));
        if accepted == Some(false) {
            prepared.early_defined.get_or_insert_with(|| Box::new(Vec::new())).push(Defined {
                kind: FactKind::Provide,
                boundary,
                assignment: Some(position.assignment),
                name: position.name.clone(),
                value: false,
            });
        }
        if accepted.unwrap_or(
            (ir_references.contains(&position.assignment)
                || forced.contains(position.name.as_slice())
                || first.get(&position.name).is_some_and(|&at| at < boundary))
                && definitions.get(&position.name).is_none_or(|&at| at >= boundary),
        ) && activated.insert(position.name.as_slice())
        {
            prepared.early_defined.get_or_insert_with(|| Box::new(Vec::new())).push(Defined {
                kind: FactKind::Provide,
                boundary,
                assignment: Some(position.assignment),
                name: position.name.clone(),
                value: true,
            });
            // Activation fixes the eventual value; only already-available RHS
            // definitions also clear demand before a following --as-needed DSO.
            if operands.get(&position.assignment).and_then(Option::as_deref).is_some_and(|reads| {
                let available = |name: &[u8]| definitions.get(name).is_some_and(|&at| at < boundary);
                positional::arithmetic_ready_with(reads, &available, &|name| {
                    let recorded = prepared.early_defined.as_ref().and_then(|facts| {
                        bald_script_early::observed_defined(&facts[..observed], position.assignment, name)
                    });
                    if available(name) || recorded == Some(true) {
                        Some(true)
                    } else {
                        let mut possible = false;
                        for (dso, &at) in prepared.dsos.iter().zip(&prepared.dso_indices) {
                            if at < boundary && dso.definition(name).is_some() {
                                if !dso.as_needed {
                                    return Some(true);
                                }
                                possible = true;
                            }
                        }
                        if possible { None } else { Some(false) }
                    }
                })
            }) {
                prepared.early_defined.as_mut().unwrap().push(Defined {
                    kind: FactKind::Assignment,
                    boundary,
                    assignment: Some(position.assignment),
                    name: position.name.clone(),
                    value: true,
                });
            }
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
            a.kind.cmp(&b.kind).then_with(|| a.assignment.cmp(&b.assignment)).then_with(|| a.name.cmp(&b.name))
        });
    }
}

/// What the regular inputs' global symbols say about each wrapped name: a
/// mention is a symbol spelled as the name, or a definition of its default
/// version (`name@@VERSION`); a definition is either spelling defined.
struct RegularMentions<'a> {
    slots: FxHashMap<&'a [u8], usize>,
    mentioned: Vec<bool>,
    defined: Vec<bool>,
}
impl<'a> RegularMentions<'a> {
    /// One parallel pass over every input's globals.
    fn of(files: &[bald_input_types::FileRef], wrap: &'a [String]) -> Self {
        use rayon::prelude::*;
        let mut slots = FxHashMap::default();
        for name in wrap {
            let next = slots.len();
            slots.entry(name.as_bytes()).or_insert(next);
        }
        let count = slots.len();
        // Only a name as long as a wrapped one can be one, and only `@@`
        // right after such a prefix can end one: test those, not every name.
        let mut lengths: Vec<usize> = slots.keys().map(|name| name.len()).collect();
        lengths.sort_unstable();
        lengths.dedup();
        // Each wrapped name as parse identified the globals (length and
        // keyed hashes), so an object with that table is matched without
        // reading its names; only one with an `@` in its string table can
        // spell a default version.
        let ids: Vec<(u32, u64, u64, usize)> = files.first().map_or_else(Vec::new, |file| {
            let keys = file.storage.name_hash().keys();
            (slots.iter())
                .map(|(name, &slot)| {
                    let spelled = [name, &b"\0"[..]].concat();
                    let (_, h, c) = bald_input_name::c_str_hash2(keys, &spelled, 0);
                    (name.len() as u32, h, c, slot)
                })
                .collect()
        });
        let (mentioned, defined) = (files.par_iter())
            .fold(
                || (vec![false; count], vec![false; count]),
                |(mut mentioned, mut defined), file| {
                    let meta = file.gsym_meta_all();
                    let globals = file.symbols.len().saturating_sub(file.first_global);
                    if meta.len() == globals && !ids.is_empty() {
                        for (offset, entry) in meta.iter().enumerate() {
                            if lengths.binary_search(&(entry.len as usize)).is_err() {
                                continue;
                            }
                            for &(len, h, c, slot) in &ids {
                                if (len, h, c) == (entry.len, entry.h, entry.c) {
                                    mentioned[slot] = true;
                                    defined[slot] |= !file.symbols[file.first_global + offset].is_undef();
                                }
                            }
                        }
                        if !file.versioned_globals {
                            return (mentioned, defined);
                        }
                    }
                    let exact = meta.len() != globals || ids.is_empty();
                    for (index, sym) in file.symbols.iter().enumerate().skip(file.first_global) {
                        let definition = !sym.is_undef();
                        if !exact && !definition {
                            continue;
                        }
                        let raw = file.global_name(index);
                        if exact
                            && lengths.binary_search(&raw.len()).is_ok()
                            && let Some(&slot) = slots.get(raw)
                        {
                            mentioned[slot] = true;
                            defined[slot] |= definition;
                        }
                        if !definition {
                            continue;
                        }
                        for &len in lengths.iter().take_while(|&&len| len + 2 <= raw.len()) {
                            if raw[len..len + 2] == *b"@@"
                                && let Some(&slot) = slots.get(&raw[..len])
                            {
                                mentioned[slot] = true;
                                defined[slot] = true;
                            }
                        }
                    }
                    (mentioned, defined)
                },
            )
            .reduce(
                || (vec![false; count], vec![false; count]),
                |(mut mentioned, mut defined), (more_mentioned, more_defined)| {
                    mentioned.iter_mut().zip(more_mentioned).for_each(|(seen, more)| *seen |= more);
                    defined.iter_mut().zip(more_defined).for_each(|(seen, more)| *seen |= more);
                    (mentioned, defined)
                },
            );
        Self { slots, mentioned, defined }
    }
    fn mentioned(&self, name: &[u8]) -> bool {
        self.slots.get(name).is_some_and(|&slot| self.mentioned[slot])
    }
    fn defined(&self, name: &[u8]) -> bool {
        self.slots.get(name).is_some_and(|&slot| self.defined[slot])
    }
}

/// Preserve positional definitions and LLD symbol-table wrapping at resolution.
pub fn adjusted(
    args: &LinkArgs<'_, '_>,
    files: &[bald_input_types::FileRef],
    dsos: &[bald_dynamic::SharedObject],
    early_defined: Option<&Vec<Defined>>,
    lto_definitions: &[&[u8]],
) -> Option<bald_args_elf::ElfArgs> {
    let mut wrap_args = None;
    if args.elf.linking.ld_lld && !args.elf.dynamic.wrap.is_empty() {
        let mut elf = args.elf.clone();
        let regular = RegularMentions::of(files, &args.elf.dynamic.wrap);
        elf.dynamic.wrap.retain(|name| {
            args.elf.dynamic.undefined.iter().any(|root| root.as_bytes() == name.as_bytes())
                || regular.mentioned(name.as_bytes())
                || dsos.iter().any(|dso| {
                    dso.defs.contains_key(name.as_bytes()) || dso.refs.iter().any(|r| r.name == name.as_bytes())
                })
        });
        if elf.dynamic.wrap.len() != args.elf.dynamic.wrap.len() {
            bald_script_wrap::restore_assignments(elf.script.script_sections.as_mut(), &elf.dynamic.wrap);
        }
        for name in &elf.dynamic.wrap {
            let wrapper = format!("__wrap_{name}");
            let assigned = elf.dynamic.defsyms.iter().any(|(n, _)| *n == wrapper)
                || elf.dynamic.defsym_aliases.iter().any(|(n, _)| *n == wrapper)
                || elf
                    .script
                    .script_sections
                    .as_ref()
                    .is_some_and(|script| script.symbols().iter().any(|(n, ..)| *n == wrapper.as_bytes()));
            let defined = regular.defined(name.as_bytes());
            if assigned && !defined && !dsos.iter().any(|dso| dso.defs.contains_key(name.as_bytes())) {
                elf.dynamic.defsyms.push((name.clone(), 0));
            }
        }
        restore_simple_command_definitions(&mut elf);
        wrap_args = Some(elf);
    }
    if !lto_definitions.is_empty()
        && let Some(script) = &args.elf.script.script_sections
    {
        let overridden: FxHashSet<_> = if args.elf.linking.ld_lld {
            FxHashSet::default()
        } else {
            args.elf
                .dynamic
                .defsyms
                .iter()
                .map(|(n, _)| n.as_bytes())
                .chain(args.elf.dynamic.defsym_aliases.iter().map(|(n, _)| n.as_bytes()))
                .chain(script.effective_assignments().filter(|a| !a.provide).map(|a| a.name.as_bytes()))
                .collect()
        };
        let definitions: FxHashSet<_> = lto_definitions
            .iter()
            .copied()
            .filter(|name| args.elf.linking.ld_lld || overridden.contains(name))
            .collect();
        if script.effective_assignments().any(|a| a.provide && definitions.contains(a.name.as_bytes())) {
            let elf = wrap_args.get_or_insert_with(|| args.elf.clone());
            let script = std::sync::Arc::make_mut(elf.script.script_sections.as_mut().unwrap());
            script.edit_commands(|commands| {
                commands.retain(|command| {
                    !matches!(command, bald_script_sections::Command::Assign(a)
                    if a.provide && definitions.contains(a.name.as_bytes()))
                });
                for command in commands {
                    if let bald_script_sections::Command::Output(output) = command {
                        output.body.retain(|command| {
                            !matches!(command, bald_script_sections::SecCommand::Assign(a)
                            if a.provide && definitions.contains(a.name.as_bytes()))
                        });
                    }
                }
            });
        }
    }
    if !args.elf.linking.ld_lld
        && early_defined
            .is_some_and(|facts| facts.iter().any(|f| f.kind == bald_script_early::FactKind::Provide && f.value))
    {
        let elf = wrap_args.get_or_insert_with(|| args.elf.clone());
        if let Some(script) = &mut elf.script.script_sections {
            activate_provides(std::sync::Arc::make_mut(script), early_defined);
        }
    }
    wrap_args
}

// INSERT changes layout order after GNU has already opened its PROVIDEs.
// Preserve ordinary source chronology; generated OVERLAY fallbacks still use
// the final effective selection rather than the first generated spelling.
fn opening_provides(script: &bald_script_sections::Sections) -> FxHashSet<bald_script_expr::AssignId> {
    let mut selected = FxHashSet::default();
    if script.symbol_assignments().any(|a| a.overlay_boundary) {
        selected.extend(script.effective_assignments().filter(|a| a.provide && a.overlay_boundary).map(|a| a.id));
    }
    let mut first = FxHashMap::default();
    for (command, statement) in script.commands().iter().enumerate() {
        let (top, body): (Option<&bald_script_expr::Assign>, &[bald_script_sections::SecCommand]) = match statement {
            bald_script_sections::Command::Assign(a) => (Some(a), &[]),
            bald_script_sections::Command::Output(output) => (None, &output.body),
            bald_script_sections::Command::Discard(_) | bald_script_sections::Command::Assert(..) => (None, &[]),
        };
        let position =
            script.cli_defined.positions().and_then(|positions| positions.get(command)).copied().unwrap_or(0);
        for assignment in top.into_iter().chain(body.iter().filter_map(bald_script_sections::SecCommand::assign)) {
            if !assignment.is_dot() && !assignment.overlay_boundary {
                let key = (position, assignment.id);
                let prior = first.entry(assignment.name.as_bytes()).or_insert((key, assignment));
                if key < prior.0 {
                    *prior = (key, assignment);
                }
            }
        }
    }
    selected.extend(first.into_values().filter_map(|(_, assignment)| assignment.provide.then_some(assignment.id)));
    selected
}

fn activate_provides(script: &mut bald_script_sections::Sections, early_defined: Option<&Vec<Defined>>) {
    let effective = opening_provides(script);
    script.edit_commands(|commands| {
        let activate = |a: &mut bald_script_expr::Assign| {
            // An input reference cannot revive a PROVIDE suppressed by an
            // earlier script definition of the same name.
            if effective.contains(&a.id) && bald_script_early::input_provided(early_defined, a.id) {
                a.provide = false;
            }
        };
        for command in commands {
            match command {
                bald_script_sections::Command::Assign(a) => activate(a),
                bald_script_sections::Command::Output(output) => {
                    for item in &mut output.body {
                        if let bald_script_sections::SecCommand::Assign(a) = item {
                            activate(a);
                        }
                    }
                }
                bald_script_sections::Command::Discard(_) | bald_script_sections::Command::Assert(..) => {}
            }
        }
    });
}

// Input expansion and wrapping have settled. Plain command definitions can
// return to their numeric/alias paths without per-global script lookups.
fn restore_simple_command_definitions(elf: &mut bald_args_elf::ElfArgs) {
    use bald_script_expr::Expr;
    use bald_script_sections::Command;
    if !elf.script.defsyms_only {
        return;
    }
    let Some(script) = elf.script.script_sections.as_ref() else {
        return;
    };
    let mut aliases = false;
    for c in script.commands() {
        let Command::Assign(a) = c else {
            return;
        };
        if a.provide || a.hidden || a.is_dot() || std::str::from_utf8(&a.name).is_err() {
            return;
        }
        let Expr::CommandLine(inner) = &a.expr else {
            return;
        };
        if let Expr::Sym(name) = &**inner {
            if std::str::from_utf8(name).is_err() {
                return;
            }
            aliases = true;
        } else if !matches!(**inner, Expr::Num(_)) {
            return;
        }
    }
    // Mixed repeated assignments may observe an earlier value. Leave their
    // evaluation order in the command program; repeated constants are safe.
    if aliases {
        let mut names = FxHashSet::default();
        if script.commands().iter().any(|c| match c {
            Command::Assign(a) => !names.insert(a.name.as_bytes()),
            Command::Output(_) | Command::Discard(_) | Command::Assert(..) => false,
        }) {
            return;
        }
    }
    for c in script.commands() {
        if let Command::Assign(a) = c
            && let Expr::CommandLine(inner) = &a.expr
        {
            let name = std::str::from_utf8(&a.name).unwrap().into();
            if let Expr::Num(value) = &**inner {
                elf.dynamic.defsyms.push((name, *value));
            } else if let Expr::Sym(target) = &**inner {
                elf.dynamic.defsym_aliases.push((name, std::str::from_utf8(target).unwrap().into()));
            }
        }
    }
    elf.script.script_sections = None;
    elf.script.defsyms_only = false;
}

/// Translate between-input readiness events and native positions together.
pub fn positions(
    ranks: Option<Vec<u32>>,
    (files, file_indices, dso_indices): (&[bald_input_types::FileRef<'_>], &mut [usize], &mut [usize]),
    facts: &mut Option<Box<Vec<Defined>>>,
) {
    if let (Some(ranks), Some(facts)) = (ranks.as_deref(), facts.as_deref_mut()) {
        let eager = files
            .iter()
            .zip(&*file_indices)
            .filter(|(file, _)| file.origin.extraction_order() == 0)
            .map(|(_, &input)| input)
            .chain(dso_indices.iter().copied());
        positional::remap_readiness(facts, ranks, eager);
    }
    bald_resolve_load_order::positions(ranks, file_indices, dso_indices);
}

#[cfg(test)]
mod tests {
    use super::activate_provides;
    use bald_script_early::{Defined, FactKind};
    use bald_script_expr::{Assign, AssignId, Expr};
    use bald_script_sections::{Command, Sections};

    #[test]
    fn input_activation_preserves_document_order_and_overlay_selection() {
        for (provides, overlays, expected) in [
            ([false, true], [false, false], [false, true]),
            ([true, false], [false, false], [false, false]),
            ([true, true], [false, false], [false, true]),
            ([true, true], [true, true], [true, false]),
            ([false, true], [false, true], [false, true]),
            ([true, false], [true, false], [true, false]),
        ] {
            for hidden in [false, true] {
                let commands = (0..2)
                    .map(|index| {
                        Command::Assign(Assign {
                            wrapped_name: None,
                            id: AssignId::from_u32(index as u32),
                            name: "__load_start_shared".into(),
                            expr: Expr::Num(1 + index as u64),
                            provide: provides[index],
                            overlay_boundary: overlays[index],
                            hidden,
                        })
                    })
                    .collect();
                let mut script = Sections::from_parsed(commands, vec![], vec![], vec![], vec![], vec![]);
                let facts = (0..2)
                    .map(|index| Defined {
                        kind: FactKind::Provide,
                        boundary: 0,
                        assignment: Some(AssignId::from_u32(index)),
                        name: b"__load_start_shared".to_vec(),
                        value: true,
                    })
                    .collect();
                activate_provides(&mut script, Some(&facts));
                let actual: Vec<_> = script.symbol_assignments().map(|a| a.provide).collect();
                assert_eq!(actual, expected, "provides={provides:?} overlays={overlays:?} hidden={hidden}");
                assert!(script.symbol_assignments().all(|a| a.hidden == hidden));
            }
        }
    }
    #[test]
    fn input_activation_preserves_opening_order_after_insert_permutations() {
        for (identities, provides, positions, expected) in [
            ([1, 0], [false, true], None, [false, false]),
            ([1, 0], [true, false], None, [true, false]),
            ([1, 0], [true, true], None, [true, false]),
            ([0, 1], [false, true], Some([8, 2]), [false, false]),
            ([0, 1], [true, false], Some([8, 2]), [true, false]),
            ([0, 1], [false, true], Some([2, 2]), [false, true]),
        ] {
            for hidden in [false, true] {
                let commands = (0..2)
                    .map(|index| {
                        Command::Assign(Assign {
                            wrapped_name: None,
                            id: AssignId::from_u32(identities[index]),
                            name: "__stack_size".into(),
                            expr: Expr::Num(1 + index as u64),
                            provide: provides[index],
                            overlay_boundary: false,
                            hidden,
                        })
                    })
                    .collect();
                let mut script = Sections::from_parsed(commands, vec![], vec![], vec![], vec![], vec![]);
                if let Some(positions) = positions {
                    script.cli_defined.set_positions(positions.to_vec());
                }
                let facts = (0..2)
                    .map(|identity| Defined {
                        kind: FactKind::Provide,
                        boundary: 0,
                        assignment: Some(AssignId::from_u32(identity)),
                        name: b"__stack_size".to_vec(),
                        value: true,
                    })
                    .collect();
                activate_provides(&mut script, Some(&facts));
                assert_eq!(
                    script.symbol_assignments().map(|a| a.provide).collect::<Vec<_>>(),
                    expected,
                    "identities={identities:?} provides={provides:?} positions={positions:?} hidden={hidden}"
                );
                assert!(script.symbol_assignments().all(|a| a.hidden == hidden));
            }
        }
    }
}
