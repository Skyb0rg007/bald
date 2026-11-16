//! Build archive demands from expressions without activating unused PROVIDEs.
mod guards;
use bald_args_elf::LinkArgs;
use bald_resolve_extract_types::expressions::{Plan, Provide, Read};
use bald_script_expr::{Assign, Expr};
use bald_script_sections::{Command, SecCommand};
use rustc_hash::{FxHashMap, FxHashSet};

pub fn plan(args: &LinkArgs<'_, '_>, positions: &[u32], end: usize) -> Plan {
    let mut plan = Plan { openings: opening_positions(args, positions, end), ..Default::default() };
    if !args.elf.linking.ld_lld
        && let Some(opening) = args.elf.script.cli_script_order.as_ref().and_then(|o| o.opening.as_ref())
    {
        plan.externs.extend(opening.externs.iter().enumerate().map(|(index, (name, position))| Read {
            guard: None,
            name: name.clone(),
            position: *position,
            scan_position: opening.extern_positions.get(index).map_or(*position, |p| p.start),
        }));
    }
    if args.elf.output_kind.is_relocatable() {
        return plan;
    }
    let lld = args.elf.linking.ld_lld;
    plan.lld = lld;
    let script = args.elf.script.script_sections.as_deref();
    if script.is_none() && args.elf.dynamic.defsym_aliases.is_empty() {
        return plan;
    }
    let mut group_starts = FxHashMap::default();
    if args.elf.script.script_group != 0 || args.elf.dynamic.extraction_definitions.iter().any(|d| d.3 != 0) {
        for (index, input) in args.common.inputs.iter().enumerate().filter(|(_, input)| input.group != 0) {
            group_starts.entry(input.group).or_insert(index);
        }
    }
    let default_position = if lld {
        end
    } else {
        args.elf.script.script_position.map(|p| positions.get(p).map_or(end, |&p| p as usize)).unwrap_or(0)
    };
    let mut definitions: FxHashMap<&[u8], Vec<(usize, usize, u64)>> = FxHashMap::default();
    let anchor = |position: usize, group: u32| {
        if lld {
            return end;
        }
        let index = group_starts.get(&group).copied();
        index.and_then(|i| positions.get(i)).map_or(position, |&p| p as usize)
    };
    let default_anchor = anchor(default_position, args.elf.script.script_group);
    for (name, position, _, group) in &args.elf.dynamic.extraction_definitions {
        definitions.entry(name).or_default().push({
            let boundary = positions.get(*position).map_or(end, |&p| p as usize);
            (boundary, anchor(boundary, *group), (*position as u64).saturating_mul(2))
        });
    }
    if let Some(opening) = args.elf.script.cli_script_order.as_ref().and_then(|o| o.opening.as_ref()) {
        for (index, (name, position, _)) in opening.definitions.iter().enumerate() {
            let order = &opening.positions[index];
            definitions.entry(name).or_default().push((*position, order.start, order.order));
        }
        for entries in definitions.values_mut() {
            entries.sort_by_key(|entry| entry.2);
        }
    }
    let cursors = std::cell::RefCell::new(FxHashMap::<&[u8], (usize, bool)>::default());
    // An assignment that reads its own name (`fc = fc + 4`) reads the
    // definition it replaces: GNU ld extracts the archive member for it.
    let self_reads = std::cell::RefCell::new(FxHashSet::<Vec<u8>>::default());
    let has_provides = !lld && script.is_some_and(|s| s.symbol_assignments().any(|a| a.provide));
    let assigned: FxHashSet<&[u8]> =
        script.map(|s| s.symbols().into_iter().map(|(name, ..)| name).collect()).unwrap_or_default();
    let read_expr = |expr: &Expr, position: usize, scan_position: usize| {
        let (position, scan_position) = if lld { (end, end) } else { (position, scan_position) };
        if !lld {
            let mut names = Vec::new();
            expr.conditional_refs(None, &mut names);
            return names
                .into_iter()
                .map(|(name, mut guard)| {
                    if let Some(guard) = &mut guard {
                        guards::freeze(guard, &|name| cursors.borrow().get(name).is_some_and(|(_, known)| *known));
                    }
                    Read { name: name.into(), guard, position, scan_position }
                })
                .collect();
        }
        let mut names = Vec::new();
        expr.extraction_refs(&mut names, lld);
        names
            .into_iter()
            .map(|name| Read { guard: None, name: name.into(), position, scan_position })
            .collect::<Vec<_>>()
    };
    let assignment = |a: &Assign, plan: &mut Plan| {
        let (position, scan_position) = if let Some((&name, positions)) = definitions.get_key_value(a.name.as_bytes()) {
            let mut cursors = cursors.borrow_mut();
            let cursor = &mut cursors.entry(name).or_default().0;
            let position = positions
                .get(*cursor)
                .map(|&(position, scan, _)| (position, scan))
                .unwrap_or((default_position, default_anchor));
            *cursor += 1;
            position
        } else {
            (default_position, default_anchor)
        };
        let reads = read_expr(&a.expr, position, scan_position);
        if !lld && !a.provide && reads.iter().any(|read| read.name.as_bytes() == a.name.as_bytes()) {
            self_reads.borrow_mut().insert(a.name.as_bytes().to_vec());
        }
        if a.provide {
            plan.provides.push(Provide { position, name: a.name.clone(), reads, unconditional: false });
        } else {
            if has_provides || !lld {
                plan.provides.push(Provide {
                    position,
                    name: a.name.clone(),
                    reads: reads.clone(),
                    unconditional: true,
                });
            }
            plan.reads.extend(reads);
            if !lld && let Some(&name) = assigned.get(a.name.as_bytes()) {
                cursors.borrow_mut().entry(name).or_default().1 = true;
            }
        }
    };
    if let Some(script) = script {
        if lld {
            for phdr in script.phdrs() {
                if let Some(expr) = &phdr.at {
                    plan.reads.extend(read_expr(expr, default_position, default_anchor));
                }
            }
        }
        for region in script.regions() {
            plan.reads.extend(read_expr(&region.origin, default_position, default_anchor));
            plan.reads.extend(read_expr(&region.length, default_position, default_anchor));
        }
        if !lld {
            // GNU opens only named assignments while reading the script.
            // Section addresses, emitted data and `.` changes are evaluated
            // later and must not extract an archive member ahead of an object.
            if script.match_source_order || script.inserts.iter().any(|insert| !insert.section.is_empty()) {
                // INSERT permutes layout commands, not their opening order.
                // Pair each RHS with extraction_definitions in source order,
                // including a PROVIDE before a later full-script assignment.
                let mut assignments: Vec<_> = script.symbol_assignments().collect();
                assignments.sort_unstable_by_key(|assignment| assignment.id);
                for a in assignments {
                    assignment(a, &mut plan);
                }
            } else {
                for a in script.symbol_assignments() {
                    assignment(a, &mut plan);
                }
            }
        } else {
            for command in script.commands().iter() {
                match command {
                    Command::Assign(a) => assignment(a, &mut plan),
                    Command::Assert(e, _) => {
                        plan.reads.extend(read_expr(e, default_position, default_anchor));
                    }
                    Command::Output(section) => {
                        for e in section.addr.iter().chain(&section.align).chain(&section.at) {
                            plan.reads.extend(read_expr(e, default_position, default_anchor));
                        }
                        for command in &section.body {
                            match command {
                                SecCommand::Assign(a) => assignment(a, &mut plan),
                                SecCommand::Data(d) => {
                                    plan.reads.extend(read_expr(&d.expr, default_position, default_anchor))
                                }
                                SecCommand::Input(_) | SecCommand::Fill(_) => {}
                            }
                        }
                    }
                    Command::Discard(_) => {}
                }
            }
        }
    }
    for (name, target) in &args.elf.dynamic.defsym_aliases {
        let (position, scan_position) = if lld {
            (end, end)
        } else {
            definitions
                .get(name.as_bytes())
                .and_then(|ps| ps.first())
                .map(|&(position, scan, _)| (position, scan))
                .unwrap_or((0, 0))
        };
        if !lld && name == target {
            self_reads.borrow_mut().insert(name.as_bytes().to_vec());
        }
        plan.reads.push(Read { guard: None, name: target.as_str().into(), position, scan_position });
    }
    for (name, condition) in &args.elf.dynamic.wrap_script_reads {
        plan.late_names.push(name.clone());
        let read = Read { guard: None, name: name.clone(), position: end, scan_position: end };
        if let Some(condition) = condition {
            if let Some(provide) = plan.provides.iter_mut().find(|p| !p.unconditional && &p.name == condition) {
                provide.reads.push(read);
            }
        } else {
            plan.reads.push(read);
        }
    }
    // A script definition satisfies a read without extracting its archive
    // namesake. PROVIDE dependencies still activate through these names.
    let provided: FxHashSet<_> = plan.provides.iter().filter(|p| !p.unconditional).map(|p| p.name.clone()).collect();
    let self_reads = self_reads.into_inner();
    plan.reads.retain(|read| {
        !assigned.contains(read.name.as_bytes())
            || provided.contains(&read.name)
            || self_reads.contains(read.name.as_bytes())
    });
    plan
}

fn opening_positions(
    args: &LinkArgs<'_, '_>,
    positions: &[u32],
    end: usize,
) -> Vec<bald_input_script::opening::Position> {
    let definitions = &args.elf.dynamic.extraction_definitions;
    let implicit = args.elf.script.cli_script_order.as_ref().and_then(|o| o.opening.as_ref());
    if args.elf.linking.ld_lld || implicit.is_none() && !definitions.iter().any(|d| d.3 != 0) {
        return Vec::new();
    }
    let mut starts = FxHashMap::default();
    if definitions.iter().any(|d| d.3 != 0) {
        for (index, input) in args.common.inputs.iter().enumerate().filter(|(_, i)| i.group != 0) {
            starts.entry(input.group).or_insert(index);
        }
    }
    let mut output: Vec<_> = definitions
        .iter()
        .enumerate()
        .map(|(index, (_, position, _, group))| {
            let boundary = positions.get(*position).map_or(end, |&p| p as usize);
            let start = starts.get(group).and_then(|&p| positions.get(p)).map_or(boundary, |&p| p as usize);
            bald_input_script::opening::Position {
                index,
                start,
                order: (*position as u64).saturating_mul(2),
                group: *group != 0,
                deferred: false,
            }
        })
        .collect();
    if let Some(implicit) = implicit {
        output.extend(
            implicit
                .positions
                .iter()
                .map(|p| bald_input_script::opening::Position { index: definitions.len() + p.index, ..*p }),
        );
        output.extend(implicit.extern_positions.iter().map(|p| bald_input_script::opening::Position {
            index: definitions.len() + implicit.definitions.len() + p.index,
            ..*p
        }));
    }
    output
}
