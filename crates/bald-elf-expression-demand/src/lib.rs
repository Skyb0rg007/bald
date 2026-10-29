//! Build archive demands from expressions without activating unused PROVIDEs.
use bald_args_elf::LinkArgs;
use bald_resolve_extract_types::expressions::{Plan, Provide, Read};
use bald_script_expr::{Assign, Expr};
use bald_script_sections::{Command, SecCommand};
use rustc_hash::{FxHashMap, FxHashSet};

pub fn plan(args: &LinkArgs<'_, '_>, positions: &[u32], end: usize) -> Plan {
    let mut plan = Plan::default();
    if args.elf.output_kind.is_relocatable() {
        return plan;
    }
    let lld = args.elf.linking.ld_lld;
    plan.lld = lld;
    if let Some(order) = &args.elf.script.cli_script_order {
        plan.reads
            .extend(order.implicit_externs.iter().map(|(name, position)| Read {
                name: name.clone(),
                position: *position,
                scan_position: *position,
            }));
    }
    let script = args.elf.script.script_sections.as_deref();
    if script.is_none() && args.elf.dynamic.defsym_aliases.is_empty() {
        return plan;
    }
    let mut group_starts = FxHashMap::default();
    if args.elf.script.script_group != 0
        || args
            .elf
            .dynamic
            .extraction_definitions
            .iter()
            .any(|d| d.3 != 0)
    {
        for (index, input) in args
            .common
            .inputs
            .iter()
            .enumerate()
            .filter(|(_, input)| input.group != 0)
        {
            group_starts.entry(input.group).or_insert(index);
        }
    }
    let default_position = if lld {
        0
    } else {
        args.elf
            .script
            .script_position
            .map(|p| positions.get(p).map_or(end, |&p| p as usize))
            .unwrap_or(0)
    };
    let mut definitions: FxHashMap<&[u8], Vec<(usize, usize)>> = FxHashMap::default();
    let anchor = |position: usize, group: u32| {
        if lld {
            return 0;
        }
        let index = group_starts.get(&group).copied();
        index
            .and_then(|i| positions.get(i))
            .map_or(position, |&p| p as usize)
    };
    let default_anchor = anchor(default_position, args.elf.script.script_group);
    for (name, position, _, group) in &args.elf.dynamic.extraction_definitions {
        definitions.entry(name).or_default().push({
            let boundary = positions.get(*position).map_or(end, |&p| p as usize);
            (boundary, anchor(boundary, *group))
        });
    }
    if let Some(order) = &args.elf.script.cli_script_order {
        for (name, position, _) in &order.implicit_definitions {
            definitions
                .entry(name)
                .or_default()
                .push((*position, *position));
        }
    }
    let mut cursors = FxHashMap::<&[u8], usize>::default();
    let assigned: FxHashSet<&[u8]> = script
        .map(|s| s.symbols().into_iter().map(|(name, ..)| name).collect())
        .unwrap_or_default();
    let read_expr = |expr: &Expr, position: usize, scan_position: usize| {
        let mut names = Vec::new();
        expr.extraction_refs(&mut names, lld);
        names
            .into_iter()
            .map(|name| Read {
                name: name.into(),
                position,
                scan_position,
            })
            .collect::<Vec<_>>()
    };
    let mut assignment = |a: &Assign, plan: &mut Plan| {
        let (position, scan_position) =
            if let Some((&name, positions)) = definitions.get_key_value(a.name.as_bytes()) {
                let cursor = cursors.entry(name).or_default();
                let position = positions
                    .get(*cursor)
                    .copied()
                    .unwrap_or((default_position, default_anchor));
                *cursor += 1;
                position
            } else {
                (default_position, default_anchor)
            };
        let reads = read_expr(&a.expr, position, scan_position);
        if a.provide {
            plan.provides.push(Provide {
                position,
                name: a.name.clone(),
                reads,
            });
        } else {
            plan.reads.extend(reads);
        }
    };
    if let Some(script) = script {
        if lld {
            for phdr in script.phdrs() {
                if let Some(expr) = &phdr.at {
                    plan.reads
                        .extend(read_expr(expr, default_position, default_anchor));
                }
            }
        }
        for region in script.regions() {
            plan.reads
                .extend(read_expr(&region.origin, default_position, default_anchor));
            plan.reads
                .extend(read_expr(&region.length, default_position, default_anchor));
        }
        for command in script.commands().iter() {
            match command {
                Command::Assign(a) => assignment(a, &mut plan),
                Command::Assert(e, _) => {
                    plan.reads
                        .extend(read_expr(e, default_position, default_anchor))
                }
                Command::Output(section) => {
                    for e in section.addr.iter().chain(&section.align).chain(&section.at) {
                        plan.reads
                            .extend(read_expr(e, default_position, default_anchor));
                    }
                    for command in &section.body {
                        match command {
                            SecCommand::Assign(a) => assignment(a, &mut plan),
                            SecCommand::Data(d) => plan.reads.extend(read_expr(
                                &d.expr,
                                default_position,
                                default_anchor,
                            )),
                            SecCommand::Input(_) | SecCommand::Fill(_) => {}
                        }
                    }
                }
                Command::Discard(_) => {}
            }
        }
    }
    for (name, target) in &args.elf.dynamic.defsym_aliases {
        let (position, scan_position) = definitions
            .get(name.as_bytes())
            .and_then(|ps| ps.first())
            .copied()
            .unwrap_or((0, 0));
        plan.reads.push(Read {
            name: target.as_str().into(),
            position,
            scan_position,
        });
    }
    // A script definition satisfies a read without extracting its archive
    // namesake. PROVIDE dependencies still activate through these names.
    let provided: FxHashSet<_> = plan.provides.iter().map(|p| p.name.clone()).collect();
    plan.reads
        .retain(|read| !assigned.contains(read.name.as_bytes()) || provided.contains(&read.name));
    plan
}
