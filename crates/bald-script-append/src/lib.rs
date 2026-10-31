//! GNU positional commands follow the selected explicit/default script.
use anyhow::{Result, bail};
use bald_script_expr::{AssignId, DataCommandId};
use bald_script_sections::{Command, InputSpec, InputSpecId, SecCommand, Sections};

pub fn append(mut before: Sections, mut after: Sections) -> Sections {
    let mut memory = bald_script_types::memory::Memory::capture(Some(&before)).unwrap_or_default();
    memory.observe(&after);
    let (regions, aliases) = (memory.regions, memory.aliases);
    let mut phdrs = before.phdrs().to_vec();
    phdrs.extend_from_slice(after.phdrs());
    let classes = before
        .commands()
        .iter()
        .chain(after.commands().iter())
        .filter_map(Command::output)
        .any(|output| output.class_reference);
    let mut ranks = Vec::new();
    let mut flags = Vec::new();
    for source in [&before, &after] {
        if !classes {
            flags.extend(
                source
                    .commands()
                    .iter()
                    .flat_map(Command::input_specs)
                    .map(|spec| {
                        (
                            spec.keep,
                            source.sort_kind(spec.rank),
                            source.file_sort(spec.rank),
                        )
                    }),
            );
            continue;
        }
        let mut inputs: Vec<_> = source
            .commands()
            .iter()
            .flat_map(Command::input_specs)
            .collect();
        if classes {
            inputs.sort_by_key(|input| input.rank);
        }
        let mut map = Vec::new();
        for spec in inputs {
            map.push((spec.rank, InputSpecId::from_usize_unchecked(flags.len())));
            flags.push((
                spec.keep,
                source.sort_kind(spec.rank),
                source.file_sort(spec.rank),
            ));
        }
        ranks.push(map);
    }
    let offset = before.commands().len();
    let mut commands = before.edit_commands(std::mem::take);
    commands.append(&mut after.edit_commands(std::mem::take));
    let mut selection = bald_script_assignments::parsed::Parsed::default();
    let (mut assignment, mut data, mut spec) = (0, 0, 0);
    let mut renumber_spec = |input: &mut InputSpec, source: usize| {
        input.rank = if classes {
            let at = ranks[source]
                .binary_search_by_key(&input.rank, |&(old, _)| old)
                .unwrap();
            ranks[source][at].1
        } else {
            InputSpecId::from_u32(spec)
        };
        spec += 1;
    };
    for (index, command) in commands.iter_mut().enumerate() {
        let source = usize::from(index >= offset);
        match command {
            Command::Assign(assign) => {
                assign.id = AssignId::from_u32(assignment);
                assignment += 1;
                selection.observe(assign);
            }
            Command::Output(output) => {
                for item in &mut output.body {
                    match item {
                        SecCommand::Assign(assign) => {
                            assign.id = AssignId::from_u32(assignment);
                            assignment += 1;
                            selection.observe(assign);
                        }
                        SecCommand::Data(value) => {
                            value.id = DataCommandId::from_u32(data);
                            data += 1;
                        }
                        SecCommand::Input(input) => renumber_spec(input, source),
                        SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(inputs) => inputs
                .iter_mut()
                .for_each(|input| renumber_spec(input, source)),
            Command::Assert(..) => {}
        }
    }
    let mut inserts = std::mem::take(&mut before.inserts);
    let previous_end = inserts.last().map_or(offset, |insert| insert.end);
    for (index, mut insert) in std::mem::take(&mut after.inserts).into_iter().enumerate() {
        if insert.section.is_empty() {
            continue;
        }
        insert.start = if !before.lld && index == 0 {
            previous_end
        } else {
            insert.start + offset
        };
        insert.end += offset;
        inserts.push(insert);
    }
    if before.default_precedes {
        inserts = vec![bald_script_decls::Insert {
            start: 0,
            after: true,
            section: Default::default(),
            end: commands.len(),
        }];
    }
    let mut combined = Sections::from_parsed(commands, flags, inserts, regions, aliases, phdrs);
    combined.classes = match (before.classes.take(), after.classes.take()) {
        (Some(mut before), Some(after)) => {
            before.extend(*after);
            Some(before)
        }
        (before, after) => before.or(after),
    };

    combined.cli_defined = std::mem::take(&mut before.cli_defined);
    combined
        .cli_defined
        .append(std::mem::take(&mut after.cli_defined));
    combined.seed_assignments(selection);
    combined.pending_inserts = before.pending_inserts || after.pending_inserts;
    combined.default_precedes = before.default_precedes;
    combined.common_before_default = before.common_before_default;
    combined.check_assignment_arithmetic =
        before.check_assignment_arithmetic || after.check_assignment_arithmetic;
    combined.lld = before.lld;
    combined.default_bounds_provided = before.default_bounds_provided;
    combined.z = before.z;
    combined.set_common_page_size(before.common_page_size());
    combined.set_overrides(before.overrides().clone());
    if before.sane_expr() || after.sane_expr() {
        combined.set_sane_expr();
    }
    if before.discards_orphans() || after.discards_orphans() {
        combined.set_discard_orphans();
    }
    combined
}

/// Combine separately parsed scripts without assigning a full script's commands
/// to a later INSERT group. GNU only applies INSERTs to a following layout.
pub fn combine(before: Sections, after: Sections, lld: bool) -> Result<Sections> {
    let inserting = |sections: &Sections| sections.insert().is_some_and(|i| !i.section.is_empty());
    let (left, right) = (inserting(&before), inserting(&after));
    if left != right {
        if !lld && right {
            let insert = if left {
                before.insert()
            } else {
                after.insert()
            }
            .unwrap();
            bail!("{} not found for insert", insert.section);
        }
        let mut combined = if left {
            append(before, after)
        } else {
            append(after, before)
        };
        splice_inserts(&mut combined)?;
        return Ok(combined);
    }
    Ok(append(before, after))
}
/// Resolve INSERT command ranges using the shared combined-script policy.
fn splice_inserts(sections: &mut Sections) -> Result<()> {
    bald_script_inserts::apply(sections)?;
    Ok(())
}
