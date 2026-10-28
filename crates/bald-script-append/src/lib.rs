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
    let mut flags = Vec::new();
    for source in [&before, &after] {
        for spec in source.commands().iter().flat_map(Command::input_specs) {
            flags.push((
                spec.keep,
                source.sort_kind(spec.rank),
                source.file_sort(spec.rank),
            ));
        }
    }
    let before_len = before.commands().len();
    let mut commands = before.edit_commands(std::mem::take);
    commands.append(&mut after.edit_commands(std::mem::take));
    let mut selection = bald_script_assignments::parsed::Parsed::default();
    let (mut assignment, mut data, mut spec) = (0, 0, 0);
    let mut renumber_spec = |input: &mut InputSpec| {
        input.rank = InputSpecId::from_u32(spec);
        spec += 1;
    };
    for command in &mut commands {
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
                        SecCommand::Input(input) => renumber_spec(input),
                        SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(inputs) => inputs.iter_mut().for_each(&mut renumber_spec),
            Command::Assert(..) => {}
        }
    }
    let mut inserts = std::mem::take(&mut before.inserts);
    if before.default_precedes {
        inserts = vec![bald_script_decls::Insert {
            after: true,
            section: Default::default(),
            end: commands.len(),
        }];
    }
    inserts.extend(after.inserts.drain(..).map(|mut insert| {
        insert.end += before_len;
        insert
    }));
    let mut combined = Sections::from_parsed(commands, flags, inserts, regions, aliases, phdrs);
    combined.seed_assignments(selection);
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
/// Move each INSERT's commands into the SECTIONS of the script after
/// them, which `sections` holds from the last INSERT on, as GNU ld does.
fn splice_inserts(sections: &mut Sections) -> Result<()> {
    let inserts = std::mem::take(&mut sections.inserts);
    let mut moved = sections.edit_commands(std::mem::take);
    let mut base = moved.split_off(inserts.last().map_or(0, |insert| insert.end));
    let mut moved = moved.into_iter();
    let mut start = 0;
    for insert in &inserts {
        let group: Vec<Command> = moved.by_ref().take(insert.end - start).collect();
        start = insert.end;
        let at = insert_position(&base, insert)?;
        base.splice(at..at, group);
    }
    sections.replace_commands(base);
    Ok(())
}
/// Where GNU ld puts an INSERT's commands: after the named description, or
/// after the one before it for BEFORE; past the symbol assignments there,
/// but ahead of a `.` assignment, which positions what follows it.
fn insert_position(commands: &[Command], insert: &bald_script_decls::Insert) -> Result<usize> {
    let output = |command: &Command| matches!(command, Command::Output(_) | Command::Discard(_));
    let named =
        |command: &Command| matches!(command, Command::Output(os) if os.name == insert.section);
    if insert.section.is_empty() {
        return Ok(commands.len());
    }
    let Some(found) = commands.iter().position(named) else {
        bail!("{} not found for insert", insert.section);
    };
    let (from, mut ignore_dot) = match insert.after {
        true => (found + 1, false),
        false => match commands[..found].iter().rposition(output) {
            Some(before) => (before + 1, false),
            // Before the first description: past the `.` assignment that
            // starts the script, which GNU ld's walk passes over.
            None => (0, true),
        },
    };
    let mut dot = None;
    for (at, command) in commands.iter().enumerate().skip(from) {
        match command {
            Command::Assign(assign) if dot.is_none() && assign.is_dot() => {
                if !ignore_dot {
                    dot = Some(at);
                }
                ignore_dot = false;
            }
            Command::Assign(_) | Command::Assert(..) => {}
            Command::Output(_) | Command::Discard(_) => return Ok(dot.unwrap_or(at)),
        }
    }
    Ok(commands.len())
}
