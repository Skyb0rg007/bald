//! GNU's first positional INSERT owns the preceding virtual default script.
use bald_script_decls::Insert;
use bald_script_sections::{Command, SecCommand, Sections};

pub fn apply(sections: &mut Sections) -> super::Result<()> {
    let defaults = bald_gnu_default_order::statements();
    let boundary = defaults.len();
    let commands = sections.commands();
    let marker = boundary + commands.len();
    let mut order: Vec<_> = (0..boundary).collect();
    for position in 0..=commands.len() {
        for (group, _) in
            sections.inserts.iter().enumerate().filter(|(_, insert)| insert.end.min(commands.len()) == position)
        {
            order.push(marker + group);
        }
        if position < commands.len() {
            order.push(boundary + position);
        }
    }
    let name = |index: usize| {
        if index < boundary {
            Some(defaults[index])
        } else if index < marker {
            commands[index - boundary].output().map(|o| o.name.as_bytes())
        } else {
            None
        }
    };
    while let Some(end) = order.iter().position(|&index| index >= marker) {
        let insert = &sections.inserts[order[end] - marker];
        // GNU moves the current prefix, including statements moved back
        // into it by earlier INSERTs, and skips future INSERT markers when
        // finding the point after an output description.
        let mut moved: Vec<_> = order.drain(..=end).collect();
        moved.pop();
        let at = if insert.section.is_empty() {
            order.len()
        } else {
            let Some(found) = order.iter().position(|&index| name(index) == Some(insert.section.as_bytes())) else {
                return Err(format!("{} not found for insert", insert.section).into());
            };
            let (from, mut ignore_dot) = if insert.after {
                (found + 1, false)
            } else {
                order[..found].iter().rposition(|&index| name(index).is_some()).map_or((0, true), |at| (at + 1, false))
            };
            let mut dot = None;
            let mut at = order.len();
            for (position, &index) in order.iter().enumerate().skip(from) {
                if name(index).is_some() {
                    at = dot.unwrap_or(position);
                    break;
                }
                if index >= boundary
                    && index < marker
                    && matches!(&commands[index - boundary], Command::Assign(a) if a.is_dot())
                {
                    if !ignore_dot {
                        dot.get_or_insert(position);
                    }
                    ignore_dot = false;
                }
            }
            at
        };
        order.splice(at..at, moved);
    }
    let mut provides: Vec<_> = sections.effective_assignments().filter(|a| a.provide).map(|a| a.id).collect();
    provides.sort_unstable();
    let active = |a: &bald_script_expr::Assign| !a.provide || provides.binary_search(&a.id).is_ok();
    order.retain(|&index| index < boundary || !matches!(&commands[index - boundary], Command::Assign(a) if !active(a)));
    let real: Vec<_> = order.iter().filter_map(|&index| index.checked_sub(boundary)).collect();
    sections.cli_defined.reorder(&real);
    let mut commands: Vec<_> = sections.edit_commands(std::mem::take).into_iter().map(Some).collect();
    let mut reordered: Vec<_> = real.iter().map(|&index| commands[index].take().unwrap()).collect();
    for command in &mut reordered {
        if let Command::Output(output) = command {
            output.body.retain(|item| !matches!(item, SecCommand::Assign(a) if !active(a)));
        }
    }
    let mut inserts = Vec::new();
    let (mut previous, mut start, mut count) = (None, None, 0);
    for index in order.into_iter().chain(std::iter::once(usize::MAX)) {
        if index >= boundary && index != usize::MAX {
            start.get_or_insert(count);
            count += 1;
            continue;
        }
        if let Some(start) = start.take() {
            let at_end = index == usize::MAX;
            inserts.push(Insert {
                start,
                end: count,
                after: previous.is_some() || at_end,
                section: if at_end { Default::default() } else { defaults[previous.unwrap_or(index)].into() },
            });
        }
        previous = Some(index);
    }
    sections.match_source_order = true;
    sections.replace_commands(reordered);
    sections.inserts = inserts;
    Ok(())
}
