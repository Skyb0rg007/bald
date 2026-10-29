use std::ops::Range;

use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_orphans::OrphanAnchor;
use bald_layout_script_state::Event;
use bald_script_sections::{Command, Sections};
use rustc_hash::FxHashMap;

/// The walk's order: script commands and output sections interleaved, each
/// orphan after the command it is anchored to (see `order_keys`).
pub fn events(
    sections: &Sections,
    order: &[OutputSectionId],
    outsecs: &[OutputSection],
    anchors: &[i64],
    placements: &[&mut [bald_layout_placement::Placement]],
) -> Vec<Event> {
    let commands = &sections.commands();
    let empty = if commands
        .iter()
        .any(|command| matches!(command, Command::Output(output) if output.overwrite_orphan))
    {
        bald_layout_script_orphans::empty_overwrite_positions(
            sections,
            outsecs,
            &crate::fed_sections(outsecs, placements),
        )
    } else {
        Vec::new()
    };
    let output_command = |output: &OutputSection| output.script_index();
    let overwrite_orphan =
        |ci: usize| matches!(&commands[ci], Command::Output(o) if o.overwrite_orphan);
    let present_orphans: Vec<usize> = order
        .iter()
        .filter_map(|section| output_command(&outsecs[*section]).filter(|&ci| overwrite_orphan(ci)))
        .collect();
    let mut late_orphans = Vec::new();
    // Each INSERT's commands run where it puts them; a script that replaces
    // the layout is one run of commands.
    let mut groups: Vec<Range<usize>> = if sections.insert().is_some() {
        sections.insert_groups().map(|(_, range)| range).collect()
    } else {
        std::iter::once(0..commands.len()).collect()
    };
    // CLI assignments prepended to an INSERT run before the default layout,
    // just like commands following its final INSERT statement.
    let prefix = sections
        .inserts
        .first()
        .filter(|insert| insert.start != 0)
        .map(|insert| {
            let group = groups.len();
            groups.push(0..insert.start);
            group
        });
    let trailing = sections.insert_trailing();
    let leading = (!trailing.is_empty()).then(|| {
        let group = groups.len();
        groups.push(trailing);
        group
    });
    // INSERT's trailing commands belong at the insertion point, before the
    // ordinary sections that follow it, even when every described section
    // is nonallocated and thus appears at the physical end of the file.
    let insert_ends: Vec<Option<usize>> = sections
        .insert_groups()
        .map(|(insert, range)| {
            order
                .iter()
                .rposition(|section| {
                    let output = &outsecs[*section];
                    output.flags & SHF_ALLOC != 0
                        && output_command(output).is_some_and(|command| range.contains(&command))
                })
                .map(|position| position + 1)
                .or_else(|| {
                    order
                        .iter()
                        .rposition(|section| {
                            let output = &outsecs[*section];
                            if insert.section.is_empty() {
                                output.flags & SHF_ALLOC != 0 && output_command(output).is_none()
                            } else {
                                output.name.as_ref() == insert.section.as_bytes()
                            }
                        })
                        .map(|position| position + usize::from(insert.after))
                })
        })
        .collect();
    let mut events = Vec::new();
    // Walk described non-allocated sections in script order,
    // even though the output's physical order puts them after allocated ones.
    let mut nonallocated: FxHashMap<_, _> = order
        .iter()
        .filter_map(|section| {
            let index = section.index();
            outsecs[index]
                .script_index()
                .filter(|_| outsecs[index].flags & SHF_ALLOC == 0)
                .map(|command| (command, index))
        })
        .collect();
    // Each run's next command, and a way to run its commands up to one.
    let mut cursors: Vec<usize> = groups.iter().map(|range| range.start).collect();
    let mut run_to = |events: &mut Vec<Event>, cursors: &mut [usize], group: usize, end: usize| {
        while cursors[group] < end.min(groups[group].end) {
            let command = cursors[group];
            if present_orphans.contains(&command) || empty.iter().any(|&(ci, _)| ci == command) {
                cursors[group] += 1;
                continue;
            }
            events.push(match &commands[command] {
                Command::Output(_) => nonallocated
                    .remove(&command)
                    .map_or(Event::Command(command), |section| {
                        Event::Section(section, Some(command))
                    }),
                Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => {
                    Event::Command(command)
                }
            });
            cursors[group] += 1;
        }
    };
    let group_of = |command: usize| groups.iter().position(|range| range.contains(&command));
    // Commands run where the sections around them say: an orphan anchored
    // between the image's first `. =` and a second one (see `order_keys`)
    // comes between them, as in ld.
    for group in prefix.into_iter().chain(leading) {
        run_to(&mut events, &mut cursors, group, usize::MAX);
    }
    for (position, &section) in order.iter().enumerate() {
        for group in (0..insert_ends.len()).filter(|&g| insert_ends[g] == Some(position)) {
            run_to(&mut events, &mut cursors, group, usize::MAX);
        }
        let section = section.index();
        if outsecs[section].flags & SHF_ALLOC == 0 {
            if let Some(command) =
                output_command(&outsecs[section]).filter(|&ci| overwrite_orphan(ci))
            {
                late_orphans.push(Event::Section(section, Some(command)));
            }
            continue;
        }
        match output_command(&outsecs[section]) {
            Some(command) if overwrite_orphan(command) => {
                if let Some(target) = anchors.get(section).and_then(|&a| usize::try_from(a).ok())
                    && let Some(group) = group_of(target)
                {
                    run_to(&mut events, &mut cursors, group, target + 1);
                }
                events.push(Event::Section(section, Some(command)));
            }
            Some(command) => {
                if let Some(group) = group_of(command) {
                    run_to(&mut events, &mut cursors, group, command);
                    cursors[group] = cursors[group].max(command + 1);
                }
                events.push(Event::Section(section, Some(command)));
            }
            None => {
                if !sections.lld
                    && sections.insert().is_none()
                    && sections
                        .overrides()
                        .section(&outsecs[section].name)
                        .is_some()
                {
                    late_orphans.push(Event::Section(section, None));
                    continue;
                }
                let target = anchors.get(section).copied().unwrap_or(-1);
                if let Ok(target) = usize::try_from(target)
                    && let Some(group) = group_of(target)
                {
                    run_to(&mut events, &mut cursors, group, target + 1);
                }
                events.push(Event::Section(section, None));
            }
        }
    }
    for group in 0..groups.len() {
        run_to(&mut events, &mut cursors, group, usize::MAX);
    }
    events.extend(late_orphans);
    let mut result = Vec::with_capacity(events.len() + empty.len());
    result.extend(
        empty
            .iter()
            .filter(|(_, after)| after.is_none())
            .map(|&(ci, _)| Event::Command(ci)),
    );
    for event in events {
        let anchor = match &event {
            Event::Section(oi, _) => OrphanAnchor::Section(*oi),
            Event::Command(ci) => OrphanAnchor::Command(*ci),
        };
        result.push(event);
        result.extend(
            empty
                .iter()
                .filter(|(_, after)| *after == Some(anchor))
                .map(|&(ci, _)| Event::Command(ci)),
        );
    }
    // Without a replacing SECTIONS block, LLD prepends the complete orphan
    // layout (including INSERT outputs) to its top-level assignment program.
    if sections.lld
        && sections.insert().is_some()
        && result
            .iter()
            .rposition(|event| match event {
                Event::Section(..) => true,
                Event::Command(index) => matches!(commands[*index], Command::Output(_)),
            })
            .is_some_and(|last| {
                result[..last].iter().any(|event| {
                    matches!(event,
                Event::Command(index) if matches!(commands[*index], Command::Assign(_)))
                })
            })
    {
        let mut assignments = Vec::new();
        result.retain(|event| {
            if let Event::Command(index) = event
                && matches!(commands[*index], Command::Assign(_))
            {
                assignments.push(*index);
                false
            } else {
                true
            }
        });
        assignments.sort_unstable();
        result.extend(assignments.into_iter().map(Event::Command));
    }
    bald_layout_script_body_index::forward::order(sections, &mut result);
    result
}

/// Section events with their position in the interleaved command stream.
pub fn section_events(events: &[Event]) -> impl Iterator<Item = (usize, usize)> + '_ {
    events
        .iter()
        .enumerate()
        .filter_map(|(at, event)| match event {
            Event::Section(index, _) => Some((at, *index)),
            Event::Command(_) => None,
        })
}
