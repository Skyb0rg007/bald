use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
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
) -> Vec<Event> {
    let commands = &sections.commands;
    let output_command = |output: &OutputSection| output.script_index();
    // INSERT's trailing commands belong at the insertion point, before the
    // ordinary sections that follow it, even when every described section
    // is nonallocated and thus appears at the physical end of the file.
    let insert_end = sections.insert().and_then(|insert| {
        order
            .iter()
            .rposition(|section| {
                let output = &outsecs[section.index()];
                output.flags & SHF_ALLOC != 0 && output_command(output).is_some()
            })
            .map(|position| position + 1)
            .or_else(|| {
                order
                    .iter()
                    .rposition(|section| {
                        let output = &outsecs[section.index()];
                        if insert.section.is_empty() {
                            output.flags & SHF_ALLOC != 0 && output_command(output).is_none()
                        } else {
                            output.name.as_ref() == insert.section.as_bytes()
                        }
                    })
                    .map(|position| position + usize::from(insert.after))
            })
    });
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
    let mut command_event = |command| match &commands[command] {
        Command::Output(_) => nonallocated
            .remove(&command)
            .map_or(Event::Command(command), |section| {
                Event::Section(section, Some(command))
            }),
        _ => Event::Command(command),
    };
    // Commands run where the sections around them say: an orphan anchored
    // between the image's first `. =` and a second one (see `order_keys`)
    // comes between them, as in ld.
    let mut command_index = 0;
    for (position, &section) in order.iter().enumerate() {
        if insert_end == Some(position) {
            while command_index < commands.len() {
                events.push(command_event(command_index));
                command_index += 1;
            }
        }
        let section = section.index();
        if outsecs[section].flags & SHF_ALLOC == 0 {
            continue;
        }
        match output_command(&outsecs[section]) {
            Some(position) => {
                while command_index < position {
                    events.push(command_event(command_index));
                    command_index += 1;
                }
                events.push(Event::Section(section, Some(position)));
                command_index = position + 1;
            }
            None => {
                let target = anchors.get(section).copied().unwrap_or(-1);
                while (command_index as i64) <= target && command_index < commands.len() {
                    events.push(command_event(command_index));
                    command_index += 1;
                }
                events.push(Event::Section(section, None));
            }
        }
    }
    while command_index < commands.len() {
        events.push(command_event(command_index));
        command_index += 1;
    }
    events
}
