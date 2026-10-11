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
    let output_command = |name: &[u8]| {
        commands.iter().enumerate().position(|(index, command)| {
            matches!(command, Command::Output(output) if output.name.as_bytes() == name)
                && !sections.dropped(index)
        })
    };
    let mut events = Vec::new();
    // Walk described non-allocated sections in script order,
    // even though the output's physical order puts them after allocated ones.
    let mut nonallocated: FxHashMap<_, _> = order
        .iter()
        .filter_map(|section| {
            let index = section.index();
            (outsecs[index].flags & SHF_ALLOC == 0).then_some((outsecs[index].name.as_ref(), index))
        })
        .collect();
    let mut command_event = |command| match &commands[command] {
        Command::Output(output) => nonallocated
            .remove(output.name.as_bytes())
            .map_or(Event::Command(command), |section| {
                Event::Section(section, Some(command))
            }),
        _ => Event::Command(command),
    };
    // Commands run where the sections around them say: an orphan anchored
    // between the image's first `. =` and a second one (see `order_keys`)
    // comes between them, as in ld.
    let mut command_index = 0;
    for &section in order {
        let section = section.index();
        if outsecs[section].flags & SHF_ALLOC == 0 {
            continue;
        }
        match output_command(&outsecs[section].name) {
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
