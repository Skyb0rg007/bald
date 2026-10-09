use bald_elf::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::Event;
use bald_script_sections::{Command, Sections};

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
                    events.push(Event::Command(command_index));
                    command_index += 1;
                }
                events.push(Event::Section(section, Some(position)));
                command_index = position + 1;
            }
            None => {
                let target = anchors.get(section).copied().unwrap_or(-1);
                while (command_index as i64) <= target && command_index < commands.len() {
                    events.push(Event::Command(command_index));
                    command_index += 1;
                }
                events.push(Event::Section(section, None));
            }
        }
    }
    while command_index < commands.len() {
        events.push(Event::Command(command_index));
        command_index += 1;
    }
    events
}
