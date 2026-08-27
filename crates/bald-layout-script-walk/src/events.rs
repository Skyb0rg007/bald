use bald_elf::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::Event;
use bald_script_sections::{Command, Sections};

pub fn build(
    sections: &Sections,
    order: &[OutputSectionId],
    outsecs: &[OutputSection],
    anchors: &[i64],
) -> Vec<Event> {
    let commands = &sections.commands;
    let output_command = |name: &[u8]| {
        commands.iter().position(
            |command| matches!(command, Command::Output(output) if output.name.as_bytes() == name),
        )
    };
    let mut events = Vec::new();
    let mut command_index = 0;
    while command_index < commands.len() && !matches!(commands[command_index], Command::Output(_)) {
        events.push(Event::Command(command_index));
        command_index += 1;
    }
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
                events.push(Event::Section(section, position));
                command_index = position + 1;
            }
            None => {
                let target = anchors.get(section).copied().unwrap_or(-1);
                while (command_index as i64) <= target && command_index < commands.len() {
                    events.push(Event::Command(command_index));
                    command_index += 1;
                }
                events.push(Event::Section(section, usize::MAX));
            }
        }
    }
    while command_index < commands.len() {
        events.push(Event::Command(command_index));
        command_index += 1;
    }
    events
}
