//! Replace output descriptions and preserve OVERWRITE_SECTIONS discards.
use bald_script_sections::Command;

pub fn apply(commands: &mut Vec<Command>, overwrite: Vec<Command>, saw_sections: bool) {
    for command in overwrite {
        let Command::Output(mut output) = command else {
            commands.push(command);
            continue;
        };
        output.overwrite = true;
        if !saw_sections {
            output.overwrite_orphan = true;
            commands.push(Command::Output(output));
            continue;
        }
        let replaced = commands.iter_mut().find_map(|command| match command {
            Command::Output(existing)
                if !existing.overwrite_orphan && existing.name == output.name =>
            {
                Some(existing)
            }
            Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => {
                None
            }
        });
        if let Some(existing) = replaced {
            output.overwrite_orphan = existing.overwrite_orphan;
            *existing = output;
        } else {
            output.overwrite_orphan = true;
            commands.push(Command::Output(output));
        }
    }
}

/// Positional OVERWRITE_SECTIONS is supported without a missing -T warning.
pub fn warns_positional(commands: &[Command]) -> bool {
    commands
        .iter()
        .any(|command| matches!(command, Command::Output(output) if !output.overwrite))
}
