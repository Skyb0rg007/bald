//! ELF allocation and contents implied by output-section descriptions.

use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_types::{ReplayOut, ScriptSecPlan, ScriptWrite};
use bald_script_sections::{Command, Place, SecCommand, Sections};

/// Data commands make a section allocated unless its declared type forbids
/// allocation. NOLOAD removes file contents only from allocated sections.
pub fn apply(
    section: &mut OutputSection,
    description: &bald_script_sections::OutputSection,
    writes_bytes: bool,
) {
    if writes_bytes {
        section.flags |= SHF_ALLOC;
        if section.sh_type == SHT_NOBITS {
            section.sh_type = SHT_PROGBITS;
        }
    }
    if let Some(sh_type) = description.sh_type {
        section.sh_type = sh_type;
    }
    if description.readonly {
        section.flags &= !SHF_WRITE;
    }
    if description.nonalloc {
        section.flags &= !SHF_ALLOC;
        section.sh_type = bald_layout_script_types::nonallocated_output_type(&section.name);
    }
    if description.noload && section.flags & SHF_ALLOC != 0 {
        section.sh_type = SHT_NOBITS;
    }
}

/// GNU ld clears NOLOAD inputs even when nonallocation keeps PROGBITS.
pub fn clear_contents(plan: &ScriptSecPlan, replayed: &mut ReplayOut) {
    if !plan.zero_contents {
        return;
    }
    replayed.data.clear();
    replayed.fills.clear();
    replayed.fills.push(ScriptWrite {
        out_sec: plan.out_sec,
        offset: 0,
        len: replayed.size,
        pattern: vec![0],
    });
}

/// Avoid per-input script queries when no NOLOAD description exists.
pub fn has_noload(script: &Sections) -> bool {
    script.commands.iter().enumerate().any(|(index, command)| {
        !script.dropped(index) && matches!(command, Command::Output(o) if o.noload)
    })
}

/// Does the script suppress the relocations in this input section?
pub fn input_relocations_discarded(
    script: &Sections,
    file: bald_input_origin::Source<'_>,
    name: &[u8],
    flags: u64,
) -> bool {
    match script.place(file, name, flags) {
        Some(Place::Into { rank, .. }) => script.commands.iter().enumerate().any(|(index, command)| {
            matches!(command, Command::Output(output) if !script.dropped(index) && output.noload && output.body.iter().any(|item| matches!(item, SecCommand::Input(spec) if spec.rank == rank)))
        }),
        Some(Place::Discard) => true,
        _ => false,
    }
}

/// A data command creates read-only storage. An earlier assignment or FILL
/// initializes the section as writable instead; unmatched input specs do not.
pub fn script_only_flags(description: &bald_script_sections::OutputSection) -> u64 {
    let first = description
        .body
        .iter()
        .find(|command| !matches!(command, SecCommand::Input(_)));
    SHF_ALLOC
        | if matches!(first, Some(SecCommand::Data(_))) {
            0
        } else {
            SHF_WRITE
        }
}

#[cold]
pub fn addressed_outputs(script: &Sections) -> Vec<&str> {
    let mut names = Vec::new();
    for command in &script.commands {
        match command {
            Command::Assign(assignment) => assignment.expr.section_address_refs(&mut names),
            Command::Assert(expr, _) => expr.section_address_refs(&mut names),
            Command::Output(output) => {
                for expr in output
                    .addr
                    .iter()
                    .chain(&output.at)
                    .chain(&output.align)
                    .chain(&output.subalign)
                {
                    expr.section_address_refs(&mut names);
                }
                for command in &output.body {
                    match command {
                        SecCommand::Assign(assignment) => {
                            assignment.expr.section_address_refs(&mut names)
                        }
                        SecCommand::Data(data) => data.expr.section_address_refs(&mut names),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    names
}

/// Inputless overwrite descriptions inherit allocation and writability from
/// the preceding description with input, as LLD does before orphan sorting.
pub fn overwrite_flags(
    script: &Sections,
    outsecs: &[OutputSection],
    command: usize,
    fed: impl Fn(usize) -> bool,
) -> u64 {
    script.commands[..command]
        .iter()
        .enumerate()
        .filter_map(|(ci, description)| {
            if !matches!(description, Command::Output(_)) {
                return None;
            }
            outsecs.iter().enumerate().find_map(|(oi, output)| {
                (output.script_index() == Some(ci)
                    && (fed(oi) || output.backend_metadata != 0 || output.inputs & 2 != 0))
                    .then_some(output.flags & (SHF_ALLOC | SHF_WRITE))
            })
        })
        .next_back()
        .unwrap_or(SHF_ALLOC)
}
