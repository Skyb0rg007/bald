//! Shared script-declared PHDR membership, independent of layout consumers.
use anyhow::Result;
use bald_elf_types::{PT_INTERP, PT_LOAD, SHF_ALLOC};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_script_sections::{Command, Sections};

/// The output sections each `PHDRS` declaration holds, by index, in
/// section order: those assigned to it (`:name`, or the previous section's
/// assignment), less the empty ones, which ld strips.
pub fn phdr_members(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
) -> Result<Vec<Vec<usize>>> {
    let decls = sc.phdrs();
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); decls.len()];
    let assigned = |os: &bald_script_sections::OutputSection| -> Result<Option<Vec<usize>>> {
        if os.phdrs.is_empty() {
            return Ok(None);
        }
        let mut assigned = Vec::new();
        for name in &os.phdrs {
            let mut found = false;
            for (index, declaration) in decls.iter().enumerate() {
                if declaration.name == *name {
                    found = true;
                    if !assigned.contains(&index) {
                        assigned.push(index);
                    }
                    if sc.lld {
                        break;
                    }
                }
            }
            if !found && name != "NONE" {
                anyhow::bail!("linker script: no PHDRS segment `{name}`");
            }
        }
        // LLD puts each section in its last selected LOAD; non-LOAD
        // memberships still describe that section too.
        if sc.lld
            && let Some(&load) = assigned.iter().rfind(|&&i| decls[i].p_type == PT_LOAD)
        {
            assigned.retain(|&i| i == load || decls[i].p_type != PT_LOAD);
        }
        Ok(Some(assigned))
    };
    let mut current = sc
        .commands()
        .iter()
        .enumerate()
        .find_map(|(index, command)| match command {
            Command::Output(os) if !sc.dropped(index) && !os.phdrs.is_empty() => Some(assigned(os)),
            Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => {
                None
            }
        })
        .transpose()?
        .flatten()
        .unwrap_or_default();
    // A positional script's default-owned prefix is also mapped by later
    // LOAD tags. Explicit script-owned sections then resume ordinary inheritance.
    if sc.default_precedes {
        for (index, command) in sc.commands().iter().enumerate() {
            if let Command::Output(output) = command
                && !sc.dropped(index)
                && let Some(assigned) = assigned(output)?
            {
                for index in assigned {
                    if decls[index].p_type == PT_LOAD && !current.contains(&index) {
                        current.push(index);
                    }
                }
            }
        }
    }
    // The script commands read so far: a description that came out empty
    // has no output section, but its `:phdr` still carries over to the
    // sections after it, as in ld.
    let mut read = 0;
    for &i in order {
        let si = i.index();
        let output = &outsecs[si];
        // A NOLOAD section with no `:phdr` of its own joins no segment, as
        // in ld (`lang_record_phdrs`): a loader zeroing p_memsz would
        // clear what NOLOAD keeps (`.noinit`).
        let own = match output.script_index() {
            Some(command) => match sc.commands().get(command) {
                Some(Command::Output(os)) => Some(&**os),
                _ => None,
            },
            None => bald_layout_script_types::output_description(sc, output),
        };
        if output.flags & SHF_ALLOC == 0 && own.is_none_or(|os| os.phdrs.is_empty()) {
            continue;
        }
        let unassigned_noload = !sc.lld && own.is_some_and(|os| os.noload && os.phdrs.is_empty());
        match output.script_index() {
            Some(command) => {
                for c in read.min(command)..=command {
                    if let Some(Command::Output(os)) = sc.commands().get(c)
                        && !sc.dropped(c)
                        && let Some(segments) = assigned(os)?
                    {
                        current = segments;
                    }
                }
                read = read.max(command + 1);
            }
            None => {
                if let Some(os) = bald_layout_script_types::output_description(sc, output) {
                    current = assigned(os)?.unwrap_or(current);
                }
            }
        }
        // A section with nothing in it is no section to ld (it strips the
        // empty orphans `as` leaves, and the linker's own unused tables)
        // and widens no segment.
        if output.size == 0 || unassigned_noload {
            continue;
        }
        for &d in &current {
            if output.flags & SHF_ALLOC == 0 && sc.phdrs()[d].p_type == PT_LOAD {
                continue;
            }
            // Orphan loader tables between .interp and the next explicit
            // section must not enlarge the interpreter pathname. With enough
            // exports this exceeds the kernel's pathname limit and an otherwise
            // runnable image fails execve. Explicit :interp assignments remain
            // the script's responsibility.
            if sc.phdrs()[d].p_type == PT_INTERP
                && own.is_none()
                && output.name.as_ref() != b".interp"
            {
                continue;
            }
            members[d].push(si);
        }
    }
    Ok(members)
}
