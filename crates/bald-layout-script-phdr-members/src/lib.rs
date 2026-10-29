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
    phdr_members_with_anchors(sc, outsecs, order, &[])
}

/// Orphan anchors retain dropped predecessor descriptions in the PHDR history.
pub fn phdr_members_with_anchors(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
) -> Result<Vec<Vec<usize>>> {
    collect(sc, outsecs, order, anchors, |_, _| {})
}

/// Complete header membership and the separate LLD placement owner.
pub struct LoadMembership {
    pub members: Vec<Vec<usize>>,
    pub owners: Vec<Option<usize>>,
}

/// Complete memberships and the last named LOAD controlling each LLD section.
pub fn load_members_with_anchors(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
) -> Result<LoadMembership> {
    let mut owners = vec![None; outsecs.len()];
    let members = collect(sc, outsecs, order, anchors, |section, assigned| {
        owners[section] = assigned
            .iter()
            .rev()
            .copied()
            .find(|&index| sc.phdrs()[index].p_type == PT_LOAD)
            .filter(|_| outsecs[section].flags & SHF_ALLOC != 0);
    })?;
    Ok(LoadMembership { members, owners })
}

fn collect(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
    mut selected: impl FnMut(usize, &[usize]),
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
                    if sc.lld {
                        // Repeating a tag still makes it the final placement
                        // owner; header membership itself remains unique.
                        assigned.retain(|&previous| previous != index);
                        assigned.push(index);
                    } else if !assigned.contains(&index) {
                        assigned.push(index);
                    }
                    if sc.lld {
                        break;
                    }
                }
            }
            if !found && name != "NONE" {
                return Err(bald_error::implementation::message(format!(
                    "linker script: no PHDRS segment `{name}`"
                )));
            }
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
                if !sc.lld
                    && let Some(anchor) = anchors
                        .get(si)
                        .and_then(|&anchor| usize::try_from(anchor).ok())
                {
                    for command in read..=anchor.min(sc.commands().len().saturating_sub(1)) {
                        if let Some(Command::Output(output)) = sc.commands().get(command)
                            && !sc.dropped(command)
                            && let Some(segments) = assigned(output)?
                        {
                            current = segments;
                        }
                    }
                    read = read.max(anchor + 1);
                }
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
        selected(si, &current);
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
    note_orphans(sc, outsecs, order, &mut members);
    Ok(members)
}

/// GNU groups orphan notes with the adjacent NOTE outputs. An orphan starts
/// a new inheritance boundary, so inherited PROGBITS after that group are not
/// part of its NOTE, while explicit user memberships retain their meaning.
fn note_orphans(
    sc: &Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    members: &mut [Vec<usize>],
) {
    use bald_elf_types::{PT_NOTE, SHT_NOTE};
    if sc.lld
        || !sc.phdrs().iter().any(|decl| decl.p_type == PT_NOTE)
        || !order.iter().any(|&id| {
            outputs[id].sh_type == SHT_NOTE
                && outputs[id].script_index().is_none()
                && outputs[id].size != 0
        })
    {
        return;
    }
    let allocated: Vec<usize> = order
        .iter()
        .map(|id| id.index())
        .filter(|&id| outputs[id].flags & SHF_ALLOC != 0 && outputs[id].size != 0)
        .collect();
    for (index, _declaration) in sc
        .phdrs()
        .iter()
        .enumerate()
        .filter(|(_, declaration)| declaration.p_type == PT_NOTE)
    {
        let mut at = 0;
        while at < allocated.len() {
            if outputs[allocated[at]].sh_type != SHT_NOTE {
                at += 1;
                continue;
            }
            let start = at;
            while at < allocated.len() && outputs[allocated[at]].sh_type == SHT_NOTE {
                at += 1;
            }
            let group = &allocated[start..at];
            if !group.iter().any(|&id| outputs[id].script_index().is_none())
                || !group.iter().any(|id| members[index].contains(id))
            {
                continue;
            }
            let tail = &allocated[at..];
            let end = tail
                .iter()
                .position(|&id| {
                    bald_layout_script_types::output_description(sc, &outputs[id])
                        .is_some_and(|o| !o.phdrs.is_empty())
                })
                .unwrap_or(tail.len());
            let following = &tail[..end];
            members[index]
                .retain(|&id| outputs[id].sh_type == SHT_NOTE || !following.contains(&id));
            for &id in group {
                if !members[index].contains(&id) {
                    members[index].push(id);
                }
            }
            members[index].sort_by_key(|&id| outputs[id].addr);
        }
    }
}

/// BFD gives every output named by a GNU script NOTE header SHT_NOTE.
pub fn apply_note_types(
    sc: &Sections,
    outputs: &mut [OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
) -> Result<()> {
    if sc.lld
        || !sc
            .phdrs()
            .iter()
            .any(|decl| decl.p_type == bald_elf_types::PT_NOTE)
    {
        return Ok(());
    }
    let members = phdr_members_with_anchors(sc, outputs, order, anchors)?;
    for (declaration, group) in sc.phdrs().iter().zip(members) {
        if declaration.p_type == bald_elf_types::PT_NOTE {
            for index in group {
                outputs[index].sh_type = bald_elf_types::SHT_NOTE;
            }
        }
    }
    Ok(())
}
