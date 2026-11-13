//! Shared script-declared PHDR membership, independent of layout consumers.
use anyhow::Result;
use bald_elf_types::{PT_INTERP, PT_LOAD, SHF_ALLOC};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_script_sections::{Command, Sections};

/// The output sections each `PHDRS` declaration holds, by index, in
/// section order: those assigned to it (`:name`, or the previous section's
/// assignment). GNU strips empty members; LLD retains empty input sections.
pub fn phdr_members(sc: &Sections, outsecs: &[OutputSection], order: &[OutputSectionId]) -> Result<Vec<Vec<usize>>> {
    phdr_members_with_anchors(sc, outsecs, order, &[])
}

/// Orphan anchors retain dropped predecessor descriptions in the PHDR history.
pub fn phdr_members_with_anchors(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
) -> Result<Vec<Vec<usize>>> {
    collect(sc, outsecs, order, anchors, true, |_, _| {})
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
    load_members(sc, outsecs, order, anchors, false)
}

/// LLD places retained empty inputs at their LOAD's congruent file offset,
/// even though those inputs alone cannot keep a LOAD in the output table.
pub fn file_members_with_anchors(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
) -> Result<LoadMembership> {
    let mut membership = load_members(sc, outsecs, order, anchors, true)?;
    for (group, members) in membership.members.iter().enumerate() {
        if members.first().is_some_and(|&first| outsecs[first].size == 0)
            && members.iter().all(|&section| outsecs[section].size == 0)
        {
            for &section in members {
                if membership.owners[section] == Some(group) {
                    membership.owners[section] = None;
                }
            }
        }
    }
    Ok(membership)
}

fn load_members(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
    include_empty: bool,
) -> Result<LoadMembership> {
    let mut owners = vec![None; outsecs.len()];
    let members = collect(sc, outsecs, order, anchors, include_empty, |section, assigned| {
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
    include_empty: bool,
    mut selected: impl FnMut(usize, &[usize]),
) -> Result<Vec<Vec<usize>>> {
    let decls = sc.phdrs();
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); decls.len()];
    let assigned = |names: &[bald_script_name::Name]| -> Result<Option<Vec<usize>>> {
        if names.is_empty() {
            return Ok(None);
        }
        let mut assigned = Vec::new();
        for name in names {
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
                return Err(bald_error::implementation::message(format!("linker script: no PHDRS segment `{name}`")));
            }
        }
        Ok(Some(assigned))
    };
    let history = |command: &Command| {
        if sc.lld && matches!(command, Command::Discard(_)) { Ok(None) } else { assigned(command.phdrs()) }
    };
    let mut current = if sc.lld {
        decls.iter().position(|declaration| declaration.p_type == PT_LOAD).into_iter().collect()
    } else {
        sc.commands()
            .iter()
            .enumerate()
            .find_map(|(index, command)| {
                (!sc.dropped(index) && !command.phdrs().is_empty()).then(|| assigned(command.phdrs()))
            })
            .transpose()?
            .flatten()
            .unwrap_or_default()
    };
    // A positional script's default-owned prefix is also mapped by later
    // LOAD tags. Explicit script-owned sections then resume ordinary inheritance.
    if sc.default_precedes {
        for (index, command) in sc.commands().iter().enumerate() {
            if !sc.dropped(index)
                && let Some(assigned) = history(command)?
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
                    if let Some(command) = sc.commands().get(c)
                        && !sc.dropped(c)
                        && let Some(segments) = history(command)?
                    {
                        current = segments;
                    }
                }
                read = read.max(command + 1);
            }
            None => {
                if !sc.lld
                    && let Some(anchor) = anchors.get(si).and_then(|&anchor| usize::try_from(anchor).ok())
                {
                    for command in read..=anchor.min(sc.commands().len().saturating_sub(1)) {
                        if let Some(description) = sc.commands().get(command)
                            && !sc.dropped(command)
                            && let Some(segments) = history(description)?
                        {
                            current = segments;
                        }
                    }
                    read = read.max(anchor + 1);
                }
                if let Some(os) = bald_layout_script_types::output_description(sc, output) {
                    current = assigned(&os.phdrs)?.unwrap_or(current);
                }
            }
        }
        // Empty inputs contribute LLD flags and file offsets, but cannot keep
        // a LOAD alive. GNU strips them and unused linker-generated tables.
        if output.size == 0 && !(include_empty && sc.lld && output.inputs.any()) || unassigned_noload {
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
            if sc.phdrs()[d].p_type == PT_INTERP && own.is_none() && output.name.as_ref() != b".interp" {
                continue;
            }
            members[d].push(si);
        }
    }
    note_orphans(sc, outsecs, order, &mut members);
    Ok(members)
}

/// GNU groups orphan notes with adjacent NOTE outputs without clearing the
/// inherited assignments of following ordinary sections.
fn note_orphans(sc: &Sections, outputs: &[OutputSection], order: &[OutputSectionId], members: &mut [Vec<usize>]) {
    use bald_elf_types::{PT_NOTE, SHT_NOTE};
    if sc.lld
        || !sc.phdrs().iter().any(|decl| decl.p_type == PT_NOTE)
        || !order
            .iter()
            .any(|&id| outputs[id].sh_type == SHT_NOTE && outputs[id].script_index().is_none() && outputs[id].size != 0)
    {
        return;
    }
    let allocated: Vec<usize> = order
        .iter()
        .map(|id| id.index())
        .filter(|&id| outputs[id].flags & SHF_ALLOC != 0 && outputs[id].size != 0)
        .collect();
    for (index, _declaration) in sc.phdrs().iter().enumerate().filter(|(_, declaration)| declaration.p_type == PT_NOTE)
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
    if sc.lld || !sc.phdrs().iter().any(|decl| decl.p_type == bald_elf_types::PT_NOTE) {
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
