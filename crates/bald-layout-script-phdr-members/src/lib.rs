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
    selected: impl FnMut(usize, &[usize]),
) -> Result<Vec<Vec<usize>>> {
    if sc.lld {
        collect_for::<true>(sc, outsecs, order, anchors, include_empty, selected)
    } else {
        collect_for::<false>(sc, outsecs, order, anchors, include_empty, selected)
    }
}

fn collect_for<const LLD: bool>(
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
                    if LLD {
                        // Repeating a tag still makes it the final placement
                        // owner; header membership itself remains unique.
                        assigned.retain(|&previous| previous != index);
                        assigned.push(index);
                    } else if !assigned.contains(&index) {
                        assigned.push(index);
                    }
                    if LLD {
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
        if LLD && matches!(command, Command::Discard(_)) { Ok(None) } else { assigned(command.phdrs()) }
    };
    let mut current = if LLD {
        decls.iter().position(|declaration| declaration.p_type == PT_LOAD).into_iter().collect()
    } else {
        initial_members(sc, outsecs, order, anchors)?
    };
    if sc.default_precedes && LLD {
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
        let unassigned_noload = !LLD && own.is_some_and(|os| os.noload && os.phdrs.is_empty());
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
                if !LLD
                    && !sc.default_precedes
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
        if output.size == 0 && !(include_empty && LLD && output.inputs.any()) || unassigned_noload {
            if LLD || unassigned_noload || !gnu_empty_member(output, own) {
                continue;
            }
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

/// GNU KEEP and a dot marker retain the empty section's LOAD anchor.
#[cold]
fn gnu_empty_member(output: &OutputSection, own: Option<&bald_script_sections::OutputSection>) -> bool {
    own.is_some_and(|description| {
        description.body.iter().any(|command| {
            command.assign().is_some_and(|assignment| assignment.is_dot_marker())
                || output.inputs.boundary() && command.input().is_some_and(|input| input.keep)
        })
    })
}

/// Seed only the initial untagged prefix. A normal first tagged output
/// needs no forward plan and retains the ordinary single membership walk.
#[cold]
#[inline(never)]
fn initial_members(
    sc: &Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
) -> Result<Vec<usize>> {
    let output = order.iter().find_map(|id| {
        let output = &outputs[*id];
        let own = bald_layout_script_types::output_description(sc, output);
        (output.flags & SHF_ALLOC != 0
            && (output.size != 0
                || output.inputs.any()
                || output.inputs.boundary()
                || output.backend_metadata.produced())
            && !own.is_some_and(|description| description.noload && description.phdrs.is_empty()))
        .then_some((id.index(), output, own))
    });
    let Some((index, output, own)) = output else {
        return Ok(Vec::new());
    };
    // The ordinary walk installs these tags before reaching its first member.
    // Avoid allocating and resolving the same tag list a second time here.
    if own.is_some_and(|description| !description.phdrs.is_empty()) {
        return Ok(Vec::new());
    }
    let bound = output.script_index().or_else(|| {
        (!sc.default_precedes).then(|| anchors.get(index)).flatten().and_then(|&anchor| usize::try_from(anchor).ok())
    });
    if bound.is_some_and(|bound| {
        sc.commands()
            .iter()
            .enumerate()
            .take(bound.saturating_add(1))
            .any(|(index, command)| !sc.dropped(index) && !command.phdrs().is_empty())
    }) {
        return Ok(Vec::new());
    }
    forward_members(sc, outputs, output, (!sc.default_precedes).then(|| anchors.get(index).copied()).flatten())
}

/// GNU keeps `last` across PHDR declarations. Its first unassigned allocated
/// output looks ahead through all descriptions, including rejected ones; every
/// later PHDR starts with the final active tag list of the preceding walk.
#[cold]
fn forward_members(
    sc: &Sections,
    outputs: &[OutputSection],
    output: &OutputSection,
    anchor: Option<i64>,
) -> Result<Vec<usize>> {
    let start = output
        .script_index()
        .or_else(|| anchor.and_then(|index| index.checked_add(1)).and_then(|index| usize::try_from(index).ok()))
        .unwrap_or(0)
        .min(sc.commands().len());
    // Removed zero-sized inputs still have a BFD section and can seed the
    // prefix before the first emitted output. They contribute no members.
    let start = outputs
        .iter()
        .filter_map(|candidate| {
            let command = candidate.script_index()?;
            (command < start
                && candidate.flags & SHF_ALLOC != 0
                && (candidate.inputs.any() || candidate.backend_metadata.produced())
                && bald_layout_script_types::output_description(sc, candidate)
                    .is_none_or(|description| !description.noload || !description.phdrs.is_empty()))
            .then_some(command)
        })
        .min()
        .unwrap_or(start);
    let forward =
        sc.commands()[start..].iter().find_map(|command| (!command.phdrs().is_empty()).then_some(command.phdrs()));
    let final_tags =
        sc.commands().iter().enumerate().rev().find_map(|(index, command)| {
            (!sc.dropped(index) && !command.phdrs().is_empty()).then_some(command.phdrs())
        });
    let mut last = None;
    let mut members = Vec::new();
    for (index, declaration) in sc.phdrs().iter().enumerate() {
        // GNU never inherits an untagged section into PT_INTERP.
        if declaration.p_type != PT_INTERP {
            let names = match last.or(forward) {
                Some(names) => names,
                None => {
                    return Err(bald_error::implementation::literal("no sections assigned to phdrs"));
                }
            };
            last = Some(names);
            if names.contains(&declaration.name) {
                members.push(index);
            }
        }
        last = final_tags.or(last);
    }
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
