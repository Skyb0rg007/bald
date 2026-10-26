//! Script-declared program headers and their membership.
mod padding;
mod phdr_expr;

use anyhow::{Context, Result};
use bald_elf_abi::Phdr;
use bald_elf_types::{PF_R, PT_INTERP, PT_LOAD, PT_PHDR, PT_TLS, SHF_ALLOC, SHF_TLS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Segment, ehdr_size};
use bald_layout_script_output::congruent;
use bald_layout_script_state::{
    EmptySections, LayoutEnv, ObjSym, ScriptSymbols, evaluate_memory_regions,
};
use bald_script_sections::{Command, Sections};
use rustc_hash::FxHashMap;
use std::cell::{Cell, RefCell};

/// Inputs for building a linker-script-declared program header table.
pub struct DeclaredPhdrInputs<'a> {
    pub sections: &'a Sections,
    pub output_sections: &'a [OutputSection],
    pub order: &'a [OutputSectionId],
    pub load_segments: &'a [Segment],
    pub symbols: ScriptSymbols<'a>,
    pub object_symbols: &'a FxHashMap<Vec<u8>, ObjSym>,
    pub headers_size: u64,
    pub page_size: u64,
    pub arch: bald_elf_types::Arch,
    pub lld: bool,
    pub relro: Option<(u64, u64)>,
}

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
        .commands
        .iter()
        .enumerate()
        .find_map(|(index, command)| match command {
            Command::Output(os) if !sc.dropped(index) && !os.phdrs.is_empty() => Some(assigned(os)),
            _ => None,
        })
        .transpose()?
        .flatten()
        .unwrap_or_default();
    // A positional script's default-owned prefix is also mapped by later
    // LOAD tags. Explicit script-owned sections then resume ordinary inheritance.
    if sc.default_precedes {
        for (index, command) in sc.commands.iter().enumerate() {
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
        if output.flags & SHF_ALLOC == 0 {
            continue;
        }
        // A NOLOAD section with no `:phdr` of its own joins no segment, as
        // in ld (`lang_record_phdrs`): a loader zeroing p_memsz would
        // clear what NOLOAD keeps (`.noinit`).
        let own = match output.script_index() {
            Some(command) => match sc.commands.get(command) {
                Some(Command::Output(os)) => Some(&**os),
                _ => None,
            },
            None => bald_layout_script_types::output_description(sc, output),
        };
        let unassigned_noload = own.is_some_and(|os| os.noload && os.phdrs.is_empty());
        match output.script_index() {
            Some(command) => {
                for c in read.min(command)..=command {
                    if let Some(Command::Output(os)) = sc.commands.get(c)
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

/// A LOAD declaration and its (file-order position, section index) members.
pub type LoadGroup = (usize, Vec<(usize, usize)>);

/// File-layout groups, retaining declaration identity even for duplicate names.
/// GNU allocates a file range for every selected LOAD; the last range holds
/// shared section bytes. LLD has only one selected LOAD per section.
pub fn load_groups(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
) -> Result<Vec<LoadGroup>> {
    let members = phdr_members(sc, outsecs, order)?;
    let mut position = vec![usize::MAX; outsecs.len()];
    for (at, section) in order.iter().enumerate() {
        position[section.index()] = at;
    }
    let mut groups = Vec::new();
    for (index, (declaration, members)) in sc.phdrs().iter().zip(members).enumerate() {
        if declaration.p_type != PT_LOAD || members.is_empty() {
            continue;
        }
        let mut group: Vec<_> = members
            .into_iter()
            .map(|section| (position[section], section))
            .collect();
        group.sort_by_key(|&(at, section)| (outsecs[section].lma, at));
        groups.push((index, group));
    }
    groups.sort_by_key(|(index, group)| (!sc.phdrs()[*index].filehdr, outsecs[group[0].1].lma));
    Ok(groups)
}

fn omitted_load(sc: &Sections, index: usize, members: &[usize]) -> bool {
    let declaration = &sc.phdrs()[index];
    sc.lld
        && declaration.p_type == PT_LOAD
        && members.is_empty()
        && !declaration.filehdr
        && !declaration.phdrs
}

/// LLD drops unused LOADs from the table, including the reserved header size.
pub fn phdr_count(
    sc: &Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
) -> Result<u64> {
    if !sc.lld {
        return Ok(sc.phdrs().len() as u64);
    }
    Ok(phdr_members(sc, outsecs, order)?
        .iter()
        .enumerate()
        .filter(|(index, members)| !omitted_load(sc, *index, members))
        .count() as u64)
}

/// Build the program header table a `PHDRS` command declared: each segment
/// spans the sections assigned to it (`:name`, or the previous section's
/// assignment), and `FILEHDR`/`PHDRS` pull it down over the ELF header and
/// the table itself, which is how a PT_LOAD comes to start at file offset 0.
pub fn declared_phdrs(inputs: &DeclaredPhdrInputs<'_>) -> Result<(Vec<Phdr>, Vec<String>)> {
    let warnings = RefCell::new(Vec::new());
    let &DeclaredPhdrInputs {
        sections: sc,
        output_sections: outsecs,
        order,
        load_segments,
        symbols: syms,
        object_symbols: objsyms,
        headers_size,
        page_size: page,
        arch,
        lld,
        relro,
    } = inputs;
    let decls = sc.phdrs();
    let members = phdr_members(sc, outsecs, order)?;
    let groups = load_groups(sc, outsecs, order)?;
    let first = load_segments
        .len()
        .checked_sub(groups.len())
        .context("PHDRS LOAD groups exceed placed segments")?;
    let mut loads = vec![None; decls.len()];
    for ((index, _), segment) in groups.iter().zip(&load_segments[first..]) {
        loads[*index] = Some(segment);
    }
    let placed = vec![true; outsecs.len()];
    let prev = FxHashMap::default();
    let regions = evaluate_memory_regions(sc, page, objsyms)?;
    let mut out = Vec::with_capacity(decls.len());
    let mut headers_only = Vec::new();
    for (di, d) in decls.iter().enumerate() {
        let secs = &members[di];
        let mut vaddr: Option<u64> = None;
        let mut paddr: Option<u64> = None;
        let mut offset: Option<u64> = None;
        let mut file_end = 0u64;
        let mut mem_end = 0u64;
        // Layout has resolved OVERLAY/NOBITS LMA overlaps in physical
        // order. Summarize those placed extents; script/output order may
        // visit a lower-LMA section after the one with the highest end.
        let mut lma_end = 0u128;
        // Flags and alignment come from the sections that land in the
        // segment; an empty one carries neither, as ld's does.
        let mut flags = 0u32;
        let mut align = 0u64;
        for &si in secs {
            let o = &outsecs[si];
            vaddr = Some(vaddr.map_or(o.addr, |current| current.min(o.addr)));
            paddr = Some(paddr.map_or(o.lma, |current| current.min(o.lma)));
            // `.tbss` takes no room outside PT_TLS: its range overlaps the
            // sections after it (BFD's ELF_TBSS_SPECIAL).
            let tbss = o.flags & SHF_TLS != 0 && o.is_nobits();
            if !tbss || d.p_type == PT_TLS {
                mem_end = mem_end.max(o.addr + o.size);
                lma_end = lma_end.max(u128::from(o.lma) + u128::from(o.size));
            }
            if !o.is_nobits() {
                offset = Some(offset.map_or(o.offset, |current| current.min(o.offset)));
                file_end = file_end.max(o.offset + o.size);
            }
            flags |= o.perm();
            align = align.max(o.align);
        }
        if let Some(segment) = loads[di] {
            offset = secs
                .iter()
                .map(|&si| &outsecs[si])
                .filter(|section| !section.is_nobits())
                .map(|section| segment.offset + (section.lma - segment.paddr))
                .min();
            file_end = segment.offset + segment.filesz;
        }
        let mut vaddr = vaddr.unwrap_or(0);
        let mut paddr = paddr.unwrap_or(0);
        // A LOAD whose lowest section is NOBITS (`.stack (NOLOAD)` ahead of
        // `.data`) starts in the file where that section would sit, the file
        // holding its zeros, as ld lays a segment out (offset = p_offset +
        // lma - p_paddr): p_offset then matches p_vaddr, not the first
        // loaded section's address.
        if d.p_type == PT_LOAD
            && let Some(start) = (secs.iter().map(|&si| &outsecs[si]))
                .filter(|o| !o.is_nobits())
                .map(|o| {
                    loads[di]
                        .map_or(o.offset, |segment| segment.offset + (o.lma - segment.paddr))
                        .saturating_sub(o.lma - paddr)
                })
                .min()
        {
            offset = Some(start);
        }
        // A LOAD with nothing in the file (NOBITS alone) still names an
        // offset congruent to its address, the lowest, as GNU ld does: 0
        // breaks p_offset = p_vaddr (mod p_align) and the loader refuses it.
        let mut offset = match offset {
            Some(offset) => offset,
            // With the headers, past them, which then go on the pages
            // below its sections rather than over them, as in ld.
            None if d.p_type == PT_LOAD && !secs.is_empty() && (d.filehdr || d.phdrs) => {
                let headers_end = if d.phdrs {
                    headers_size
                } else {
                    ehdr_size(arch)
                };
                congruent(headers_end, vaddr, page.max(align).max(1))
            }
            None if d.p_type == PT_LOAD && !secs.is_empty() => vaddr % page.max(align).max(1),
            None if !lld && d.p_type == PT_LOAD && !d.filehdr && !d.phdrs => headers_size,
            None => 0,
        };
        // FILEHDR/PHDRS extend the segment back over the headers, which sit
        // at the very start of the file.
        if secs.is_empty() && (d.filehdr || d.phdrs) {
            // Only the headers: placed below, once the LOAD that holds them
            // is known.
            headers_only.push(out.len());
        } else if d.filehdr || d.phdrs {
            let head_off = if d.filehdr { 0 } else { ehdr_size(arch) };
            let head_len = if d.phdrs {
                headers_size
            } else {
                ehdr_size(arch)
            };
            let back = offset.min(head_off);
            vaddr = vaddr.saturating_sub(offset - back);
            paddr = paddr.saturating_sub(offset - back);
            offset = back;
            file_end = file_end.max(head_len);
            mem_end = mem_end.max(vaddr + head_len - back);
            lma_end = lma_end.max(u128::from(paddr) + u128::from(head_len - back));
        }
        let env = LayoutEnv {
            assignment: None,
            dot_section: None,
            sc,
            body: &FxHashMap::default(),
            asserts: None,
            dot: vaddr,
            syms: syms.values,
            sym_sections: syms.sections,
            previous: None,
            outsecs,
            placed: &placed,
            regions: &regions,
            prev: &prev,
            objsyms,
            relro_end: &Cell::new(None),
            dataseg: &Cell::new(None),
            prev_relro_len: None,
            headers_size,
            page,
            empty: &EmptySections::default(),
        };
        let load_base = paddr;
        if let Some(e) = &d.at {
            paddr = phdr_expr::evaluate(e, &env, false, ehdr_size(arch), Some(&warnings))
                .map_err(|m| anyhow::anyhow!("PHDRS AT: {m}"))?;
        }
        if let Some(e) = &d.flags {
            flags = phdr_expr::evaluate(e, &env, true, ehdr_size(arch), Some(&warnings))
                .map_err(|m| anyhow::anyhow!("PHDRS FLAGS: {m}"))? as u32;
        } else if (secs.is_empty() && d.p_type == PT_PHDR) || d.filehdr || d.phdrs {
            // ld's default for the segment that describes the table, and
            // for one mapping the headers (BFD adds PF_R for FILEHDR and
            // PHDRS): the startup code reads them through AT_PHDR.
            flags |= PF_R;
        }
        out.push(Phdr {
            p_type: d.p_type,
            p_flags: flags,
            p_offset: offset,
            p_vaddr: vaddr,
            p_paddr: paddr,
            p_filesz: file_end.saturating_sub(offset),
            p_memsz: if d.p_type == PT_LOAD {
                u64::try_from(lma_end.saturating_sub(u128::from(load_base)))
                    .context("PHDRS load segment size exceeds the address space")?
            } else {
                mem_end.saturating_sub(vaddr)
            },
            p_align: match d.p_type {
                PT_LOAD => page.max(align),
                _ if align == 0 => 8,
                _ => align,
            },
        });
    }
    // A LOAD's `AT` moves the load address of every section in it (BFD's
    // "lma adjusted"), so another segment over those sections — PT_TLS,
    // PT_NOTE — takes its p_paddr from the moved LOAD, as in GNU ld: BFD
    // tools derive the sections' load addresses from both.
    for (index, d) in decls.iter().enumerate() {
        if d.p_type == PT_LOAD || d.at.is_some() || members[index].is_empty() {
            continue;
        }
        let vaddr = out[index].p_vaddr;
        let moved = (decls.iter().zip(&out))
            .find(|(load, p)| {
                load.p_type == PT_LOAD
                    && load.at.is_some()
                    && p.p_vaddr <= vaddr
                    && vaddr < p.p_vaddr + p.p_memsz
            })
            .map(|(_, load)| load.p_paddr + (vaddr - load.p_vaddr));
        if let Some(paddr) = moved {
            out[index].p_paddr = paddr;
        }
    }
    // A segment of nothing but headers — `headers PT_PHDR PHDRS;` — is
    // where the LOAD that maps them puts them, and holds the table (and
    // the ELF header with FILEHDR) and nothing more.
    for index in headers_only {
        let d = &decls[index];
        let start = if d.filehdr { 0 } else { ehdr_size(arch) };
        let end = if d.phdrs {
            headers_size
        } else {
            ehdr_size(arch)
        };
        let load = out
            .iter()
            .find(|p| p.p_type == PT_LOAD && p.p_offset <= start && end <= p.p_offset + p.p_filesz);
        let (vaddr, paddr) = load.map_or((0, 0), |load| {
            (
                load.p_vaddr + (start - load.p_offset),
                load.p_paddr + (start - load.p_offset),
            )
        });
        let phdr = &mut out[index];
        if d.at.is_none() {
            phdr.p_paddr = paddr;
        }
        phdr.p_vaddr = vaddr;
        phdr.p_offset = start;
        phdr.p_filesz = end - start;
        phdr.p_memsz = end - start;
    }
    if !lld {
        for (index, declaration) in decls.iter().enumerate() {
            if declaration.p_type != bald_elf_types::PT_GNU_RELRO {
                continue;
            }
            let first = relro.and_then(|(start, end)| {
                outsecs
                    .iter()
                    .filter(|section| {
                        section.size != 0
                            && section.flags & SHF_ALLOC != 0
                            && section.addr >= start
                            && section.addr < end
                    })
                    .min_by_key(|section| section.addr)
                    .map(|section| (section, end))
            });
            if let Some((section, end)) = first {
                let header = &mut out[index];
                header.p_offset = section.offset;
                header.p_vaddr = section.addr;
                header.p_paddr = section.lma;
                header.p_filesz = outsecs
                    .iter()
                    .filter(|other| {
                        !other.is_nobits() && other.addr >= section.addr && other.addr < end
                    })
                    .map(|other| (other.addr + other.size).min(end))
                    .max()
                    .unwrap_or(section.addr)
                    .saturating_sub(section.addr);
                header.p_memsz = end - section.addr;
                header.p_align = 1;
                if declaration.flags.is_none() {
                    header.p_flags = PF_R;
                }
            } else {
                warnings
                    .borrow_mut()
                    .push("unable to allocate any sections to PT_GNU_RELRO segment".to_owned());
                out[index] = Phdr {
                    p_type: 0,
                    p_flags: 0,
                    p_offset: 0,
                    p_vaddr: 0,
                    p_paddr: 0,
                    p_filesz: 0,
                    p_memsz: 0,
                    p_align: 0,
                };
            }
        }
    }
    let mut index = 0;
    out.retain(|_| {
        let keep = !omitted_load(sc, index, &members[index]);
        index += 1;
        keep
    });
    Ok((out, warnings.into_inner()))
}

/// Apply BFD's physical-address padding after all LOAD memberships are settled.
pub fn apply_at_padding(
    sc: &Sections,
    sections: &mut [OutputSection],
    order: &[OutputSectionId],
    headers: &mut [Phdr],
    file_end: &mut u64,
) -> Result<()> {
    padding::apply(sc, sections, order, headers, file_end)
}

/// A partial link emits no program headers, but still checks PHDR FLAGS in
/// the frontend's phase. AT remains a final-image expression and is unused.
pub fn validate_relocatable_flags(
    sc: &Sections,
    outsecs: &[OutputSection],
    symbols: ScriptSymbols<'_>,
    objsyms: &FxHashMap<Vec<u8>, ObjSym>,
    page: u64,
    arch: bald_elf_types::Arch,
) -> Result<Vec<String>> {
    if !sc.phdrs().iter().any(|d| d.flags.is_some()) {
        return Ok(Vec::new());
    }
    let warnings = RefCell::new(Vec::new());
    let regions = evaluate_memory_regions(sc, page, objsyms)?;
    let placed = vec![true; outsecs.len()];
    let env = LayoutEnv {
        sc,
        assignment: None,
        dot_section: None,
        body: &FxHashMap::default(),
        asserts: None,
        dot: 0,
        syms: symbols.values,
        sym_sections: symbols.sections,
        previous: None,
        outsecs,
        placed: &placed,
        regions: &regions,
        prev: &FxHashMap::default(),
        objsyms,
        relro_end: &Cell::new(None),
        dataseg: &Cell::new(None),
        prev_relro_len: None,
        headers_size: ehdr_size(arch),
        page,
        empty: &EmptySections::default(),
    };
    for declaration in sc.phdrs() {
        if let Some(expression) = &declaration.flags {
            phdr_expr::evaluate_partial_flags(expression, &env, ehdr_size(arch), Some(&warnings))
                .map_err(|m| anyhow::anyhow!("PHDRS FLAGS: {m}"))?;
        }
    }
    Ok(warnings.into_inner())
}
