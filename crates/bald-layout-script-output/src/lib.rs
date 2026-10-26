//! Script-declared program headers and synthetic data writes.

mod phdr_expr;

use std::cell::Cell;

use anyhow::{Context, Result};
use rustc_hash::FxHashMap;

use bald_elf_abi::Phdr;
use bald_elf_types::{PF_R, PT_INTERP, PT_LOAD, PT_PHDR, PT_TLS, SHF_ALLOC, SHF_TLS, SHT_NOBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::ehdr_size;
use bald_layout_script_state::{
    EmptySections, LayoutEnv, ObjSym, Region, ScriptSymbols, evaluate_memory_regions,
};
use bald_layout_script_types::{ScriptDataSite, ScriptWrite};
use bald_script_expr::DataCommandId;
use bald_script_sections::{Command, DataCommand, SecCommand, Sections};

/// Inputs for building a linker-script-declared program header table.
pub struct DeclaredPhdrInputs<'a> {
    pub sections: &'a Sections,
    pub output_sections: &'a [OutputSection],
    pub order: &'a [OutputSectionId],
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
        os.phdrs
            .iter()
            .filter_map(|n| {
                let found = decls.iter().position(|d| &d.name == n);
                // `:NONE` names no segment, for this section and the
                // ones that follow it without a `:phdr` of their own.
                (found.is_some() || n != "NONE").then(|| {
                    found.ok_or_else(|| anyhow::anyhow!("linker script: no PHDRS segment `{n}`"))
                })
            })
            .collect::<Result<_>>()
            .map(Some)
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

/// Build the program header table a `PHDRS` command declared: each segment
/// spans the sections assigned to it (`:name`, or the previous section's
/// assignment), and `FILEHDR`/`PHDRS` pull it down over the ELF header and
/// the table itself, which is how a PT_LOAD comes to start at file offset 0.
pub fn declared_phdrs(inputs: &DeclaredPhdrInputs<'_>) -> Result<Vec<Phdr>> {
    let &DeclaredPhdrInputs {
        sections: sc,
        output_sections: outsecs,
        order,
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
        // A LOAD's memory size runs by load address, as its file layout
        // does (ld's p_memsz): OVERLAY members at one address take a share
        // each. A member whose load address falls inside the ones before it
        // starts after them instead, as BFD moves it ("lma adjusted"): a
        // NOBITS one never advances its LMA region, so one after another
        // shares its load address.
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
                lma_end = u128::from(o.lma).max(lma_end) + u128::from(o.size);
            }
            if !o.is_nobits() {
                offset = Some(offset.map_or(o.offset, |current| current.min(o.offset)));
                file_end = file_end.max(o.offset + o.size);
            }
            flags |= o.perm();
            align = align.max(o.align);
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
                .map(|o| o.offset.saturating_sub(o.lma - paddr))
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
            paddr = phdr_expr::evaluate(e, &env, false, ehdr_size(arch))
                .map_err(|m| anyhow::anyhow!("PHDRS AT: {m}"))?;
        }
        if let Some(e) = &d.flags {
            flags = phdr_expr::evaluate(e, &env, true, ehdr_size(arch))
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
                eprintln!("bald: warning: unable to allocate any sections to PT_GNU_RELRO segment");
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
    Ok(out)
}

/// Evaluate the script's data commands where binning put them: the bytes a
/// `LONG(_start)` contributes cannot be known until `_start` has an address.
pub fn data_writes(
    sc: &Sections,
    outsecs: &[OutputSection],
    syms: ScriptSymbols<'_>,
    objsyms: &FxHashMap<Vec<u8>, ObjSym>,
    sites: &[ScriptDataSite],
    (page, headers_size, empty): (u64, u64, &EmptySections),
) -> Result<Vec<ScriptWrite>> {
    if sites.is_empty() {
        return Ok(Vec::new());
    }
    let regions = evaluate_memory_regions(sc, page, objsyms)?;
    let placed = vec![true; outsecs.len()];
    let prev = FxHashMap::default();
    let mut by_id: FxHashMap<DataCommandId, &DataCommand> = FxHashMap::default();
    for cmd in &sc.commands {
        if let Command::Output(os) = cmd {
            for c in &os.body {
                if let SecCommand::Data(d) = c
                    && by_id.insert(d.id, d).is_some()
                {
                    return Err(bald_error::internal(format!(
                        "internal error: linker-script data-command ID {:?} occurs twice",
                        d.id
                    )));
                }
            }
        }
    }
    let mut out = Vec::with_capacity(sites.len());
    for site in sites {
        let d = by_id.get(&site.command).ok_or_else(|| {
            bald_error::internal(format!(
                "internal error: script data site references missing command {:?}",
                site.command
            ))
        })?;
        let section_index = site.section.index();
        let section = outsecs.get(section_index).ok_or_else(|| {
            bald_error::internal(format!(
                "internal error: script data site names missing output section {section_index}"
            ))
        })?;
        if !matches!(site.size, 1 | 2 | 4 | 8) {
            return Err(bald_error::internal(format!(
                "internal error: script data site has unsupported width {}",
                site.size
            )));
        }
        let env = LayoutEnv {
            assignment: None,
            dot_section: Some(section_index),
            sc,
            body: &FxHashMap::default(),
            // Addresses are final here, so a false ASSERT is fatal on the
            // spot.
            asserts: None,
            dot: section.addr.checked_add(site.offset).ok_or_else(|| {
                bald_error::internal("internal error: script data-site address overflows")
            })?,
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
            empty,
        };
        let value = bald_script_expr::eval(&d.expr, &env)
            .map_err(|m| anyhow::anyhow!("linker script data command: {m}"))?;
        let mut pattern = [0u8; 8];
        pattern.copy_from_slice(&value.to_le_bytes());
        out.push(ScriptWrite {
            out_sec: site.section,
            offset: site.offset,
            len: site.size as u64,
            pattern: pattern[..usize::from(site.size)].to_vec(),
        });
    }
    Ok(out)
}

/// A region that has been spent past its LENGTH is an error where the
/// script wrote it, not an overlap discovered when the image is flashed.
pub fn region_fits(r: &Region, section: &[u8]) -> Result<()> {
    // In 128 bits: a region may end at the very top of the address space.
    let end = u128::from(r.origin) + u128::from(r.length);
    if u128::from(r.cursor) > end {
        return Err(bald_error::invalid_invocation(format!(
            "linker script: section `{}' will not fit in region `{}': \
             overflowed by {} bytes",
            String::from_utf8_lossy(section),
            r.name,
            u128::from(r.cursor) - end
        )));
    }
    Ok(())
}

/// The smallest file offset that is at least `min` and congruent to `addr`
/// modulo the page size — the condition the loader places on every mapping.
pub fn congruent(min: u64, addr: u64, page: u64) -> u64 {
    let want = addr & (page - 1);
    let floor = min & !(page - 1);
    let cand = floor + want;
    if cand >= min { cand } else { cand + page }
}

/// A script's `BYTE`-family data and `=fill`/`FILL` padding, which GNU ld
/// writes into a relocatable output as it does into an executable. The
/// values use the script walk's final symbols and input-section offsets.
/// `starts` holds each output section's file offset; `target` is the page
/// size and whether the target is big-endian.
pub fn write_relocatable_bytes(
    sc: &Sections,
    outsecs: &[OutputSection],
    (symbols, objects): (Option<ScriptSymbols<'_>>, &FxHashMap<Vec<u8>, ObjSym>),
    (sites, fills): (&[ScriptDataSite], &[ScriptWrite]),
    starts: &[u64],
    (page, big_endian): (u64, bool),
    out: &mut [u8],
) -> Result<()> {
    let (values, sections) = Default::default();
    let symbols = symbols.unwrap_or(ScriptSymbols {
        values: &values,
        sections: &sections,
    });
    let data = data_writes(
        sc,
        outsecs,
        symbols,
        objects,
        sites,
        (page, 0, &EmptySections::default()),
    )?;
    let fills = fills.iter().map(|write| (write, false));
    for (write, value) in fills.chain(data.iter().map(|write| (write, true))) {
        let index = write.out_sec.index();
        if outsecs.get(index).is_none_or(OutputSection::is_nobits) || write.pattern.is_empty() {
            continue;
        }
        let start = *starts
            .get(index)
            .context("script write names a missing output section")?;
        let range = usize::try_from(start + write.offset)
            .ok()
            .and_then(|at| Some(at..at.checked_add(usize::try_from(write.len).ok()?)?))
            .filter(|range| range.end <= out.len())
            .context("script data exceeds the relocatable output")?;
        // A data command's value is stored little-endian, and a big-endian
        // target writes it reversed. A fill pattern is already its bytes,
        // most significant first on every target, as GNU ld and lld write it.
        let mut bytes = write.pattern.clone();
        let pattern = bytes.as_mut_slice();
        if big_endian && value {
            pattern.reverse();
        }
        for (i, byte) in out[range].iter_mut().enumerate() {
            *byte = pattern[i % pattern.len()];
        }
    }
    Ok(())
}

/// Place synthetic sections inside the output section that absorbed them.
pub fn place_absorbed(
    outsecs: &mut [OutputSection],
    absorbed: impl IntoIterator<Item = (OutputSectionId, usize, u64)>,
) {
    for (id, within, offset) in absorbed
        .into_iter()
        .filter(|&(id, within, _)| id.index() != within)
    {
        let (addr, lma, file) = {
            let o = &outsecs[within];
            (o.addr, o.lma, o.offset)
        };
        let noload = outsecs[within].is_nobits();
        let synthetic = &mut outsecs[id.index()];
        if noload && bald_layout_script_types::metadata_name(&synthetic.name) {
            synthetic.sh_type = SHT_NOBITS;
        }
        synthetic.addr = addr + offset;
        synthetic.lma = lma + offset;
        synthetic.offset = file + offset;
    }
}
