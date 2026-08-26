//! Script-declared program headers and synthetic data writes.

use anyhow::{Result, bail};
use rustc_hash::FxHashMap;

use bald_elf::*;
use bald_elf_abi::Phdr;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::{LayoutEnv, ObjSym, Region};
use bald_layout_script_types::ScriptWrite;
use bald_layout_types::ehdr_size;
use bald_script_sections::{Command, SecCommand, Sections};

/// Inputs for building a linker-script-declared program header table.
pub struct DeclaredPhdrInputs<'a> {
    pub sections: &'a Sections,
    pub output_sections: &'a [OutputSection],
    pub order: &'a [u32],
    pub symbols: &'a FxHashMap<Vec<u8>, u64>,
    pub object_symbols: &'a FxHashMap<Vec<u8>, ObjSym>,
    pub headers_size: u64,
    pub page_size: u64,
    pub arch: bald_elf::Arch,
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
    } = inputs;
    let decls = sc.phdrs();
    // Which declared segments each placed section belongs to.
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); decls.len()];
    let mut current: Vec<usize> = Vec::new();
    for &i in order {
        let si = i as usize;
        if outsecs[si].flags & SHF_ALLOC == 0 {
            continue;
        }
        if let Some(os) = sc.output(outsecs[si].name)
            && !os.phdrs.is_empty()
        {
            current = os
                .phdrs
                .iter()
                .map(|n| {
                    decls
                        .iter()
                        .position(|d| &d.name == n)
                        .ok_or_else(|| anyhow::anyhow!("linker script: no PHDRS segment `{n}`"))
                })
                .collect::<Result<_>>()?;
        }
        for &d in &current {
            members[d].push(si);
        }
    }
    let placed = vec![true; outsecs.len()];
    let prev = FxHashMap::default();
    let regions: Vec<Region> = Vec::new();
    let mut out = Vec::with_capacity(decls.len());
    for (di, d) in decls.iter().enumerate() {
        let secs = &members[di];
        let mut vaddr = u64::MAX;
        let mut paddr = u64::MAX;
        let mut offset = u64::MAX;
        let mut file_end = 0u64;
        let mut mem_end = 0u64;
        // Flags and alignment come from the sections that land in the
        // segment; an empty one carries neither, as ld's does.
        let mut flags = 0u32;
        let mut align = 0u64;
        for &si in secs {
            let o = &outsecs[si];
            vaddr = vaddr.min(o.addr);
            paddr = paddr.min(o.lma);
            mem_end = mem_end.max(o.addr + o.size);
            if !o.is_nobits() {
                offset = offset.min(o.offset);
                file_end = file_end.max(o.offset + o.size);
            }
            flags |= o.perm();
            align = align.max(o.align);
        }
        if secs.is_empty() {
            (vaddr, paddr, offset) = (0, 0, 0);
        }
        // FILEHDR/PHDRS extend the segment back over the headers, which sit
        // at the very start of the file.
        if d.filehdr || d.phdrs {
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
            mem_end = mem_end.max(vaddr + head_len);
        }
        if offset == u64::MAX {
            offset = 0;
        }
        if vaddr == u64::MAX {
            (vaddr, paddr) = (0, 0);
        }
        if let Some(e) = &d.at {
            let env = LayoutEnv {
                sc,
                body: &FxHashMap::default(),
                asserts: None,
                dot: vaddr,
                syms,
                outsecs,
                placed: &placed,
                regions: &regions,
                prev: &prev,
                objsyms,
                relro_end: &std::cell::Cell::new(None),
                dataseg: &std::cell::Cell::new(None),
                prev_relro_len: None,
                headers_size,
                page,
            };
            paddr =
                bald_script_expr::eval(e, &env).map_err(|m| anyhow::anyhow!("PHDRS AT: {m}"))?;
        }
        if let Some(e) = &d.flags {
            let env = LayoutEnv {
                sc,
                body: &FxHashMap::default(),
                asserts: None,
                dot: vaddr,
                syms,
                outsecs,
                placed: &placed,
                regions: &regions,
                prev: &prev,
                objsyms,
                relro_end: &std::cell::Cell::new(None),
                dataseg: &std::cell::Cell::new(None),
                prev_relro_len: None,
                headers_size,
                page,
            };
            flags = bald_script_expr::eval(e, &env)
                .map_err(|m| anyhow::anyhow!("PHDRS FLAGS: {m}"))? as u32;
        }
        out.push(Phdr {
            p_type: d.p_type,
            p_flags: flags,
            p_offset: offset,
            p_vaddr: vaddr,
            p_paddr: paddr,
            p_filesz: file_end.saturating_sub(offset),
            p_memsz: mem_end.saturating_sub(vaddr),
            p_align: match d.p_type {
                PT_LOAD => page,
                _ if align == 0 => 8,
                _ => align,
            },
        });
    }
    Ok(out)
}

/// Evaluate the script's data commands where binning put them: the bytes a
/// `LONG(_start)` contributes cannot be known until `_start` has an address.
pub fn data_writes(
    sc: &Sections,
    outsecs: &[OutputSection],
    syms: &FxHashMap<Vec<u8>, u64>,
    objsyms: &FxHashMap<Vec<u8>, ObjSym>,
    sites: &[(u32, u32, u64, u8)],
    page: u64,
    headers_size: u64,
) -> Result<Vec<ScriptWrite>> {
    if sites.is_empty() {
        return Ok(Vec::new());
    }
    let cenv = bald_script_expr::ConstEnv {
        max_page_size: page,
        common_page_size: 0x1000,
    };
    let regions: Vec<Region> = sc
        .regions()
        .iter()
        .map(|r| {
            let origin = bald_script_expr::eval(&r.origin, &cenv).unwrap_or(0);
            Ok(Region {
                name: r.name.clone(),
                origin,
                length: bald_script_expr::eval(&r.length, &cenv).unwrap_or(0),
                cursor: origin,
            })
        })
        .collect::<Result<_>>()?;
    let placed = vec![true; outsecs.len()];
    let prev = FxHashMap::default();
    // Data commands by id, in one pass over the script.
    let mut by_id: FxHashMap<u32, &bald_script_sections::DataCommand> = FxHashMap::default();
    for cmd in &sc.commands {
        if let Command::Output(os) = cmd {
            for c in &os.body {
                if let SecCommand::Data(d) = c {
                    by_id.insert(d.id, d);
                }
            }
        }
    }
    let mut out = Vec::with_capacity(sites.len());
    for &(id, osec, off, size) in sites {
        let Some(d) = by_id.get(&id) else { continue };
        let env = LayoutEnv {
            sc,
            body: &FxHashMap::default(),
            // Addresses are final here, so a false ASSERT is fatal on the
            // spot.
            asserts: None,
            dot: outsecs[osec as usize].addr + off,
            syms,
            outsecs,
            placed: &placed,
            regions: &regions,
            prev: &prev,
            objsyms,
            relro_end: &std::cell::Cell::new(None),
            dataseg: &std::cell::Cell::new(None),
            prev_relro_len: None,
            headers_size,
            page,
        };
        let value = bald_script_expr::eval(&d.expr, &env)
            .map_err(|m| anyhow::anyhow!("linker script data command: {m}"))?;
        let mut pattern = [0u8; 8];
        pattern.copy_from_slice(&value.to_le_bytes());
        out.push(ScriptWrite {
            out_sec: osec,
            offset: off,
            len: size as u64,
            pattern,
            plen: size,
        });
    }
    Ok(out)
}

/// A region that has been spent past its LENGTH is an error where the
/// script wrote it, not an overlap discovered when the image is flashed.
pub fn region_fits(r: &Region, section: &[u8]) -> Result<()> {
    if r.cursor > r.origin + r.length {
        bail!(
            "linker script: section `{}' will not fit in region `{}': \
             overflowed by {} bytes",
            String::from_utf8_lossy(section),
            r.name,
            r.cursor - (r.origin + r.length)
        );
    }
    Ok(())
}

/// The script command describing an output section of this name, or
/// usize::MAX when the script does not name it.
pub fn match_cmd(cmds: &[Command], name: &[u8]) -> usize {
    cmds.iter()
        .position(|c| matches!(c, Command::Output(os) if os.name_bytes == name))
        .unwrap_or(usize::MAX)
}

/// The smallest file offset that is at least `min` and congruent to `addr`
/// modulo the page size — the condition the loader places on every mapping.
pub fn congruent(min: u64, addr: u64, page: u64) -> u64 {
    let want = addr & (page - 1);
    let floor = min & !(page - 1);
    let cand = floor + want;
    if cand >= min { cand } else { cand + page }
}
