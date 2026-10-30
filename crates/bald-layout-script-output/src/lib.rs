//! Script-declared program headers and synthetic data writes.
mod partial;
pub mod pass;

use bald_address_domains::{FileOffset, Lma};
use bald_script_symbol_types::snapshots::Region;
use std::cell::Cell;

use anyhow::Result;
use rustc_hash::FxHashMap;

use bald_elf_types::SHT_NOBITS;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::{LayoutEnv, ObjSym, ScriptSymbols, evaluate_memory_regions};
use bald_layout_script_types::{ScriptDataSite, ScriptWrite};
use bald_script_expr::DataCommandId;
use bald_script_sections::{Command, DataCommand, SecCommand, Sections};

/// PHDR AT rebases the physical default-owned prefix without changing LOADADDR.
pub fn map_prefix_at(
    sections: &mut [OutputSection],
    members: &[usize],
    headers: &mut [bald_elf_abi::Phdr],
    index: usize,
    file_end: &mut u64,
) -> Result<()> {
    let header = headers[index];
    let old_end = header
        .p_offset
        .checked_add(header.p_filesz)
        .ok_or_else(|| bald_error::implementation::missing("PHDRS file extent overflows"))?;
    let mut order = members.to_vec();
    order.sort_by_key(|&s| sections[s].lma);
    let (paddr, file_start) = (Lma::new(header.p_paddr), FileOffset::new(header.p_offset));
    let mut physical_end = paddr;
    let mut loaded_end = file_start;
    for index in order {
        let section = &mut sections[index];
        let proposed = if section.script_index().is_none() {
            paddr
                .checked_add(section.addr.saturating_sub(header.p_vaddr))
                .ok_or_else(|| {
                    bald_error::implementation::missing("PHDRS prefix load address overflows")
                })?
                .max(section.lma)
        } else {
            section.lma
        };
        let physical = proposed.max(physical_end);
        section.offset = file_start.checked_add(physical - paddr).ok_or_else(|| {
            bald_error::implementation::missing("PHDRS prefix file offset overflows")
        })?;
        if section.flags & bald_elf_types::SHF_TLS == 0 || !section.is_nobits() {
            physical_end = physical.checked_add(section.size).ok_or_else(|| {
                bald_error::implementation::missing("PHDRS prefix extent overflows")
            })?;
        }
        if !section.is_nobits() {
            loaded_end =
                loaded_end.max(section.offset.checked_add(section.size).ok_or_else(|| {
                    bald_error::implementation::missing("PHDRS prefix loaded extent overflows")
                })?);
        }
    }
    let removed = FileOffset::new(old_end)
        .checked_since(loaded_end)
        .ok_or_else(|| {
            bald_error::implementation::missing("PHDRS prefix unexpectedly grows file range")
        })?;
    for section in sections
        .iter_mut()
        .filter(|s| s.offset >= FileOffset::new(old_end))
    {
        section.offset -= removed;
    }
    for (other, segment) in headers.iter_mut().enumerate() {
        if other != index && segment.p_offset >= old_end {
            segment.p_offset -= removed;
        }
    }
    headers[index].p_filesz = (loaded_end - header.p_offset).get();
    headers[index].p_memsz = (physical_end - header.p_paddr).get();
    *file_end = file_end.checked_sub(removed).ok_or_else(|| {
        bald_error::implementation::missing("PHDRS prefix output size underflows")
    })?;
    Ok(())
}

/// Evaluate the script's data commands where binning put them: the bytes a
/// `LONG(_start)` contributes cannot be known until `_start` has an address.
#[inline]
pub fn data_writes(
    sc: &Sections,
    outsecs: &[OutputSection],
    syms: ScriptSymbols<'_>,
    objsyms: &FxHashMap<Vec<u8>, ObjSym>,
    sites: &[ScriptDataSite],
    (page, headers_size, empty): (u64, u64, &EmptySections),
) -> Result<Vec<ScriptWrite>> {
    data_writes_for(
        sc,
        outsecs,
        syms,
        objsyms,
        sites,
        (page, headers_size, empty, false),
    )
}

fn data_writes_for(
    sc: &Sections,
    outsecs: &[OutputSection],
    syms: ScriptSymbols<'_>,
    objsyms: &FxHashMap<Vec<u8>, ObjSym>,
    sites: &[ScriptDataSite],
    (page, headers_size, empty, relocatable): (u64, u64, &EmptySections, bool),
) -> Result<Vec<ScriptWrite>> {
    if sites.is_empty() {
        return Ok(Vec::new());
    }
    // Late fields share the walk cursor; data-command `.` still uses its site.
    let regions = if sc.lld
        && let Some(cursor) = empty.memory_cursor
    {
        let values = bald_script_memory::evaluate_defined_at(
            sc,
            page,
            cursor,
            &|name| {
                syms.values
                    .get(name)
                    .copied()
                    .or_else(|| match objsyms.get(name) {
                        Some(ObjSym::Abs(value)) => Some(*value),
                        _ => None,
                    })
            },
            &|name| {
                syms.values.contains_key(name)
                    || objsyms
                        .get(name)
                        .is_some_and(|symbol| !matches!(symbol, ObjSym::Undefined(_)))
            },
        )?;
        sc.regions()
            .iter()
            .zip(values)
            .map(|(region, (origin, length))| Region {
                name: region.name.clone(),
                origin,
                length,
                cursor: origin,
            })
            .collect()
    } else {
        evaluate_memory_regions(sc, page, objsyms)?
    };
    let placed = vec![true; outsecs.len()];
    let prev = FxHashMap::default();
    let mut by_id: FxHashMap<DataCommandId, &DataCommand> = FxHashMap::default();
    for cmd in sc.commands().iter() {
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
            relocatable,
            assignment: None,
            defined_at: None,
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
        let value = if relocatable && sc.lld {
            partial::eval(&d.expr, &env)
        } else {
            bald_script_expr::eval::eval_data(&d.expr, &env)
        }
        .map_err(|m| {
            bald_error::implementation::message(format!("linker script data command: {m}"))
        })?;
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
/// size, whether the target is big-endian, and the captured raw script cursor.
pub fn write_relocatable_bytes(
    sc: &Sections,
    outsecs: &[OutputSection],
    (symbols, objects): (Option<ScriptSymbols<'_>>, &FxHashMap<Vec<u8>, ObjSym>),
    (sites, fills): (&[ScriptDataSite], &[ScriptWrite]),
    starts: &[u64],
    (page, big_endian, memory_cursor): (u64, bool, u64),
    out: &mut [u8],
) -> Result<()> {
    let data = relocatable_data_writes(
        sc,
        outsecs,
        (symbols, objects),
        sites,
        (page, memory_cursor),
    )?;
    apply_relocatable_bytes(outsecs, (&data, fills), starts, big_endian, out)
}

/// Resolve partial-link data before opening or mutating the destination file.
pub fn relocatable_data_writes(
    sc: &Sections,
    outsecs: &[OutputSection],
    (symbols, objects): (Option<ScriptSymbols<'_>>, &FxHashMap<Vec<u8>, ObjSym>),
    sites: &[ScriptDataSite],
    (page, memory_cursor): (u64, u64),
) -> Result<Vec<ScriptWrite>> {
    if sites.is_empty() {
        return Ok(Vec::new());
    }
    let (values, sections) = Default::default();
    let symbols = symbols.unwrap_or(ScriptSymbols {
        values: &values,
        sections: &sections,
    });
    let empty = EmptySections {
        memory_cursor: Some(memory_cursor),
        ..Default::default()
    };
    data_writes_for(
        sc,
        outsecs,
        symbols,
        objects,
        sites,
        (page, 0, &empty, true),
    )
}

/// Apply prepared partial-link data and fills without reevaluating expressions.
pub fn apply_relocatable_bytes(
    outsecs: &[OutputSection],
    (data, fills): (&[ScriptWrite], &[ScriptWrite]),
    starts: &[u64],
    big_endian: bool,
    out: &mut [u8],
) -> Result<()> {
    let fills = fills.iter().map(|write| (write, false));
    for (write, value) in fills.chain(data.iter().map(|write| (write, true))) {
        let index = write.out_sec.index();
        if outsecs.get(index).is_none_or(OutputSection::is_nobits) || write.pattern.is_empty() {
            continue;
        }
        let start = *starts.get(index).ok_or_else(|| {
            bald_error::implementation::missing("script write names a missing output section")
        })?;
        let range = usize::try_from(start + write.offset)
            .ok()
            .and_then(|at| Some(at..at.checked_add(usize::try_from(write.len).ok()?)?))
            .filter(|range| range.end <= out.len())
            .ok_or_else(|| {
                bald_error::implementation::missing("script data exceeds the relocatable output")
            })?;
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
        let synthetic = &mut outsecs[id];
        if noload && bald_layout_script_types::metadata_name(&synthetic.name) {
            synthetic.sh_type = SHT_NOBITS;
        }
        synthetic.addr = addr + offset;
        synthetic.lma = lma + offset;
        synthetic.offset = file + offset;
    }
}

/// Advance an output's VMA cursor while keeping overlay members at one base.
#[inline]
pub fn advance_cursor(
    overlay: &mut bald_script_symbol_types::snapshots::Overlay,
    dot: &mut u64,
    group: Option<u32>,
    (address, lma, size): (u64, u64, u64),
    advances: bool,
) {
    match group {
        Some(group) => {
            if overlay.group != Some(group) {
                overlay.group = Some(group);
                overlay.vma = address;
                overlay.end = address;
            }
            overlay.interrupted = false;
            overlay.lma = lma + size;
            overlay.end = overlay.end.max(address + size);
            if advances {
                *dot = overlay.end;
            }
        }
        None => {
            overlay.interrupted = overlay.group.is_some();
            if advances {
                *dot = address + size;
            }
        }
    }
}

/// `.tbss` occupies no address space in the image, so it does not advance `.`.
pub fn is_tbss(section: &OutputSection) -> bool {
    section.flags & bald_elf_types::SHF_TLS != 0 && section.sh_type == bald_elf_types::SHT_NOBITS
}
