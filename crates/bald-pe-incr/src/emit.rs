//! Relocate a re-placed object and write it into the image.
use crate::place::Layout;
use bald_coff::CoffObject;
use bald_coff_types::SymbolId;
use bald_coff_types::{IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_SECTION, IMAGE_SYM_ABSOLUTE};
use bald_pe_incr_state::state::{Resolved, State};
use bald_pe_write_plan::NO_RVA;
use bald_pe_write_reloc::{RelocInput, apply_reloc};

/// What a re-placed object adds to the image's tables.
#[derive(Default)]
pub struct Emitted {
    /// Base relocation sites of the placed sections.
    pub bases: Vec<(u64, u16)>,
    /// Its relocated `.pdata` records.
    pub pdata: Vec<u8>,
}

/// The file offset of `rva` in the recorded output sections.
pub fn file_offset(state: &State, rva: u64) -> Option<usize> {
    state.outputs.iter().find_map(|o| {
        (rva >= o.rva && rva < o.rva + o.size).then(|| (o.file_off + rva - o.rva) as usize)
    })
}

struct Target {
    absolute: bool,
    rva: u64,
    out: Option<u32>,
}

fn resolve(
    state: &State,
    object: &CoffObject<'_>,
    layout: &Layout,
    index: usize,
    unwind: bool,
) -> Result<Target, String> {
    let symbol = object
        .symbols
        .get(index)
        .ok_or_else(|| format!("{}: a relocation names a missing symbol", object.name))?;
    if symbol.section_number > 0 {
        let rva = if unwind {
            layout.actual[index]
        } else {
            layout.public[index]
        };
        if rva != NO_RVA {
            let si = symbol.section_number as usize - 1;
            let out = layout
                .placed
                .iter()
                .find(|p| p.section == si)
                .map(|p| p.out);
            return Ok(Target {
                absolute: false,
                rva,
                out,
            });
        }
        if symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
            return Err(format!(
                "{}: a relocation refers to a section this link leaves out",
                object.name
            ));
        }
    } else if symbol.section_number == IMAGE_SYM_ABSOLUTE {
        return Ok(Target {
            absolute: true,
            rva: u64::from(symbol.value),
            out: None,
        });
    }
    let mut name = object.symbol_name(symbol);
    let mut fallback = object.weak_fallback_index(SymbolId::from_usize_unchecked(index));
    loop {
        if matches!(name, b"__ImageBase" | b"__image_base__") {
            return Ok(Target {
                absolute: false,
                rva: 0,
                out: None,
            });
        }
        match state.resolve(name) {
            Some(Resolved::Defined { rva, out }) => {
                return Ok(Target {
                    absolute: false,
                    rva,
                    out: Some(out),
                });
            }
            Some(Resolved::Absolute(value)) => {
                return Ok(Target {
                    absolute: true,
                    rva: value,
                    out: None,
                });
            }
            Some(Resolved::Address(rva)) => {
                return Ok(Target {
                    absolute: false,
                    rva,
                    out: None,
                });
            }
            None => {}
        }
        match fallback.take() {
            Some(next) => {
                let next = &object.symbols[next.index()];
                if next.section_number == IMAGE_SYM_ABSOLUTE {
                    return Ok(Target {
                        absolute: true,
                        rva: u64::from(next.value),
                        out: None,
                    });
                }
                name = object.symbol_name(next);
            }
            None => {
                return Err(format!(
                    "{} refers to `{}`, which the image does not define",
                    object.name,
                    String::from_utf8_lossy(name)
                ));
            }
        }
    }
}

/// Section `si`'s bytes with its relocations applied for address `rva`.
fn relocate(
    state: &State,
    object: &CoffObject<'_>,
    layout: &Layout,
    si: usize,
    rva: u64,
    bases: &mut Vec<(u64, u16)>,
) -> Result<Vec<u8>, String> {
    let header = &object.sections[si];
    let mut bytes = object.section_data(header).to_vec();
    let name = object.section_name_at(si);
    let unwind = [b".pdata".as_slice(), b".xdata"].iter().any(|prefix| {
        name.strip_prefix(*prefix)
            .is_some_and(|tail| tail.is_empty() || tail[0] == b'$')
    });
    for r in object.relocs(si) {
        if matches!(r.rtype, IMAGE_REL_AMD64_SECTION | IMAGE_REL_AMD64_SECREL) {
            return Err(format!(
                "{} has a section-relative relocation outside debug data",
                object.name
            ));
        }
        let target = resolve(state, object, layout, r.symbol.index(), unwind)?;
        let section_offset = target
            .out
            .and_then(|out| state.outputs.get(out as usize))
            .map(|o| target.rva.wrapping_sub(o.rva));
        apply_reloc(
            &mut bytes,
            RelocInput {
                target_absolute: target.absolute,
                machine: state.machine,
                field: r.virtual_address as usize,
                rtype: r.rtype,
                target_rva: target.rva,
                target_section_offset: section_offset,
                target_section_number: None,
                site_rva: rva + u64::from(r.virtual_address),
                image_base: state.image_base,
            },
            bases,
        )
        .map_err(|e| format!("{}: {e}", object.name))?;
    }
    Ok(bytes)
}

/// Write the re-placed object into `image`, recording what it changed in
/// `dirty`, and return what it adds to the image's tables.
pub fn emit(
    state: &State,
    object: &CoffObject<'_>,
    layout: &Layout,
    image: &mut [u8],
    dirty: &mut Vec<(usize, usize)>,
) -> Result<Emitted, String> {
    let mut write = |at: usize, bytes: &[u8]| -> Result<(), String> {
        image
            .get_mut(at..at + bytes.len())
            .ok_or("a patch write is outside the image")?
            .copy_from_slice(bytes);
        dirty.push((at, at + bytes.len()));
        Ok(())
    };
    for &(out, off, capacity, code) in &layout.freed {
        let o = &state.outputs[out as usize];
        if o.chars & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0 && capacity > 0 {
            write(
                (o.file_off + off) as usize,
                &vec![if code { 0xcc } else { 0 }; capacity as usize],
            )?;
        }
    }
    let mut emitted = Emitted::default();
    for p in &layout.placed {
        let o = &state.outputs[p.out as usize];
        if object.sections[p.section].characteristics
            & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA
            != 0
        {
            continue;
        }
        let mut bytes = relocate(
            state,
            object,
            layout,
            p.section,
            o.rva + p.off,
            &mut emitted.bases,
        )?;
        bytes.resize(p.capacity as usize, if p.code { 0xcc } else { 0 });
        write((o.file_off + p.off) as usize, &bytes)?;
    }
    for &si in &layout.pdata {
        emitted
            .pdata
            .extend(relocate(state, object, layout, si, 0, &mut Vec::new())?);
    }
    for &(old, new) in &layout.thunks {
        let at = file_offset(state, old).ok_or("a jump's address is outside the image")?;
        let rel =
            i32::try_from(new as i64 - (old as i64 + 5)).map_err(|_| "a jump is out of range")?;
        let mut jump = vec![0xe9];
        jump.extend_from_slice(&rel.to_le_bytes());
        write(at, &jump)?;
    }
    Ok(emitted)
}
