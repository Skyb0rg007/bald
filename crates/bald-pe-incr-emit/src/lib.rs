//! Relocate a re-placed object and write it into the image.
use bald_coff::CoffObject;
use bald_coff_types::SymbolId;
use bald_coff_types::{IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_SECTION, IMAGE_SYM_ABSOLUTE};

/// A jump from `old` to `new`: `b` on ARM64, `jmp rel32` on x86-64.
pub fn jump(arm64: bool, old: u64, new: u64) -> Result<Vec<u8>, String> {
    let delta = new as i64 - old as i64;
    if arm64 {
        if delta % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&delta) {
            return Err("a jump is out of range".into());
        }
        let imm = ((delta >> 2) as u32) & 0x03ff_ffff;
        return Ok((0x1400_0000 | imm).to_le_bytes().to_vec());
    }
    let rel = i32::try_from(delta - 5).map_err(|_| "a jump is out of range")?;
    let mut bytes = vec![0xe9];
    bytes.extend_from_slice(&rel.to_le_bytes());
    Ok(bytes)
}

/// Relocations to a section number or section offset: they need the
/// target's output section.
fn section_relative(arm64: bool, rtype: u16) -> bool {
    if arm64 {
        // SECREL, SECREL_LOW12A, SECREL_HIGH12A, SECREL_LOW12L, SECTION.
        matches!(rtype, 0x8..=0xb | 0xd)
    } else {
        matches!(rtype, IMAGE_REL_AMD64_SECTION | IMAGE_REL_AMD64_SECREL)
    }
}
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::State;
use bald_pe_write_plan::NO_RVA;
use bald_pe_write_reloc::{RelocInput, apply_reloc};

/// What a re-placed object adds to the image's tables.
#[derive(Default)]
pub struct Emitted {
    /// Base relocation sites of the placed sections.
    pub bases: Vec<(u64, u16)>,
    /// Its relocated `.pdata` records.
    pub pdata: Vec<u8>,
    pub code: bald_pe_incr_refs::CodeReferences,
    pub private_data: bool,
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
            let out = layout.outs.get(si).copied().flatten();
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
    } else if symbol.section_number == IMAGE_SYM_ABSOLUTE
        && symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
    {
        return Ok(Target {
            absolute: true,
            rva: u64::from(symbol.value),
            out: None,
        });
    }
    let mut name = object.symbol_name(symbol);
    let mut fallback = object.weak_fallback_index(SymbolId::from_usize_unchecked(index));
    loop {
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
            Some(Resolved::Gone) | None => {}
        }
        if matches!(name, b"__ImageBase" | b"___ImageBase" | b"__image_base__") {
            return Ok(Target {
                absolute: false,
                rva: 0,
                out: None,
            });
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

/// The target a PDB relocation sees after re-placement.
pub fn debug_target(
    state: &State,
    object: &CoffObject<'_>,
    layout: &Layout,
    index: usize,
) -> Option<bald_pe_write_plan::RelocTarget> {
    let target = resolve(state, object, layout, index, true).ok()?;
    Some(bald_pe_write_plan::RelocTarget {
        unresolved: false,
        absolute: target.absolute,
        rva: target.rva,
        out: target
            .out
            .map(bald_pe_write_types::OutputSectionId::from_u32),
    })
}

// An unchanged contribution still containing this named entry has no jump
// replacing it. Retained COMDAT bodies must still own the name's pin; an old
// provider cannot prove the new provider's canonical entry.
fn unchanged_entry(state: &State, name: &[u8], rva: u64) -> bool {
    let Some(owner) = state.owner_of(rva) else {
        return false;
    };
    if state.in_patch.contains(&owner) {
        return false;
    }
    state.objects[owner].detail.as_ref().is_none_or(|detail| {
        let key = bald_pe_incr_state::state::name_key(name);
        detail
            .pinned
            .iter()
            .any(|pin| pin.key == key && pin.rva == rva)
            && state.slot_of(detail, rva).is_some()
    })
}

/// Section `si`'s bytes with its relocations applied for address `rva`.
#[expect(clippy::too_many_arguments)]
fn relocate(
    state: &State,
    numbers: &[u16],
    object: &CoffObject<'_>,
    layout: &Layout,
    layouts: &[Layout],
    si: usize,
    rva: u64,
    emitted: &mut Emitted,
) -> Result<Vec<u8>, String> {
    let header = &object.sections[si];
    let mut bytes = object.section_data(header).to_vec();
    let name = object.section_name_at(si);
    let unwind = bald_pe_incr_refs::unwind(name);
    for r in object.relocs(si) {
        let mut target = resolve(state, object, layout, r.symbol.index(), unwind)?;
        // i386 gas names the section for same-object function addresses.
        // Preserve the public entry even when its body moved behind a thunk.
        if state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386
            && r.rtype == 6
            && !layout.thunks.is_empty()
            && !unwind
            && object.symbols[r.symbol.index()].storage_class
                != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
        {
            let at = r.virtual_address as usize;
            if let Some(field) = bytes.get(at..at + 4) {
                let addend = u32::from_le_bytes(field.try_into().unwrap()) as u64;
                let address = target.rva.wrapping_add(addend);
                if let Some(&(public, _)) = layout.thunks.iter().find(|&&(_, body)| body == address)
                {
                    target.rva = public.wrapping_sub(addend);
                }
            }
        }
        if bald_pe_incr_refs::is_address(state.machine, r.rtype) {
            let index = r.symbol.index();
            let own = layout.actual[index] != NO_RVA;
            let private =
                object.symbols[index].storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
            if own && private && !unwind && layout.shared[si] {
                if target.out.is_some_and(|out| {
                    state.outputs[out as usize].chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0
                }) {
                    if state.code.retained.binary_search(&target.rva).is_err() {
                        emitted.code.retained.push(target.rva);
                    }
                } else {
                    emitted.private_data = true;
                }
            } else if target.out.is_some_and(|out| {
                state.outputs[out as usize].chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0
            }) && !(own && (unwind || private))
                && bald_pe_incr_refs::has_addend(state.machine, r, &bytes)
                && state.code.entry.binary_search(&target.rva).is_err()
            {
                let direct = own && layout.actual[index] == layout.public[index]
                    || state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386
                        && (layouts.iter().any(|l| {
                            l.actual.iter().zip(&l.public).any(|(&actual, &public)| {
                                actual == target.rva && public == target.rva
                            })
                        }) || unchanged_entry(
                            state,
                            object.symbol_name(&object.symbols[index]),
                            target.rva,
                        ));
                if direct {
                    emitted.code.entry.push(target.rva);
                } else {
                    return Err(format!(
                        "{} has a displaced code reference requiring a full link",
                        object.name
                    ));
                }
            }
        }
        let out = target.out.or_else(|| {
            (!target.absolute && section_relative(state.arm64(), r.rtype))
                .then(|| {
                    state
                        .outputs
                        .iter()
                        .enumerate()
                        .find(|(_, o)| o.rva <= target.rva && target.rva - o.rva < o.size)
                        .map(|(i, _)| i as u32)
                })
                .flatten()
        });
        // MSVC's SECTION sentinel for absolute and synthetic header symbols
        // counts the image's sections, `.reloc` included, which this patch
        // may change for objects it leaves alone: a full link writes it, and
        // records no re-placing state for an image with one.
        if out.is_none() && matches!(r.rtype, 10 | 13) {
            return Err(format!(
                "{} has a SECTION relocation to an absolute symbol, requiring a full link",
                object.name
            ));
        }
        let number = out
            .and_then(|out| numbers.get(out as usize).copied())
            .filter(|&n| n != 0);
        if section_relative(state.arm64(), r.rtype) && number.is_none() {
            return Err(format!(
                "{} has a section-relative relocation to a symbol outside any section",
                object.name
            ));
        }
        let section_offset = out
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
                target_section_number: number,
                site_rva: rva + u64::from(r.virtual_address),
                image_base: state.image_base,
            },
            &mut emitted.bases,
        )
        .map_err(|e| format!("{}: {e}", object.name))?;
    }
    Ok(bytes)
}

/// The file-owned intersection of a virtual section range.
fn backed(
    output: &bald_pe_incr_model::OutputState,
    headers: &bald_pe_incr_tables::headers::Headers,
    offset: u64,
    len: u64,
) -> Result<(usize, usize), String> {
    let header = headers
        .sections
        .iter()
        .find(|h| u64::from(h.rva) == output.rva)
        .ok_or("zero fill has no output header")?;
    if output.file_off != u64::from(header.raw_offset) {
        return Err("zero fill has foreign file backing".into());
    }
    let len = len.min(u64::from(header.raw_size).saturating_sub(offset));
    let at = output
        .file_off
        .checked_add(offset.min(u64::from(header.raw_size)))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("zero fill file coordinate overflows")?;
    Ok((
        at,
        usize::try_from(len).map_err(|_| "zero fill length exceeds usize")?,
    ))
}

/// Fill the slots the re-placed object freed: traps in code, zeros in data.
pub fn clear(
    state: &State,
    layout: &Layout,
    headers: &bald_pe_incr_tables::headers::Headers,
    image: &mut bald_pe_incr_image::image::Image<'_>,
) -> Result<(), String> {
    for &(out, off, capacity, code) in &layout.freed {
        let o = &state.outputs[out as usize];
        if o.file_off != 0
            && o.chars & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
            && capacity > 0
        {
            let (at, capacity) = if o.size > o.reserve.1 {
                backed(o, headers, off, capacity)?
            } else {
                ((o.file_off + off) as usize, capacity as usize)
            };
            if code && state.arm64() {
                image.fill_word(at, capacity, 0xd420_0020u32.to_le_bytes())?;
            } else {
                image.fill(at, capacity, if code { state.trap() } else { 0 })?;
            }
        }
    }
    Ok(())
}

/// Write the re-placed object into `image`, after every object's `clear`,
/// and return what it adds to the image's tables.
pub fn emit(
    state: &State,
    (numbers, headers): (&[u16], &bald_pe_incr_tables::headers::Headers),
    object: &CoffObject<'_>,
    layout: &Layout,
    layouts: &[Layout],
    image: &mut bald_pe_incr_image::image::Image<'_>,
) -> Result<Emitted, String> {
    let mut emitted = Emitted::default();
    for p in &layout.placed {
        let o = &state.outputs[p.out as usize];
        if object.sections[p.section].characteristics
            & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA
            != 0
        {
            if o.file_off != 0 {
                let size = u64::from(
                    object.sections[p.section]
                        .size_of_raw_data
                        .max(object.sections[p.section].virtual_size),
                );
                let (at, len) = backed(o, headers, p.off, size)?;
                if len != 0 {
                    image.fill(at, len, 0)?;
                }
            }
            continue;
        }
        let mut bytes = relocate(
            state,
            numbers,
            object,
            layout,
            layouts,
            p.section,
            o.rva + p.off,
            &mut emitted,
        )?;
        pad(
            &mut bytes,
            p.capacity as usize,
            p.off,
            p.code,
            state.arm64(),
        );
        image.write((o.file_off + p.off) as usize, &bytes)?;
    }
    for &si in &layout.pdata {
        let bases = emitted.bases.len();
        let bytes = relocate(state, numbers, object, layout, layouts, si, 0, &mut emitted)?;
        // Its final RVA follows sorting; discard placeholder base-relocation sites.
        emitted.bases.truncate(bases);
        emitted.pdata.extend(bytes);
    }
    Ok(emitted)
}

/// Write the layout's jumps at moved functions' old addresses. Run after
/// every object is emitted: a name another object gave up has its jump in
/// that object's freed space, which its emission fills with traps.
pub fn jumps(
    state: &State,
    layout: &Layout,
    image: &mut bald_pe_incr_image::image::Image<'_>,
) -> Result<(), String> {
    for &(old, new) in &layout.thunks {
        let at = file_offset(state, old).ok_or("a jump's address is outside the image")?;
        image.write(at, &jump(state.arm64(), old, new)?)?;
    }
    Ok(())
}

/// Keep retained slot tails identical to the full image's instruction fill.
fn pad(bytes: &mut Vec<u8>, capacity: usize, offset: u64, code: bool, arm64: bool) {
    if code && arm64 {
        bytes.truncate(capacity);
        let trap = 0xd420_0020u32.to_le_bytes();
        bytes.extend((bytes.len()..capacity).map(|i| trap[((offset as usize) + i) & 3]));
    } else {
        bytes.resize(capacity, if code { 0xcc } else { 0 });
    }
}

#[cfg(test)]
mod padding_tests {
    use super::pad;
    #[test]
    fn retained_padding_matches_full_instruction_words() {
        for offset in 0..4 {
            let mut bytes = vec![0x42; 5];
            pad(&mut bytes, 17, offset, true, true);
            assert_eq!(&bytes[..5], &[0x42; 5]);
            let trap = 0xd420_0020u32.to_le_bytes();
            for (i, &byte) in bytes.iter().enumerate().skip(5) {
                assert_eq!(byte, trap[(offset as usize + i) & 3]);
            }
        }
        for (code, arm64, expected) in [(true, false, 0xcc), (false, true, 0), (false, false, 0)] {
            let mut bytes = vec![0x42; 5];
            pad(&mut bytes, 17, 0, code, arm64);
            assert_eq!(&bytes[5..], &[expected; 12]);
        }
    }
}
