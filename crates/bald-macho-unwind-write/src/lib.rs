//! Mach-O compact-unwind output emission.

use anyhow::{Context, Result, bail};
use bald_binary_read::{read_u32_le, read_u64_le};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_macho::{
    RelocationInfo, UNWIND_DWARF_OFFSET_MASK, UNWIND_HAS_LSDA, UNWIND_IS_NOT_FUNCTION_START,
    UNWIND_MODE_DWARF, UNWIND_MODE_MASK, UNWIND_PERSONALITY_MASK, UNWIND_PERSONALITY_SHIFT,
};
use bald_macho_core::{Def, Imports, MachoPlacements, OutSec};
use bald_macho_ids::{
    InputSectionId, InputSymbolId, ObjectId, OutputSectionId, PersonalityId, SymbolId,
};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_reloc_target::{final_addr, section_out_addr};

struct CuResolver<'a> {
    out_secs: &'a [OutSec],
    placements: &'a MachoPlacements,
    objects: &'a [MachoObject<'a>],
    object_index: ObjectId,
    bytes: &'a [u8],
    relocations: &'a FxHashMap<i64, RelocationInfo>,
    base: u64,
}

impl CuResolver<'_> {
    fn resolve(&self, field_off: usize) -> Option<u64> {
        let obj = &self.objects[self.object_index.index()];
        let field_off_i64 = i64::try_from(field_off).ok()?;
        let r = *self.relocations.get(&field_off_i64)?;
        let addr = if r.is_extern() {
            let symbol_id = SymbolId::from_raw(r.symbolnum());
            let sym = obj.symbols.get(symbol_id.index())?;
            if sym.is_defined_sect() {
                let def = Def::Section {
                    obj: self.object_index,
                    sect: *obj.sym_sect.get(symbol_id.index())?,
                    value: sym.n_value,
                };
                final_addr(self.out_secs, self.placements, self.objects, def)
            } else {
                // Extern to an import (e.g. a personality) — handled via the GOT,
                // not here.
                return None;
            }
        } else {
            // Non-extern: the field holds the in-object address; rebase it into the
            // referenced section's output location.
            let field_val = read_u64_le(self.bytes, field_off)?;
            let sect = InputSectionId::from_macho_ordinal(r.symbolnum())?;
            let in_sec = obj.sections.get(sect.index())?;
            let out = section_out_addr(self.out_secs, self.placements, self.object_index, sect)?;
            out.checked_add(field_val.checked_sub(in_sec.addr)?)?
        };
        addr.checked_sub(self.base)
    }
}

/// Inputs needed to synthesize the final `__unwind_info` section.
pub struct UnwindInfoInputs<'a> {
    pub unwind_sec: OutputSectionId,
    pub out_secs: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub imports: &'a Imports,
    pub object_names: &'a ObjectNames,
    pub personality_indices: &'a FxHashMap<NameId, PersonalityId>,
    /// Each FDE's function address and offset, sorted by address, with
    /// one entry per address.
    pub fde_offsets: &'a [(u64, u32)],
    pub base: u64,
}

/// Build and write the `__unwind_info` section from every object's
/// `__compact_unwind` records.
pub fn write_unwind_info(out: &mut [u8], inputs: &UnwindInfoInputs<'_>) -> Result<()> {
    let &UnwindInfoInputs {
        unwind_sec,
        out_secs,
        placements,
        objects,
        imports,
        object_names,
        personality_indices: pers_idx,
        fde_offsets: fde_at,
        base,
    } = inputs;
    use bald_macho_unwind::{UnwindEntry, encode};
    // Personalities array: GOT-slot image offset per discovered personality,
    // ordered by their assigned index.
    // A personality is reached through a pointer slot either way: the import
    // GOT when it comes from a dylib, the local GOT when it is defined here.
    let mut personalities = vec![0u32; pers_idx.len()];
    for (name, &i) in pers_idx {
        if let Some(&slot) = imports
            .got
            .get(name)
            .or_else(|| imports.local_got.get(name))
        {
            let personality = personalities
                .get_mut(i.index())
                .context("Mach-O compact-unwind personality index is out of range")?;
            let offset = slot
                .checked_sub(base)
                .context("Mach-O compact-unwind personality precedes the image base")?;
            *personality = u32::try_from(offset)
                .context("Mach-O compact-unwind personality offset exceeds u32")?;
        }
    }

    // Each object's records resolve independently; concatenating them in
    // object order keeps the stable sort and first-wins dedup below exact.
    let per_object = objects
        .par_iter()
        .enumerate()
        .map(|(oi, obj)| -> Result<(Vec<UnwindEntry>, u32)> {
            let mut entries: Vec<UnwindEntry> = Vec::new();
            let mut end_off = 0u32;
            for sec in &obj.sections {
                if sec.sectname != "__compact_unwind" {
                    continue;
                }
                let cu = obj.section_bytes(sec);
                let reloc_at: FxHashMap<i64, RelocationInfo> = sec
                    .relocs
                    .iter()
                    .map(|r| (i64::from(r.r_address), *r))
                    .collect();
                let resolver = CuResolver {
                    out_secs,
                    placements,
                    objects,
                    object_index: ObjectId::from_usize_unchecked(oi),
                    bytes: cu,
                    relocations: &reloc_at,
                    base,
                };
                if !sec.size.is_multiple_of(32) {
                    bail!(
                        "Mach-O __compact_unwind section has a trailing {}-byte partial record",
                        sec.size % 32
                    );
                }
                let n = usize::try_from(sec.size / 32)
                    .context("Mach-O compact-unwind record count exceeds usize")?;
                for e in 0..n {
                    let bebase = e
                        .checked_mul(32)
                        .context("Mach-O compact-unwind record offset overflows usize")?;
                    let Some(func_off) = resolver.resolve(bebase) else {
                        continue;
                    };
                    let Some(length) = read_u32_le(cu, bebase + 8) else {
                        anyhow::bail!("truncated __compact_unwind record");
                    };
                    let Some(mut encoding) = read_u32_le(cu, bebase + 12) else {
                        anyhow::bail!("truncated __compact_unwind record");
                    };
                    // Clear any linker-owned bits the compiler left; we set them.
                    encoding &=
                        !(UNWIND_IS_NOT_FUNCTION_START | UNWIND_HAS_LSDA | UNWIND_PERSONALITY_MASK);
                    // Personality (field +16): set the 1-based index in the encoding.
                    let personality_field = bebase
                        .checked_add(16)
                        .and_then(|offset| i64::try_from(offset).ok())
                        .context("Mach-O compact-unwind personality field exceeds i64")?;
                    if let Some(r) = reloc_at.get(&personality_field).filter(|r| r.is_extern()) {
                        let symbol_id = SymbolId::from_raw(r.symbolnum());
                        let name = object_names.get(InputSymbolId::new(
                            ObjectId::from_usize_unchecked(oi),
                            symbol_id,
                        ));
                        if let Some(&pi) = pers_idx.get(&name) {
                            let pi = pi
                                .get()
                                .checked_add(1)
                                .context("Mach-O compact-unwind personality index overflows u32")?;
                            if pi > UNWIND_PERSONALITY_MASK >> UNWIND_PERSONALITY_SHIFT {
                                bail!("Mach-O compact unwind supports at most three personalities");
                            }
                            encoding |= pi << UNWIND_PERSONALITY_SHIFT;
                        }
                    }
                    // LSDA (field +24): image offset of the exception table.
                    let lsda_off = resolver
                        .resolve(
                            bebase
                                .checked_add(24)
                                .context("Mach-O compact-unwind LSDA field overflows usize")?,
                        )
                        .map(u32::try_from)
                        .transpose()
                        .context("Mach-O compact-unwind LSDA offset exceeds u32")?;
                    if lsda_off.is_some() {
                        encoding |= UNWIND_HAS_LSDA;
                    }
                    // A DWARF-mode entry defers to an FDE, and its low 24 bits hold
                    // that FDE's offset in __eh_frame. The compiler writes zero
                    // there — it cannot know the output layout — so the field is
                    // the linker's to fill. Left at zero it points at the start of
                    // the section, which is a CIE, and the unwinder gives up before
                    // it can ask any personality about a handler.
                    if encoding & UNWIND_MODE_MASK == UNWIND_MODE_DWARF {
                        let function_address = func_off
                            .checked_add(base)
                            .context("Mach-O compact-unwind function address overflows u64")?;
                        let found = fde_at
                            .binary_search_by_key(&function_address, |&(address, _)| address)
                            .ok()
                            .map(|index| fde_at[index].1);
                        let Some(o) = found else {
                            anyhow::bail!(
                                "{}: no __eh_frame FDE for DWARF compact-unwind function at {:#x}",
                                obj.name,
                                function_address
                            );
                        };
                        if o & !UNWIND_DWARF_OFFSET_MASK != 0 {
                            anyhow::bail!(
                                "__eh_frame FDE offset {o:#x} does not fit compact unwind"
                            );
                        }
                        encoding = (encoding & !UNWIND_DWARF_OFFSET_MASK) | o;
                    }
                    let func_off = u32::try_from(func_off)
                        .context("Mach-O compact-unwind function offset exceeds u32")?;
                    let function_end = func_off
                        .checked_add(length)
                        .context("Mach-O compact-unwind function end exceeds u32")?;
                    end_off = end_off.max(function_end);
                    entries.push(UnwindEntry {
                        func_off,
                        encoding,
                        lsda_off,
                    });
                }
            }
            Ok((entries, end_off))
        })
        .collect::<Result<Vec<_>>>()?;
    let end_off = per_object.iter().map(|(_, end)| *end).max().unwrap_or(0);
    let mut entries: Vec<UnwindEntry> = per_object
        .into_iter()
        .flat_map(|(entries, _)| entries)
        .collect();
    entries.sort_by_key(|e| e.func_off);
    // Folding gives several functions one address, and each kept its own
    // __compact_unwind record — so the same func_off can arrive more than
    // once. The format is a table searched by address; duplicate keys make
    // the second entry unreachable at best, and the encoder's second-level
    // pages assume strictly increasing offsets. Equivalent code has
    // equivalent unwind, so keeping the first is not a choice between two
    // answers.
    entries.dedup_by_key(|e| e.func_off);
    let blob = encode(&entries, &personalities, end_off)?;
    let section = out_secs
        .get(unwind_sec.index())
        .context("Mach-O unwind output-section index is out of range")?;
    let off =
        usize::try_from(section.offset).context("Mach-O unwind output offset exceeds usize")?;
    let reserved =
        usize::try_from(section.size).context("Mach-O unwind output size exceeds usize")?;
    if blob.len() > reserved {
        bail!(
            "Mach-O unwind section reserved {reserved} bytes, but encoding produced {}",
            blob.len()
        );
    }
    let end = off
        .checked_add(blob.len())
        .context("Mach-O unwind output range overflows usize")?;
    out.get_mut(off..end)
        .context("Mach-O unwind output range exceeds the image")?
        .copy_from_slice(&blob);
    Ok(())
}
