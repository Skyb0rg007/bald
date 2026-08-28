//! Mach-O compact-unwind output emission.

use anyhow::Result;
use bald_binary_read::{read_u32_le, read_u64_le};
use rustc_hash::FxHashMap;

use bald_macho::{
    RelocationInfo, UNWIND_DWARF_OFFSET_MASK, UNWIND_HAS_LSDA, UNWIND_IS_NOT_FUNCTION_START,
    UNWIND_MODE_DWARF, UNWIND_MODE_MASK, UNWIND_PERSONALITY_MASK, UNWIND_PERSONALITY_SHIFT,
};
use bald_macho_core::{Def, Imports, MachoPlacements, OutSec};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_reloc_target::{final_addr, section_out_addr};

struct CuResolver<'a> {
    out_secs: &'a [OutSec],
    placements: &'a MachoPlacements,
    objects: &'a [MachoObject<'a>],
    object_index: usize,
    bytes: &'a [u8],
    relocations: &'a FxHashMap<i64, RelocationInfo>,
    base: u64,
}

impl CuResolver<'_> {
    fn resolve(&self, field_off: usize) -> Option<u64> {
        let obj = &self.objects[self.object_index];
        let r = *self.relocations.get(&(field_off as i64))?;
        let addr = if r.is_extern() {
            let sym = &obj.symbols[r.symbolnum() as usize];
            if sym.is_defined_sect() {
                let def = Def::Section {
                    obj: self.object_index,
                    sect: obj.sym_sect[r.symbolnum() as usize] as usize,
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
            let sect = (r.symbolnum() as usize).saturating_sub(1);
            let in_sec = obj.sections.get(sect)?;
            let out = section_out_addr(self.out_secs, self.placements, self.object_index, sect)?;
            out + (field_val.wrapping_sub(in_sec.addr))
        };
        Some(addr - self.base)
    }
}

/// Inputs needed to synthesize the final `__unwind_info` section.
pub struct UnwindInfoInputs<'a> {
    pub unwind_sec: usize,
    pub out_secs: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub imports: &'a Imports,
    pub object_names: &'a ObjectNames,
    pub personality_indices: &'a FxHashMap<NameId, usize>,
    pub fde_offsets: &'a FxHashMap<u64, u32>,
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
            personalities[i] = (slot - base) as u32;
        }
    }

    let mut entries: Vec<UnwindEntry> = Vec::new();
    let mut end_off = 0u32;
    for (oi, obj) in objects.iter().enumerate() {
        for sec in &obj.sections {
            if sec.sectname != "__compact_unwind" {
                continue;
            }
            let cu = obj.section_bytes(sec);
            let reloc_at: FxHashMap<i64, RelocationInfo> = sec
                .relocs
                .iter()
                .map(|r| (r.r_address as i64, *r))
                .collect();
            let resolver = CuResolver {
                out_secs,
                placements,
                objects,
                object_index: oi,
                bytes: cu,
                relocations: &reloc_at,
                base,
            };
            let n = (sec.size / 32) as usize;
            for e in 0..n {
                let bebase = e * 32;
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
                if let Some(r) = reloc_at
                    .get(&((bebase + 16) as i64))
                    .filter(|r| r.is_extern())
                {
                    let name = object_names.get(oi, r.symbolnum() as usize);
                    if let Some(&pi) = pers_idx.get(&name) {
                        encoding |= ((pi as u32) + 1) << UNWIND_PERSONALITY_SHIFT;
                    }
                }
                // LSDA (field +24): image offset of the exception table.
                let lsda_off = resolver.resolve(bebase + 24).map(|v| v as u32);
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
                    let Some(&o) = fde_at.get(&(func_off + base)) else {
                        anyhow::bail!(
                            "no __eh_frame FDE for DWARF compact-unwind function at {:#x}",
                            func_off + base
                        );
                    };
                    if o & !UNWIND_DWARF_OFFSET_MASK != 0 {
                        anyhow::bail!("__eh_frame FDE offset {o:#x} does not fit compact unwind");
                    }
                    encoding = (encoding & !UNWIND_DWARF_OFFSET_MASK) | o;
                }
                end_off = end_off.max(func_off as u32 + length);
                entries.push(UnwindEntry {
                    func_off: func_off as u32,
                    encoding,
                    lsda_off,
                });
            }
        }
    }
    entries.sort_by_key(|e| e.func_off);
    // Folding gives several functions one address, and each kept its own
    // __compact_unwind record — so the same func_off can arrive more than
    // once. The format is a table searched by address; duplicate keys make
    // the second entry unreachable at best, and the encoder's second-level
    // pages assume strictly increasing offsets. Equivalent code has
    // equivalent unwind, so keeping the first is not a choice between two
    // answers.
    entries.dedup_by_key(|e| e.func_off);
    let blob = encode(&entries, &personalities, end_off);
    let off = out_secs[unwind_sec].offset as usize;
    out[off..off + blob.len()].copy_from_slice(&blob);
    Ok(())
}
