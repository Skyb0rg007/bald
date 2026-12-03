use anyhow::{Context, Result, bail};
use bald_binary_read::{read_u32_le, read_u64_le};
use bald_error::implementation::integer_context as int_context;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_macho_core::{Arch, Def, Imports, MachoPlacements, OutSec};
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId, OutputSectionId, PersonalityId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::{ObjectNames, SymbolKey};
use bald_macho_reloc_target::{final_addr, section_out_addr};
use bald_macho_types::{
    RelocationInfo, S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS, UNWIND_ARM64_MODE_DWARF,
    UNWIND_DWARF_OFFSET_MASK, UNWIND_HAS_LSDA, UNWIND_IS_NOT_FUNCTION_START, UNWIND_MODE_MASK, UNWIND_PERSONALITY_MASK,
    UNWIND_PERSONALITY_SHIFT, UNWIND_X86_64_MODE_DWARF,
};
use bald_macho_unwind::{Fde, UnwindEntry};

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
                // The field holds the addend, as for any extern UNSIGNED.
                let addend = read_u64_le(self.bytes, field_off)?;
                let def = Def::Section {
                    obj: self.object_index,
                    sect: *obj.sym_sect.get(symbol_id.index())?,
                    value: sym.n_value.wrapping_add(addend),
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

/// The compact-unwind mode that defers to an `__eh_frame` FDE.
fn dwarf_mode(arch: Arch) -> u32 {
    match arch {
        Arch::Arm64 => UNWIND_ARM64_MODE_DWARF,
        Arch::X86_64 => UNWIND_X86_64_MODE_DWARF,
    }
}

fn dwarf_offset_hint(offset: u32) -> u32 {
    // With a zero hint, the unwinder searches from the start of __eh_frame.
    if offset <= UNWIND_DWARF_OFFSET_MASK { offset } else { 0 }
}

pub struct UnwindInfoInputs<'a> {
    pub arch: Arch,
    pub unwind_sec: OutputSectionId,
    pub out_secs: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub imports: &'a Imports,
    pub object_names: &'a ObjectNames,
    pub personality_indices: &'a FxHashMap<SymbolKey, PersonalityId>,
    /// Each FDE, sorted by function address, with one entry per address.
    pub fde_offsets: &'a [Fde],
    pub base: u64,
}

/// Build and write the `__unwind_info` section from every object's
/// `__compact_unwind` records.
pub fn write_unwind_info(out: &mut [u8], inputs: &UnwindInfoInputs<'_>) -> Result<()> {
    let &UnwindInfoInputs { unwind_sec, out_secs, objects, .. } = inputs;
    use bald_macho_unwind::encode;
    let personalities = personalities(inputs)?;
    // Each object's records resolve independently; concatenating them in
    // object order keeps the stable sort and first-wins dedup below exact.
    let per_object =
        objects.par_iter().enumerate().map(|(oi, _)| object_entries(inputs, oi)).collect::<Result<Vec<_>>>()?;
    let end_off = per_object.iter().map(|(_, end)| *end).max().unwrap_or(0);
    let entries: Vec<UnwindEntry> = per_object.into_iter().flat_map(|(entries, _)| entries).collect();
    let (entries, end_off) = complete_entries(inputs, entries, end_off)?;
    let blob = encode(&entries, &personalities, end_off)?;
    let section = out_secs.get(unwind_sec.index()).context("Mach-O unwind output-section index is out of range")?;
    let off =
        usize::try_from(section.offset).map_err(|e| int_context(e, "Mach-O unwind output offset exceeds usize"))?;
    let reserved =
        usize::try_from(section.size).map_err(|e| int_context(e, "Mach-O unwind output size exceeds usize"))?;
    if blob.len() > reserved {
        bail!("Mach-O unwind section reserved {reserved} bytes, but encoding produced {}", blob.len());
    }
    let end = off.checked_add(blob.len()).context("Mach-O unwind output range overflows usize")?;
    out.get_mut(off..end).context("Mach-O unwind output range exceeds the image")?.copy_from_slice(&blob);
    Ok(())
}

/// Whether an entry says anything: encoding 0 without an LSDA is "no
/// unwind information", what the end of a function starts.
fn is_empty(entry: &UnwindEntry) -> bool {
    entry.encoding == 0 && entry.lsda_off.is_none()
}

fn entry_key(entry: &UnwindEntry) -> u64 {
    (u64::from(entry.func_off) << 1) | u64::from(is_empty(entry))
}

fn sort_entries(entries: &mut Vec<UnwindEntry>) {
    // ICF can leave thousands of records for just a few addresses. Remove
    // repeated keys before sorting, keeping exactly the first entry for each
    // key, as the stable sort would. Sample first so ordinary lists pay only
    // a bounded check instead of allocating a hash set for every function.
    if entries.len() >= 1024 {
        let mut seen = FxHashSet::default();
        for entry in entries.iter().step_by(entries.len() / 256).take(256) {
            seen.insert(entry_key(entry));
        }
        if seen.len() <= 192 {
            seen.clear();
            entries.retain(|entry| seen.insert(entry_key(entry)));
        }
    }
    // Stable, so the first entry for each key still leads its run.
    entries.par_sort_by_key(entry_key);
}

/// Every function's entry, sorted and one per address, from `entries` (the
/// compact-unwind records' and the encoding-0 entries at their ends), and
/// the new end offset.
///
/// A lookup takes the last entry at or before the pc, so a function without
/// an entry of its own would inherit the encoding, personality and LSDA of
/// the function before it. As ld64 and lld do, a function with only an FDE
/// gets a DWARF-mode entry naming it, and the end of each function starts
/// an encoding-0 entry, which the next function's own entry overrides where
/// they meet.
fn complete_entries(
    inputs: &UnwindInfoInputs<'_>,
    mut entries: Vec<UnwindEntry>,
    mut end_off: u32,
) -> Result<(Vec<UnwindEntry>, u32)> {
    // A function's own entry wins over the end of the one before it.
    // Folded functions share an address and each kept its own record; the
    // encoder needs strictly increasing offsets, and equivalent code has
    // equivalent unwind, so keep the first.
    sort_entries(&mut entries);
    if !inputs.fde_offsets.is_empty() {
        let mut remaining = entries.as_slice();
        let mut added = Vec::new();
        add_dwarf_entries(inputs, &mut added, &mut end_off, |func_off| {
            while let Some((entry, rest)) = remaining.split_first() {
                if entry.func_off >= func_off {
                    return entry.func_off == func_off && !is_empty(entry);
                }
                remaining = rest;
            }
            false
        });
        if !added.is_empty() {
            entries = merge(entries, added);
        }
    }
    Ok(finish(entries, end_off))
}

/// As [`complete_entries`] of `kept` followed by `added`, where `kept`,
/// an image's own entries, is already complete, sorted and one per address:
/// only `added` is completed and sorted, then merged in.
pub fn complete_added(
    inputs: &UnwindInfoInputs<'_>,
    kept: Vec<UnwindEntry>,
    mut added: Vec<UnwindEntry>,
    mut end_off: u32,
) -> Result<(Vec<UnwindEntry>, u32)> {
    let mut covered: Vec<u32> = (added.iter()).filter(|entry| !is_empty(entry)).map(|entry| entry.func_off).collect();
    covered.sort_unstable();
    let kept_covers = |func_off: u32| {
        (kept.binary_search_by_key(&func_off, |entry| entry.func_off)).is_ok_and(|index| !is_empty(&kept[index]))
    };
    add_dwarf_entries(inputs, &mut added, &mut end_off, |func_off| {
        covered.binary_search(&func_off).is_ok() || kept_covers(func_off)
    });
    Ok(finish(merge(kept, added), end_off))
}

/// `kept`, sorted, and `added`, in the order a stable sort of the two
/// would leave them: a kept entry before an added one of the same key.
fn merge(kept: Vec<UnwindEntry>, mut added: Vec<UnwindEntry>) -> Vec<UnwindEntry> {
    sort_entries(&mut added);
    let mut entries = Vec::with_capacity(kept.len() + added.len());
    let mut added = added.into_iter().peekable();
    for entry in kept {
        while let Some(next) = added.next_if(|next| entry_key(next) < entry_key(&entry)) {
            entries.push(next);
        }
        entries.push(entry);
    }
    entries.extend(added);
    entries
}

/// A DWARF-mode entry for each FDE of placed code that `covered` says has
/// no entry of its own, and the encoding-0 entry at its end.
fn add_dwarf_entries(
    inputs: &UnwindInfoInputs<'_>,
    entries: &mut Vec<UnwindEntry>,
    end_off: &mut u32,
    mut covered: impl FnMut(u32) -> bool,
) {
    let &UnwindInfoInputs { arch, out_secs, fde_offsets, base, .. } = inputs;
    let code = |address: u64| {
        out_secs.iter().any(|section| {
            section.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0
                && (section.addr..section.addr + section.size).contains(&address)
        })
    };
    for fde in fde_offsets {
        // An FDE of a function that was not placed names no code.
        if !code(fde.address) {
            continue;
        }
        let Some(func_off) = (fde.address.checked_sub(base)).and_then(|o| u32::try_from(o).ok()) else {
            continue;
        };
        if covered(func_off) {
            continue;
        }
        let hint = dwarf_offset_hint(fde.offset);
        entries.push(UnwindEntry { func_off, encoding: dwarf_mode(arch) | hint, lsda_off: None });
        if let Some(end) = u32::try_from(fde.length).ok().and_then(|length| func_off.checked_add(length)) {
            *end_off = (*end_off).max(end);
            entries.push(UnwindEntry { func_off: end, encoding: 0, lsda_off: None });
        }
    }
}

/// Sorted `entries`, one per address, the first of each; nothing past the
/// last function.
fn finish(mut entries: Vec<UnwindEntry>, end_off: u32) -> (Vec<UnwindEntry>, u32) {
    entries.dedup_by_key(|entry| entry.func_off);
    entries.retain(|entry| entry.func_off < end_off || !is_empty(entry));
    (entries, end_off)
}

/// The personality array: the image offset of each discovered
/// personality's GOT slot, by its index.
fn personalities(inputs: &UnwindInfoInputs<'_>) -> Result<Vec<u32>> {
    let &UnwindInfoInputs { imports, personality_indices: pers_idx, base, .. } = inputs;
    // The slot is the import GOT's for a
    // dylib's personality, the local GOT's for one defined here.
    let mut personalities = vec![0u32; pers_idx.len()];
    for (key, &i) in pers_idx {
        let slot = match key {
            SymbolKey::Name(name) => imports.got.get(name).or_else(|| imports.local_got.get(name)),
            SymbolKey::Local(symbol) => imports.local_got_symbol.get(symbol),
        };
        if let Some(&slot) = slot {
            let personality =
                personalities.get_mut(i.index()).context("Mach-O compact-unwind personality index is out of range")?;
            let offset = slot.checked_sub(base).context("Mach-O compact-unwind personality precedes the image base")?;
            *personality = u32::try_from(offset)
                .map_err(|error| int_context(error, "Mach-O compact-unwind personality offset exceeds u32"))?;
        }
    }
    Ok(personalities)
}

/// Object `oi`'s unwind entries, from its `__compact_unwind` records, and
/// where its last function ends.
pub fn object_entries(inputs: &UnwindInfoInputs<'_>, oi: usize) -> Result<(Vec<UnwindEntry>, u32)> {
    let &UnwindInfoInputs {
        arch,
        out_secs,
        placements,
        objects,
        object_names,
        personality_indices: pers_idx,
        fde_offsets: fde_at,
        base,
        ..
    } = inputs;
    let obj = &objects[oi];
    let mut entries: Vec<UnwindEntry> = Vec::new();
    let mut end_off = 0u32;
    for sec in &obj.sections {
        if !sec.is_section(bald_macho_types::SectionKind::CompactUnwind) {
            continue;
        }
        let cu = obj.section_bytes(sec);
        let reloc_at: FxHashMap<i64, RelocationInfo> =
            sec.relocs.iter().map(|r| (i64::from(r.r_address), *r)).collect();
        let resolver = CuResolver {
            out_secs,
            placements,
            objects,
            object_index: ObjectId::from_usize_unchecked(oi),
            bytes: cu,
            relocations: &reloc_at,
            base,
        };
        let n = usize::try_from(sec.size / 32)
            .map_err(|error| int_context(error, "Mach-O compact-unwind record count exceeds usize"))?;
        for e in 0..n {
            let bebase = e.checked_mul(32).context("Mach-O compact-unwind record offset overflows usize")?;
            let Some(func_off) = resolver.resolve(bebase) else {
                continue;
            };
            let Some(length) = read_u32_le(cu, bebase + 8) else {
                bail!("truncated __compact_unwind record");
            };
            let Some(mut encoding) = read_u32_le(cu, bebase + 12) else {
                bail!("truncated __compact_unwind record");
            };
            // Clear any linker-owned bits the compiler left; we set them.
            encoding &= !(UNWIND_IS_NOT_FUNCTION_START | UNWIND_HAS_LSDA | UNWIND_PERSONALITY_MASK);
            // Personality (field +16): set the 1-based index in the encoding.
            let personality_field = bebase
                .checked_add(16)
                .and_then(|offset| i64::try_from(offset).ok())
                .context("Mach-O compact-unwind personality field exceeds i64")?;
            let personality = reloc_at.get(&personality_field);
            if let Some(r) = personality {
                // A personality defined in this object may be named by
                // section; it is the external symbol at that address.
                let Some(symbol_id) = obj.pointer_symbol(cu, r) else {
                    bail!(
                        "{}: compact-unwind record {e} names its personality by section, at an \
                         address no symbol is defined at",
                        obj.name
                    );
                };
                let name = object_names.get(InputSymbolId::new(ObjectId::from_usize_unchecked(oi), symbol_id));
                let input_symbol = InputSymbolId::new(ObjectId::from_usize_unchecked(oi), symbol_id);
                let key = SymbolKey::new(name, input_symbol, obj.symbols[symbol_id.index()].is_ext());
                if let Some(&pi) = pers_idx.get(&key) {
                    let pi =
                        pi.get().checked_add(1).context("Mach-O compact-unwind personality index overflows u32")?;
                    if pi > UNWIND_PERSONALITY_MASK >> UNWIND_PERSONALITY_SHIFT {
                        bail!("Mach-O compact unwind supports at most three personalities");
                    }
                    encoding |= pi << UNWIND_PERSONALITY_SHIFT;
                }
            }
            // LSDA (field +24): image offset of the exception table.
            let lsda_off = resolver
                .resolve(bebase.checked_add(24).context("Mach-O compact-unwind LSDA field overflows usize")?)
                .map(u32::try_from)
                .transpose()
                .context("Mach-O compact-unwind LSDA offset exceeds u32")?;
            if lsda_off.is_some() {
                encoding |= UNWIND_HAS_LSDA;
            }
            // A DWARF-mode entry defers to an FDE, and its low 24 bits,
            // which the compiler leaves zero, hold that FDE's offset in
            // __eh_frame.
            if encoding & UNWIND_MODE_MASK == dwarf_mode(arch) {
                let function_address =
                    func_off.checked_add(base).context("Mach-O compact-unwind function address overflows u64")?;
                let found = fde_at
                    .binary_search_by_key(&function_address, |fde| fde.address)
                    .ok()
                    .map(|index| fde_at[index].offset);
                let Some(o) = found else {
                    bail!(
                        "{}: no __eh_frame FDE for DWARF compact-unwind function at {:#x}",
                        obj.name,
                        function_address
                    );
                };
                encoding = (encoding & !UNWIND_DWARF_OFFSET_MASK) | dwarf_offset_hint(o);
            }
            let func_off = u32::try_from(func_off)
                .map_err(|error| int_context(error, "Mach-O compact-unwind function offset exceeds u32"))?;
            let function_end =
                func_off.checked_add(length).context("Mach-O compact-unwind function end exceeds u32")?;
            end_off = end_off.max(function_end);
            entries.push(UnwindEntry { func_off, encoding, lsda_off });
            entries.push(UnwindEntry { func_off: function_end, encoding: 0, lsda_off: None });
        }
    }
    Ok((entries, end_off))
}

#[cfg(test)]
mod ordering_tests {
    use super::{dwarf_offset_hint, finish, is_empty, merge, sort_entries};
    use bald_macho_unwind::UnwindEntry;

    #[test]
    fn dwarf_offsets_past_the_compact_unwind_limit_use_the_section_start() {
        assert_eq!(dwarf_offset_hint(0x00ff_ffff), 0x00ff_ffff);
        assert_eq!(dwarf_offset_hint(0x0100_0000), 0);
        assert_eq!(dwarf_offset_hint(0x0212_7bc4), 0);
    }

    #[test]
    fn repeated_addresses_preserve_stable_first_wins_and_nonempty_priority() {
        for count in [8, 1024, 8192] {
            for distinct in [32, count] {
                let make = || {
                    (0..count)
                        .map(|i| UnwindEntry {
                            func_off: ((count - i - 1) % distinct) as u32,
                            encoding: if i % 3 == 0 { 0 } else { i as u32 },
                            // Encoding zero with an LSDA still counts as nonempty.
                            lsda_off: (i % 5 == 0).then_some(i as u32),
                        })
                        .collect::<Vec<_>>()
                };
                let mut expected = make();
                expected.sort_by_key(|entry| (entry.func_off, is_empty(entry)));
                expected.dedup_by_key(|entry| entry.func_off);
                let mut actual = make();
                sort_entries(&mut actual);
                actual.dedup_by_key(|entry| entry.func_off);
                let values = |entries: Vec<UnwindEntry>| {
                    entries
                        .into_iter()
                        .map(|entry| (entry.func_off, entry.encoding, entry.lsda_off))
                        .collect::<Vec<_>>()
                };
                assert_eq!(values(actual), values(expected));
            }
        }
    }

    #[test]
    fn merging_kept_entries_matches_sorting_everything() {
        let entry = |func_off: u32, i: u32| UnwindEntry {
            func_off,
            encoding: if i.is_multiple_of(3) { 0 } else { i },
            lsda_off: i.is_multiple_of(7).then_some(i),
        };
        for seed in 0..64u32 {
            let mut state = seed.wrapping_mul(2_654_435_761) | 1;
            let mut next = || {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state
            };
            // A complete table: sorted, one entry per address.
            let mut kept: Vec<UnwindEntry> = (0..200).map(|i| entry(next() % 400, i)).collect();
            sort_entries(&mut kept);
            kept.dedup_by_key(|entry| entry.func_off);
            let added: Vec<UnwindEntry> = (0..next() % 40).map(|i| entry(next() % 420, 1000 + i)).collect();
            let end = 380 + next() % 60;
            let copy = |entry: &UnwindEntry| UnwindEntry { ..*entry };
            let mut all: Vec<UnwindEntry> = kept.iter().chain(&added).map(copy).collect();
            sort_entries(&mut all);
            let values = |entries: Vec<UnwindEntry>| {
                entries.into_iter().map(|entry| (entry.func_off, entry.encoding, entry.lsda_off)).collect::<Vec<_>>()
            };
            assert_eq!(values(finish(merge(kept, added), end).0), values(finish(all, end).0), "seed {seed}");
        }
    }
}
