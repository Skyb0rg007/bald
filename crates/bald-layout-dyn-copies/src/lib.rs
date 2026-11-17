//! Space in `.bss` for the data an executable copy-relocates from shared
//! libraries: LLD groups by address; GNU shares only weak/strong aliases.

use anyhow::{Result, bail};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS};
use bald_input_types::GlobalId;
use bald_layout_dyn_select::EffectiveDynamic;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{CopyAlias, CopyRelocation};
use bald_resolve_types::{PositionalHistory, Resolution};

use bald_layout_dyn_strings::base::dynamic_metadata;

/// Copies that replaced the executable's own COMMON definition (GNU binds
/// one to initialized shared data). The program declared a variable of its
/// own there, so the copy shares neither its slot nor the library's other
/// names at that address, as in GNU ld.
pub fn displaced_commons(copies: &[CopyRelocation], resolution: &Resolution) -> FxHashSet<GlobalId> {
    if copies.is_empty() {
        return FxHashSet::default();
    }
    let commons: FxHashSet<GlobalId> = (resolution.positional_history.iter())
        .filter_map(|history| match *history {
            PositionalHistory::CommonDefinition { global, .. } => Some(global),
            PositionalHistory::Demand { .. } | PositionalHistory::WeakDefinition { .. } => None,
        })
        .collect();
    if commons.is_empty() {
        return commons;
    }
    (copies.iter()).map(|copy| copy.global).filter(|global| commons.contains(global)).collect()
}

/// Give each copied library address one slot in `.bss`, as large as the
/// largest object the library defines there: names of different sizes may
/// share an address (an array and its first element), and the slot holds
/// all of each. The COPY record names that largest object, a copied name
/// or one of `aliases` (the address's other names), so the loader copies
/// the whole of it, as GNU ld sizes its copy; the other names share the
/// slot without a record. A displaced COMMON has a slot of its own.
pub fn allocate(
    (copies, aliases): (&mut [CopyRelocation], &mut [CopyAlias]),
    displaced: &FxHashSet<GlobalId>,
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &mut OutSecs,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    (lld, weak_copies): (bool, bool),
) -> Result<()> {
    if copies.is_empty() {
        return Ok(());
    }
    let common_alignments =
        if displaced.is_empty() { FxHashMap::default() } else { copy_alignments(&resolution.positional_history) };
    // The slot each copy shares, by library address, and each copy's
    // size; the first copy of an address leads its slot.
    // Strong GNU names retain separate storage; weak names share a strong copy.
    let mut strong = FxHashMap::default();
    if !lld && weak_copies {
        for (index, copy) in copies.iter().enumerate() {
            if displaced.contains(&copy.global) {
                continue;
            }
            let global = &resolution.globals[copy.global.index()];
            if let Some(metadata) = dynamic_metadata(copy.global, resolution, effective)
                && let Some(dso) = metadata.source.dso()
                && let Some(symbol) = dsos[dso.index()].defs.get(global.name())
                && !symbol.weak
            {
                strong.entry((dso, symbol.value)).or_insert(index);
            }
        }
    }
    // A weak copy can lead an unreferenced strong alias (e.g. __environ).
    if !lld && weak_copies {
        for alias in aliases.iter().filter(|a| !a.weak) {
            let index = alias.copy.index();
            let global = copies[index].global;
            if let Some(metadata) = dynamic_metadata(global, resolution, effective)
                && let Some(dso) = metadata.source.dso()
                && let Some(symbol) = dsos[dso.index()].defs.get(resolution.globals[global.index()].name())
            {
                strong.entry((dso, symbol.value)).or_insert(index);
            }
        }
    }
    let mut by_source = FxHashMap::default();
    let mut slot_of_copy = Vec::with_capacity(copies.len());
    let mut slots: Vec<Slot> = Vec::new();
    for (index, copy) in copies.iter_mut().enumerate() {
        let global_index = copy.global;
        let metadata = dynamic_metadata(global_index, resolution, effective).ok_or_else(|| {
            bald_error::internal(format!(
                "internal error: COPY relocation global {} has no dynamic provider",
                global_index.get()
            ))
        })?;
        let dso = metadata
            .source
            .dso()
            .ok_or_else(|| bald_error::internal("internal error: COPY relocation provider is not a shared object"))?;
        let source = dsos
            .get(dso.index())
            .ok_or_else(|| bald_error::internal("internal error: COPY relocation source DSO is out of range"))?;
        let global = resolution
            .globals
            .get(global_index.index())
            .ok_or_else(|| bald_error::internal("internal error: COPY relocation global is out of range"))?;
        let symbol = source.definition(global.name());
        if symbol.is_some_and(|symbol| symbol.is_absolute()) {
            bail!(
                "cannot create COPY relocation for absolute symbol '{}' from '{}'; use a GOT reference or a pointer-sized dynamic relocation",
                String::from_utf8_lossy(global.name()),
                source.name
            );
        }
        let (source_value, alignment) = symbol.map_or((0, 1), |symbol| (symbol.value, source.copy_alignment(symbol)));
        let zero_initialized = !lld && symbol.is_some_and(|s| s.is_common());
        copy.weak = symbol.is_some_and(|s| s.weak);
        copy.readonly = !zero_initialized && symbol.is_some_and(|s| s.readonly);
        let solitary = if zero_initialized || displaced.contains(&global_index) || !lld && !copy.weak {
            Some(index)
        } else if !lld {
            Some(strong.get(&(dso, source_value)).copied().unwrap_or(index))
        } else {
            None
        };
        let alignment = if solitary.is_some() && !common_alignments.is_empty() {
            common_alignments.get(&global_index).copied().unwrap_or(alignment)
        } else {
            alignment
        };
        let mut new_slot = || {
            slots.push(Slot {
                lead: index,
                largest: Largest::Copy(index),
                size: metadata.size,
                alignment,
                readonly: copy.readonly,
                zero_initialized,
            });
            slots.len() - 1
        };
        let slot = if !lld && !weak_copies {
            new_slot()
        } else {
            *by_source.entry((dso, source_value, solitary)).or_insert_with(new_slot)
        };
        slot_of_copy.push(slot);
        let slot = &mut slots[slot];
        if metadata.size > slot.size {
            (slot.size, slot.largest) = (metadata.size, Largest::Copy(index));
        }
    }
    // Aliases hang off their address's leading copy.
    for (index, alias) in aliases.iter().enumerate() {
        if let Some(&slot) = slot_of_copy.get(alias.copy.index())
            && slots[slot].lead == alias.copy.index()
        {
            let slot = &mut slots[slot];
            if alias.size > slot.size {
                (slot.size, slot.largest) = (alias.size, Largest::Alias(index));
            }
        }
    }

    let scripted_bss = !outsecs.by_command.is_empty();
    let mut addresses = Vec::with_capacity(slots.len());
    for slot in &slots {
        let (name, ty): (&[u8], u32) = if slot.readonly {
            (b".data.rel.ro", bald_elf_types::SHT_PROGBITS)
        } else {
            (if scripted_bss { b".dynbss" } else { b".bss" }, SHT_NOBITS)
        };
        let id = if scripted_bss && slot.readonly {
            // Keep COPY storage distinct from regular inputs and script data,
            // so replay places the generated block once at its pattern.
            outsecs.get_payload_sec(name, SHF_ALLOC | SHF_WRITE, ty)
        } else {
            outsecs.get_sec(name, SHF_ALLOC | SHF_WRITE, ty)
        };
        let section = &mut outsecs.secs[id];
        section.align = section.align.max(slot.alignment);
        section.size = align_up(section.size, slot.alignment);
        addresses.push(section.size);
        section.size += slot.size;
        if scripted_bss {
            section.set_generated_alignment(section.align);
        }
        match slot.largest {
            Largest::Copy(_) => {}
            Largest::Alias(alias) => aliases[alias].copy_record = !slot.zero_initialized,
        }
    }
    for (index, (copy, &slot)) in copies.iter_mut().zip(&slot_of_copy).enumerate() {
        copy.address = addresses[slot];
        copy.duplicate =
            slots[slot].zero_initialized || slots[slot].size == 0 || slots[slot].largest != Largest::Copy(index);
        // Slot/alias selection uses the provider's binding; only the emitted
        // COPY symbol keeps its prevailing IR COMMON's original strong binding.
        if copy.weak
            && !lld
            && resolution.globals[copy.global.index()].undef_type & bald_resolve_types::IR_COMMON_PROVIDER != 0
        {
            copy.weak = false;
        }
    }
    Ok(())
}

/// One library address's slot.
struct Slot {
    /// The first copy of the address.
    lead: usize,
    /// The largest object there, which the COPY record names.
    largest: Largest,
    size: u64,
    alignment: u64,
    readonly: bool,
    zero_initialized: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Largest {
    /// A copied name, by index in the copies.
    Copy(usize),
    /// One of the address's other names, by index in the aliases.
    Alias(usize),
}

// Existing COMMON-history padding carries exact alignment only for the rare
// early weak/NOBITS provider case. Ordinary copies do not construct this map.
fn copy_alignments(history: &[PositionalHistory]) -> FxHashMap<GlobalId, u64> {
    history
        .iter()
        .filter_map(|entry| match *entry {
            PositionalHistory::CommonDefinition { global, copy_alignment } => {
                (copy_alignment != 0).then(|| (global, 1u64 << (copy_alignment - 1)))
            }
            PositionalHistory::Demand { .. } | PositionalHistory::WeakDefinition { .. } => None,
        })
        .collect()
}

#[cfg(test)]
mod common_alignment_tests {
    use super::copy_alignments;
    use bald_input_types::GlobalId;
    use bald_resolve_types::PositionalHistory;
    #[test]
    fn common_copy_alignment_uses_existing_history_padding() {
        let ids = [0, 1, 2, 3].map(GlobalId::from_usize_unchecked);
        let history = std::iter::zip(ids, [0, 1, 7, 64])
            .map(|(global, copy_alignment)| PositionalHistory::CommonDefinition { global, copy_alignment })
            .collect::<Vec<_>>();
        let overrides = copy_alignments(&history);
        assert_eq!(overrides.get(&ids[0]), None);
        assert_eq!(overrides.get(&ids[1]), Some(&1));
        assert_eq!(overrides.get(&ids[2]), Some(&64));
        assert_eq!(overrides.get(&ids[3]), Some(&(1u64 << 63)));
    }
}
