//! Stub and GOT entries a patch's changed objects need and the image lacks:
//! for imports it did not reach that way yet, and for names it defines that
//! are newly loaded through the GOT, taken from the tables' reserves as the
//! full link would have made them.

mod local;
use bald_macho_core::ImportRef;
use bald_macho_incr_place::place::Mini;
use bald_macho_names::NameId;

use rustc_hash::FxHashSet;

/// Entries a name gained in this patch.
pub enum NewSlots {
    Import(ImportSlots),
    Local(LocalSlot),
    /// A selector stub. `known`: the image imported its name before.
    Objc {
        known: bool,
        added: bald_macho_incr_objc::Added,
    },
}

impl NewSlots {
    pub fn import(&self) -> Option<&ImportSlots> {
        match self {
            Self::Import(import) => Some(import),
            Self::Local(_) | Self::Objc { .. } => None,
        }
    }

    pub fn objc(&self) -> Option<&bald_macho_incr_objc::Added> {
        match self {
            Self::Objc { added, .. } => Some(added),
            Self::Import(_) | Self::Local(_) => None,
        }
    }
}

/// A GOT entry: its address, and whether this patch made it.
#[derive(Clone, Copy)]
pub struct Got {
    pub at: u64,
    pub new: bool,
}

/// An import that gained a stub or GOT entry, or a TLV cell.
pub struct ImportSlots {
    pub name: Vec<u8>,
    pub ordinal: i64,
    pub weak: bool,
    /// Whether the image imported it before this patch.
    pub known: bool,
    /// Its new stub's address, if it gained one.
    pub stub: Option<u64>,
    pub got: Got,
    /// The GOT entry is the name's TLV descriptor cell.
    pub tlv: bool,
}

/// A GOT entry of a name this image defines, holding `target`: rebased
/// (not when `rebased` is false, for an absolute value), not bound, and
/// named LOCAL in the indirect table.
pub struct LocalSlot {
    pub got: Got,
    pub target: u64,
    pub rebased: bool,
    pub source: LocalSource,
}

/// Which table a local GOT entry is recorded in.
pub enum LocalSource {
    /// The image's local GOT table, by its global name.
    Name(Vec<u8>),
    /// The per-object table, for object `owner` (its state index): a
    /// non-external symbol's GOT entry or TLV cell (`tlv`). `new_cell`:
    /// the table did not hold this cell for `owner`, so the next state
    /// records it.
    Symbol { owner: u32, tlv: bool, new_cell: bool },
}

/// Give each import a placed atom calls or loads through the GOT the
/// entries it lacks. `known(name)` says whether the image imports it.
pub fn allocate(
    mini: &mut Mini,
    state: &bald_macho_incr_state::StateView<'_>,
    known: &dyn Fn(&[u8]) -> bool,
) -> Result<Vec<NewSlots>, String> {
    let mut added = local::allocate(mini, state)?;
    let (mut calls, mut loads, mut local_loads) = (Vec::new(), Vec::new(), Vec::new());
    let mut tlv_loads = Vec::new();
    let mut seen_tlv = FxHashSet::default();
    let mut objc_calls = Vec::new();
    let (mut seen_calls, mut seen_loads) = (FxHashSet::default(), FxHashSet::default());
    for (object_index, object) in mini.objects.iter().enumerate() {
        for (atom_index, atom) in object.sections.iter().enumerate() {
            let id = bald_macho_ids::AtomId::from_indices_unchecked(object_index, atom_index);
            if mini.placements.get(id).is_none() {
                continue;
            }
            for relocation in &atom.relocs {
                let r_type = relocation.r_type();
                if !relocation.is_extern()
                    || (mini.arch == bald_macho_core::Arch::Arm64 && r_type == bald_macho_types::ARM64_RELOC_ADDEND)
                {
                    continue;
                }
                let symbol_index = relocation.symbolnum() as usize;
                let Some(symbol) = object.symbols.get(symbol_index) else {
                    continue;
                };
                let got_load = matches!(bald_macho_core::import_ref_kind(mini.arch, r_type), Some(ImportRef::Got));
                let name: NameId = mini
                    .object_names
                    .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(object_index, symbol_index));
                // A name this image defines, loaded through a GOT entry it
                // does not have yet (a C++ catch clause's type, say).
                if got_load && !mini.imports.names.contains(&name) && !mini.imports.local_got.contains_key(&name) {
                    if symbol.is_defined_sect() && !symbol.is_ext() {
                        continue;
                    }
                    let relaxes = match mini.arch {
                        bald_macho_core::Arch::X86_64 => {
                            r_type == bald_macho_types::X86_64_RELOC_GOT_LOAD
                                && local::can_relax(mini, object_index, atom_index, *relocation)
                        }
                        // As the full link: `ldr` becomes `add`, which ADRP's reach always allows.
                        // A moved function's slot holds its entry thunk, its address elsewhere.
                        bald_macho_core::Arch::Arm64 => {
                            local::arm64_got_load(r_type) && !mini.thunks.iter().any(|thunk| thunk.name == name)
                        }
                    };
                    if relaxes
                        && !mini.weak_defs.contains(&name)
                        && !symbol.is_absolute()
                        && (symbol.is_defined_sect()
                            || !matches!(mini.globals.get(&name), Some(bald_macho_core::Def::Absolute { .. })))
                    {
                        continue;
                    }
                    if mini.globals.contains_key(&name) && seen_loads.insert(name) {
                        local_loads.push(name);
                    }
                    continue;
                }
                if symbol.is_defined_sect()
                    || (!mini.imports.names.contains(&name) && !mini.imports.objc_stub.contains_key(&name))
                {
                    continue;
                }
                let imports = &mini.imports;
                if bald_macho_core::is_tlvp_reloc(mini.arch, r_type) {
                    if !imports.tlv.contains_key(&name) && seen_tlv.insert(name) {
                        tlv_loads.push(name);
                    }
                    continue;
                }
                match bald_macho_core::import_ref_kind(mini.arch, r_type) {
                    Some(ImportRef::Call) if !imports.stub.contains_key(&name) => {
                        if mini.imports.objc_stub.contains_key(&name) {
                            if mini.imports.objc_stub.get(&name).is_none_or(|&stub| stub == 0)
                                && seen_calls.insert(name)
                            {
                                objc_calls.push(name);
                            }
                            continue;
                        }
                        if seen_calls.insert(name) {
                            calls.push(name);
                        }
                    }
                    Some(ImportRef::Got) if !imports.got.contains_key(&name) && seen_loads.insert(name) => {
                        loads.push(name);
                    }
                    _ => {}
                }
            }
        }
    }
    if !objc_calls.is_empty() {
        let root = mini.names.find(b"_objc_msgSend").ok_or("selector stubs have no runtime name")?;
        if !mini.imports.got.contains_key(&root) && seen_loads.insert(root) {
            loads.push(root);
        }
    }
    if calls.is_empty() && loads.is_empty() && local_loads.is_empty() && tlv_loads.is_empty() && objc_calls.is_empty() {
        return Ok(added);
    }
    let section = |name: &str| {
        (mini.out_secs.iter())
            .position(|section| section.sectname == name)
            .ok_or_else(|| format!("the image has no {name}"))
    };
    let (stubs, got) = (section("__stubs")?, section("__got")?);
    for (name, wants_stub) in (calls.iter().map(|&name| (name, true))).chain(loads.iter().map(|&name| (name, false))) {
        if !wants_stub && mini.imports.got.contains_key(&name) {
            // A call above already gave it one.
            continue;
        }
        let (got_slot, new_got) = match mini.imports.got.get(&name) {
            Some(&slot) => (slot, false),
            None => (take(mini, got, 8)?, true),
        };
        let stub_slot = if wants_stub { Some(take(mini, stubs, mini.arch.stub_size() as u64)?) } else { None };
        mini.imports.got.insert(name, got_slot);
        if let Some(slot) = stub_slot {
            mini.imports.stub.insert(name, slot);
        }
        let spelled = mini.names.get(name).to_vec();
        added.push(NewSlots::Import(ImportSlots {
            known: known(&spelled),
            name: spelled,
            ordinal: mini.import_ordinal.get(&name).map_or(0, |ordinal| ordinal.raw()),
            weak: mini.weak_imports.contains(&name),
            stub: stub_slot,
            got: Got { at: got_slot, new: new_got },
            tlv: false,
        }));
    }
    // TLVP relocations need a cell holding a descriptor pointer. Dyld binds
    // that pointer normally; its descriptor/template, not the cell's section,
    // drives TLS initialization. Use the existing GOT reserve to avoid adding
    // a segment, table or page merely for the first TLV reference.
    for name in tlv_loads {
        let (slot, new_got) = match mini.imports.got.get(&name) {
            Some(&slot) => (slot, false),
            None => (take(mini, got, 8)?, true),
        };
        mini.imports.tlv.insert(name, slot);
        mini.imports.got.entry(name).or_insert(slot);
        let spelled = mini.names.get(name).to_vec();
        added.push(NewSlots::Import(ImportSlots {
            known: known(&spelled),
            name: spelled,
            ordinal: mini.import_ordinal.get(&name).map_or(0, |ordinal| ordinal.raw()),
            weak: mini.weak_imports.contains(&name),
            stub: None,
            got: Got { at: slot, new: new_got },
            tlv: true,
        }));
    }
    for name in local_loads {
        let slot = take(mini, got, 8)?;
        mini.imports.local_got.insert(name, slot);
        // What the entry holds: the definition, or the thunk standing for it.
        // An absolute value is not slid, so its entry is not rebased.
        let (target, rebased) = match mini.thunks.iter().find(|thunk| thunk.name == name) {
            Some(thunk) => (thunk.at, true),
            None => {
                let def = mini.globals[&name];
                let target = bald_macho_reloc_target::final_addr(&mini.out_secs, &mini.placements, &mini.objects, def);
                (target, !matches!(def, bald_macho_core::Def::Absolute { .. }))
            }
        };
        added.push(NewSlots::Local(LocalSlot {
            got: Got { at: slot, new: true },
            target,
            rebased,
            source: LocalSource::Name(mini.names.get(name).to_vec()),
        }));
    }
    for objc in bald_macho_incr_objc::allocate(mini, &objc_calls)? {
        added.push(NewSlots::Objc { known: known(&objc.name), added: objc });
    }
    Ok(added)
}

/// The next free `width`-byte entry of output section `index`.
fn take(mini: &mut Mini, index: usize, width: u64) -> Result<u64, String> {
    let section = &mini.out_secs[index];
    let at = mini.cursors[index].next_multiple_of(width);
    if at + width > section.size {
        return Err(format!("{} has no room left", section.sectname));
    }
    mini.cursors[index] = at + width;
    Ok(section.addr + at)
}
