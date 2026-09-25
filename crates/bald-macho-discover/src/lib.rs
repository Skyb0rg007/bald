//! Discovery of Mach-O imports and synthetic indirection slots.

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_macho::{ARM64_RELOC_BRANCH26, BIND_SPECIAL_DYLIB_FLAT_LOOKUP};
use bald_macho_core::{Arch, Def, ImportRef, import_ref_kind, is_tlvp_reloc};
use bald_macho_ids::{
    AtomId, DylibOrdinal, InputSectionId, InputSymbolId, LocalGotSlotId, ObjectId, PersonalityId,
    SymbolId, TlvpSlotId,
};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames};

pub struct DiscoveryInputs<'a> {
    pub arch: Arch,
    pub has_dyld: bool,
    pub objects: &'a [MachoObject<'a>],
    pub live: Option<&'a bald_macho_live::LiveSections>,
    pub names: &'a NameTable,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub commons: &'a FxHashMap<NameId, (u64, u32)>,
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
    pub flat_ok: bool,
}

pub struct Discovery {
    pub stub_names: Vec<NameId>,
    pub objc_stub_names: Vec<NameId>,
    pub objc_msg_send: Option<NameId>,
    pub got_names: Vec<NameId>,
    pub import_all: FxHashSet<NameId>,
    pub local_got_names: Vec<NameId>,
    pub local_got_def: Vec<Option<Def>>,
    pub pers_names: Vec<NameId>,
    pub pers_idx: FxHashMap<NameId, PersonalityId>,
    pub cu_entry_count: usize,
    pub cu_lsda_count: usize,
    pub tlvp_names: Vec<NameId>,
    pub tlvp_local: Vec<Option<Def>>,
}

/// One import reference, in relocation order.
#[derive(Clone, Copy)]
enum ImportEvent {
    ObjcStub,
    Call,
    Got,
    Bound,
}

/// One thread-local or local-GOT slot reference, in relocation order.
enum SlotEvent {
    Tlvp(NameId, Option<Def>),
    LocalGot(NameId, Option<Def>),
}

pub fn discover(inputs: DiscoveryInputs<'_>) -> Discovery {
    let DiscoveryInputs {
        arch,
        has_dyld,
        objects,
        live,
        names,
        object_names,
        globals,
        commons,
        import_ordinal,
        flat_ok,
    } = inputs;
    let import_ord_of = |name: NameId| -> Option<DylibOrdinal> {
        import_ordinal.get(&name).copied().or(if flat_ok {
            Some(DylibOrdinal::from_raw(i64::from(
                BIND_SPECIAL_DYLIB_FLAT_LOOKUP,
            )))
        } else {
            None
        })
    };
    let ordinary_section_live = |object, section, sec: &bald_macho_input::MachoSection| {
        // Compact-unwind records have their own function-level filter below.
        sec.sectname != "__compact_unwind"
            && !matches!(sec.segname.as_str(), "__LD" | "__LLVM" | "__DWARF")
            && live.is_none_or(|sections| {
                sections.get(AtomId::from_indices_unchecked(object, section)) == Some(true)
            })
    };
    // --- Discover imports and synthesize __stubs / __got. -------------------
    // For a dynamic executable, an undefined external that a dylib exports is
    // an import. How it is referenced decides its machinery: a call needs a
    // stub (which indirects through a GOT slot), a GOT_LOAD needs a GOT slot,
    // and a bare 64-bit pointer is bound in place. Each stub target also gets
    // a GOT slot (that is what the stub loads).
    let mut stub_names: Vec<NameId> = Vec::new();
    let mut seen_stubs: FxHashSet<NameId> = FxHashSet::default();
    let mut objc_stub_names: Vec<NameId> = Vec::new();
    let mut seen_objc_stubs: FxHashSet<NameId> = FxHashSet::default();
    let mut got_names: Vec<NameId> = Vec::new();
    let mut seen_got: FxHashSet<NameId> = FxHashSet::default();
    let objc_msg_send = names
        .find(b"_objc_msgSend")
        .filter(|&name| import_ord_of(name).is_some());
    // Every referenced import (any ref kind), for the apply pass to recognize.
    let mut import_all: rustc_hash::FxHashSet<NameId> = rustc_hash::FxHashSet::default();
    let add_got = |name: NameId, got_names: &mut Vec<NameId>, seen_got: &mut FxHashSet<NameId>| {
        if seen_got.insert(name) {
            got_names.push(name);
        }
    };
    if has_dyld {
        // Import eligibility depends on the name, not on how often it is
        // referenced; each relocation still selects its own kind of
        // indirection. Objects list their import references in parallel, in
        // relocation order, and the merge walks them in object order, so
        // every table keeps its first-reference order.
        let eligibility = |name: NameId| -> (bool, bool) {
            if commons.contains_key(&name) || globals.contains_key(&name) {
                return (false, false);
            }
            (
                import_ord_of(name).is_some(),
                arch == Arch::Arm64
                    && objc_msg_send.is_some()
                    && names[name].starts_with(b"_objc_msgSend$"),
            )
        };
        let references: Vec<Vec<(NameId, ImportEvent)>> = objects
            .par_iter()
            .enumerate()
            .map(|(object_index, obj)| {
                let object_id = ObjectId::from_usize_unchecked(object_index);
                let mut known: FxHashMap<NameId, (bool, bool)> = FxHashMap::default();
                let mut events = Vec::new();
                for (section_index, sec) in obj.sections.iter().enumerate() {
                    if !ordinary_section_live(object_index, section_index, sec) {
                        continue;
                    }
                    for r in &sec.relocs {
                        if !r.is_extern() {
                            continue;
                        }
                        let symbol_id = SymbolId::from_raw(r.symbolnum());
                        let sym = &obj.symbols[symbol_id.index()];
                        if sym.is_defined_sect() {
                            continue;
                        }
                        let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
                        // Undefined HERE is not undefined in the link: another
                        // object — usually an archive member pulled in for exactly
                        // this reference — may define it. That check is implicit
                        // for an executable, where a name no dylib exports gets no
                        // ordinal and is dropped below. A dylib has no such filter:
                        // `import_ord_of` hands out flat lookup for any name at
                        // all, so every cross-object reference became an import
                        // ALONGSIDE its own definition. The symbol was emitted
                        // twice, N_SECT and N_UNDF, and dyld was asked to bind a
                        // name the image itself defines — which is why rustc could
                        // not load a bald-linked proc-macro dylib.
                        let (importable, objc_stub) =
                            *known.entry(name).or_insert_with(|| eligibility(name));
                        if objc_stub && r.r_type() == ARM64_RELOC_BRANCH26 {
                            events.push((name, ImportEvent::ObjcStub));
                        } else if importable {
                            let event = match import_ref_kind(arch, r.r_type()) {
                                Some(ImportRef::Call) => ImportEvent::Call,
                                Some(ImportRef::Got) => ImportEvent::Got,
                                // UNSIGNED etc: bound directly in place.
                                None => ImportEvent::Bound,
                            };
                            events.push((name, event));
                        }
                    }
                }
                events
            })
            .collect();
        for (name, event) in references.into_iter().flatten() {
            match event {
                ImportEvent::ObjcStub => {
                    let Some(msg_send) = objc_msg_send else {
                        continue;
                    };
                    if seen_objc_stubs.insert(name) {
                        objc_stub_names.push(name);
                    }
                    import_all.insert(msg_send);
                    add_got(msg_send, &mut got_names, &mut seen_got);
                }
                ImportEvent::Call => {
                    import_all.insert(name);
                    if seen_stubs.insert(name) {
                        stub_names.push(name);
                    }
                    add_got(name, &mut got_names, &mut seen_got);
                }
                ImportEvent::Got => {
                    import_all.insert(name);
                    add_got(name, &mut got_names, &mut seen_got);
                }
                ImportEvent::Bound => {
                    import_all.insert(name);
                }
            }
        }
    }
    // A GOT slot can also be wanted for a symbol DEFINED in this image.
    //
    // `ARM64_RELOC_POINTER_TO_GOT` says "store the (pc-relative) address of
    // the GOT slot for this symbol", and nothing about it requires the symbol
    // to be imported. C++ exception handling relies on that: the LSDA type
    // table uses the DWARF `indirect|pcrel|sdata4` encoding, so its entries
    // must point at a slot *holding* the typeinfo's address — and the typeinfo
    // of a locally-defined class is itself local.
    //
    // Resolving such a relocation straight to the symbol (which is what
    // happened before this existed) makes the personality routine dereference
    // the typeinfo and use its vtable pointer AS the typeinfo, then call a
    // virtual function on it. `throw 7` was fine; `throw SomeClass{}`
    // segfaulted.
    //
    // These slots hold an in-image address, so they are rebased, not bound,
    // and they carry INDIRECT_SYMBOL_LOCAL in the indirect symbol table.
    let mut local_got_names: Vec<NameId> = Vec::new();
    // The defining object for a slot whose symbol is not global — the same
    // problem the TLVP table has, and the same remedy. An "external"
    // relocation only means r_symbolnum indexes the symbol table; the symbol
    // it names can still be local, and a local never reaches `globals`. The
    // fill below resolved slots through `globals` alone and silently left
    // those at zero, which is a null pointer in a table whose whole purpose
    // is to be dereferenced.
    let mut local_got_def: Vec<Option<Def>> = Vec::new();
    let mut local_got_idx: FxHashMap<NameId, LocalGotSlotId> = FxHashMap::default();
    // Thread-local variable references (TLVP): each unique TLV descriptor a
    // TLVP_LOAD reloc points at gets a slot in __DATA,__thread_ptrs holding
    // the descriptor's address. dyld reads the slot, calls the descriptor's
    // thunk, and returns the variable's per-thread address.
    //
    // A descriptor's symbol need not be global. An "external" relocation on
    // Mach-O only means r_symbolnum indexes the symbol table, not that the
    // symbol is exported, and a translation unit's own thread-locals are
    // referenced this way while staying local — every thread-local in Rust's
    // std is. Those never reach `globals`, so remember the defining object
    // alongside the name: here is the last point at which a local symbol's
    // identity is unambiguous. A local is only ever referenced from the object
    // that defines it, so the referencing object is the defining one.
    let mut tlvp_names: Vec<NameId> = Vec::new();
    let mut tlvp_local: Vec<Option<Def>> = Vec::new();
    let mut tlvp_idx: FxHashMap<NameId, TlvpSlotId> = FxHashMap::default();
    // GOT and TLVP kinds are disjoint. Share the traversal while keeping
    // each table's first-reference order and definition updates independent.
    let slot_events: Vec<Vec<SlotEvent>> = objects
        .par_iter()
        .enumerate()
        .map(|(oi, obj)| {
            let object_id = ObjectId::from_usize_unchecked(oi);
            let mut events = Vec::new();
            for (section_index, sec) in obj.sections.iter().enumerate() {
                if !ordinary_section_live(oi, section_index, sec) {
                    continue;
                }
                for r in &sec.relocs {
                    if !r.is_extern() {
                        continue;
                    }
                    if has_dyld && is_tlvp_reloc(arch, r.r_type()) {
                        let symbol_id = SymbolId::from_raw(r.symbolnum());
                        let sym = &obj.symbols[symbol_id.index()];
                        let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
                        let def = sym.is_defined_sect().then(|| Def::Section {
                            obj: object_id,
                            sect: obj.sym_sect[symbol_id.index()],
                            value: sym.n_value,
                        });
                        events.push(SlotEvent::Tlvp(name, def));
                        continue;
                    }
                    // Every GOT-KIND relocation, and only those. Both spellings
                    // need a slot against a local definition:
                    //
                    //   POINTER_TO_GOT / RELOC_GOT  — store the slot's address.
                    //     A C++ LSDA type table indirects through it.
                    //   GOT_LOAD_*                  — load FROM the slot.
                    //     C++ reaches vtables this way so they stay interposable;
                    //     `big.o` below does it for __ZTV7Derived and the
                    //     destructor, both defined in that same object.
                    //
                    // Resolving either straight to the symbol is wrong in the same
                    // way: the consumer indirects through what it is handed, so it
                    // reads the symbol's first word instead of its address.
                    //
                    // NOT ImportRef::Call: a BRANCH26 to a local definition is an
                    // ordinary direct call wanting no slot at all, and giving it
                    // one changed the output of every link that needs none.
                    if !matches!(import_ref_kind(arch, r.r_type()), Some(ImportRef::Got)) {
                        continue;
                    }
                    let symbol_id = SymbolId::from_raw(r.symbolnum());
                    let sym = &obj.symbols[symbol_id.index()];
                    let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
                    // Anything that is (or will be) an import keeps the import GOT.
                    if import_all.contains(&name) {
                        continue;
                    }
                    // Defined here — in one of this object's sections, resolved to
                    // another object's definition, or a COMMON that this link will
                    // allocate in __common.
                    //
                    // A common belongs on this side of the line. It used to be
                    // skipped here alongside the imports, but it is not an import:
                    // bald allocates it itself, in __common, in this image. With no
                    // local GOT slot made for it, a GOT_LOAD relocation against it
                    // resolved to the variable's own address, so the program did
                    // `ldr x8, [the variable]` — loading the (zero) CONTENTS of an
                    // uninitialised global and using it as a pointer. openssl's
                    // `_global_engine_lock` is exactly that, and it stored through
                    // the null on the first call.
                    //
                    // `def` stays None for a common because its address is not
                    // assigned yet; the slot is filled later from `globals`, which
                    // has the allocated address by then.
                    if !sym.is_defined_sect()
                        && !commons.contains_key(&name)
                        && !globals.contains_key(&name)
                    {
                        continue;
                    }
                    let def = sym.is_defined_sect().then(|| Def::Section {
                        obj: object_id,
                        sect: obj.sym_sect[symbol_id.index()],
                        value: sym.n_value,
                    });
                    events.push(SlotEvent::LocalGot(name, def));
                }
            }
            events
        })
        .collect();
    for event in slot_events.into_iter().flatten() {
        match event {
            SlotEvent::Tlvp(name, def) => match tlvp_idx.get(&name) {
                // Seen only as undefined so far; take the definition.
                Some(&slot) if tlvp_local[slot.index()].is_none() => {
                    tlvp_local[slot.index()] = def;
                }
                Some(_) => {}
                None => {
                    tlvp_idx.insert(name, TlvpSlotId::from_usize_unchecked(tlvp_names.len()));
                    tlvp_names.push(name);
                    tlvp_local.push(def);
                }
            },
            SlotEvent::LocalGot(name, def) => match local_got_idx.get(&name) {
                // Seen only as undefined so far; take the definition.
                Some(&slot) if local_got_def[slot.index()].is_none() => {
                    local_got_def[slot.index()] = def;
                }
                Some(_) => {}
                None => {
                    local_got_idx.insert(
                        name,
                        LocalGotSlotId::from_usize_unchecked(local_got_names.len()),
                    );
                    local_got_names.push(name);
                    local_got_def.push(def);
                }
            },
        }
    }

    // Compact-unwind personalities (e.g. ___gxx_personality_v0) are referenced
    // through the GOT; discover them and assign a 1-based index. LSDAs are
    // local sections, resolved later.
    let mut pers_names: Vec<NameId> = Vec::new();
    let mut pers_idx: FxHashMap<NameId, PersonalityId> = FxHashMap::default();
    let mut cu_entry_count = 0usize;
    let mut cu_lsda_count = 0usize;
    for (oi, obj) in objects.iter().enumerate() {
        let object_id = ObjectId::from_usize_unchecked(oi);
        for sec in &obj.sections {
            if sec.sectname != "__compact_unwind" {
                continue;
            }
            // Only the records whose FUNCTION survives. The section is sized
            // from this count before layout and filled afterwards, and
            // `write_unwind_info` already drops an entry whose function has
            // no placement — so counting every record reserved space for
            // functions that were dead-stripped and left it as padding.
            // On a Rust link that was 18 KB reserved against ld64's 6 KB,
            // most of the difference being nothing at all.
            //
            // A record's function is the relocation at offset 0 of its
            // 32-byte entry. Anything that cannot be resolved counts as live:
            // the reservation must never be short.
            let record_count = sec.size / 32;
            // Only filtered, multi-record sections need repeated lookups.
            // Index their function relocations once. Reverse traversal keeps
            // the first relocation at a duplicate offset, matching `find`.
            let function_relocs = (live.is_some() && record_count > 1).then(|| {
                let mut indexed = vec![None; record_count as usize];
                for r in sec.relocs.iter().rev() {
                    let at = r.r_address as u64;
                    if at.is_multiple_of(32) && at / 32 < record_count {
                        indexed[(at / 32) as usize] = Some(r);
                    }
                }
                indexed
            });
            let record_live = |at: u64| -> bool {
                let relocation = match &function_relocs {
                    Some(indexed) => indexed[(at / 32) as usize],
                    None => sec.relocs.iter().find(|r| r.r_address as u64 == at),
                };
                let Some(r) = relocation else {
                    return true;
                };
                let target_section = if r.is_extern() {
                    let symbol_id = SymbolId::from_raw(r.symbolnum());
                    let Some(sym) = obj.symbols.get(symbol_id.index()) else {
                        return true;
                    };
                    if !sym.is_defined_sect() {
                        return true;
                    }
                    let Some(&section) = obj.sym_sect.get(symbol_id.index()) else {
                        return true;
                    };
                    section
                } else {
                    match InputSectionId::from_macho_ordinal(r.symbolnum()) {
                        Some(section) => section,
                        None => return true,
                    }
                };
                live.is_none_or(|sections| {
                    sections
                        .get(AtomId::new(object_id, target_section))
                        .unwrap_or(true)
                })
            };
            // Repeated relocation searches grow quadratically with the
            // number of records in this section. When dead stripping is off,
            // the complete range is live and needs neither searches nor a
            // hash set. Keep the existing path for single-record sections.
            let all_records_live = live.is_none() && record_count > 1;
            let live_records = (!all_records_live).then(|| {
                let mut records = rustc_hash::FxHashSet::default();
                for k in 0..record_count {
                    if record_live(k * 32) {
                        records.insert(k * 32);
                    }
                }
                records
            });
            cu_entry_count += live_records
                .as_ref()
                .map_or(record_count as usize, |records| records.len());
            for r in &sec.relocs {
                let within = (r.r_address as u64) % 32;
                let record = (r.r_address as u64) - within;
                if record / 32 >= record_count
                    || live_records
                        .as_ref()
                        .is_some_and(|records| !records.contains(&record))
                {
                    continue;
                }
                if within == 24 {
                    cu_lsda_count += 1; // lsda field
                } else if within == 16 && r.is_extern() {
                    // personality field: a personality function referenced
                    // through the GOT (imported, or flat for a dylib).
                    let symbol_id = SymbolId::from_raw(r.symbolnum());
                    let sym = &obj.symbols[symbol_id.index()];
                    let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
                    if !has_dyld || pers_idx.contains_key(&name) {
                        continue;
                    }
                    if !sym.is_defined_sect()
                        && !globals.contains_key(&name)
                        && import_ord_of(name).is_some()
                    {
                        import_all.insert(name);
                        pers_idx
                            .insert(name, PersonalityId::from_usize_unchecked(pers_names.len()));
                        pers_names.push(name);
                        add_got(name, &mut got_names, &mut seen_got);
                    } else if sym.is_defined_sect() || globals.contains_key(&name) {
                        // Defined in this image rather than imported, which is
                        // where every Rust link lands: _rust_eh_personality
                        // comes out of libstd, not a dylib. Requiring an import
                        // ordinal here left the personality array empty, and an
                        // __unwind_info with no personalities gives the unwinder
                        // nothing to ask about a handler — catch_unwind then
                        // fails phase 1 outright ("failed to initiate panic,
                        // error 3"). The array holds image offsets of pointer
                        // slots, so a local definition still needs one.
                        pers_idx
                            .insert(name, PersonalityId::from_usize_unchecked(pers_names.len()));
                        pers_names.push(name);
                        if let std::collections::hash_map::Entry::Vacant(slot) =
                            local_got_idx.entry(name)
                        {
                            slot.insert(LocalGotSlotId::from_usize_unchecked(
                                local_got_names.len(),
                            ));
                            local_got_names.push(name);
                            local_got_def.push(sym.is_defined_sect().then(|| Def::Section {
                                obj: object_id,
                                sect: obj.sym_sect[symbol_id.index()],
                                value: sym.n_value,
                            }));
                        }
                    }
                }
            }
        }
    }
    Discovery {
        stub_names,
        objc_stub_names,
        objc_msg_send,
        got_names,
        import_all,
        local_got_names,
        local_got_def,
        pers_names,
        pers_idx,
        cu_entry_count,
        cu_lsda_count,
        tlvp_names,
        tlvp_local,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_macho::{
        CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, RelocationInfo, S_ATTR_NO_DEAD_STRIP,
    };
    use bald_macho_input::{MachoSection, parse_bytes};

    #[test]
    fn indirection_slots_take_a_late_definition_once() {
        use bald_macho::{
            ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGE21, N_EXT, N_SECT, N_UNDF,
            Nlist64,
        };

        let mut header = [0u8; 32];
        header[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        header[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        header[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
        let mut names = NameTable::default();
        let name = names.intern_unchecked(b"_local_got");
        let mut object_names = ObjectNames::default();
        let objects: Vec<_> = (0..4)
            .map(|index| {
                let mut object = parse_bytes(format!("got-{index}.o"), &header).unwrap();
                object_names.start_object();
                object_names.push(name);
                object.symbols.push(Nlist64 {
                    n_strx: 0,
                    n_type: N_EXT
                        | if matches!(index, 1 | 2) {
                            N_SECT
                        } else {
                            N_UNDF
                        },
                    n_sect: 1,
                    n_desc: 0,
                    n_value: index * 8,
                });
                object
                    .sym_sect
                    .push(InputSectionId::from_usize_unchecked(0));
                object.sections.push(MachoSection {
                    segname: "__DATA".into(),
                    sectname: "__data".into(),
                    addr: index * 8,
                    size: 8,
                    offset: 0,
                    align_pow2: 3,
                    flags: 0,
                    relocs: [ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGE21]
                        .into_iter()
                        .flat_map(|kind| [kind; 2])
                        .map(|kind| RelocationInfo {
                            r_address: 0,
                            r_info: (1 << 27) | (2 << 25) | (u32::from(kind) << 28),
                        })
                        .collect(),
                    rewritten: None,
                });
                object
            })
            .collect();
        object_names.finish();
        let globals = [(
            name,
            Def::Section {
                obj: ObjectId::from_usize_unchecked(1),
                sect: InputSectionId::from_usize_unchecked(0),
                value: 8,
            },
        )]
        .into_iter()
        .collect();
        for has_dyld in [false, true] {
            let found = discover(DiscoveryInputs {
                arch: Arch::Arm64,
                has_dyld,
                objects: &objects,
                live: None,
                names: &names,
                object_names: &object_names,
                globals: &globals,
                commons: &FxHashMap::default(),
                import_ordinal: &FxHashMap::default(),
                flat_ok: true,
            });
            assert_eq!(found.local_got_names, [name]);
            assert!(matches!(found.local_got_def.as_slice(),
                [Some(Def::Section { obj, sect, value: 8 })]
                    if obj.index() == 1 && sect.index() == 0));
            if has_dyld {
                assert_eq!(found.tlvp_names, [name]);
                assert!(matches!(found.tlvp_local.as_slice(),
                    [Some(Def::Section { obj, sect, value: 8 })]
                        if obj.index() == 1 && sect.index() == 0));
            } else {
                assert!(found.tlvp_names.is_empty());
            }
            assert!(found.import_all.is_empty());
        }
    }

    #[test]
    fn repeated_names_preserve_each_relocations_import_kind() {
        use bald_macho::{ARM64_RELOC_GOT_LOAD_PAGE21, N_EXT, N_UNDF, Nlist64};

        let mut header = [0u8; 32];
        header[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        header[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        header[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
        let mut object = parse_bytes("import-kinds.o".into(), &header).unwrap();
        let mut names = NameTable::default();
        let ids = [
            "_foreign",
            "_objc_msgSend$selector",
            "_defined",
            "_common",
            "_objc_msgSend",
        ]
        .map(|name| names.intern_unchecked(name.as_bytes()));
        let [foreign, objc, defined, common, msg_send] = ids;
        let mut object_names = ObjectNames::default();
        object_names.start_object();
        for name in ids {
            object_names.push(name);
            object.symbols.push(Nlist64 {
                n_strx: 0,
                n_type: N_UNDF | N_EXT,
                n_sect: 0,
                n_desc: 0,
                n_value: 0,
            });
        }
        object_names.finish();
        // A plain pointer comes first: remembering only its relocation kind
        // would lose the later call/GOT requirements for the same name.
        let relocs = [0, ARM64_RELOC_BRANCH26, ARM64_RELOC_GOT_LOAD_PAGE21]
            .into_iter()
            .flat_map(|kind| {
                (0..4).map(move |symbol| RelocationInfo {
                    r_address: 0,
                    r_info: symbol | (1 << 27) | (3 << 25) | (u32::from(kind) << 28),
                })
            })
            .collect();
        object.sections.push(MachoSection {
            segname: "__DATA".into(),
            sectname: "__data".into(),
            addr: 0,
            size: 8,
            offset: 0,
            align_pow2: 3,
            flags: 0,
            relocs,
            rewritten: None,
        });
        let globals = [(defined, Def::Common { addr: 0 })].into_iter().collect();
        let commons = [(common, (8, 3))].into_iter().collect();
        // Definitions must take precedence even when a dylib exports a name.
        let import_ordinal = [foreign, defined, common, msg_send]
            .map(|name| (name, DylibOrdinal::from_raw(1)))
            .into_iter()
            .collect();
        for flat_ok in [false, true] {
            let found = discover(DiscoveryInputs {
                arch: Arch::Arm64,
                has_dyld: true,
                objects: std::slice::from_ref(&object),
                live: None,
                names: &names,
                object_names: &object_names,
                globals: &globals,
                commons: &commons,
                import_ordinal: &import_ordinal,
                flat_ok,
            });
            assert_eq!(found.stub_names, [foreign]);
            assert_eq!(found.objc_stub_names, [objc]);
            assert_eq!(
                found.got_names,
                if flat_ok {
                    vec![foreign, msg_send, objc]
                } else {
                    vec![foreign, msg_send]
                }
            );
            assert!(found.import_all.contains(&foreign));
            assert!(found.import_all.contains(&msg_send));
            assert_eq!(found.import_all.contains(&objc), flat_ok);
            assert!(!found.import_all.contains(&defined));
            assert!(!found.import_all.contains(&common));
            assert_eq!(found.local_got_names, [defined, common]);
        }
    }

    #[test]
    fn compact_unwind_counts_follow_function_liveness() {
        let mut header = [0u8; 32];
        header[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        header[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        header[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
        let mut object = parse_bytes("unwind-counts.o".into(), &header).unwrap();
        let section = |name: &str, size, flags, relocs| MachoSection {
            segname: "__TEXT".into(),
            sectname: name.into(),
            addr: 0,
            size,
            offset: 0,
            align_pow2: 2,
            flags,
            relocs,
            rewritten: None,
        };
        let local = |offset, ordinal: u32| RelocationInfo {
            r_address: offset,
            r_info: ordinal | (3 << 25),
        };
        object.sections = vec![
            section("__live", 4, S_ATTR_NO_DEAD_STRIP, vec![]),
            section("__dead", 4, 0, vec![]),
            section(
                "__compact_unwind",
                96,
                0,
                // Mostly reverse order, as emitted by Mach-O assemblers,
                // with duplicate offsets appended out of order. The first
                // relocation must win for both live and dead functions.
                // The last record has no function relocation and must be
                // reserved conservatively even with dead stripping enabled.
                vec![
                    local(88, 1),
                    local(56, 2),
                    local(32, 2),
                    local(24, 1),
                    local(0, 1),
                    local(32, 1),
                    local(0, 2),
                    local(1, 2), // not a function field
                ],
            ),
        ];
        let mut objects = [object];
        let names = NameTable::default();
        let mut object_names = ObjectNames::default();
        object_names.start_object();
        object_names.finish();
        // Exercise both sides of the single-record dispatch boundary, plus
        // an empty section and the conservatively retained third record.
        for record_count in (0..=3).rev() {
            let unwind = &mut objects[0].sections[2];
            unwind.size = record_count * 32;
            unwind.relocs.retain(|r| (r.r_address as u64) < unwind.size);
            let live = bald_macho_live::compute(&objects, &[], false);
            let count = record_count as usize;
            let stripped_count = count - usize::from(count >= 2);
            for (filter, expected) in [(None, count), (Some(&live), stripped_count)] {
                let discovery = discover(DiscoveryInputs {
                    arch: Arch::Arm64,
                    has_dyld: false,
                    objects: &objects,
                    live: filter,
                    names: &names,
                    object_names: &object_names,
                    globals: &FxHashMap::default(),
                    commons: &FxHashMap::default(),
                    import_ordinal: &FxHashMap::default(),
                    flat_ok: false,
                });
                assert_eq!(discovery.cu_entry_count, expected);
                assert_eq!(discovery.cu_lsda_count, expected);
            }
        }
    }
}
