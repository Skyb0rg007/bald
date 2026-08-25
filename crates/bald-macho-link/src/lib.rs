//! The Mach-O link driver: lays out segments/sections, gathers
//! imports, rebases, and bind records, and writes executables and
//! dylibs.

//! `__unwind_info` table. Dylibs may themselves import from other dylibs
//! (two-level or flat load-time lookup). Thread-local variables are supported
//! via a `__thread_ptrs` table and `__tlv_bootstrap` binds. Still to come:
//! dyld chained fixups.

use anyhow::{Result, bail};
use rustc_hash::FxHashMap;
use std::path::Path;

use bald_macho::*;
use bald_macho_finish::{FinishInput, finish};
use bald_macho_input::{MachoDylib, MachoObject};
use bald_macho_layout::{ImageLayout, layout as layout_image};
pub use bald_macho_link_util::collect_direct_binds;
use bald_macho_prepare::{Prepared, prepare};

/// Target architecture of the link (all inputs must agree).
pub use bald_macho_core::*;
use bald_macho_reloc::*;
use bald_macho_write::*;

/// Link Mach-O inputs into `output`.
///
/// `phase` is called as each internal stage completes, so `--stats` can report
/// the backend's breakdown. It exists because this path had no instrumentation
/// at all: the `--stats` flag was accepted and silently did nothing here, since
/// the ELF timer is constructed after the Mach-O dispatch has already returned
/// — and this is the backend whose serial stretches most need naming.
pub fn link(
    output: &Path,
    opts: &MachoOpts,
    objects: Vec<MachoObject>,
    dylibs: Vec<MachoDylib>,
    weak_dylibs: &[bool],
    phase: &mut dyn FnMut(&str),
) -> Result<()> {
    let Prepared {
        arch,
        page,
        stub_size,
        bundle,
        dylib,
        dynamic_exe,
        base,
        has_dyld,
        weak_dylib,
        import_ordinal,
        flat_ok,
        objects,
        dylibs,
        folds,
        live,
        mut out_secs,
        placements,
        globals: owned_globals,
        commons: owned_commons,
        alias_common_targets: owned_alias_common_targets,
        weak_imports,
    } = prepare(opts, objects, dylibs, weak_dylibs, phase)?;
    let mut globals: FxHashMap<&[u8], Def> = owned_globals
        .iter()
        .map(|(name, &definition)| (name.as_slice(), definition))
        .collect();
    let commons: FxHashMap<&[u8], (u64, u32)> = owned_commons
        .iter()
        .map(|(name, &shape)| (name.as_slice(), shape))
        .collect();
    let alias_common_targets: FxHashMap<&[u8], &[u8]> = owned_alias_common_targets
        .iter()
        .map(|(alias, target)| (alias.as_slice(), target.as_slice()))
        .collect();
    let import_ord_of = |name: &[u8]| -> Option<i64> {
        import_ordinal.get(name).copied().or(if flat_ok {
            Some(BIND_SPECIAL_DYLIB_FLAT_LOOKUP as i64)
        } else {
            None
        })
    };
    // --- Discover imports and synthesize __stubs / __got. -------------------
    // For a dynamic executable, an undefined external that a dylib exports is
    // an import. How it is referenced decides its machinery: a call needs a
    // stub (which indirects through a GOT slot), a GOT_LOAD needs a GOT slot,
    // and a bare 64-bit pointer is bound in place. Each stub target also gets
    // a GOT slot (that is what the stub loads).
    let mut stub_names: Vec<Vec<u8>> = Vec::new();
    let mut stub_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut objc_stub_names: Vec<Vec<u8>> = Vec::new();
    let mut objc_stub_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut got_names: Vec<Vec<u8>> = Vec::new();
    let mut got_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    // Every referenced import (any ref kind), for the apply pass to recognize.
    let mut import_all: rustc_hash::FxHashSet<Vec<u8>> = rustc_hash::FxHashSet::default();
    let add_got =
        |name: &[u8], got_names: &mut Vec<Vec<u8>>, got_idx: &mut FxHashMap<Vec<u8>, usize>| {
            if !got_idx.contains_key(name) {
                got_idx.insert(name.to_vec(), got_names.len());
                got_names.push(name.to_vec());
            }
        };
    if has_dyld {
        for obj in &objects {
            for sec in &obj.sections {
                for r in &sec.relocs {
                    if !r.is_extern() {
                        continue;
                    }
                    let sym = &obj.symbols[r.symbolnum() as usize];
                    if sym.is_defined_sect() {
                        continue;
                    }
                    let name = obj.sym_name(sym);
                    if commons.contains_key(name) {
                        continue; // a common is defined in __common, not imported
                    }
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
                    if globals.contains_key(name) {
                        continue;
                    }
                    if arch == Arch::Arm64
                        && r.r_type() == ARM64_RELOC_BRANCH26
                        && name.starts_with(b"_objc_msgSend$")
                        && import_ord_of(b"_objc_msgSend").is_some()
                    {
                        if !objc_stub_idx.contains_key(name) {
                            objc_stub_idx.insert(name.to_vec(), objc_stub_names.len());
                            objc_stub_names.push(name.to_vec());
                        }
                        import_all.insert(b"_objc_msgSend".to_vec());
                        add_got(b"_objc_msgSend", &mut got_names, &mut got_idx);
                        continue;
                    }
                    if import_ord_of(name).is_none() {
                        continue;
                    }
                    import_all.insert(name.to_vec());
                    match import_ref_kind(arch, r.r_type()) {
                        Some(ImportRef::Call) => {
                            if !stub_idx.contains_key(name) {
                                stub_idx.insert(name.to_vec(), stub_names.len());
                                stub_names.push(name.to_vec());
                            }
                            add_got(name, &mut got_names, &mut got_idx);
                        }
                        Some(ImportRef::Got) => {
                            add_got(name, &mut got_names, &mut got_idx);
                        }
                        None => {} // UNSIGNED etc: bound directly in place
                    }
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
    let mut local_got_names: Vec<Vec<u8>> = Vec::new();
    // The defining object for a slot whose symbol is not global — the same
    // problem the TLVP table has, and the same remedy. An "external"
    // relocation only means r_symbolnum indexes the symbol table; the symbol
    // it names can still be local, and a local never reaches `globals`. The
    // fill below resolved slots through `globals` alone and silently left
    // those at zero, which is a null pointer in a table whose whole purpose
    // is to be dereferenced.
    let mut local_got_def: Vec<Option<Def>> = Vec::new();
    let mut local_got_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    for (oi, obj) in objects.iter().enumerate() {
        for sec in &obj.sections {
            for r in &sec.relocs {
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
                if !r.is_extern()
                    || !matches!(import_ref_kind(arch, r.r_type()), Some(ImportRef::Got))
                {
                    continue;
                }
                let sym = &obj.symbols[r.symbolnum() as usize];
                let name = obj.sym_name(sym);
                // Anything that is (or will be) an import keeps the import GOT.
                if import_all.contains(name) {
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
                    && !commons.contains_key(name)
                    && !globals.contains_key(name)
                {
                    continue;
                }
                let def = sym.is_defined_sect().then(|| Def::Section {
                    obj: oi,
                    sect: obj.sym_sect[r.symbolnum() as usize] as usize,
                    value: sym.n_value,
                });
                match local_got_idx.get(name) {
                    // Seen only as undefined so far; take the definition.
                    Some(&n) if local_got_def[n].is_none() => local_got_def[n] = def,
                    Some(_) => {}
                    None => {
                        local_got_idx.insert(name.to_vec(), local_got_names.len());
                        local_got_names.push(name.to_vec());
                        local_got_def.push(def);
                    }
                }
            }
        }
    }

    // Compact-unwind personalities (e.g. ___gxx_personality_v0) are referenced
    // through the GOT; discover them and assign a 1-based index. LSDAs are
    // local sections, resolved later.
    let mut pers_names: Vec<Vec<u8>> = Vec::new();
    let mut pers_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    let mut cu_entry_count = 0usize;
    let mut cu_lsda_count = 0usize;
    for (oi, obj) in objects.iter().enumerate() {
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
            let record_live = |at: u64| -> bool {
                let Some(r) = sec.relocs.iter().find(|r| r.r_address as u64 == at) else {
                    return true;
                };
                let ts = if r.is_extern() {
                    let Some(sym) = obj.symbols.get(r.symbolnum() as usize) else {
                        return true;
                    };
                    if !sym.is_defined_sect() {
                        return true;
                    }
                    obj.sym_sect
                        .get(r.symbolnum() as usize)
                        .copied()
                        .unwrap_or(0) as usize
                } else {
                    match (r.symbolnum() as usize).checked_sub(1) {
                        Some(v) => v,
                        None => return true,
                    }
                };
                live.as_ref()
                    .is_none_or(|l| l[oi].get(ts).copied().unwrap_or(true))
            };
            let mut live_records: rustc_hash::FxHashSet<u64> = rustc_hash::FxHashSet::default();
            for k in 0..(sec.size / 32) {
                if record_live(k * 32) {
                    live_records.insert(k * 32);
                    cu_entry_count += 1;
                }
            }
            for r in &sec.relocs {
                let within = (r.r_address as u64) % 32;
                let record = (r.r_address as u64) - within;
                if !live_records.contains(&record) {
                    continue;
                }
                if within == 24 {
                    cu_lsda_count += 1; // lsda field
                } else if within == 16 && r.is_extern() {
                    // personality field: a personality function referenced
                    // through the GOT (imported, or flat for a dylib).
                    let sym = &obj.symbols[r.symbolnum() as usize];
                    let name = obj.sym_name(sym);
                    if !has_dyld || pers_idx.contains_key(name) {
                        continue;
                    }
                    if import_ord_of(name).is_some() {
                        pers_idx.insert(name.to_vec(), pers_names.len());
                        pers_names.push(name.to_vec());
                        add_got(name, &mut got_names, &mut got_idx);
                    } else if sym.is_defined_sect() || globals.contains_key(name) {
                        // Defined in this image rather than imported, which is
                        // where every Rust link lands: _rust_eh_personality
                        // comes out of libstd, not a dylib. Requiring an import
                        // ordinal here left the personality array empty, and an
                        // __unwind_info with no personalities gives the unwinder
                        // nothing to ask about a handler — catch_unwind then
                        // fails phase 1 outright ("failed to initiate panic,
                        // error 3"). The array holds image offsets of pointer
                        // slots, so a local definition still needs one.
                        pers_idx.insert(name.to_vec(), pers_names.len());
                        pers_names.push(name.to_vec());
                        if !local_got_idx.contains_key(name) {
                            local_got_idx.insert(name.to_vec(), local_got_names.len());
                            local_got_names.push(name.to_vec());
                            local_got_def.push(sym.is_defined_sect().then(|| Def::Section {
                                obj: oi,
                                sect: obj.sym_sect[r.symbolnum() as usize] as usize,
                                value: sym.n_value,
                            }));
                        }
                    }
                }
            }
        }
    }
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
    let mut tlvp_names: Vec<Vec<u8>> = Vec::new();
    let mut tlvp_local: Vec<Option<Def>> = Vec::new();
    let mut tlvp_idx: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    if has_dyld {
        for (oi, obj) in objects.iter().enumerate() {
            for sec in &obj.sections {
                for r in &sec.relocs {
                    if r.is_extern() && is_tlvp_reloc(arch, r.r_type()) {
                        let sym = &obj.symbols[r.symbolnum() as usize];
                        let name = obj.sym_name(sym);
                        let def = sym.is_defined_sect().then(|| Def::Section {
                            obj: oi,
                            sect: obj.sym_sect[r.symbolnum() as usize] as usize,
                            value: sym.n_value,
                        });
                        match tlvp_idx.get(name) {
                            // Seen only as undefined so far; take the definition.
                            Some(&n) if tlvp_local[n].is_none() => tlvp_local[n] = def,
                            Some(_) => {}
                            None => {
                                tlvp_idx.insert(name.to_vec(), tlvp_names.len());
                                tlvp_names.push(name.to_vec());
                                tlvp_local.push(def);
                            }
                        }
                    }
                }
            }
        }
    }
    let tlvp_sec = (!tlvp_names.is_empty()).then(|| {
        out_secs.push(OutSec {
            segname: "__DATA".into(),
            sectname: "__thread_ptrs".into(),
            flags: S_THREAD_LOCAL_VARIABLE_POINTERS,
            align_pow2: 3,
            size: (tlvp_names.len() * 8) as u64,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    // -sectcreate sections: contents come from a file rather than from any
    // input object, so they carry no relocations and no symbols. They are
    // ordinary output sections in every other respect.
    let sectcreate_secs: Vec<(usize, &[u8])> = opts
        .sectcreate
        .iter()
        .map(|(seg, sect, data)| {
            out_secs.push(OutSec {
                segname: seg.clone(),
                sectname: sect.clone(),
                flags: S_REGULAR,
                align_pow2: 0,
                size: data.len() as u64,
                addr: 0,
                offset: 0,
                zerofill: false,
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            });
            (out_secs.len() - 1, data.as_slice())
        })
        .collect();

    // -init: run this symbol when the image loads. ld64 records it in
    // `__TEXT,__init_offsets` — 32-bit offsets from the mach header rather
    // than pointers, so the entry needs no rebase and the section can be
    // read-only. dyld runs these exactly as it runs the ones a compiler emits
    // for __attribute__((constructor)), which is how this was checked: the
    // named function has to actually run, not merely be recorded.
    //
    // Laid out here as an ordinary output section; its four bytes are filled
    // in below, once the symbol's address is known.
    let init_sec = opts.init.map(|_| {
        out_secs.push(OutSec {
            segname: "__TEXT".into(),
            sectname: "__init_offsets".into(),
            flags: S_INIT_FUNC_OFFSETS,
            align_pow2: 2,
            size: 4,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    let unwind_size =
        bald_macho_unwind::section_size(cu_entry_count, cu_lsda_count, pers_names.len());
    let unwind_sec = (unwind_size > 0).then(|| {
        out_secs.push(OutSec {
            segname: "__TEXT".into(),
            sectname: "__unwind_info".into(),
            flags: S_REGULAR,
            align_pow2: 2,
            size: unwind_size as u64,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    const OBJC_STUB_SIZE: usize = 32;
    let objc_methname_size: usize = objc_stub_names
        .iter()
        .map(|name| name.len() - b"_objc_msgSend$".len() + 1)
        .sum();
    let mut append_synthetic =
        |segname: &str, sectname: &str, flags: u32, align_pow2: u32, size: u64| {
            if objc_stub_names.is_empty() {
                return (None, 0u64);
            }
            if let Some(index) = out_secs
                .iter()
                .position(|sec| sec.segname == segname && sec.sectname == sectname)
            {
                let base = out_secs[index].size;
                out_secs[index].size += size;
                out_secs[index].flags |= flags;
                out_secs[index].align_pow2 = out_secs[index].align_pow2.max(align_pow2);
                return (Some(index), base);
            }
            out_secs.push(OutSec {
                segname: segname.into(),
                sectname: sectname.into(),
                flags,
                align_pow2,
                size,
                addr: 0,
                offset: 0,
                zerofill: false,
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            });
            (Some(out_secs.len() - 1), 0)
        };
    let (objc_methname_sec, objc_methname_base) = append_synthetic(
        "__TEXT",
        "__objc_methname",
        S_CSTRING_LITERALS,
        0,
        objc_methname_size as u64,
    );
    let (objc_stubs_sec, objc_stubs_base) = append_synthetic(
        "__TEXT",
        "__objc_stubs",
        S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        5,
        (objc_stub_names.len() * OBJC_STUB_SIZE) as u64,
    );
    let (objc_selrefs_sec, objc_selrefs_base) = append_synthetic(
        "__DATA",
        "__objc_selrefs",
        S_LITERAL_POINTERS | S_ATTR_NO_DEAD_STRIP,
        3,
        (objc_stub_names.len() * 8) as u64,
    );

    let stubs_sec = (!stub_names.is_empty()).then(|| {
        out_secs.push(OutSec {
            segname: "__TEXT".into(),
            sectname: "__stubs".into(),
            flags: S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            align_pow2: 2,
            size: (stub_names.len() * stub_size) as u64,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: stub_size as u32,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });
    // Import slots first, then the local ones, so the indirect symbol table
    // (which is a flat parallel array over the section's slots) stays in step.
    let got_slots = got_names.len() + local_got_names.len();
    let got_sec = (got_slots != 0).then(|| {
        out_secs.push(OutSec {
            segname: "__DATA".into(),
            sectname: "__got".into(),
            flags: S_NON_LAZY_SYMBOL_POINTERS,
            align_pow2: 3,
            size: (got_slots * 8) as u64,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    // __DATA,__common (zerofill) for the tentative definitions. Assign each an
    // aligned offset; addresses are resolved once the section has one.
    let mut common_layout: Vec<(&[u8], u64)> = Vec::new(); // (name, offset)
    let common_sec = (!commons.is_empty()).then(|| {
        let mut names: Vec<&[u8]> = commons.keys().copied().collect();
        names.sort();
        let mut size = 0u64;
        let mut max_align = 3u32;
        for name in names {
            let (sz, al) = commons[name];
            let align = 1u64 << al;
            max_align = max_align.max(al);
            size = align_up(size, align);
            common_layout.push((name, size));
            size += sz;
        }
        out_secs.push(OutSec {
            segname: "__DATA".into(),
            sectname: "__common".into(),
            flags: S_ZEROFILL,
            align_pow2: max_align,
            size,
            addr: 0,
            offset: 0,
            zerofill: true,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        });
        out_secs.len() - 1
    });

    let ImageLayout {
        text_out,
        data_out,
        install_name,
        sizeofcmds,
        arm64e,
        chained,
        text_vmsize,
        text_filesize,
        data_vmaddr,
        data_vmsize,
        data_fileoff,
        data_segs,
        linkedit_fileoff,
    } = layout_image(
        output,
        opts,
        &objects,
        &dylibs,
        &mut out_secs,
        arch,
        page,
        base,
        dylib,
        bundle,
        dynamic_exe,
        has_dyld,
    );
    // --- Stub / GOT addresses and the import→address maps. -----------------
    let stubs_addr = stubs_sec.map(|i| out_secs[i].addr).unwrap_or(0);
    let objc_stubs_addr = objc_stubs_sec
        .map(|i| out_secs[i].addr + objc_stubs_base)
        .unwrap_or(0);
    let got_addr = got_sec.map(|i| out_secs[i].addr).unwrap_or(0);
    let mut imports = Imports::default();
    for (n, name) in stub_names.iter().enumerate() {
        imports
            .stub
            .insert(name.clone(), stubs_addr + (n * stub_size) as u64);
    }
    for (n, name) in objc_stub_names.iter().enumerate() {
        imports
            .objc_stub
            .insert(name.clone(), objc_stubs_addr + (n * OBJC_STUB_SIZE) as u64);
    }
    for (n, name) in got_names.iter().enumerate() {
        imports.got.insert(name.clone(), got_addr + (n * 8) as u64);
    }
    // Local slots follow the import slots in the same section.
    let local_got_base = got_addr + (got_names.len() * 8) as u64;
    for (n, name) in local_got_names.iter().enumerate() {
        imports
            .local_got
            .insert(name.clone(), local_got_base + (n * 8) as u64);
    }
    let tlvp_addr = tlvp_sec.map(|i| out_secs[i].addr).unwrap_or(0);
    for (n, name) in tlvp_names.iter().enumerate() {
        imports.tlv.insert(name.clone(), tlvp_addr + (n * 8) as u64);
    }
    imports.names = import_all;

    // Common symbols are now defined at their __common address. Record their
    // (name, address, section number) for the symbol table / exports too.
    // Section numbers are positions in the order the segments emit their
    // sections, which is these two lists back to back.
    let sec_order: Vec<usize> = text_out.iter().chain(data_out.iter()).copied().collect();
    let mut common_syms: Vec<(Vec<u8>, u64, u8)> = Vec::new();
    if let Some(cs) = common_sec {
        let base_addr = out_secs[cs].addr;
        let nsect = out_sec_number(&sec_order, cs) as u8;
        for (name, off) in &common_layout {
            let addr = base_addr + off;
            globals.insert(*name, Def::Common { addr });
            common_syms.push((name.to_vec(), addr, nsect));
        }
    }
    for (alias, target) in alias_common_targets {
        let Some(Def::Common { addr }) = globals.get(&target).copied() else {
            unreachable!("resolved common alias has no allocated target")
        };
        globals.insert(alias, Def::Common { addr });
    }

    // --- Resolve the entry symbol (executables only). ----------------------
    let entry_addr = if dylib {
        0
    } else {
        // Try `_<entry>`, then the Mach-O convention `_main`, then bare names.
        let candidates = [
            format!("_{}", opts.entry),
            "_main".to_string(),
            opts.entry.to_string(),
            "main".to_string(),
        ];
        let entry_def = candidates
            .iter()
            .find_map(|c| globals.get(c.as_bytes()))
            .copied()
            .ok_or_else(|| anyhow::anyhow!("entry symbol `{}` (or _main) not found", opts.entry))?;
        final_addr(&out_secs, &placements, &objects, entry_def)
    };

    // --- Build the output image. -------------------------------------------
    // Backstop against a malformed object whose section sizes inflate the
    // computed image past anything real: a huge value would either abort on a
    // multi-terabyte allocation or stall for seconds zero-filling the buffer.
    // 512 MiB is far beyond any debug-build link this linker targets, and small
    // enough that the buffer allocation can never itself stall.
    if linkedit_fileoff > (512u64 << 20) {
        bail!("output image size {linkedit_fileoff} is implausibly large (malformed input?)");
    }
    let total_file = align_up(linkedit_fileoff, page);
    let mut out = vec![0u8; total_file as usize];

    // Copy section contents into place.
    for os in &out_secs {
        if os.zerofill {
            continue;
        }
        for &(oi, si, off) in &os.parts {
            let sec = &objects[oi].sections[si];
            let bytes = objects[oi].section_bytes(sec);
            let dst = os.offset as usize + off as usize;
            out[dst..dst + bytes.len()].copy_from_slice(bytes);
        }
    }

    for &(si, data) in &sectcreate_secs {
        let at = out_secs[si].offset as usize;
        out[at..at + data.len()].copy_from_slice(data);
    }

    if let (Some(si), Some(name)) = (init_sec, opts.init) {
        let addr = match globals.get(name.as_bytes()) {
            Some(&Def::Section { obj, sect, value }) => placements[obj][sect].map(|p| {
                out_secs[p.out_sec].addr + p.offset + (value - objects[obj].sections[sect].addr)
            }),
            Some(&Def::Common { addr }) => Some(addr),
            None => None,
        };
        // Refusing beats emitting an initialiser that jumps to zero, and ld64
        // reports the same thing ("Undefined symbols ... referenced from:
        // -init").
        let Some(addr) = addr else {
            bail!("-init symbol `{name}` is not defined in this link");
        };
        let at = out_secs[si].offset as usize;
        write32(&mut out[..], at, (addr - base) as u32);
    }

    let mut local_got_rebases: Vec<u64> = Vec::new();

    // Emit stub entries (arm64: adrp x16, got@page; ldr x16, [x16, off]; br x16).
    if let Some(si) = stubs_sec {
        let base_off = out_secs[si].offset as u64;
        for (n, name) in stub_names.iter().enumerate() {
            let stub_at = stubs_addr + (n * stub_size) as u64;
            let slot = imports.got[name];
            let field = (base_off + (n * stub_size) as u64) as usize;
            write_stub(&mut out, arch, field, stub_at, slot);
        }
    }

    if let (Some(mi), Some(si), Some(ri)) = (objc_methname_sec, objc_stubs_sec, objc_selrefs_sec) {
        let mut meth_offset = 0usize;
        for (n, name) in objc_stub_names.iter().enumerate() {
            let selector = &name[b"_objc_msgSend$".len()..];
            let meth_field =
                out_secs[mi].offset as usize + objc_methname_base as usize + meth_offset;
            out[meth_field..meth_field + selector.len()].copy_from_slice(selector);

            let meth_addr = out_secs[mi].addr + objc_methname_base + meth_offset as u64;
            let selref_addr = out_secs[ri].addr + objc_selrefs_base + (n * 8) as u64;
            let selref_field = out_secs[ri].offset as usize + objc_selrefs_base as usize + n * 8;
            out[selref_field..selref_field + 8].copy_from_slice(&meth_addr.to_le_bytes());
            local_got_rebases.push(selref_addr);

            let stub_addr = objc_stubs_addr + (n * OBJC_STUB_SIZE) as u64;
            let stub_field =
                out_secs[si].offset as usize + objc_stubs_base as usize + n * OBJC_STUB_SIZE;
            write_objc_stub(
                &mut out,
                stub_field,
                stub_addr,
                selref_addr,
                imports.got[b"_objc_msgSend".as_slice()],
            );
            meth_offset += selector.len() + 1;
        }
    }

    // Fill the local GOT slots with their symbols' linked addresses. Like the
    // __thread_ptrs slots below they hold in-image pointers, so each one needs
    // a rebase — dyld has nothing to bind here.
    if let Some(gi) = got_sec {
        let base_off = out_secs[gi].offset as u64 + (got_names.len() * 8) as u64;
        for (n, name) in local_got_names.iter().enumerate() {
            let Some(def) = globals.get(name.as_slice()).copied().or(local_got_def[n]) else {
                continue;
            };
            let addr = final_addr(&out_secs, &placements, &objects, def);
            let field = (base_off + (n * 8) as u64) as usize;
            out[field..field + 8].copy_from_slice(&addr.to_le_bytes());
            local_got_rebases.push(local_got_base + (n * 8) as u64);
        }
    }

    // Fill __thread_ptrs slots with their TLV descriptor addresses, and record
    // the slot locations to rebase (they hold in-image pointers).
    let mut tlvp_rebases: Vec<(u64, u64)> = Vec::new(); // (slot file offset, slot vmaddr)
    // (slot index, symbol) for thread-locals imported from another image.
    let mut tlvp_imports: Vec<(usize, Vec<u8>)> = Vec::new();
    if let Some(ti) = tlvp_sec {
        let base_off = out_secs[ti].offset as u64;
        let base_addr = out_secs[ti].addr;
        for (n, name) in tlvp_names.iter().enumerate() {
            let field = (base_off + (n * 8) as u64) as usize;
            // Exported definition first, then the object-local one recorded
            // when the slot was allocated. A slot left at zero is a null
            // descriptor: dyld loads it, calls through it, and the process
            // dies on the first access to that variable.
            if let Some(def) = globals.get(name.as_slice()).copied().or(tlvp_local[n]) {
                let addr = final_addr(&out_secs, &placements, &objects, def);
                out[field..field + 8].copy_from_slice(&addr.to_le_bytes());
                tlvp_rebases.push((field as u64, base_addr + (n * 8) as u64));
            } else if import_ord_of(name).is_some() {
                // A thread-local defined in ANOTHER image. There is no address
                // to write and nothing to rebase: dyld has to bind the slot to
                // the descriptor over there, and the export is flagged
                // per-thread so it knows what that means. Leaving it out is
                // what the comment above warns of — the slot stays null, dyld
                // calls through it, and the process dies on the first access.
                tlvp_imports.push((n, name.clone()));
            }
        }
    }

    phase("macho-layout");
    finish(FinishInput {
        output,
        opts,
        phase,
        objects: &objects,
        dylibs: &dylibs,
        weak_dylib,
        arch,
        dylib,
        dynamic_exe,
        has_dyld,
        base,
        page,
        arm64e,
        chained,
        out,
        out_secs,
        placements: &placements,
        folds: &folds,
        globals: &globals,
        imports,
        import_ordinal: &import_ordinal,
        flat_ok,
        weak_imports: &weak_imports,
        common_syms,
        local_got_names: &local_got_names,
        local_got_rebases,
        tlvp_rebases,
        tlvp_imports,
        tlvp_names: &tlvp_names,
        tlvp_sec,
        unwind_sec,
        pers_idx: &pers_idx,
        stub_names: &stub_names,
        stubs_sec,
        got_names: &got_names,
        got_sec,
        got_addr,
        tlvp_addr,
        install_name,
        sizeofcmds,
        text_out,
        data_out,
        sec_order,
        entry_addr,
        text_filesize,
        text_vmsize,
        data_fileoff,
        data_vmaddr,
        data_vmsize,
        data_segs,
        linkedit_fileoff,
        bundle,
    })
}
