use anyhow::{Result, bail};
use bald_macho::*;
use bald_macho_core::*;
use bald_macho_dyld as macho_dyld;
use bald_macho_dyld::{Bind, Export, Rebase};
use bald_macho_input::{MachoDylib, MachoObject};
use bald_macho_link_util::{
    RebaseInputs, collect_direct_binds, collect_rebases, find_uuid_field, image_digest,
    write_executable,
};
use bald_macho_map::{MapInputs, render_map};
use bald_macho_reloc::*;
use bald_macho_write::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;

pub struct FinishInput<'a, 'names> {
    pub context: FinishContext<'a, 'names>,
    pub config: FinishConfig,
    pub fixups: FinishFixups,
    pub image: FinishImage,
}

pub struct FinishContext<'a, 'names> {
    pub output: &'a Path,
    pub opts: &'a MachoOpts<'a>,
    pub phase: &'a mut dyn FnMut(&str),
    pub objects: &'a [MachoObject],
    pub dylibs: &'a [MachoDylib],
    pub placements: &'a [Vec<Option<Placement>>],
    pub folds: &'a bald_macho_icf::Folds,
    pub globals: &'a FxHashMap<&'names [u8], Def>,
    pub import_ordinal: &'a FxHashMap<Vec<u8>, i64>,
    pub weak_imports: &'a FxHashSet<Vec<u8>>,
    pub local_got_names: &'a [Vec<u8>],
    pub tlvp_names: &'a [Vec<u8>],
    pub pers_idx: &'a FxHashMap<Vec<u8>, usize>,
    pub stub_names: &'a [Vec<u8>],
    pub got_names: &'a [Vec<u8>],
}

pub struct FinishConfig {
    pub arch: Arch,
    pub dylib: bool,
    pub dynamic_exe: bool,
    pub has_dyld: bool,
    pub base: u64,
    pub page: u64,
    pub arm64e: bool,
    pub chained: bool,
    pub flat_ok: bool,
    pub install_name: String,
    pub sizeofcmds: u32,
    pub bundle: bool,
    pub weak_dylib: Vec<bool>,
}

pub struct FinishFixups {
    pub imports: Imports,
    pub common_syms: Vec<(Vec<u8>, u64, u8)>,
    pub local_got_rebases: Vec<u64>,
    pub tlvp_rebases: Vec<(u64, u64)>,
    pub tlvp_imports: Vec<(usize, Vec<u8>)>,
    pub tlvp_sec: Option<usize>,
    pub unwind_sec: Option<usize>,
    pub stubs_sec: Option<usize>,
    pub got_sec: Option<usize>,
    pub got_addr: u64,
    pub tlvp_addr: u64,
}

pub struct FinishImage {
    pub out: Vec<u8>,
    pub out_secs: Vec<OutSec>,
    pub text_out: Vec<usize>,
    pub data_out: Vec<usize>,
    pub sec_order: Vec<usize>,
    pub entry_addr: u64,
    pub text_filesize: u64,
    pub text_vmsize: u64,
    pub data_fileoff: u64,
    pub data_vmaddr: u64,
    pub data_vmsize: u64,
    pub data_segs: Vec<SegOut>,
    pub linkedit_fileoff: u64,
}

pub fn finish(input: FinishInput<'_, '_>) -> Result<()> {
    let FinishInput {
        context:
            FinishContext {
                output,
                opts,
                phase,
                objects,
                dylibs,
                placements,
                folds,
                globals,
                import_ordinal,
                weak_imports,
                local_got_names,
                tlvp_names,
                pers_idx,
                stub_names,
                got_names,
            },
        config:
            FinishConfig {
                arch,
                dylib,
                dynamic_exe,
                has_dyld,
                base,
                page,
                arm64e,
                chained,
                flat_ok,
                install_name,
                sizeofcmds,
                bundle,
                weak_dylib,
            },
        fixups:
            FinishFixups {
                imports,
                common_syms,
                local_got_rebases,
                tlvp_rebases,
                tlvp_imports,
                tlvp_sec,
                unwind_sec,
                stubs_sec,
                got_sec,
                got_addr,
                tlvp_addr,
            },
        image:
            FinishImage {
                mut out,
                mut out_secs,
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
            },
    } = input;
    let import_ord_of = |name: &[u8]| {
        import_ordinal.get(name).copied().or(if flat_ok {
            Some(BIND_SPECIAL_DYLIB_FLAT_LOOKUP as i64)
        } else {
            None
        })
    };
    // Apply relocations, in PARALLEL.
    //
    // Each input section patches only its own slot in the output, so the
    // writes are disjoint and a raw-pointer view can hand every job the whole
    // slice — the same argument the ELF writer's shared view rests on.
    //
    // Note this is NOT the section copy, which measured 8.9% SLOWER when
    // parallelised (round 158): that one runs over a FRESH buffer, and its
    // cost is page faults, which serialise in the kernel no matter how many
    // threads touch them. By the time relocations run, the copy has already
    // faulted every page in, so this phase is doing arithmetic over resident
    // memory and has nothing to serialise on.
    {
        use rayon::prelude::*;
        let view = bald_output_view::SharedOutput::new(&mut out);
        let view = &view;
        // Built with plain loops: a `move` closure over `placements`/`out_secs`
        // would try to take them by value.
        let mut jobs: Vec<(usize, usize, Placement)> = Vec::new();
        for (oi, obj) in objects.iter().enumerate() {
            for (si, sec) in obj.sections.iter().enumerate() {
                let Some(pl) = placements[oi][si] else {
                    continue;
                };
                if out_secs[pl.out_sec].zerofill || sec.relocs.is_empty() {
                    continue;
                }
                // A folded atom shares its representative's placement, so
                // relocating it would patch the SAME bytes a second time.
                // The results agree — that is what folding proved — but a
                // pcrel field is computed from its own site, and two jobs
                // writing one range is exactly the aliasing the parallel
                // apply below assumes cannot happen.
                if folds.contains_key(&(oi, si)) {
                    continue;
                }
                jobs.push((oi, si, pl));
            }
        }
        let reloc_context = RelocContext {
            out_secs: &out_secs,
            placements,
            objects,
            globals,
            imports: &imports,
        };
        jobs.into_par_iter()
            .try_for_each(|(oi, si, pl)| -> Result<()> {
                // SAFETY: this job owns `pl`'s range; no other job overlaps it.
                let (ptr, len) = view.raw_parts();
                let out = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
                match arch {
                    Arch::Arm64 => apply_relocs_arm64(out, &reloc_context, oi, si, pl),
                    Arch::X86_64 => apply_relocs_x86_64(out, &reloc_context, oi, si, pl),
                }
            })?;
    }

    if opts.optimize_hints && arch == Arch::Arm64 {
        apply_optimization_hints_arm64(&mut out, &out_secs, placements, objects);
    }

    // Rewrite each thread-local descriptor's third word from an ADDRESS to an
    // OFFSET within the thread-local region.
    //
    // A tlv_descriptor is { thunk, key, offset }. The relocation on that third
    // field names the thread-local's symbol, so applying it normally leaves
    // the variable's linked address there — and dyld reads it as an offset
    // into a region that is only a few bytes long, refusing to load the image:
    //
    //   dyld: malformed thread-local, offset=0x104670010 is larger than
    //         total size=0x4
    //
    // ld64 stores 0 for the first variable in the region. The region begins at
    // the first thread-local data section (__thread_data, or __thread_bss when
    // there is no initialised data), and the descriptors are the only place
    // this conversion applies.
    if let Some(vi) = out_secs
        .iter()
        .position(|s| s.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES)
    {
        // dyld takes the region as the single span from the lowest to the
        // highest thread-local data section, so an offset is just the distance
        // from that base. The section ordering above is what makes the span
        // hold nothing else; check it here rather than trust it, because the
        // failure is silent — the image loads and every variable past the gap
        // reads a neighbour's bytes.
        let tls: Vec<(u64, u64)> = out_secs
            .iter()
            .filter(|s| {
                matches!(
                    s.flags & SECTION_TYPE,
                    S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
                )
            })
            .map(|s| (s.addr, s.size))
            .collect();
        if let Some(tls_base) = tls.iter().map(|&(a, _)| a).min() {
            let end = tls.iter().map(|&(a, sz)| a + sz).max().unwrap();
            // What must hold is that nothing FOREIGN sits in the span, not
            // that the sizes add up exactly.
            //
            // This used to demand the latter, and a real C++ link failed on
            // it: 0x45 bytes of span against 0x41 bytes of sections, four
            // bytes of alignment padding between __thread_data and
            // __thread_bss. That padding is harmless — dyld copies
            // [tls_base, end) as the template and every descriptor's offset
            // is measured from tls_base, so the gap costs four bytes per
            // thread and nothing else. Rejecting it turned a legal layout
            // (any two thread-locals whose alignments differ) into a failed
            // link.
            //
            // A section that is NOT thread-local landing inside the span is
            // the actual bug the check exists for — __thread_vars among the
            // data, say — because then a variable past it reads a
            // neighbour's bytes, and the image still loads.
            if let Some(bad) = out_secs.iter().find(|s| {
                s.size > 0
                    && !matches!(
                        s.flags & SECTION_TYPE,
                        S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
                    )
                    && s.addr < end
                    && s.addr + s.size > tls_base
            }) {
                bail!(
                    "{},{} lies inside the thread-local span {:#x}..{:#x} — dyld copies \
                     that span into every thread's TLS block, so a variable past it \
                     would read this section's bytes",
                    bad.segname,
                    bad.sectname,
                    tls_base,
                    end
                );
            }
            let off = out_secs[vi].offset as usize;
            let size = out_secs[vi].size as usize;
            // 3 pointer-sized words per descriptor; the offset is the third.
            for d in (0..size).step_by(24) {
                let f = off + d + 16;
                if f + 8 > off + size {
                    break;
                }
                let v = u64::from_le_bytes(out[f..f + 8].try_into().unwrap());
                // Only convert a real in-image address; a 0 is already relative.
                if v >= tls_base && v < end {
                    out[f..f + 8].copy_from_slice(&(v - tls_base).to_le_bytes());
                }
            }
        }
    }

    phase("macho-relocate");
    // Build __TEXT,__unwind_info from the objects' __compact_unwind records.
    if let Some(ui) = unwind_sec {
        // Where each function's FDE ended up, for the DWARF-mode entries.
        // Read from the OUTPUT section: pc_begin is only meaningful once the
        // eh_frame relocations have been applied, which happened above.
        let fde_at: FxHashMap<u64, u32> = out_secs
            .iter()
            .find(|s| s.sectname == "__eh_frame" && !s.zerofill)
            .map(|s| {
                let (o, n) = (s.offset as usize, s.size as usize);
                bald_macho_unwind::fde_offsets(&out[o..o + n], s.addr)
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default();
        write_unwind_info(
            &mut out,
            &UnwindInfoInputs {
                unwind_sec: ui,
                out_secs: &out_secs,
                placements,
                objects,
                imports: &imports,
                personality_indices: pers_idx,
                fde_offsets: &fde_at,
                base,
            },
        )?;
    }

    phase("macho-unwind");
    // --- __LINKEDIT: dyld metadata, then symbol/string/indirect tables. -----
    // Segment index in emission order: a dylib has no __PAGEZERO.
    let text_seg_idx = if dylib { 0u8 } else { 1 };
    // Which segment holds an address, and where that segment starts. Rebases
    // and binds name a segment by INDEX and an offset within it, and with
    // more than one data segment "the one after __TEXT" is no longer the
    // answer — the GOT in particular now lives in __DATA_CONST.
    let seg_of = |addr: u64| -> (u8, u64) {
        for (k, sg) in data_segs.iter().enumerate() {
            if addr >= sg.vmaddr && addr < sg.vmaddr + sg.vmsize {
                return (text_seg_idx + 1 + k as u8, sg.vmaddr);
            }
        }
        // Not in a data segment: __TEXT, which holds no fixed-up pointers.
        (text_seg_idx, base)
    };
    // Ordinal for every referenced import (its dylib, or flat lookup).
    let import_set: FxHashMap<Vec<u8>, i64> = imports
        .names
        .iter()
        .map(|n| {
            (
                n.clone(),
                import_ord_of(n).unwrap_or(BIND_SPECIAL_DYLIB_FLAT_LOOKUP as i64),
            )
        })
        .collect();

    let mut rebase_blob = Vec::new();
    let mut bind_blob = Vec::new();
    let mut export_blob = Vec::new();
    let mut chained_blob = Vec::new();
    // Function starts: every symbol that begins code, as image-relative
    // offsets. Taken from the INPUT symbol tables rather than the output one,
    // because locals belong here too — the table exists to symbolicate a
    // stripped image, where the symbol table is gone. `L`-prefixed names are
    // assembler temporaries (jump-table labels and the like), not functions.
    let mut func_starts: Vec<u64> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let sect = obj.sym_sect[syi] as usize;
            let Some(pl) = placements[oi].get(sect).copied().flatten() else {
                continue;
            };
            if out_secs[pl.out_sec].flags & S_ATTR_PURE_INSTRUCTIONS == 0 {
                continue;
            }
            if obj.sym_name(sym).starts_with(b"L") {
                continue;
            }
            let in_sec = &obj.sections[sect];
            let addr = out_secs[pl.out_sec].addr + pl.offset + (sym.n_value - in_sec.addr);
            func_starts.push(addr - base);
        }
    }
    let func_starts_blob = macho_dyld::encode_function_starts(func_starts);
    // The fixup SITES, kept whichever encoding is used: the classic opcode
    // streams and the chained-fixup chain are two renderings of the same list.
    let mut all_rebases: Vec<Rebase> = Vec::new();
    let mut all_binds: Vec<Bind> = Vec::new();
    // Ordered undefined imports for the symbol table (stubs, then GOT-only,
    // then direct binds) so the indirect table can reference them by index.
    let mut import_syms: Vec<Vec<u8>> = Vec::new();
    let mut import_seen: FxHashMap<Vec<u8>, ()> = FxHashMap::default();
    let push_import = |name: &[u8], v: &mut Vec<Vec<u8>>, seen: &mut FxHashMap<Vec<u8>, ()>| {
        if seen.insert(name.to_vec(), ()).is_none() {
            v.push(name.to_vec());
        }
    };

    if dylib || dynamic_exe {
        // Rebase internal absolute pointers (both dylibs and PIE executables).
        let mut rebases = collect_rebases(&RebaseInputs {
            out_sections: &out_secs,
            placements,
            objects,
            imports: &import_set,
            text_segment_index: text_seg_idx,
            data_segments: &data_segs,
            image_base: base,
            text_vmsize,
        })?;
        // __thread_ptrs slots hold in-image descriptor addresses too.
        for &(_, slot_addr) in &tlvp_rebases {
            let (sg, sg_base) = seg_of(slot_addr);
            rebases.push(Rebase {
                seg: sg,
                seg_off: slot_addr - sg_base,
                auth: None,
            });
        }
        for &slot_addr in &local_got_rebases {
            let (sg, sg_base) = seg_of(slot_addr);
            rebases.push(Rebase {
                seg: sg,
                seg_off: slot_addr - sg_base,
                auth: None,
            });
        }
        all_rebases = rebases.clone();
        if !chained {
            rebase_blob = macho_dyld::encode_rebase(rebases);
        }
    }
    if dylib {
        // Export every defined external symbol (image-relative address).
        let mut exports: Vec<Export> = Vec::new();
        for (oi, obj) in objects.iter().enumerate() {
            for (syi, sym) in obj.symbols.iter().enumerate() {
                if sym.is_stab() || !sym.is_ext() || !sym.is_defined_sect() || sym.is_private_ext()
                {
                    continue;
                }
                let sect = obj.sym_sect[syi] as usize;
                let Some(pl) = placements[oi].get(sect).copied().flatten() else {
                    continue;
                };
                let in_sec = &objects[oi].sections[sect];
                let addr = out_secs[pl.out_sec].addr + pl.offset + (sym.n_value - in_sec.addr);
                exports.push(Export {
                    name: obj.sym_name(sym).to_vec(),
                    addr: addr - base,
                    weak: sym.is_weak_def(),
                });
            }
        }
        // Common symbols are exported too.
        for (name, addr, _) in &common_syms {
            exports.push(Export {
                name: name.clone(),
                addr: addr - base,
                weak: false,
            });
        }
        // -alias names must be in the trie too, or dlsym cannot find them:
        // the symbol table entry alone is what `nm` shows, the trie is what
        // dyld binds and looks up against.
        for (real, as_name) in opts.aliases {
            if let Some(&def) = globals.get(real.as_bytes()) {
                let addr = final_addr(&out_secs, placements, objects, def);
                exports.push(Export {
                    name: as_name.as_bytes().to_vec(),
                    addr: addr - base,
                    weak: false,
                });
            }
        }
        // -exported_symbols_list restricts the trie to the named symbols.
        // A trailing `*` is a prefix wildcard, which is how ld64 reads it.
        if let Some(list) = opts.exported_symbols {
            exports.retain(|e| {
                let name = std::str::from_utf8(&e.name).unwrap_or_default();
                list.iter().any(|pat| match pat.strip_suffix('*') {
                    Some(prefix) => name.starts_with(prefix),
                    None => name == pat,
                })
            });
        }
        // ...and -unexported_symbols_list takes them back out.
        if let Some(list) = opts.unexported_symbols {
            exports.retain(|e| {
                let name = std::str::from_utf8(&e.name).unwrap_or_default();
                !list.iter().any(|pat| match pat.strip_suffix('*') {
                    Some(prefix) => name.starts_with(prefix),
                    None => name == pat,
                })
            });
        }
        export_blob = macho_dyld::encode_exports(exports);
    }
    if has_dyld {
        // Binds: one per GOT slot, then direct 64-bit pointer imports. The GOT
        // slots precede the direct binds so the indirect table matches.
        let mut binds: Vec<Bind> = Vec::new();
        for (n, name) in got_names.iter().enumerate() {
            push_import(name, &mut import_syms, &mut import_seen);
            binds.push(Bind {
                seg: seg_of(got_addr + (n * 8) as u64).0,
                seg_off: (got_addr + (n * 8) as u64) - seg_of(got_addr + (n * 8) as u64).1,
                auth: None,
                dylib_ordinal: import_set.get(name).copied().unwrap_or(0),
                name: name.clone(),
                addend: 0,
                weak: weak_imports.contains(name),
            });
        }
        // Imported thread-local descriptors: one bind per __thread_ptrs slot.
        for (n, name) in &tlvp_imports {
            push_import(name, &mut import_syms, &mut import_seen);
            binds.push(Bind {
                seg: seg_of(tlvp_addr + (*n * 8) as u64).0,
                seg_off: (tlvp_addr + (*n * 8) as u64) - seg_of(tlvp_addr + (*n * 8) as u64).1,
                auth: None,
                dylib_ordinal: import_set.get(name).copied().unwrap_or(0),
                name: name.clone(),
                addend: 0,
                weak: weak_imports.contains(name),
            });
        }
        for (di, direct) in collect_direct_binds(
            &out_secs,
            placements,
            objects,
            &import_set,
            text_seg_idx,
            &data_segs,
            weak_imports,
        )?
        .into_iter()
        .enumerate()
        {
            let _ = di;
            push_import(&direct.name, &mut import_syms, &mut import_seen);
            binds.push(direct);
        }
        all_binds = binds.clone();
        if !chained {
            bind_blob = macho_dyld::encode_bind(&binds);
        }
    }

    // --- chained fixups ----------------------------------------------------
    //
    // Same sites, different rendering: instead of an opcode program telling
    // dyld where to write, each slot carries its own packed record and a
    // `next` stride to the following fixup on its page. Writing the chain
    // OVERWRITES the slot, so this must come after every other writer — the
    // packed value replaces the address that was there, and for a rebase that
    // address is where the target is read from.
    if chained {
        use macho_dyld::chained::{Fixup, FixupKind, Import, SegmentSpan};
        let mut imports: Vec<Import> = Vec::new();
        let mut import_ix: FxHashMap<Vec<u8>, u32> = FxHashMap::default();
        let mut fixups: Vec<Fixup> = Vec::new();
        // A rebase or bind names its segment by INDEX and an offset within
        // it, so turning one back into an image address has to go through the
        // segment it names. Assuming the first data segment was correct only
        // while there was one; with __DATA_CONST split out it silently placed
        // every __DATA fixup a segment early, which is a wrong address the
        // chained-fixup writer then dutifully records.
        let seg_addr = |seg: u8| -> (u64, u64) {
            let k = (seg as usize).saturating_sub(text_seg_idx as usize + 1);
            match data_segs.get(k) {
                Some(sg) => (sg.vmaddr, sg.fileoff),
                None => (data_vmaddr, data_fileoff),
            }
        };
        for b in &all_binds {
            let ix = *import_ix.entry(b.name.clone()).or_insert_with(|| {
                imports.push(Import {
                    name: b.name.clone(),
                    lib_ordinal: b.dylib_ordinal,
                    weak: b.weak,
                });
                (imports.len() - 1) as u32
            });
            fixups.push(Fixup {
                offset: seg_addr(b.seg).0 + b.seg_off - base,
                kind: FixupKind::Bind {
                    import: ix,
                    addend: b.addend,
                },
                auth: b.auth,
            });
        }
        for r in &all_rebases {
            // The slot still holds the absolute address the earlier writers
            // put there; the chained record wants it as a runtime offset.
            let (sg_vmaddr, sg_fileoff) = seg_addr(r.seg);
            let file_at = (sg_fileoff + r.seg_off) as usize;
            let cur = u64::from_le_bytes(out[file_at..file_at + 8].try_into().unwrap());
            fixups.push(Fixup {
                offset: sg_vmaddr + r.seg_off - base,
                kind: FixupKind::Rebase {
                    target: cur.saturating_sub(base),
                },
                auth: r.auth,
            });
        }
        // Segments in load-command order. __PAGEZERO is given a zero span: it
        // is unmapped and can hold no fixups, and its real size (4 GiB) would
        // otherwise allocate a page-start entry per page for nothing.
        let mut spans: Vec<SegmentSpan> = Vec::new();
        if !dylib {
            spans.push(SegmentSpan { offset: 0, size: 0 }); // __PAGEZERO
        }
        spans.push(SegmentSpan {
            offset: 0,
            size: text_vmsize,
        });
        for sg in &data_segs {
            spans.push(SegmentSpan {
                offset: sg.vmaddr - base,
                size: sg.vmsize,
            });
        }
        // __LINKEDIT gets a zero span for the same reason as __PAGEZERO: it
        // holds metadata, never a fixed-up pointer. Its entry still has to
        // exist, because dyld walks seg_info_offset[] parallel to the segment
        // load commands.
        spans.push(SegmentSpan {
            offset: (data_vmaddr - base) + data_vmsize,
            size: 0,
        });
        chained_blob =
            macho_dyld::chained::build(&mut out, &spans, &mut fixups, &imports, page, arm64e)
                .map_err(anyhow::Error::msg)?;
    }

    phase("macho-blobs");
    // Symbol table: defined externals, then undefined imports (contiguous for
    // the dysymtab index ranges). The indirect table references imports by
    // their symtab index.
    let BuiltSymtab {
        nlists,
        strtab,
        import_index,
        nlocal,
        ndef,
    } = build_symtab(&SymtabInputs {
        out_secs: &out_secs,
        sec_order: &sec_order,
        placements,
        objects,
        common_syms: &common_syms,
        import_syms: &import_syms,
        import_ordinal: &import_set,
        globals,
        dylib,
        base,
        discard_locals: opts.discard_locals,
        debug_map: !opts.strip_debug,
        exported: opts.exported_symbols,
        unexported: opts.unexported_symbols,
        aliases: opts.aliases,
    });

    // -map: written from here because this is the only place that has the
    // inputs, the final addresses and the placements at once.
    if let Some(path) = opts.map_file {
        let text = render_map(&MapInputs {
            output,
            arch,
            objects,
            dylibs,
            out_secs: &out_secs,
            sec_order: &sec_order,
            placements,
            common_syms: &common_syms,
        });
        std::fs::write(path, text)
            .map_err(|e| anyhow::anyhow!("cannot write map file {}: {e}", path.display()))?;
    }
    let symtab_bytes: &[u8] = bytemuck::cast_slice(&nlists);

    phase("macho-symtab");
    // Indirect symbol table: __stubs entries (in stub order), then __got.
    let mut indirect: Vec<u32> = Vec::new();
    if stubs_sec.is_some() {
        for name in stub_names {
            indirect.push(import_index[name]);
        }
    }
    if got_sec.is_some() {
        for name in got_names {
            indirect.push(import_index[name]);
        }
        // The indirect table has one entry per slot in the section, so the
        // local slots need entries too — but they name no undefined symbol.
        // INDIRECT_SYMBOL_LOCAL is the marker for "this slot is a local
        // pointer, there is no symtab index here"; without it the table would
        // be short and every consumer would misread the section.
        indirect.extend(std::iter::repeat_n(
            INDIRECT_SYMBOL_LOCAL,
            local_got_names.len(),
        ));
    }
    // __thread_ptrs is an indirect-pointer section too (type
    // S_THREAD_LOCAL_VARIABLE_POINTERS), so it needs its own run of entries
    // and a reserved1 pointing at them. Left at zero, reserved1 aliased the
    // stubs' range and every tool read the section against the wrong symbols:
    // `nm` and dyld_info attributed the thread-local slots to whatever stub
    // happened to sit at the same index. Each slot holds the address of a
    // descriptor in THIS image, which is what INDIRECT_SYMBOL_LOCAL means.
    if tlvp_sec.is_some() {
        // ...except a slot bound to another image's descriptor, which names
        // the imported symbol like any other indirect entry.
        let imported: FxHashMap<usize, &Vec<u8>> =
            tlvp_imports.iter().map(|(n, name)| (*n, name)).collect();
        for n in 0..tlvp_names.len() {
            match imported.get(&n).and_then(|name| import_index.get(*name)) {
                Some(&ix) => indirect.push(ix),
                None => indirect.push(INDIRECT_SYMBOL_LOCAL),
            }
        }
    }
    let indirect_bytes: &[u8] = bytemuck::cast_slice(&indirect);

    // LINKEDIT layout: [rebase][bind][export][symtab][indirect][strtab].
    // __LINKEDIT order. Classic: [rebase][bind][export][symtab][indirect][str].
    // Chained:  [fixups][exports trie][symtab][indirect][str] — the opcode
    // streams are gone, so their blobs are empty and contribute nothing.
    let rebase_off = linkedit_fileoff as u32;
    let bind_off = rebase_off + rebase_blob.len() as u32;
    let chained_off = bind_off + bind_blob.len() as u32;
    let export_off = chained_off + chained_blob.len() as u32;
    let func_starts_off = export_off + export_blob.len() as u32;
    let symoff = func_starts_off + func_starts_blob.len() as u32;
    let indirect_off = symoff + symtab_bytes.len() as u32;
    let stroff = indirect_off + indirect_bytes.len() as u32;
    // The code signature sits last in __LINKEDIT, 16-byte aligned; it hashes
    // every page of the file before it (codeLimit = its own offset).
    let sig_ident = output
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("a.out")
        .to_string();
    let code_sig_off = align_u32(stroff + strtab.len() as u32, 16);
    let n_slots = bald_macho_sign::n_code_slots(code_sig_off as u64);
    let code_sig_size = bald_macho_sign::signature_size(&sig_ident, n_slots) as u32;
    let linkedit_size = (code_sig_off + code_sig_size) as u64 - linkedit_fileoff;
    // The image ends exactly where the signature does — NOT at the next page
    // boundary. Padding past the last segment leaves bytes no load command
    // accounts for, and the kernel's strict validation rejects that:
    // `codesign -v` reports "main executable failed strict validation" on an
    // otherwise well-formed binary. Both ld64 and ld64.lld end the file on
    // the signature's last byte (measured: 0 trailing bytes; bald padded
    // 15897). Only __LINKEDIT's *vmsize* is page-rounded, which it already is.
    let file_end = code_sig_off as u64 + code_sig_size as u64;
    out.resize(file_end as usize, 0);
    out[rebase_off as usize..][..rebase_blob.len()].copy_from_slice(&rebase_blob);
    out[bind_off as usize..][..bind_blob.len()].copy_from_slice(&bind_blob);
    out[chained_off as usize..][..chained_blob.len()].copy_from_slice(&chained_blob);
    out[export_off as usize..][..export_blob.len()].copy_from_slice(&export_blob);
    out[func_starts_off as usize..][..func_starts_blob.len()].copy_from_slice(&func_starts_blob);
    out[symoff as usize..][..symtab_bytes.len()].copy_from_slice(symtab_bytes);
    out[indirect_off as usize..][..indirect_bytes.len()].copy_from_slice(indirect_bytes);
    out[stroff as usize..][..strtab.len()].copy_from_slice(&strtab);
    let linkedit_vmaddr = data_vmaddr + data_vmsize;
    let linkedit_vmsize = align_up(linkedit_size, page);

    // Fill the synthetic sections' indirect-table start indices (reserved1).
    let mut ind_cursor = 0u32;
    if let Some(si) = stubs_sec {
        out_secs[si].reserved1 = ind_cursor;
        ind_cursor += stub_names.len() as u32;
    }
    if let Some(gi) = got_sec {
        out_secs[gi].reserved1 = ind_cursor;
        ind_cursor += (got_names.len() + local_got_names.len()) as u32;
    }
    if let Some(ti) = tlvp_sec {
        out_secs[ti].reserved1 = ind_cursor;
    }

    // --- Write header + load commands. -------------------------------------
    let cmds = CommandInputs {
        header: CommandHeader {
            flat_namespace: opts.flat_namespace,
            compatibility_version: opts.compatibility_version,
            current_version: opts.current_version,
            platform_version: opts.platform_version,
            dylib,
            dynamic_exe,
            install_name: &install_name,
            bundle,
            weak_dylibs: weak_dylib.clone(),
            dylib_names: dylibs.iter().map(|d| d.install_name.clone()).collect(),
            dylib_versions: dylibs
                .iter()
                .map(|d| (d.compatibility_version, d.current_version))
                .collect(),
            rpaths: opts.rpaths.to_vec(),
            chained,
            cputype: arch.cputype(),
            cpusubtype: arch.cpusubtype(),
            arch,
        },
        segments: CommandSegments {
            sizeofcmds,
            text_vmsize,
            text_filesize,
            data_segs: data_segs.clone(),
            linkedit_fileoff,
            linkedit_vmaddr,
            linkedit_vmsize,
            linkedit_size,
            entry_addr,
            base,
            page,
        },
        linkedit: CommandLinkedit {
            rebase_off,
            rebase_size: rebase_blob.len() as u32,
            bind_off,
            bind_size: bind_blob.len() as u32,
            export_off,
            export_size: export_blob.len() as u32,
            chained_off,
            chained_size: chained_blob.len() as u32,
            func_starts_off,
            func_starts_size: func_starts_blob.len() as u32,
            symoff,
            nsyms: nlists.len() as u32,
            nlocal,
            ndef,
            nundef: import_syms.len() as u32,
            indirect_off,
            nindirect: indirect.len() as u32,
            stroff,
            strsize: strtab.len() as u32,
            code_sig_off,
            code_sig_size,
        },
    };
    write_header_and_commands(&mut out, &cmds, &out_secs, &text_out, &data_out);

    // Fill LC_UUID now the image is otherwise final.
    //
    // The UUID is a digest OF the image, so it cannot be written when the load
    // command is laid out — it is emitted as zeros and patched here, with the
    // signature (which hashes everything, this field included) still to come.
    // Hashing the image with the field zeroed is what keeps it deterministic:
    // the same inputs give the same UUID, and any change to the output changes
    // it. dyld identifies images by this, and a crash report on a binary
    // without one says "<no uuid>" and cannot symbolicate.
    if let Some(at) = find_uuid_field(&out) {
        let digest = image_digest(&out[..code_sig_off as usize]);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&digest[..16]);
        // RFC 4122 version 4 / variant 1, which is what ld64 stamps too: the
        // bytes are a hash rather than random, but tools expect a well-formed
        // UUID and reject or mis-display one that is not.
        uuid[6] = (uuid[6] & 0x0f) | 0x40;
        uuid[8] = (uuid[8] & 0x3f) | 0x80;
        out[at..at + 16].copy_from_slice(&uuid);
    }

    phase("macho-commands");
    // Ad-hoc code signature: hashes the finished file up to code_sig_off.
    let sig = bald_macho_sign::build(
        &sig_ident,
        &out[..code_sig_off as usize],
        code_sig_off as u64,
        0,             // exec segment file base (__TEXT starts at file offset 0)
        text_filesize, // exec segment limit
        !dylib,        // main binary flag for executables
    );
    out[code_sig_off as usize..][..sig.len()].copy_from_slice(&sig);

    phase("macho-sign");
    write_executable(output, &out)?;
    phase("macho-write");
    Ok(())
}
