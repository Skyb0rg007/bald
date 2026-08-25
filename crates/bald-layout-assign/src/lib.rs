use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::*;
use bald_input_storage::{arena_slice_uninit, arena_slice_zeroed, par_collect_ok};
use bald_input_types::FileRef;
use bald_layout_assign_finish::{FinishInputs, finish};
use bald_layout_assign_sections::{Prepared, prepare};
use bald_layout_assign_symbols::{
    GlobalPrep, collect_global_records, compact_global_records, prepare_globals,
    relocation_globals, section_sym_value,
};
use bald_layout_bin::Bin;
use bald_layout_dyn::DynShape;
use bald_layout_types::*;
use bald_resolve::{Definition, Resolution};

pub type SectionFold = ((u32, u32), (u32, u32));

pub fn validate_elf_program_header_count(program_headers: u64) -> Result<()> {
    if program_headers >= u64::from(u16::MAX) {
        bail!(
            "too many program headers ({program_headers}); extended program-header numbering is not supported"
        );
    }
    Ok(())
}

pub fn assign_addresses(
    files: &[FileRef],
    resolution: &mut Resolution,
    bin: Bin,
    shape: DynShape,
    opts: &Options,
    deletions: &Deletions,
    folds: &[SectionFold],
) -> Result<Layout> {
    let Prepared {
        base,
        page,
        outsecs,
        by_name,
        placements,
        merge,
        merge_inputs,
        merge_writes,
        many_merge_frags,
        common_offsets,
        common_sec,
        common_sec_base,
        link_order_targets,
        gnu_properties,
        gnu_property_sec,
        riscv_attributes,
        riscv_attributes_sec,
        build_id_sec,
        package_note_sec,
        memtag_note_sec,
        stack_exec,
        got,
        iplt,
        abs64_sites,
        global_flags,
        mut dyn_info,
        iplt_sec,
        igot_sec,
        rela_iplt_sec,
        eh,
        eh_sec,
        eh_hdr_sec,
        got_sec,
        emit_reloc_secs,
        order,
        note_groups,
        one_segment,
        phnum,
        segments,
        vaddr,
        file_data_end,
        script_writes,
        script_syms,
        script_phdrs,
        script_regions,
        relro_addr,
        relro_offset,
        relro_size,
        got_addr,
        got_base,
        iplt_addr,
        igot_addr,
        rela_iplt_bounds,
        tls,
        tp_addr,
    } = prepare(files, resolution, bin, shape, opts, deletions)?;
    let Options { gnu_unique, .. } = *opts;
    let GlobalPrep {
        image_end,
        file_backed_end,
        bss_start,
        exec_end,
        gp_anchor,
        gp_addr,
        emit_symtab,
        record_origins,
        sec_shndx,
        bss_shndx,
        tls_vaddr,
    } = prepare_globals(
        vaddr,
        base,
        &outsecs,
        &by_name,
        opts,
        resolution,
        &mut dyn_info,
        common_sec,
        common_sec_base,
        &common_offsets,
        &order,
        tls,
    );
    let array_bounds = |name: &[u8]| -> (u64, u64) {
        by_name
            .get(name)
            .map(|&i| {
                let s = &outsecs[i as usize];
                (s.addr, s.addr + s.size)
            })
            .unwrap_or((0, 0))
    };

    // Each global's value depends only on read-only shared state (placements,
    // outsecs, merge, iplt, dyn_info) and writes only its own slot, so this
    // scatters across cores. On large links (100k+ globals) it is a serial
    // hotspot otherwise. The optional output record is a by-product of the
    // same pass, replacing collect_symtab's second walk.
    type GlobalOut = (Sym, &'static [u8], Option<(u32, u32)>);
    type FastGlobalOut = (Sym, &'static [u8]);
    enum GlobalRecords {
        General(Vec<Option<GlobalOut>>),
        Fast(Vec<Option<FastGlobalOut>>),
    }
    // Giant generated symbol tables bypass machinery their regular section
    // definitions prove they cannot need.
    let fast_regular_globals = emit_symtab
        && !record_origins
        && resolution.globals.len() >= 262_144
        && deletions.is_empty();
    // Which output section an address falls in, as a section-header index:
    // the allocated section with the largest address not above it, provided
    // the address is inside (its end counts — `_end` is the byte after
    // `.bss` and ld still calls it a `.bss` symbol). TLS sections are out:
    // their addresses are offsets into the thread image, not places.
    // Only when there is a symbol table to put them in: `sec_shndx` is
    // empty under `-s`.
    let mut by_addr: Vec<(u64, u64, u16)> = order
        .iter()
        .map(|&i| &outsecs[i as usize])
        .zip(order.iter())
        .filter(|(o, _)| o.flags & SHF_ALLOC != 0 && o.flags & SHF_TLS == 0)
        .filter(|_| !sec_shndx.is_empty())
        .map(|(o, &i)| (o.addr, o.addr + o.size, sec_shndx[i as usize]))
        .collect();
    by_addr.sort_unstable();
    let section_of_value = |v: u64| -> Option<u16> {
        let at = by_addr.partition_point(|&(addr, _, _)| addr <= v);
        let below = &by_addr[..at];
        // Inside one, first. Then the one that ENDS here — `_end` is the
        // byte after `.bss` and ld still calls it a `.bss` symbol, even when
        // another (empty) section starts at that address. Only then the one
        // that starts here.
        below
            .iter()
            .rev()
            .find(|&&(addr, end, _)| addr <= v && v < end)
            .or_else(|| {
                below
                    .iter()
                    .rev()
                    .find(|&&(addr, end, _)| end == v && addr < end)
            })
            .or_else(|| below.iter().rev().find(|&&(addr, _, _)| addr == v))
            .map(|&(_, _, shndx)| shndx)
    };
    // Names the script marked ABSOLUTE: those stay absolute wherever they
    // land.
    let absolute_syms: FxHashSet<&[u8]> = opts
        .script
        .map(|sc| {
            sc.absolute_symbols()
                .into_iter()
                .map(|n| n.as_bytes())
                .collect()
        })
        .unwrap_or_default();

    let resolve_global = |gidx: usize, g: &mut bald_resolve::Global| -> Result<Option<GlobalOut>> {
        let emitted = match g.def {
            Definition::Section(r) => {
                let obj = &files[r.file as usize];
                let sym = &obj.symbols[r.sym as usize];
                let placed = obj
                    .sym_real_shndx(r.sym as usize)
                    .and_then(|x| placements[r.file as usize].get(x as usize).map(|p| (x, p)));
                // Globals whose defining section was garbage-collected are
                // unreferenced by construction; give them address 0.
                if placed.is_some_and(|(_, p)| p.out_sec == DROPPED) {
                    g.value = 0;
                    return Ok(None);
                }
                g.value = section_sym_value(
                    obj,
                    r.file,
                    r.sym as usize,
                    placed,
                    &outsecs,
                    &merge,
                    deletions,
                )
                .with_context(|| {
                    format!(
                        "resolving symbol {} in {}",
                        String::from_utf8_lossy(g.name),
                        obj.name
                    )
                })?;
                // Referenced IFUNCs get a canonical .iplt stub address; the
                // raw resolver address feeds the IRELATIVE record instead.
                if sym.sym_type() == STT_GNU_IFUNC
                    && let Some(&slot) = iplt.slots.get(&GotTarget::Global(gidx as u32))
                {
                    g.value = iplt_addr + slot as u64 * IPLT_ENTRY_SIZE;
                }
                if !emit_symtab {
                    None
                } else {
                    let shndx = if sym.is_abs() {
                        SHN_ABS
                    } else {
                        let (_, p) = placed.expect("resolved section definition has a section");
                        if p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC {
                            return Ok(None);
                        }
                        if p.out_sec == MERGE_SEC {
                            let fm = &merge[p.offset as usize];
                            sec_shndx[fm.outsec as usize]
                        } else {
                            sec_shndx[p.out_sec as usize]
                        }
                    };
                    Some((
                        Sym {
                            st_name: 0,
                            st_info: plain_binding(sym.st_info, gnu_unique),
                            st_other: g.visibility(),
                            st_shndx: shndx,
                            st_value: if sym.sym_type() == STT_TLS {
                                g.value - tls_vaddr
                            } else {
                                g.value
                            },
                            st_size: sym.st_size,
                        },
                        g.name,
                        Some((r.file, r.sym)),
                    ))
                }
            }
            Definition::Common { size, .. } => emit_symtab.then_some({
                (
                    Sym {
                        st_name: 0,
                        st_info: (STB_GLOBAL << 4) | STT_OBJECT,
                        st_other: g.visibility(),
                        st_shndx: bss_shndx,
                        st_value: g.value,
                        st_size: size,
                    },
                    g.name,
                    None,
                )
            }),
            Definition::Absolute(v) => {
                g.value = v;
                emit_symtab.then_some({
                    (
                        Sym {
                            st_name: 0,
                            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
                            st_other: g.visibility(),
                            st_shndx: SHN_ABS,
                            st_value: v,
                            st_size: 0,
                        },
                        g.name,
                        None,
                    )
                })
            }
            Definition::WeakUndef => {
                g.value = 0;
                // As above: a kept relocation against it needs a name.
                (emit_symtab && opts.emit_relocs).then_some({
                    (
                        Sym {
                            st_name: 0,
                            st_info: (STB_WEAK << 4) | STT_NOTYPE,
                            st_other: 0,
                            st_shndx: SHN_UNDEF,
                            st_value: 0,
                            st_size: 0,
                        },
                        g.name,
                        None,
                    )
                })
            }
            Definition::DeferredUndef => {
                g.value = DEFERRED_VALUE;
                None
            }
            Definition::Dynamic { sym_type, weak, .. } => {
                // Canonical PLT entry for functions, .bss copy for data with
                // direct references, 0 (GLOB_DAT slot) otherwise.
                g.value = 0;
                if let Some(d) = &dyn_info {
                    if d.plt_map.contains_key(&(gidx as u32)) {
                        g.value = d.plt_addr(&outsecs, gidx as u32);
                    } else if let Some(&(_, addr)) =
                        d.copies.iter().find(|(gi, _)| *gi == gidx as u32)
                    {
                        g.value = addr;
                    }
                }
                // An import is not in the static symbol table of an ordinary
                // link — it is in .dynsym, where the loader looks. Under
                // --emit-relocs it has to be: a relocation the link keeps has
                // to name the symbol it was against, and ld emits the same
                // UND entry for exactly that reason.
                (emit_symtab && opts.emit_relocs)
                    .then_some({
                        (
                            Sym {
                                st_name: 0,
                                st_info: (if weak { STB_WEAK } else { STB_GLOBAL } << 4) | sym_type,
                                st_other: 0,
                                st_shndx: SHN_UNDEF,
                                st_value: 0,
                                st_size: 0,
                            },
                            g.name,
                            None,
                        )
                    })
                    .or(None)
            }
            Definition::LinkerDefined => {
                // A script assignment outranks the built-in meaning of a
                // name: a script that says `_end = 0x8000;` means it.
                g.value = if let Some(&v) = script_syms.get(g.name) {
                    v
                } else {
                    match g.name {
                        b"__ehdr_start" | b"__executable_start" => base,
                        b"_edata" | b"edata" => file_backed_end,
                        b"etext" | b"_etext" | b"__etext" => exec_end,
                        b"__bss_start" => bss_start,
                        b"_end" | b"end" => image_end,
                        b"_GLOBAL_OFFSET_TABLE_" => got_base,
                        // Offset 0 of this module's TLS block, so a local-dynamic
                        // sequence's DTPOFF addends land on the right variable.
                        b"_TLS_MODULE_BASE_" => tls_vaddr,
                        // riscv64 GP anchor. GNU ld sets __global_pointer$ to
                        // __SDATA_BEGIN__ + 0x800 so gp+/-2KiB covers it.
                        b"__global_pointer$" => gp_anchor,
                        b"_DYNAMIC" => array_bounds(b".dynamic").0,
                        b"__init_array_start" => array_bounds(b".init_array").0,
                        b"__init_array_end" => array_bounds(b".init_array").1,
                        b"__fini_array_start" => array_bounds(b".fini_array").0,
                        b"__fini_array_end" => array_bounds(b".fini_array").1,
                        b"__preinit_array_start" | b"__preinit_array_end" => 0,
                        b"__rela_iplt_start" | b"__rel_iplt_start" => rela_iplt_bounds.0,
                        b"__rela_iplt_end" | b"__rel_iplt_end" => rela_iplt_bounds.1,
                        n if n.starts_with(b"__start_") => array_bounds(&n[b"__start_".len()..]).0,
                        n if n.starts_with(b"__stop_") => array_bounds(&n[b"__stop_".len()..]).1,
                        _ => unreachable!(),
                    }
                };
                emit_symtab.then(|| {
                    (
                        Sym {
                            st_name: 0,
                            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
                            st_other: g.visibility(),
                            // A linker-defined symbol belongs to the section
                            // its value falls in, as ld's does: `_text` is a
                            // `T`, `__bss_stop` a `B`. Absolute only when
                            // nothing contains it — or when the script said
                            // ABSOLUTE, which is what that function is for.
                            // The kernel's kallsyms rejects an image where a
                            // symbol inside `.text` claims to be absolute.
                            st_shndx: if absolute_syms.contains(g.name) {
                                SHN_ABS
                            } else {
                                section_of_value(g.value).unwrap_or(SHN_ABS)
                            },
                            st_value: g.value,
                            st_size: 0,
                        },
                        g.name,
                        None,
                    )
                })
            }
        };
        Ok(emitted)
    };
    let resolve_fast_global =
        |gidx: usize, g: &mut bald_resolve::Global| -> Result<Option<FastGlobalOut>> {
            if let Definition::Section(r) = g.def {
                let obj = &files[r.file as usize];
                let sym = &obj.symbols[r.sym as usize];
                let shndx = sym.st_shndx;
                if shndx != SHN_UNDEF
                    && shndx < SHN_LORESERVE
                    && sym.sym_type() != STT_GNU_IFUNC
                    && let Some(p) = placements[r.file as usize].get(shndx as usize)
                    && p.out_sec < MERGE_SEC
                {
                    g.value = outsecs[p.out_sec as usize].addr + p.offset + sym.st_value;
                    return Ok(Some((
                        Sym {
                            st_name: 0,
                            st_info: plain_binding(sym.st_info, gnu_unique),
                            st_other: g.visibility(),
                            st_shndx: sec_shndx[p.out_sec as usize],
                            st_value: if sym.sym_type() == STT_TLS {
                                g.value - tls_vaddr
                            } else {
                                g.value
                            },
                            st_size: sym.st_size,
                        },
                        g.name,
                    )));
                }
            }
            resolve_global(gidx, g).map(|out| out.map(|(sym, name, _)| (sym, name)))
        };

    // --retain-symbols-file: the file lists the only names `.symtab` keeps.
    // A link that asks for it is trimming a symbol table it will ship, so the
    // set is built once and consulted from the per-file walks below.
    let retain_set: Option<FxHashSet<&[u8]>> = opts
        .retain_symbols
        .as_ref()
        .map(|names| names.iter().map(|n| n.as_slice()).collect());

    let mut global_records = if emit_symtab {
        if fast_regular_globals {
            GlobalRecords::Fast(collect_global_records(
                &mut resolution.globals,
                resolve_fast_global,
            )?)
        } else {
            GlobalRecords::General(collect_global_records(
                &mut resolution.globals,
                resolve_global,
            )?)
        }
    } else {
        // The only failure is malformed input. Keep Result off Rayon's
        // per-item plumbing and publish the rare error through one slot.
        let val_err = std::sync::Mutex::new(None);
        resolution
            .globals
            .par_iter_mut()
            .enumerate()
            .for_each(|(gidx, g)| {
                if let Err(e) = resolve_global(gidx, g) {
                    *val_err
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(e);
                }
            });
        if let Some(e) = val_err.into_inner().unwrap() {
            return Err(e);
        }
        GlobalRecords::General(Vec::new())
    };

    if let Some(retain) = &retain_set {
        // A global that a kept relocation names stays whichever way the file
        // votes: the record has to point at a symbol, and ld keeps the ones
        // relocations need for the same reason. Locals need no rescue — a
        // dropped local's relocation is described by its section and an
        // offset within it, exactly as a compiler temporary's already is.
        let needed = if opts.emit_relocs {
            relocation_globals(files, &placements, resolution)?
        } else {
            Vec::new()
        };
        let keep = |gidx: usize, sym: &Sym, name: &[u8]| {
            // An undefined symbol names something this link did not define;
            // dropping it would leave the reference unattributable, and ld
            // keeps those too.
            sym.is_undef() || retain.contains(name) || needed.get(gidx).copied().unwrap_or(false)
        };
        match &mut global_records {
            GlobalRecords::General(records) => {
                for (gidx, record) in records.iter_mut().enumerate() {
                    if record.as_ref().is_some_and(|(s, n, _)| !keep(gidx, s, n)) {
                        *record = None;
                    }
                }
            }
            GlobalRecords::Fast(records) => {
                for (gidx, record) in records.iter_mut().enumerate() {
                    if record.as_ref().is_some_and(|(s, n)| !keep(gidx, s, n)) {
                        *record = None;
                    }
                }
            }
        }
    }
    let global_records = global_records;

    // --- Precompute every symbol's value per file (parallel). The relocation
    // loop then never touches a hash map: locals are computed from placements,
    // globals are a single indexed load.
    // Alongside each value, precompute whether the symbol is a section symbol
    // pointing into a SHF_MERGE output section. The apply pass tests this for
    // every relocation (section-relative relocations dominate), and the direct
    // form is three loads including a nested `placements` index; a per-symbol
    // flag collapses it to one. The addend still selects the fragment at apply
    // time, so only the *predicate* is precomputed here, not the value.
    // Compact globals concurrently with the per-file value/local-symbol
    // pass. Both are stable indexed scatters, preserving the established
    // file-then-resolution output order byte for byte.
    let ((global_syms, global_origins), per_file) = rayon::join(
        || {
            if !emit_symtab {
                return (Vec::new(), Vec::new());
            }
            match &global_records {
                GlobalRecords::General(records) => {
                    compact_global_records(records, record_origins, |(sym, name, origin)| {
                        ((sym, name), origin)
                    })
                }
                GlobalRecords::Fast(records) => {
                    compact_global_records(records, false, |record| (record, None))
                }
            }
        },
        || {
            files
                .par_iter()
                .enumerate()
                .map(|(file_idx, obj)| {
                    // Arena-backed: these tables live for the rest of the link, so a
                    // malloc/free pair per file is pure overhead.
                    let vals = arena_slice_zeroed::<u64>(obj.symbols.len());
                    let mflags = arena_slice_uninit::<bool>(obj.symbols.len());
                    let local_cap = obj.first_global.min(obj.symbols.len());
                    let local_out = if emit_symtab {
                        arena_slice_uninit::<(Sym, &'static [u8])>(local_cap)
                    } else {
                        &mut []
                    };
                    let idxs = if record_origins {
                        arena_slice_zeroed::<u32>(local_cap)
                    } else {
                        &mut []
                    };
                    let mut nlocal = 0usize;
                    // The ELF symbol table is already partitioned at
                    // first_global. Keep locals and globals in separate hot
                    // loops so neither pays repeated boundary tests or carries
                    // the other class's value/symtab branches.
                    for (i, sym) in obj.symbols[..local_cap].iter().enumerate() {
                        let ty = sym.sym_type();
                        let undef = sym.is_undef();
                        let placed = obj
                            .sym_real_shndx(i)
                            .and_then(|x| placements[file_idx].get(x as usize).map(|p| (x, p)));
                        mflags[i].write(
                            ty == STT_SECTION
                                && placed.is_some_and(|(_, p)| p.out_sec == MERGE_SEC),
                        );
                        // Locals in dropped or eh-frame sections keep value 0;
                        // relocations against them only occur from sections we also
                        // dropped. The same predicate excludes them from .symtab,
                        // so compute it once before either consumer.
                        let dropped = placed.is_some_and(|(_, p)| {
                            p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC
                        });
                        if !undef && !dropped {
                            vals[i] = section_sym_value(
                                obj,
                                file_idx as u32,
                                i,
                                placed,
                                &outsecs,
                                &merge,
                                deletions,
                            )
                            .unwrap_or(0);
                            if ty == STT_GNU_IFUNC
                                && let Some(&slot) =
                                    iplt.slots.get(&GotTarget::Local(file_idx as u32, i as u32))
                            {
                                vals[i] = iplt_addr + slot as u64 * IPLT_ENTRY_SIZE;
                            }
                        }
                        if !emit_symtab || ty == STT_SECTION || undef || dropped {
                            continue;
                        }
                        let name_tail = obj.sym_name_tail(sym);
                        if name_tail.first().copied().unwrap_or(0) == 0
                            || name_tail.starts_with(b".L")
                        {
                            continue;
                        }
                        if retain_set
                            .as_ref()
                            .is_some_and(|retain| !retain.contains(name_tail))
                        {
                            continue;
                        }
                        let shndx = if sym.is_abs() {
                            SHN_ABS
                        } else {
                            let Some((_, p)) = placed else {
                                continue;
                            };
                            if p.out_sec == MERGE_SEC {
                                let fm = &merge[p.offset as usize];
                                sec_shndx[fm.outsec as usize]
                            } else {
                                sec_shndx[p.out_sec as usize]
                            }
                        };
                        local_out[nlocal].write((
                            Sym {
                                st_name: 0,
                                st_info: plain_binding(sym.st_info, gnu_unique),
                                st_other: 0,
                                st_shndx: shndx,
                                st_value: if ty == STT_TLS {
                                    vals[i] - tls_vaddr
                                } else {
                                    vals[i]
                                },
                                st_size: sym.st_size,
                            },
                            obj.sym_name(sym),
                        ));
                        if record_origins {
                            idxs[nlocal] = i as u32;
                        }
                        nlocal += 1;
                    }
                    for (gi, sym) in obj.symbols[local_cap..].iter().enumerate() {
                        let i = local_cap + gi;
                        let ty = sym.sym_type();
                        // Ordinary globals only copy their resolved value.
                        // STT_SECTION globals additionally need the merge flag
                        // consumed by the relocation applier.
                        let placed = if ty == STT_SECTION {
                            obj.sym_real_shndx(i)
                                .and_then(|x| placements[file_idx].get(x as usize).map(|p| (x, p)))
                        } else {
                            None
                        };
                        mflags[i].write(
                            ty == STT_SECTION
                                && placed.is_some_and(|(_, p)| p.out_sec == MERGE_SEC),
                        );
                        let gidx = resolution.file_globals[file_idx][gi];
                        vals[i] = resolution.globals[gidx as usize].value;
                    }
                    // SAFETY: each slot below nlocal was initialized exactly
                    // once; the MaybeUninit suffix is never exposed.
                    let local_out = unsafe {
                        std::slice::from_raw_parts(
                            local_out.as_ptr().cast::<(Sym, &'static [u8])>(),
                            nlocal,
                        )
                    };
                    // SAFETY: the symbol loop initializes every flag slot
                    // exactly once before any per-file table is exposed.
                    let mflags = unsafe {
                        std::slice::from_raw_parts(mflags.as_ptr().cast::<bool>(), mflags.len())
                    };
                    (
                        &*vals,
                        mflags,
                        local_out,
                        if record_origins { &idxs[..nlocal] } else { &[] },
                    )
                })
                .collect::<Vec<_>>()
        },
    );
    let mut values = Vec::with_capacity(per_file.len());
    let mut merge_sym = Vec::with_capacity(per_file.len());
    let mut local_chunks: Vec<&'static [(Sym, &'static [u8])]> =
        Vec::with_capacity(if emit_symtab { per_file.len() } else { 0 });
    let mut local_idxs = Vec::with_capacity(if emit_symtab { per_file.len() } else { 0 });
    for (vals, mflags, locals, idxs) in per_file {
        values.push(vals);
        merge_sym.push(mflags);
        if emit_symtab {
            local_chunks.push(locals);
            local_idxs.push(idxs);
        }
    }
    // --- `--emit-relocs`: the entries themselves.
    //
    // Every relocation the link consumed is written out again, against the
    // output's sections and symbols: r_offset becomes the address of the
    // site, the symbol index points into the output symbol table, and a
    // relocation against a section symbol carries the input section's
    // position inside its output section in the addend. Section symbols do
    // not otherwise exist in an executable's symbol table, so the ones these
    // need are appended to the locals here, exactly as ld adds them.
    let mut emit_relocs: Vec<(u32, u32, Vec<Rela>)> = Vec::new();
    if !emit_reloc_secs.is_empty() && emit_symtab {
        let n_file_locals: usize = local_chunks.iter().map(|c| c.len()).sum();
        // One STT_SECTION local per output section, in section-header order —
        // minus the relocation sections this flag is creating, which ld does
        // not name either and no record points at.
        let named_sec = |i: u32| {
            let osec = &outsecs[i as usize];
            osec.sh_type != SHT_RELA || osec.flags & SHF_ALLOC != 0
        };
        let section_syms: Vec<(Sym, &'static [u8])> = order
            .iter()
            .filter(|&&i| named_sec(i))
            .map(|&i| {
                (
                    Sym {
                        st_name: 0,
                        st_info: (STB_LOCAL << 4) | STT_SECTION,
                        st_other: 0,
                        st_shndx: sec_shndx[i as usize],
                        st_value: outsecs[i as usize].addr,
                        st_size: 0,
                    },
                    // Named, as ld names them: a reader showing a relocation
                    // against a section should print the section.
                    outsecs[i as usize].name,
                )
            })
            .collect();
        // outsec index -> its section symbol's index in the output table.
        let mut section_sym: Vec<u32> = vec![0; outsecs.len()];
        for (k, &i) in order.iter().filter(|&&i| named_sec(i)).enumerate() {
            section_sym[i as usize] = (1 + n_file_locals + k) as u32;
        }
        // gidx -> its slot among the globals, which follow every local.
        let first_global_out = (1 + n_file_locals + section_syms.len()) as u32;
        let mut global_sym: Vec<u32> = vec![0; resolution.globals.len()];
        {
            let mut slot = 0u32;
            let mut assign = |gidx: usize, present: bool| {
                if present {
                    global_sym[gidx] = first_global_out + slot;
                    slot += 1;
                }
            };
            match &global_records {
                GlobalRecords::General(records) => {
                    for (gidx, r) in records.iter().enumerate() {
                        assign(gidx, r.is_some());
                    }
                }
                GlobalRecords::Fast(records) => {
                    for (gidx, r) in records.iter().enumerate() {
                        assign(gidx, r.is_some());
                    }
                }
            }
        }
        // file -> the base of its locals, for the binary search below.
        let mut local_base = Vec::with_capacity(local_chunks.len());
        {
            let mut at = 1u32;
            for c in &local_chunks {
                local_base.push(at);
                at += c.len() as u32;
            }
        }
        // One pass over the placements, in parallel per file, into a bucket
        // per relocation section — rather than a scan of every section in the
        // link once per output section, which is quadratic in a link with a
        // hundred of them.
        let slot_of: FxHashMap<u32, usize> = emit_reloc_secs
            .iter()
            .enumerate()
            .map(|(k, &(_, target, _))| (target, k))
            .collect();
        let per_file: Vec<Vec<Vec<Rela>>> = par_collect_ok(
            files.par_iter().enumerate().map(|(fi, obj)| -> Result<_> {
                let mut buckets: Vec<Vec<Rela>> = vec![Vec::new(); emit_reloc_secs.len()];
                for (shndx, p) in placements[fi].iter().enumerate() {
                    let Some(&slot) = slot_of.get(&p.out_sec) else {
                        continue;
                    };
                    let sec_addr = outsecs[p.out_sec as usize].addr;
                    // Relaxation moved this section's bytes about: a
                    // surviving record points at where its instruction ended
                    // up, and a record whose instruction is gone is dropped.
                    let sec_dels = deletions.section(fi as u32, shndx as u32);
                    for rela in obj.relas_for(shndx)? {
                        if sec_dels.is_some_and(|sd| sd.erased(rela.r_offset)) {
                            continue;
                        }
                        let r_offset = match sec_dels {
                            Some(sd) => sd.remap(rela.r_offset),
                            None => rela.r_offset,
                        };
                        // A call whose `jalr` relaxation removed is a `jal`
                        // now, and that is what the record has to say: a
                        // consumer applying a CALL_PLT to a single
                        // instruction would write over what follows it.
                        let rtype = match rela.rtype() {
                            t @ (R_RISCV_CALL | R_RISCV_CALL_PLT)
                                if sec_dels.is_some_and(|sd| sd.deleted_at(rela.r_offset + 4)) =>
                            {
                                let _ = t;
                                R_RISCV_JAL
                            }
                            t => t,
                        };
                        let si = rela.sym() as usize;
                        let (sym, extra) = if si == 0 {
                            (0, 0)
                        } else if si < obj.first_global {
                            let local = &obj.symbols[si];
                            let target = obj
                                .sym_real_shndx(si)
                                .and_then(|t| placements[fi].get(t as usize));
                            // Where a reference into a merged section ended
                            // up: the fragment map answers it, and the record
                            // names the output section plus that offset.
                            let merged = |in_off: i64| -> Option<(u32, i64)> {
                                let tp = target?;
                                let fm = &merge[tp.offset as usize];
                                let addr = fm.map_addr(&outsecs, in_off.max(0) as u64).ok()?;
                                Some((
                                    section_sym[fm.outsec as usize],
                                    addr as i64 - outsecs[fm.outsec as usize].addr as i64,
                                ))
                            };
                            let in_merge = target.is_some_and(|tp| tp.out_sec == MERGE_SEC);
                            let plain = target.filter(|tp| tp.out_sec < MERGE_SEC);
                            if local.sym_type() == STT_SECTION {
                                if in_merge {
                                    // A section symbol's addend IS the offset
                                    // into the section, so the mapping
                                    // consumes it and the record carries the
                                    // fragment's own place instead.
                                    match merged(local.st_value as i64 + rela.r_addend) {
                                        Some((sym, off)) => (sym, off - rela.r_addend),
                                        None => (0, 0),
                                    }
                                } else {
                                    match plain {
                                        Some(tp) => {
                                            (section_sym[tp.out_sec as usize], tp.offset as i64)
                                        }
                                        None => (0, 0),
                                    }
                                }
                            } else {
                                // A local that survived into the symbol table
                                // keeps its own name; one that did not (a
                                // compiler temporary) is described by its
                                // section and its offset within it.
                                match local_idxs
                                    .get(fi)
                                    .and_then(|idxs| idxs.binary_search(&(si as u32)).ok())
                                {
                                    Some(pos) => (local_base[fi] + pos as u32, 0),
                                    None if in_merge => {
                                        merged(local.st_value as i64).unwrap_or((0, 0))
                                    }
                                    None => match plain {
                                        Some(tp) => (
                                            section_sym[tp.out_sec as usize],
                                            tp.offset as i64 + local.st_value as i64,
                                        ),
                                        None => (0, 0),
                                    },
                                }
                            }
                        } else {
                            let gidx = resolution.file_globals[fi][si - obj.first_global];
                            (global_sym[gidx as usize], 0)
                        };
                        buckets[slot].push(Rela {
                            r_offset: sec_addr + p.offset + r_offset,
                            r_info: ((sym as u64) << 32) | rtype as u64,
                            r_addend: rela.r_addend + extra,
                        });
                    }
                }
                Ok(buckets)
            }),
        )?;
        // Concatenate each bucket in command-line order, which is the order
        // ld emits them in.
        for (slot, &(rela_sec, target, count)) in emit_reloc_secs.iter().enumerate() {
            let mut entries: Vec<Rela> = Vec::with_capacity(count);
            for file in &per_file {
                entries.extend_from_slice(&file[slot]);
            }
            emit_relocs.push((rela_sec, target, entries));
        }
        local_chunks.push(Box::leak(section_syms.into_boxed_slice()));
        local_idxs.push(&[]);
    }
    finish(FinishInputs {
        files,
        resolution,
        opts,
        deletions,
        folds,
        prepared: Prepared {
            base,
            page,
            outsecs,
            by_name,
            placements,
            merge,
            merge_inputs,
            merge_writes,
            many_merge_frags,
            common_offsets,
            common_sec,
            common_sec_base,
            link_order_targets,
            gnu_properties,
            gnu_property_sec,
            riscv_attributes,
            riscv_attributes_sec,
            build_id_sec,
            package_note_sec,
            memtag_note_sec,
            stack_exec,
            got,
            iplt,
            abs64_sites,
            global_flags,
            dyn_info,
            iplt_sec,
            igot_sec,
            rela_iplt_sec,
            eh,
            eh_sec,
            eh_hdr_sec,
            got_sec,
            emit_reloc_secs,
            order,
            note_groups,
            one_segment,
            phnum,
            segments,
            vaddr,
            file_data_end,
            script_writes,
            script_syms,
            script_phdrs,
            script_regions,
            relro_addr,
            relro_offset,
            relro_size,
            got_addr,
            got_base,
            iplt_addr,
            igot_addr,
            rela_iplt_bounds,
            tls,
            tp_addr,
        },
        local_chunks,
        global_syms,
        local_idxs,
        global_origins,
        emit_relocs,
        values,
        merge_sym,
        gp_addr,
    })
}
