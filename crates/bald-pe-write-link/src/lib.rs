//! PE link orchestration and image construction.

use anyhow::{Context, Result, bail};
use bald_coff::*;
use rustc_hash::FxHashMap;

use bald_pe_export as export;
use bald_pe_import as import;
use bald_pe_pdb as pdb;
use bald_pe_write_debug::*;
use bald_pe_write_headers::*;
use bald_pe_write_plan::*;
use bald_pe_write_prepare::{Prepared, prepare};
use bald_pe_write_reloc::*;

pub fn link<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: &PeOptions,
) -> Result<Vec<u8>> {
    Ok(link_output(objects, imports, opts)?.image)
}

pub fn link_with_pdb<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: &PeOptions,
) -> Result<LinkOutput> {
    link_output(objects, imports, opts)
}

fn link_output<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: &PeOptions,
) -> Result<LinkOutput> {
    let Prepared {
        file_align,
        sect_align,
        arm64,
        thunk_size,
        mut outsecs,
        out_index,
        placements,
        traditional_import,
        directive_aliases,
        alternate_by_source,
        weak_aliases,
        coff_weak_by_source,
        ctor_list_out,
        dtor_list_out,
        common_place,
        common_out,
        forced_symbols,
        forced_imports,
        thunk_syms,
        idata_plan,
        mixed_import,
        export_requests,
        edata_plan,
        thunk_base,
        text_idx,
        idata_idx,
        edata_idx,
        debug_plan,
        arm64_range_thunks,
        mut order,
    } = prepare(objects, imports, opts)?;

    // --- 2. Lay out headers, then each output section at the requested PE
    // memory and file alignments.
    let nsec_hint = outsecs.len() + 1; // +1 for a possible .reloc
    let headers_size = 64 + DOS_STUB.len() as u64 + 4 + 20 + 240 + 40 * nsec_hint as u64;
    let headers_size = align_up(headers_size, file_align);
    let mut rva = align_up(headers_size, sect_align);
    let mut foff = headers_size;
    for &i in &order {
        let os = &mut outsecs[i];
        os.rva = align_up(rva, sect_align.max(os.align));
        rva = os.rva + os.size;
        if os.has_raw {
            os.file_off = align_up(foff, file_align);
            foff = os.file_off + align_up(os.size, file_align);
        } else {
            os.file_off = 0;
        }
    }

    // --- 3. Resolve symbols to RVAs. External definitions are shared across
    // objects. Duplicate non-COMDAT definitions are errors unless the caller
    // explicitly requested the traditional first-definition-wins mode.
    let mut defs: FxHashMap<&'a [u8], Def> = FxHashMap::default();
    let mut defining_object: FxHashMap<&'a [u8], &str> = FxHashMap::default();
    // Per-(object,symbol) resolved RVA for local reference by relocations.
    let mut local_rva: Vec<Vec<Option<u64>>> = Vec::with_capacity(objects.len());
    for (oi, o) in objects.iter().enumerate() {
        let mut lr = vec![None; o.symbols.len()];
        for (i, sym) in o.symbols.iter().enumerate() {
            if sym.section_number > 0 {
                let si = sym.section_number as usize - 1;
                // section_number is 1-based and comes straight from the symbol
                // table; a value past the section count must be a bad-object
                // error, not an index off the end of the placement table.
                let p = *placements[oi].get(si).with_context(|| {
                    format!(
                        "{}: symbol {i} names section {} but the object has {}",
                        o.name,
                        sym.section_number,
                        placements[oi].len()
                    )
                })?;
                if p.dropped {
                    continue;
                }
                let rva = outsecs[p.out].rva + p.off + sym.value as u64;
                lr[i] = Some(rva);
                if sym.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
                    let name = o.symbol_name(sym);
                    if !opts.allow_multiple_definition
                        && let Some(first) = defining_object.get(name)
                    {
                        bail!(
                            "duplicate symbol `{}` defined in {} and {}",
                            String::from_utf8_lossy(name),
                            first,
                            o.name
                        );
                    }
                    defining_object.entry(name).or_insert(&o.name);
                    defs.entry(name).or_insert(Def { rva, out: p.out });
                }
            }
        }
        local_rva.push(lr);
    }
    // Commons resolve by NAME: a reference to one is a section-0 symbol, so
    // local_rva holds None for it and resolve_target falls through to `defs`.
    if let Some(ci) = common_out {
        let base = outsecs[ci].rva;
        for (n, off) in &common_place {
            defs.entry(n).or_insert(Def {
                rva: base + off,
                out: ci,
            });
        }
    }
    for (symbol, out) in [
        (b"__CTOR_LIST__".as_slice(), ctor_list_out),
        (b"__DTOR_LIST__".as_slice(), dtor_list_out),
    ] {
        if let Some(out) = out {
            defs.entry(symbol).or_insert(Def {
                rva: outsecs[out].rva,
                out,
            });
        }
    }
    // Weak externals carry a raw symbol-table index in their auxiliary record.
    // A normal definition of the public name wins; otherwise make that name
    // an alias for the linked fallback definition. Iterate because both COFF
    // weak aliases and `/ALTERNATENAME` mappings may form chains.
    loop {
        let before = defs.len();
        for &(name, fallback) in &weak_aliases {
            if defs.contains_key(name) {
                continue;
            }
            if let Some(fallback_def) = defs.get(fallback).copied() {
                defs.insert(name, fallback_def);
            }
        }
        // Directive aliases are a final chance for an undefined name. Strong
        // definitions and the object format's own weak-external record both
        // have precedence, matching link.exe/LLD.
        for &(from, to) in &directive_aliases {
            if defs.contains_key(from) || coff_weak_by_source.contains_key(from) {
                continue;
            }
            if let Some(target) = defs.get(to).copied() {
                defs.insert(from, target);
            }
        }
        if defs.len() == before {
            break;
        }
    }
    for &name in &forced_symbols {
        if !defs.contains_key(name) && !forced_imports.contains(name) {
            bail!(
                "undefined symbol `{}` forced by /INCLUDE",
                String::from_utf8_lossy(name)
            );
        }
    }

    // --- 3b. Now that RVAs are fixed, resolve import references: `__imp_<X>`
    // to X's IAT slot, and a bare code import to its thunk (`jmp [IAT slot]`).
    let idata_rva = idata_idx.map(|i| outsecs[i].rva).unwrap_or(0);
    let imp_slot_rva: FxHashMap<String, u64> = idata_plan
        .slot_off
        .iter()
        .map(|(k, &o)| (k.clone(), idata_rva + o))
        .collect();
    let thunk_rva: FxHashMap<String, u64> = if let Some(ti) = text_idx {
        thunk_syms
            .iter()
            .enumerate()
            .map(|(i, x)| {
                (
                    x.clone(),
                    outsecs[ti].rva + thunk_base + i as u64 * thunk_size,
                )
            })
            .collect()
    } else {
        FxHashMap::default()
    };

    // --- 4. Build the output image and copy section data in.
    let image_end = align_up(rva, sect_align);
    let mut file = vec![0u8; foff as usize];
    // Fill executable sections with int3 (0xCC) so inter-function padding and
    // any stray control flow traps rather than running into zeros — matching
    // lld/mold. Contributions and thunks overwrite the real bytes below.
    let flen = file.len();
    for os in &outsecs {
        if os.has_raw && os.chars & IMAGE_SCN_CNT_CODE != 0 {
            let start = os.file_off as usize;
            let end = (start + align_up(os.size, file_align) as usize).min(flen);
            if arm64 {
                // brk #1 (0xd4200020), one trap per 4-byte instruction slot.
                for w in file[start..end].chunks_exact_mut(4) {
                    w.copy_from_slice(&0xd420_0020u32.to_le_bytes());
                }
            } else {
                file[start..end].fill(0xCC); // int3
            }
        }
    }
    for out in [ctor_list_out, dtor_list_out].into_iter().flatten() {
        let start = outsecs[out].file_off as usize;
        file[start..start + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        // The trailing null sentinel is supplied by the zero-filled allocation.
    }
    for (oi, o) in objects.iter().enumerate() {
        for (si, sh) in o.sections.iter().enumerate() {
            let p = placements[oi][si];
            if p.dropped || !outsecs[p.out].has_raw {
                continue;
            }
            let data = o.section_data(sh);
            if data.is_empty() {
                continue;
            }
            let dst = outsecs[p.out].file_off + p.off;
            file[dst as usize..dst as usize + data.len()].copy_from_slice(data);
        }
    }
    if let Some(debug) = &debug_plan {
        let os = &outsecs[debug.out];
        let directory = (os.file_off + debug.directory_off) as usize;
        let record = (os.file_off + debug.record_off) as usize;
        let record_rva = os.rva + debug.record_off;
        // IMAGE_DEBUG_DIRECTORY, Type = IMAGE_DEBUG_TYPE_CODEVIEW.
        write_u32(&mut file, directory + 12, 2);
        write_u32(&mut file, directory + 16, debug.record_size);
        write_u32(&mut file, directory + 20, record_rva as u32);
        write_u32(&mut file, directory + 24, record as u32);
        file[record..record + 4].copy_from_slice(b"RSDS");
        file[record + 4..record + 20].copy_from_slice(&debug.guid);
        write_u32(&mut file, record + 20, 1); // PDB age
        let path = opts.pdb_path.as_deref().expect("debug plan has PDB path");
        file[record + 24..record + 24 + path.len()].copy_from_slice(path.as_bytes());
        // The allocation was zero-filled, so the path is NUL terminated.
    }

    // Relocations of type SECTION encode the one-based PE section number.
    // Build the input/output mapping before applying them; a synthetic .reloc
    // section may be appended later, but no input definition can target it.
    let mut out_to_pe_section = vec![0u16; outsecs.len()];
    for (i, &out) in order.iter().enumerate() {
        out_to_pe_section[out] = u16::try_from(i + 1).context("too many PE output sections")?;
    }

    // --- 5. Apply relocations; collect absolute sites for .reloc.
    let mut base_relocs: Vec<(u64, u16)> = Vec::new(); // (rva, kind)
    for (oi, o) in objects.iter().enumerate() {
        let target_context = RelocTargetContext {
            definitions: &defs,
            alternate_names: &alternate_by_source,
            coff_weak: &coff_weak_by_source,
            local_rvas: &local_rva[oi],
            placements: &placements[oi],
            import_slot_rvas: &imp_slot_rva,
            thunk_rvas: &thunk_rva,
        };
        for (si, sh) in o.sections.iter().enumerate() {
            let p = placements[oi][si];
            if p.dropped || !outsecs[p.out].has_raw {
                continue;
            }
            let sec_file = outsecs[p.out].file_off + p.off;
            let sec_rva = outsecs[p.out].rva + p.off;
            for (ri, r) in o.relocs(sh).iter().enumerate() {
                let field = (sec_file + r.virtual_address as u64) as usize;
                let site_rva = sec_rva + r.virtual_address as u64;
                let sym = &o.symbols[r.symbol_index as usize];
                let target = resolve_target(o, sym, r.symbol_index, &target_context)?;
                let (target_section_offset, target_section_number) = match target.out {
                    Some(out) => {
                        let offset = target
                            .rva
                            .checked_sub(outsecs[out].rva)
                            .context("relocation target precedes its PE section")?;
                        let number = out_to_pe_section[out];
                        (Some(offset), (number != 0).then_some(number))
                    }
                    None => (None, None),
                };
                let mut applied_target_rva = target.rva;
                if arm64
                    && let Some(bits) = arm64_branch_bits(r.rtype)
                    && let delta = target.rva as i64 - site_rva as i64
                    && delta & 3 == 0
                    && !fits_signed(delta, bits)
                {
                    let &(thunk_out, thunk_off) = arm64_range_thunks
                        .get(&(oi, si, ri))
                        .context("ARM64 branch relocation is out of range and has no thunk")?;
                    let thunk_rva = outsecs[thunk_out].rva + thunk_off;
                    if !arm64_branch_offset_fits(thunk_rva as i64 - site_rva as i64, bits) {
                        bail!("ARM64 range-extension thunk is out of range of its branch");
                    }
                    let thunk_file = (outsecs[thunk_out].file_off + thunk_off) as usize;
                    write_arm64_range_thunk(&mut file, thunk_file, thunk_rva, target.rva)?;
                    applied_target_rva = thunk_rva;
                }
                apply_reloc(
                    &mut file,
                    RelocInput {
                        machine: opts.machine,
                        field,
                        rtype: r.rtype,
                        target_rva: applied_target_rva,
                        target_section_offset,
                        target_section_number,
                        site_rva,
                        image_base: opts.image_base,
                    },
                    &mut base_relocs,
                )?;
            }
        }
    }

    // --- 5b. Write the import thunks — x86-64 `jmp [rip+IAT]` or ARM64
    // `adrp x16,page; ldr x16,[x16,off]; br x16` — and the .idata content.
    if let Some(ti) = text_idx {
        for (i, x) in thunk_syms.iter().enumerate() {
            let at = (outsecs[ti].file_off + thunk_base + i as u64 * thunk_size) as usize;
            let slot = imp_slot_rva[x];
            let thunk = outsecs[ti].rva + thunk_base + i as u64 * thunk_size;
            if arm64 {
                // adrp x16, page(slot)
                let page = ((slot >> 12) as i64 - (thunk >> 12) as i64) & 0x1f_ffff;
                let adrp = 0x9000_0010u32
                    | ((page as u32 & 0x3) << 29)
                    | (((page as u32 >> 2) & 0x7ffff) << 5);
                // ldr x16, [x16, #(slot & 0xfff)]  (scaled by 8)
                let off12 = ((slot & 0xfff) >> 3) as u32;
                let ldr = 0xf940_0210u32 | (off12 << 10);
                let br = 0xd61f_0200u32; // br x16
                write_u32(&mut file, at, adrp);
                write_u32(&mut file, at + 4, ldr);
                write_u32(&mut file, at + 8, br);
            } else {
                let disp = slot as i64 - (thunk as i64 + 6);
                file[at] = 0xFF;
                file[at + 1] = 0x25;
                file[at + 2..at + 6].copy_from_slice(&(disp as i32).to_le_bytes());
            }
        }
    }
    if let Some(ii) = idata_idx {
        let at = outsecs[ii].file_off as usize;
        if mixed_import {
            let end = at + outsecs[ii].size as usize;
            import::write_into(&idata_plan, idata_rva, &mut file[at..end]);
        } else {
            let bytes = import::write(&idata_plan, idata_rva);
            file[at..at + bytes.len()].copy_from_slice(&bytes);
        }
    }
    // Write .edata: each export's RVA comes from its resolved definition.
    let (mut export_dir_rva, mut export_dir_size) = (0u64, 0u64);
    if let (Some(ei), Some(ed)) = (edata_idx, &edata_plan) {
        let edata_rva = outsecs[ei].rva;
        let mut rva_of: FxHashMap<String, u64> = FxHashMap::default();
        for request in &export_requests {
            if request.forwarder {
                continue;
            }
            match defs.get(request.target.as_bytes()) {
                Some(d) => {
                    rva_of.insert(request.name.clone(), d.rva);
                }
                None if request.target == request.name => {
                    bail!("exported symbol `{}` is undefined", request.name)
                }
                None => bail!(
                    "exported symbol `{}` targets undefined symbol `{}`",
                    request.name,
                    request.target
                ),
            }
        }
        let bytes = export::write(ed, edata_rva, &rva_of);
        let at = outsecs[ei].file_off as usize;
        file[at..at + bytes.len()].copy_from_slice(&bytes);
        export_dir_rva = edata_rva;
        export_dir_size = ed.size;
    }

    // --- 6. Emit .reloc if there are absolute references.
    let reloc_bytes = build_reloc(&base_relocs);
    let reloc_rva;
    let reloc_size = reloc_bytes.len() as u64;
    if !reloc_bytes.is_empty() {
        let ro = align_up(rva, sect_align);
        reloc_rva = ro;
        let fo = align_up(foff, file_align);
        outsecs.push(OutSec {
            name: b".reloc".to_vec(),
            chars: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE,
            align: 4,
            size: reloc_size,
            rva: ro,
            file_off: fo,
            has_raw: true,
        });
        order.push(outsecs.len() - 1);
        out_to_pe_section.push(u16::try_from(order.len()).context("too many PE output sections")?);
        let need = (fo + align_up(reloc_size, file_align)) as usize;
        if file.len() < need {
            file.resize(need, 0);
        }
        file[fo as usize..fo as usize + reloc_bytes.len()].copy_from_slice(&reloc_bytes);
        rva = ro + reloc_size;
    } else {
        reloc_rva = 0;
    }
    let image_end = align_up(rva, sect_align).max(image_end);

    // --- 6b. Exception directory: .pdata is an array of RUNTIME_FUNCTION
    // records (BeginAddress, EndAddress, UnwindInfoAddress — all RVAs, filled
    // by the ADDR32NB relocations above). The OS binary-searches it, so it must
    // be sorted by BeginAddress across all contributing objects.
    // A RUNTIME_FUNCTION is 12 bytes on x86-64 (Begin/End/UnwindInfo) but 8 on
    // ARM64 (Begin/UnwindData); both begin with the function's RVA.
    let rf = if arm64 { 8usize } else { 12 };
    let mut pdata_rva = 0u64;
    let mut pdata_size = 0u64;
    if let Some(&pi) = out_index.get(b".pdata".as_slice())
        && outsecs[pi].rva != 0
        && outsecs[pi].size as usize >= rf
    {
        pdata_rva = outsecs[pi].rva;
        pdata_size = outsecs[pi].size;
        let base = outsecs[pi].file_off as usize;
        let n = pdata_size as usize / rf;
        // .pdata's size comes from the contributing objects' section
        // headers, so the record array can claim to run past the image the
        // layout actually allocated. Sorting is a nicety; a bad object must
        // not turn it into an out-of-bounds slice.
        let end = n.checked_mul(rf).and_then(|len| base.checked_add(len));
        if end.is_none_or(|e| e > file.len()) {
            bail!(
                ".pdata claims {n} records of {rf} bytes at {base:#x}, past the {:#x}-byte image",
                file.len()
            );
        }
        let mut recs: Vec<Vec<u8>> = (0..n)
            .map(|k| file[base + k * rf..base + k * rf + rf].to_vec())
            .collect();
        recs.sort_by_key(|r| u32::from_le_bytes([r[0], r[1], r[2], r[3]]));
        for (k, r) in recs.iter().enumerate() {
            file[base + k * rf..base + k * rf + rf].copy_from_slice(r);
        }
    }

    // TLS directory (index 9): points at `_tls_used`, the IMAGE_TLS_DIRECTORY
    // the CRT provides for `__declspec(thread)` data. The linker just wires the
    // directory to that symbol; the `.tls` template is laid out as normal data.
    let (tls_dir_rva, tls_dir_size) = match defs.get(b"_tls_used".as_slice()) {
        Some(d) => (d.rva, 40u64), // sizeof IMAGE_TLS_DIRECTORY (PE32+)
        None => (0, 0),
    };

    // --- 7. Resolve the entry point. A DLL may legitimately have none
    // (`/noentry`); otherwise the entry symbol must be defined.
    let entry_rva = match defs.get(opts.entry.as_bytes()) {
        Some(d) => d.rva,
        None if opts.dll => 0,
        None => bail!("undefined entry symbol `{}`", opts.entry),
    };

    // --- 8. Write the PE headers over the reserved header area.
    let (import_dir_rva, import_dir_size, iat_dir_rva, iat_dir_size) =
        if let Some(import) = traditional_import {
            let rva = outsecs[import.out].rva;
            (
                rva + import.dir_off,
                import.dir_size,
                rva + import.iat_off,
                import.iat_size,
            )
        } else if idata_idx.is_some() {
            (
                idata_rva + idata_plan.dir_off,
                idata_plan.dir_size,
                idata_rva + idata_plan.iat_off,
                idata_plan.iat_size,
            )
        } else {
            (0, 0, 0, 0)
        };
    let pdb = if let Some(debug) = &debug_plan {
        let modules = collect_pdb_modules(
            objects,
            &placements,
            &defs,
            &local_rva,
            &outsecs,
            &out_to_pe_section,
        )?;
        Some(pdb::build_pdb(debug.guid, opts.machine, &modules)?)
    } else {
        None
    };

    let exports: Vec<ExportSymbol> = export_requests
        .iter()
        .map(|request| {
            let inferred_data = !request.forwarder
                && defs
                    .get(request.target.as_bytes())
                    .is_some_and(|def| outsecs[def.out].chars & IMAGE_SCN_CNT_CODE == 0);
            ExportSymbol {
                name: request.name.clone(),
                ordinal: request.ordinal.unwrap(),
                is_data: request.data || inferred_data,
                noname: request.noname,
                private: request.private,
                forwarder: request.forwarder.then(|| request.target.clone()),
            }
        })
        .collect();

    write_headers(
        &mut file,
        &HeaderInputs {
            options: opts,
            output_sections: &outsecs,
            section_order: &order,
            entry_rva,
            image_end,
            headers_size,
            reloc_rva,
            reloc_size,
            import_dirs: [import_dir_rva, import_dir_size, iat_dir_rva, iat_dir_size],
            exception_dir: [pdata_rva, pdata_size],
            export_dir: [export_dir_rva, export_dir_size],
            tls_dir: [tls_dir_rva, tls_dir_size],
            debug_dir: debug_plan.as_ref().map_or([0, 0], |debug| {
                [outsecs[debug.out].rva + debug.directory_off, 28]
            }),
        },
    );
    Ok(LinkOutput {
        image: file,
        pdb,
        exports,
    })
}
