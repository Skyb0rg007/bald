//! Layout phase 2: the dynamic shape of the output. Classifies exports and
//! preemptibility, runs the relocation scan, merges GOT/IPLT demands,
//! builds DynInfo (dynsym, versioning, PLT, COPY relocations), counts every
//! dynamic relocation, and sizes the synthetic sections.

use anyhow::Result;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_elf::*;
use bald_input_storage::par_collect_ok;
use bald_input_types::FileRef;
#[cfg(test)]
use bald_layout_dyn_common::dynamic_symbol_hashes;
pub use bald_layout_dyn_scan::{ScanPre, ScanPrepare, scan_pre, scan_prepare};
use bald_layout_dyn_select::RefFlags;
use bald_layout_types::*;
pub use bald_reloc::relr_addresses;
use bald_reloc::{base_relative_target_cached, interposable_gidx};
use bald_resolve::{Definition, Resolution};

/// Everything phase 2 decides.
pub struct DynShape {
    pub got: GotTable,
    pub iplt: IpltTable,
    /// Per file: (section, relocation index) of every abs64 site in the
    /// scanned sections — the write-phase dynamic-relocation emitters walk
    /// this instead of re-streaming every relocation.
    pub abs64_sites: Vec<Vec<(u32, u32)>>,
    pub global_flags: Vec<u8>,
    pub dyn_info: Option<DynInfo>,
    pub iplt_sec: Option<u32>,
    pub igot_sec: Option<u32>,
    pub rela_iplt_sec: Option<u32>,
    pub eh: EhFrames,
    pub eh_sec: Option<u32>,
    pub eh_hdr_sec: Option<u32>,
    pub got_sec: Option<u32>,
}

pub fn build_dynamic_shape(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &mut OutSecs,
    placements: &[&'static mut [Placement]],
    opts: &Options,
    pre: Option<ScanPre>,
) -> Result<DynShape> {
    // Out-of-band `.relr.dyn` size hint (see `bald_layout::compute`): 0 on
    // pass 1, exact encoded byte size on pass 2.
    let relr_hint = opts.relr_hint.load(std::sync::atomic::Ordering::Relaxed);
    let Options {
        interp,
        pie,
        relro,
        now,
        pack_relative_relocs,
        hash_style,
        shared,
        dynamic_list,
        bsymbolic,
        init,
        fini,
        ..
    } = *opts;
    let pic = pie || shared;
    // RELR needs the loader to support DT_RELR. glibc gates this behind a
    // versioned dependency GLIBC_ABI_DT_RELR: a dynamic exe or shared lib
    // MUST carry a verneed for it (so an old loader refuses rather than
    // mis-loads); a static-pie self-relocates with no loader check. If a
    // marker is required but no linked DSO provides it, RELR is unsafe and
    // we fall back to .rela.dyn.
    let relr_needs_marker = pack_relative_relocs && pic && (shared || !dsos.is_empty());
    let relr_provider: Option<u32> = if relr_needs_marker {
        dsos.iter()
            .position(|d| d.provides_relr_ver)
            .map(|i| i as u32)
    } else {
        None
    };
    // RELR is safe to emit when: requested + PIC, and either no marker is
    // needed (static-pie) or a provider was found.
    let relr_ok = pack_relative_relocs && pic && (!relr_needs_marker || relr_provider.is_some());
    let sdbg = std::env::var_os("BALD_LAYOUT_STATS").is_some();
    let mut st0 = std::time::Instant::now();
    let mut smark = |what: &str| {
        if sdbg {
            let now = std::time::Instant::now();
            eprintln!("shape.{what}: {:.3} ms", (now - st0).as_secs_f64() * 1e3);
            st0 = now;
        }
    };
    // --- Exported defined globals: every shared library exports its defined,
    // default-visibility globals; an executable does the same only under
    // -E/--export-dynamic (so a dlopen'd plugin or a DSO can bind back to
    // the main program). A --version-script further filters this set (its
    // `local:` patterns hide symbols) and versions what remains.
    let pre = match pre {
        Some(p) => p,
        None => {
            let views: Vec<(usize, usize)> = placements
                .iter()
                .map(|p| (p.as_ptr() as usize, p.len()))
                .collect();
            let flags: Vec<u64> = outsecs.iter().map(|s| s.flags).collect();
            scan_pre(files, dsos, resolution, &views, &flags, opts, None)?
        }
    };
    let ScanPre {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        mut global_flags,
        per_file_got,
    } = pre;
    smark("exports+preempt+scan");
    let mut got = GotTable::new(opts.arch);
    let mut iplt = IpltTable::default();
    let mut import_flags: FxHashMap<u32, RefFlags> = FxHashMap::default();
    let mut import_order: Vec<u32> = Vec::new();
    // Per-file abs64 relocation sites, kept for the RELATIVE/symbolic count
    // below and handed to the writer via the layout — the scan already
    // streamed every relocation to find these, so nobody walks the full
    // relocation set for them again.
    let mut abs64_sites: Vec<Vec<(u32, u32)>> = Vec::with_capacity(files.len());
    for (keys, itargets, imports, abs64) in per_file_got {
        abs64_sites.push(abs64);
        for key in keys {
            got.add(key);
        }
        for t in itargets {
            iplt.add(t);
        }
        for (gidx, kind) in imports {
            let e = import_flags.entry(gidx).or_insert_with(|| {
                import_order.push(gidx);
                RefFlags::default()
            });
            match kind {
                ImportKind::Direct => e.direct = true,
                ImportKind::Got => e.got = true,
                ImportKind::Tls => e.tls = true,
                ImportKind::PltCall => e.plt_call = true,
                ImportKind::AbsRef => e.abs_ref = true,
            }
        }
    }
    // A strong undefined symbol-table entry can retain an as-needed provider
    // even when no relocation names it. Keep those naked imports separate:
    // unlike relocation-backed imports, GNU omits one from an executable when
    // no loaded DSO defines or references it; shared outputs publish all.
    let naked_dynamic_imports: Vec<u32> = resolution
        .strong_dynamic_references
        .iter()
        .copied()
        .filter(|gidx| !import_flags.contains_key(gidx))
        .collect();
    smark("scan-fold");

    // --- Classify imports: functions get canonical PLT entries; data with
    // direct references gets COPY relocations; GOT-only references get
    // GLOB_DAT slots the dynamic loader fills.
    // Dynamic machinery exists for shared libraries, executables linked
    // against DSOs, and static PIE (which needs .dynamic + RELATIVE records
    // for its self-relocating startup, but no interpreter).
    // A script that discards `.dynamic` is saying this image has no dynamic
    // apparatus — the kernel's boot decompressor does exactly that, links
    // `-pie --no-dynamic-linker` and is then turned into a flat binary. ld
    // honours it because its own `.dynamic` goes through the same section
    // matching; here the sections are synthesised, so the question is asked
    // outright.
    let dynamic_discarded = opts.script.is_some_and(|sc| {
        sc.insert().is_none()
            && sc.place("", b".dynamic", SHF_ALLOC | SHF_WRITE) == Some(bald_script::Place::Discard)
    });
    let mut dyn_info = if (!shared && !pie && dsos.is_empty()) || dynamic_discarded {
        None
    } else {
        let selection = bald_layout_dyn_select::select_dynamic_inputs(
            files,
            dsos,
            resolution,
            opts,
            &import_flags,
            &import_order,
            &naked_dynamic_imports,
        )?;
        Some(bald_layout_dyn_info::build_dyn_info(
            bald_layout_dyn_info::DynInfoRequest {
                files,
                dsos,
                resolution,
                outsecs,
                opts,
                import_flags: &import_flags,
                import_order: &import_order,
                exports,
                export_node,
                explicit_ver,
                preemptible: &preemptible,
                selection,
                relr_provider,
            },
            &mut smark,
        )?)
    };

    // Finalize the dense base-relative bit now that canonical PLT/COPY and
    // preemption decisions are known. The scan built every non-dynamic
    // definition's answer already; only DSO definitions with executable-local
    // canonical addresses need setting, while preemptible exports must clear.
    if let Some(d) = &dyn_info
        && !d.shared
    {
        for &gidx in d.plt_map.keys() {
            if matches!(
                resolution.globals[gidx as usize].def,
                Definition::Dynamic { .. }
            ) {
                global_flags[gidx as usize] |= bald_reloc::GF_BASE_REL;
            }
        }
        for &(gidx, _) in &d.copies {
            global_flags[gidx as usize] |= bald_reloc::GF_BASE_REL;
        }
    }
    for gidx in preemptible.iter() {
        global_flags[gidx as usize] &= !bald_reloc::GF_BASE_REL;
    }
    #[cfg(debug_assertions)]
    for gidx in 0..resolution.globals.len() as u32 {
        debug_assert_eq!(
            global_flags[gidx as usize] & bald_reloc::GF_BASE_REL != 0,
            bald_reloc::base_relative_global(files, resolution, dyn_info.as_ref(), gidx),
            "cached base-relative classification differs for global {gidx}"
        );
    }

    // --- Count, in one pass over the absolute-64 data relocations, the two
    // kinds of dynamic reloc they can turn into:
    //   * an image-slide RELATIVE reloc when the target is base-relative
    //     (PIE/PIC only — the loader adds the load bias); and
    //   * a symbolic reloc when the target is instead an interposable import
    //     (dynamic output only) — a 64-bit data pointer to an external or
    //     preemptible symbol that cannot be baked in, e.g. the `DW.ref.*` slots
    //     GCC emits for C++ typeinfo/personality.
    // The two are mutually exclusive by base-relativeness, and both share the
    // section filter and the r_abs64 gate, so a single scan replaces what were
    // two full passes over every relocation, each recomputing
    // base_relative_target. Predicates match the apply pass exactly so counting
    // and emission agree — a mismatch would corrupt .rela.dyn.
    smark("base-relative");
    let mut relative_count: u64 = 0;
    let mut symbolic_count: u64 = 0;
    if pic || dyn_info.is_some() {
        // Parallel per file: the pass only sums two counters, so per-file
        // partial sums merge trivially and order can't matter.
        let dyn_ref = dyn_info.as_ref();
        let abs64_ref = &abs64_sites;
        let per_file: Vec<(u64, u64)> =
            par_collect_ok(files.par_iter().enumerate().map(
                |(fi, obj)| -> Result<(u64, u64)> {
                    let (mut rel, mut sym) = (0u64, 0u64);
                    // The scan collected these under exactly this pass's section
                    // filter (placed, allocated, non-merge/eh) — walk the short
                    // list instead of every relocation in the file.
                    for &(shndx, ri) in &abs64_ref[fi] {
                        let rela = &obj.relas_for(shndx as usize)?[ri as usize];
                        let base_rel = base_relative_target_cached(
                            fi as u32,
                            obj,
                            resolution,
                            &global_flags,
                            rela.sym(),
                        );
                        if pic && base_rel {
                            rel += 1;
                        } else if dyn_ref.is_some()
                            && !base_rel
                            && interposable_gidx(
                                fi as u32,
                                obj,
                                resolution,
                                &preemptible,
                                rela.sym(),
                            )
                            .is_some()
                        {
                            sym += 1;
                        }
                    }
                    Ok((rel, sym))
                },
            ))?;
        for (r, s) in per_file {
            relative_count += r;
            symbolic_count += s;
        }
    }
    // GOT slots holding base-relative addresses need a RELATIVE reloc in any
    // PIC output (PIE or shared); this mirrors the writer's GOT-slot pass,
    // which is gated on the same `pic` condition.
    if pic {
        for &(entry, _) in &got.entries {
            let GotEntry::Addr(target) = entry else {
                continue;
            };
            match target {
                GotTarget::Global(gidx) => {
                    let is_glob = dyn_info
                        .as_ref()
                        .is_some_and(|d| d.glob_dat.contains(&gidx));
                    if !is_glob && global_flags[gidx as usize] & bald_reloc::GF_BASE_REL != 0 {
                        relative_count += 1;
                    }
                }
                GotTarget::Local(f, s) => {
                    let sym = &files[f as usize].symbols[s as usize];
                    if !sym.is_abs() && !sym.is_undef() {
                        relative_count += 1;
                    }
                }
            }
        }
    }
    // In a dynamic (incl. PIE) executable, IFUNC IRELATIVE records are
    // processed by ld.so out of the PLT relocation table, not the static
    // __rela_iplt path.
    //
    // They go in JMPREL rather than .rela.dyn because of WHEN the loader
    // reads each: .rela.dyn first, JMPREL last. A resolver that calls
    // anything through the PLT — legal, if unusual — would otherwise run
    // while those slots still hold their lazy stubs, and on i386 that is a
    // jump to an unrelocated address. ld puts them in JMPREL for the same
    // reason, and glibc always applies the IRELATIVE entries it finds there
    // eagerly, lazy binding or not.
    //
    // A static PIE is the exception: nothing reads JMPREL there, because
    // there is no loader. It self-relocates out of `.rela.dyn`, which is
    // therefore where its records stay.
    let loader_present = dyn_info.is_some() && (shared || !dsos.is_empty());
    let ifunc_in_jmprel = loader_present;
    let ifunc_in_rela_dyn = dyn_info.is_some() && !loader_present;
    let irelative_count = if ifunc_in_rela_dyn {
        iplt.keys.len() as u64
    } else {
        0
    };

    smark("relcount");
    // --- Synthetic sections for the dynamic executable machinery.
    if let Some(d) = &mut dyn_info {
        // d.dynsyms already includes copies and exports (built from
        // dynsym_order); only the null entry and the copy aliases are extra.
        let nsym = (d.dynsyms.len() + d.copy_aliases.len()) as u64 + 1;
        // Shared libraries have no interpreter; neither does a static PIE
        // (its rcrt startup self-relocates via _DYNAMIC).
        if !shared && !dsos.is_empty() {
            d.interp_sec = Some(outsecs.get_sec(b".interp", SHF_ALLOC, SHT_PROGBITS));
            outsecs[d.interp_sec.unwrap() as usize].size = interp.len() as u64 + 1;
        }
        // Every table below is a different size at 32 bits: a symbol is 16
        // bytes, a dynamic tag 8, a relocation 8 (REL, addend in the
        // content), a GOT slot 4.
        let word = opts.arch.word_size();
        let sym_bytes = bald_layout_types::sym_size(opts.arch);
        let rel_bytes = if opts.arch.is_32bit() {
            bald_elf::REL32_SIZE
        } else {
            24
        };
        d.dynsym_sec = outsecs.get_sec(b".dynsym", SHF_ALLOC, SHT_DYNSYM);
        let o = &mut outsecs[d.dynsym_sec as usize];
        o.align = word;
        o.size = nsym * sym_bytes;
        d.dynstr_sec = outsecs.get_sec(b".dynstr", SHF_ALLOC, SHT_STRTAB);
        outsecs[d.dynstr_sec as usize].size = d.dynstr.len() as u64;
        if hash_style != bald_args_types::HashStyle::Gnu {
            let hash = outsecs.get_sec(b".hash", SHF_ALLOC, SHT_HASH);
            let o = &mut outsecs[hash as usize];
            o.align = word;
            o.size = 8 + 4 * (nsym.max(1) + nsym); // nbucket = nsym
            d.hash_sec = Some(hash);
        }
        // .gnu.hash: header(16) + 1 bloom word(8) + 1 bucket(4) + chain per
        // export(4). One bucket keeps every export consecutive from the symbol
        // offset (no dynsym sort needed); still a valid, loader-usable table.
        if hash_style != bald_args_types::HashStyle::Sysv {
            let gh = outsecs.get_sec(b".gnu.hash", SHF_ALLOC, SHT_GNU_HASH);
            let o = &mut outsecs[gh as usize];
            o.align = word;
            // The bloom filter is one WORD wide, which is what the loader
            // reads it as: 8 bytes at 64 bits, 4 at 32.
            o.size = 16 + word + 4 + d.gnu_hash_nexports as u64 * 4;
            d.gnu_hash_sec = Some(gh);
        }
        // Symbol version tables. .gnu.version (versym) is needed whenever we
        // reference or define any version; .gnu.version_r holds imported
        // (Verneed) versions, .gnu.version_d our own defined (Verdef) versions.
        if !d.verneeds.is_empty() || !d.verdefs.is_empty() {
            let vs = outsecs.get_sec(b".gnu.version", SHF_ALLOC, SHT_GNU_VERSYM);
            let o = &mut outsecs[vs as usize];
            o.align = 2;
            o.size = nsym * 2;
            d.gnu_version_sec = Some(vs);
        }
        if !d.verneeds.is_empty() {
            let vr = outsecs.get_sec(b".gnu.version_r", SHF_ALLOC, SHT_GNU_VERNEED);
            let sz: u64 = d
                .verneeds
                .iter()
                .map(|v| 16 + v.auxes.len() as u64 * 16)
                .sum();
            let o = &mut outsecs[vr as usize];
            o.align = word;
            o.size = sz;
            d.gnu_version_r_sec = Some(vr);
        }
        if !d.verdefs.is_empty() {
            // Verdef is 20 bytes; each Verdaux is 8. Every record has one aux
            // for its own name plus one for a parent version, if any.
            let vd = outsecs.get_sec(b".gnu.version_d", SHF_ALLOC, SHT_GNU_VERDEF);
            let sz: u64 = d
                .verdefs
                .iter()
                .map(|v| 20 + 8 + if v.parent_name_off.is_some() { 8 } else { 0 })
                .sum();
            let o = &mut outsecs[vd as usize];
            o.align = 4;
            o.size = sz;
            d.gnu_version_d_sec = Some(vd);
        }
        // TLS records derived from the GOT entries. This predicate must
        // mirror the writer's emission pass exactly:
        //   TpOff against a dynsym-bound symbol → TPOFF64(sym);
        //   TpOff resolved locally in a shared library → TPOFF64(0, addend);
        //   TlsIndex → DTPMOD64(sym) + DTPOFF64(sym), or DTPMOD64(0) with a
        //   link-time offset for module-local symbols;
        //   TlsLdIndex → DTPMOD64(0).
        let dynsym_tls = |t: GotTarget| -> bool {
            matches!(t, GotTarget::Global(g) if matches!(
                resolution.globals[g as usize].def,
                Definition::Dynamic { .. }
            ) || d.preemptible.contains(&g))
        };
        let tls_reloc_count: u64 = got
            .entries
            .iter()
            .map(|&(e, _)| match e {
                GotEntry::TpOff(t) => (dynsym_tls(t) || shared) as u64,
                GotEntry::TlsIndex(t) => 1 + dynsym_tls(t) as u64,
                GotEntry::TlsLdIndex => 1,
                GotEntry::TlsDesc(_) => 1,
                GotEntry::Addr(_) => 0,
            })
            .sum();
        // RELR: R_*_RELATIVE relocs leave .rela.dyn and pack into
        // .relr.dyn (DT_RELR). Only PIC outputs have relative relocs, and
        // the encoded size is supplied by the layout two-pass (relr_hint);
        // it is shift-invariant, so the pass-1 hint (0) yields the correct
        // count that pass 2 sizes with.
        let use_relr = relr_ok && relative_count > 0;
        let relr_relative = if use_relr { relative_count } else { 0 };
        let n_rela_dyn = (d.glob_dat.len() + d.copies.len()) as u64
            + tls_reloc_count
            + (relative_count - relr_relative)
            + irelative_count
            + symbolic_count;
        d.relacount = relative_count - relr_relative;
        if n_rela_dyn > 0 {
            // i386's dynamic relocations are REL, and the section is named
            // for the form it holds — the loader finds it through DT_REL
            // either way, but every reader of the section table would be
            // lied to by the other name.
            let (name, sh_type) = if opts.arch.is_32bit() {
                (b".rel.dyn".as_slice(), SHT_REL)
            } else {
                (b".rela.dyn".as_slice(), SHT_RELA)
            };
            let s = outsecs.get_sec(name, SHF_ALLOC, sh_type);
            let o = &mut outsecs[s as usize];
            o.align = word;
            o.size = n_rela_dyn * rel_bytes;
            d.rela_dyn_sec = Some(s);
        }
        if use_relr {
            let s = outsecs.get_sec(
                b".relr.dyn",
                SHF_ALLOC,
                if opts.android_relr_tags {
                    SHT_ANDROID_RELR
                } else {
                    SHT_RELR
                },
            );
            let o = &mut outsecs[s as usize];
            o.align = 8;
            o.size = relr_hint;
            d.relr_dyn_sec = Some(s);
        }
        // The PLT relocation table also carries the IFUNC records in a
        // dynamic link, so it can exist for them alone.
        let n_irelative = if ifunc_in_jmprel {
            iplt.keys.len() as u64
        } else {
            0
        };
        if !d.plt_syms.is_empty() || n_irelative > 0 {
            let n = d.plt_syms.len() as u64 + n_irelative;
            let (name, sh_type) = if opts.arch.is_32bit() {
                (b".rel.plt".as_slice(), SHT_REL)
            } else {
                (b".rela.plt".as_slice(), SHT_RELA)
            };
            let s = outsecs.get_sec(name, SHF_ALLOC, sh_type);
            let o = &mut outsecs[s as usize];
            o.align = word;
            o.size = n * rel_bytes;
            d.rela_plt_sec = Some(s);
            if !d.plt_syms.is_empty() {
                let n = d.plt_syms.len() as u64;
                let s = outsecs.get_sec(b".plt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
                let o = &mut outsecs[s as usize];
                o.align = 16;
                o.size = opts.arch.plt0_size() + n * PLT_ENTRY_SIZE; // + PLT0
                d.plt_sec = Some(s);
                let s = outsecs.get_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
                let o = &mut outsecs[s as usize];
                o.align = word;
                o.size = (opts.arch.got_plt_reserved() + n) * word;
                d.got_plt_sec = Some(s);
            }
        }
        // Locate init/fini sections so the loader can run
        // constructors/destructors (DT_INIT_ARRAY etc.) — without these,
        // ctors silently don't run in dynamic/PIE executables.
        let find = |name: &[u8]| {
            outsecs
                .iter()
                .position(|s| s.name == name)
                .map(|i| i as u32)
        };
        d.init_sec = find(b".init");
        d.fini_sec = find(b".fini");
        d.init_array_sec = find(b".init_array");
        d.fini_array_sec = find(b".fini_array");
        // -init/-fini: a *defined* named symbol overrides the section
        // address as the DT_INIT/DT_FINI target (GNU semantics: an
        // undefined name silently falls back).
        let defined_sym = |name: Option<&str>| -> Option<Vec<u8>> {
            let n = name?;
            matches!(
                resolution.lookup(n.as_bytes())?.def,
                Definition::Section(_) | Definition::Absolute(_)
            )
            .then(|| n.as_bytes().to_vec())
        };
        d.init_name = defined_sym(init);
        d.fini_name = defined_sym(fini);
        let init_fini_tags = (d.init_name.is_some() || d.init_sec.is_some()) as u64
            + (d.fini_name.is_some() || d.fini_sec.is_some()) as u64
            + d.init_array_sec.is_some() as u64 * 2 // ARRAY + ARRAYSZ
            + d.fini_array_sec.is_some() as u64 * 2;

        // DT_FLAGS accumulates DF_BIND_NOW (-z now under RELRO), DF_SYMBOLIC
        // (-Bsymbolic), and DF_STATIC_TLS (a shared library whose TLS access
        // relaxed to initial-exec must live in the loader's static TLS
        // reserve).
        d.dt_flags = 0;
        if now && relro {
            d.dt_flags |= DF_BIND_NOW;
        }
        // DF_SYMBOLIC is all-or-nothing at the loader, so it cannot express
        // a dynamic list's exceptions: with one present the binding is
        // settled here at link time and the flag is dropped, as GNU ld drops
        // it. Emitting it anyway would make the loader bind the exceptions
        // locally too, which is the whole thing the list asks not to happen.
        if shared && bsymbolic == bald_args_types::Bsymbolic::All && dynamic_list.is_none() {
            d.dt_flags |= DF_SYMBOLIC;
        }
        if shared
            && got
                .entries
                .iter()
                .any(|(e, _)| matches!(e, GotEntry::TpOff(_)))
        {
            d.dt_flags |= DF_STATIC_TLS;
        }

        // DT_FLAGS_1 carries DF_1_PIE for a main program and repeats
        // BIND_NOW as DF_1_NOW, which is the bit hardening scanners read:
        // an image that resolved eagerly and said so only in DT_FLAGS was
        // reported as lazy-binding. GNU ld sets both, for libraries too.
        d.dt_flags_1 = (u64::from(pie && !shared) * DF_1_PIE) | (u64::from(d.dt_flags & DF_BIND_NOW != 0) * DF_1_NOW)
            // Bits the link line asked for by name (-z nodelete and the
            // rest): promises to the loader, carried through verbatim.
            | opts.dt_flags_1;
        d.dt_flags |= opts.dt_flags;

        // .dynamic entry count: NEEDED×k + fixed tags + optional groups + NULL.
        d.dyn_count = d.needed_off.len() as u64
            + 4 // SYMTAB SYMENT STRTAB STRSZ
            // DT_DEBUG is the loader's slot for the r_debug pointer in a
            // main program; GNU ld does not give a shared library one.
            + u64::from(!shared)
            + d.hash_sec.is_some() as u64 // DT_HASH
            + d.gnu_hash_sec.is_some() as u64 // DT_GNU_HASH
            + d.soname_off.is_some() as u64 // DT_SONAME
            + d.runpath_off.is_some() as u64 // DT_RUNPATH
            + d.audit_off.is_some() as u64 // DT_AUDIT
            + d.depaudit_off.is_some() as u64 // DT_DEPAUDIT
            + d.filter_offs.len() as u64 // DT_FILTER
            + d.auxiliary_offs.len() as u64 // DT_AUXILIARY
            + init_fini_tags
            + if n_rela_dyn > 0 { 3 } else { 0 }
            + u64::from(d.relacount > 0) // DT_RELACOUNT
            + if use_relr { 3 } else { 0 } // DT_RELR RELRSZ RELRENT
            + if d.plt_sec.is_some() { 4 } else { 0 }
            + d.gnu_version_sec.is_some() as u64 // DT_VERSYM
            + if d.gnu_version_r_sec.is_some() { 2 } else { 0 } // VERNEED VERNEEDNUM
            + if d.gnu_version_d_sec.is_some() { 2 } else { 0 } // VERDEF VERDEFNUM
            + u64::from(d.dt_flags_1 != 0) // DT_FLAGS_1
            + u64::from(d.dt_flags != 0) // DT_FLAGS
            + 1
            // --spare-dynamic-tags: room past the terminator for a
            // post-link tool to add entries without moving .dynamic.
            + opts.spare_dynamic_tags; // NULL
        d.dynamic_sec = outsecs.get_sec(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_DYNAMIC);
        let o = &mut outsecs[d.dynamic_sec as usize];
        o.align = 8;
        o.size = d.dyn_count * word * 2;
    }

    // --- IFUNC machinery: .iplt stubs and writable .igot slots. In a static
    // link the IRELATIVE records go in .rela.iplt (processed by crt via
    // __rela_iplt_start/end); in a dynamic/PIE link ld.so processes them out
    // of .rela.dyn instead (folded in above via irelative_count).
    let (iplt_sec, igot_sec, rela_iplt_sec) = if iplt.keys.is_empty() {
        (None, None, None)
    } else {
        let n = iplt.keys.len() as u64;
        let word = opts.arch.word_size();
        let rel_bytes = if opts.arch.is_32bit() {
            bald_elf::REL32_SIZE
        } else {
            24
        };
        let i = outsecs.get_sec(b".iplt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
        outsecs[i as usize].align = 16;
        outsecs[i as usize].size = n * IPLT_ENTRY_SIZE;
        let g = outsecs.get_sec(b".igot", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        outsecs[g as usize].align = word;
        outsecs[g as usize].size = n * word;
        let rela = if ifunc_in_jmprel || ifunc_in_rela_dyn {
            None
        } else {
            let (name, sh_type) = if opts.arch.is_32bit() {
                (b".rel.iplt".as_slice(), SHT_REL)
            } else {
                (b".rela.iplt".as_slice(), SHT_RELA)
            };
            let r = outsecs.get_sec(name, SHF_ALLOC, sh_type);
            outsecs[r as usize].align = word;
            outsecs[r as usize].size = n * rel_bytes;
            Some(r)
        };
        (Some(i), Some(g), rela)
    };

    // .eh_frame collection is independent of this entire dynamic-shape
    // build. The layout driver runs it alongside us and attaches its two
    // synthetic sections afterwards; keeping it here serialized ~0.9 ms of
    // parallel parsing after the mostly-serial merge/classify block.
    smark("synthetic");
    let got_sec = if got.entries.is_empty() && resolution.lookup(b"_GLOBAL_OFFSET_TABLE_").is_none()
    {
        None
    } else {
        // In a dynamic executable the loader writes GLOB_DAT slots, so
        // .got must be writable (no RELRO support yet).
        let got_flags = if dyn_info.is_some() {
            SHF_ALLOC | SHF_WRITE
        } else {
            SHF_ALLOC
        };
        let idx = outsecs.get_sec(b".got", got_flags, SHT_PROGBITS);
        let osec = &mut outsecs[idx as usize];
        osec.flags |= got_flags;
        osec.align = 8;
        osec.size = got.size;
        Some(idx)
    };

    Ok(DynShape {
        got,
        iplt,
        abs64_sites,
        global_flags,
        dyn_info,
        iplt_sec,
        igot_sec,
        rela_iplt_sec,
        eh: Default::default(),
        eh_sec: None,
        eh_hdr_sec: None,
        got_sec,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_dynamic_hashes_match_independent_hashes() {
        for name in [
            b"".as_slice(),
            b"main".as_slice(),
            b"_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$".as_slice(),
        ] {
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args_types::HashStyle::Both),
                (elf_hash(name), gnu_hash(name))
            );
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args_types::HashStyle::Sysv),
                (elf_hash(name), 0)
            );
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args_types::HashStyle::Gnu),
                (0, gnu_hash(name))
            );
        }
    }
}
