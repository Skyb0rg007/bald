//! The dynamic-linking tables of the output image: .interp, .dynsym and
//! its hash tables, PLT/.got.plt, .rela.dyn/.rela.plt, symbol versioning,
//! and .dynamic itself.

use anyhow::{Context, Result, bail};

use bald_elf::*;
use bald_input_types::FileRef;
use bald_layout_types::{GotEntry, GotTarget, Layout, MERGE_SEC};
use bald_output_apply::{write32, write64};
use bald_output_dyn_meta::{write_hash_tables, write_version_tables};
use bald_output_dyn_symbols::write_symbols;
use bald_output_plt::{
    put_reloc, write_plt_aarch64, write_plt_i386, write_plt_riscv64, write_word,
};
use bald_resolve::Resolution;

/// Write .interp, .dynsym/.dynstr/.hash, the lazy-binding PLT and .got.plt,
/// the dynamic relocation tables, and .dynamic.
pub fn write_dynamic(
    out: &mut [u8],
    files: &[FileRef],
    resolution: &Resolution,
    layout: &Layout,
    interp_path: &str,
) -> Result<()> {
    let Some(d) = &layout.dynamic else {
        return Ok(());
    };
    let sec = |i: u32| &layout.outsecs[i as usize];

    let dynsyms = write_symbols(out, files, resolution, layout, interp_path);
    let class32 = layout.arch.is_32bit();
    write_hash_tables(out, d, layout, &dynsyms);
    // PLT + .got.plt + .rela.plt (lazy binding).
    if let (Some(plt_sec), Some(gp_sec), Some(rp_sec)) = (d.plt_sec, d.got_plt_sec, d.rela_plt_sec)
    {
        let plt = sec(plt_sec);
        let gp = sec(gp_sec);
        let rp = sec(rp_sec);
        if layout.arch == Arch::Riscv64 {
            // riscv .got.plt[0]/[1] are loader-filled (resolver, link_map),
            // left zero here; entry slots begin at [2].
            write_plt_riscv64(out, d, plt, gp, rp, layout);
        } else if layout.arch == Arch::Aarch64 {
            // .got.plt[0] = &.dynamic (loader convention); [1], [2] filled.
            write64(out, gp.offset as usize, sec(d.dynamic_sec).addr);
            write_plt_aarch64(out, d, plt, gp, rp, layout);
        } else if layout.arch == Arch::X86 {
            // .got.plt[0] = &.dynamic, as on x86-64; [1] and [2] are the
            // loader's.
            write_word(out, layout, gp.offset as usize, sec(d.dynamic_sec).addr);
            write_plt_i386(out, d, plt, gp, rp, layout);
        } else {
            write64(out, gp.offset as usize, sec(d.dynamic_sec).addr);
            // PLT0: push .got.plt[1]; jmp *.got.plt[2]; pad
            let p0 = plt.offset as usize;
            out[p0] = 0xff;
            out[p0 + 1] = 0x35;
            write32(
                out,
                p0 + 2,
                (gp.addr as i64 + 8 - (plt.addr as i64 + 6)) as u32,
            );
            out[p0 + 6] = 0xff;
            out[p0 + 7] = 0x25;
            write32(
                out,
                p0 + 8,
                (gp.addr as i64 + 16 - (plt.addr as i64 + 12)) as u32,
            );
            out[p0 + 12..p0 + 16].fill(0x90);
            for (i, &gidx) in d.plt_syms.iter().enumerate() {
                let entry_addr = plt.addr + (1 + i as u64) * 16;
                let slot_addr = gp.addr + (3 + i as u64) * 8;
                let e = (plt.offset + (1 + i as u64) * 16) as usize;
                // jmp *slot(%rip); push $i; jmp PLT0
                out[e] = 0xff;
                out[e + 1] = 0x25;
                write32(
                    out,
                    e + 2,
                    (slot_addr as i64 - (entry_addr as i64 + 6)) as u32,
                );
                out[e + 6] = 0x68;
                write32(out, e + 7, i as u32);
                out[e + 11] = 0xe9;
                write32(
                    out,
                    e + 12,
                    (plt.addr as i64 - (entry_addr as i64 + 16)) as u32,
                );
                // Lazy slot: points at the push, so first call resolves.
                write64(
                    out,
                    (gp.offset + (3 + i as u64) * 8) as usize,
                    entry_addr + 6,
                );
                let r = Rela {
                    r_offset: slot_addr,
                    r_info: ((d.dynsym_map.index(gidx) as u64) << 32)
                        | layout.arch.r_jump_slot() as u64,
                    r_addend: 0,
                };
                let off = (rp.offset + i as u64 * 24) as usize;
                out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
            }
        }
    }

    // A static PIE has no loader and no JMPREL reader: its records go in
    // `.rela.dyn`, which its own startup walks. `rela_plt_sec` is absent
    // there, so the emission below is skipped and this one runs instead.
    let static_pie_irel = layout
        .dynamic
        .as_ref()
        .is_some_and(|d| d.rela_plt_sec.is_none() && !layout.iplt_resolvers.is_empty());
    // IFUNC IRELATIVE records, in the PLT relocation table behind the
    // JUMP_SLOTs — where the loader reads them LAST, so a resolver that
    // calls through the PLT finds those slots already resolved.
    if let Some(rp_sec) = d.rela_plt_sec
        && layout.dynamic.is_some()
        && !layout.iplt_resolvers.is_empty()
    {
        let rp = sec(rp_sec);
        let word = layout.arch.word_size();
        let stride = if layout.arch.is_32bit() { 8 } else { 24 };
        let igot = &layout.outsecs[layout.igot_sec.expect("ifuncs without an .igot") as usize];
        let mut at = (rp.offset + d.plt_syms.len() as u64 * stride) as usize;
        for (i, &resolver) in layout.iplt_resolvers.iter().enumerate() {
            let r = Rela {
                r_offset: igot.addr + i as u64 * word,
                r_info: layout.arch.r_irelative() as u64,
                r_addend: resolver as i64,
            };
            put_reloc(out, layout, &mut at, r);
        }
    }

    // .rela.dyn: GLOB_DAT for loader-filled GOT slots, COPY for .bss copies.
    if let Some(rd_sec) = d.rela_dyn_sec {
        let rd = sec(rd_sec);
        // Two cursors into one section: DT_RELACOUNT promises the loader that
        // the first N entries are relative, so they get the front of the
        // table and everything else starts past them. Emitting in discovery
        // order instead is why the count could not be published at all.
        // One relocation's width in the file: 24 with an addend field, 8
        // without.
        let rel_stride = if class32 { 8 } else { 24 };
        let mut rel_off = rd.offset as usize;
        let mut off = rd.offset as usize + d.relacount as usize * rel_stride;
        for &gidx in &d.glob_dat {
            let entry = GotEntry::Addr(GotTarget::Global(gidx));
            let slot = *layout.got.offsets.get(&entry).with_context(|| {
                format!(
                    "internal error: no GOT slot for import {}",
                    String::from_utf8_lossy(resolution.globals[gidx as usize].name)
                )
            })?;
            let r = Rela {
                r_offset: layout.got_addr + slot,
                r_info: ((d.dynsym_map.index(gidx) as u64) << 32) | layout.arch.r_glob_dat() as u64,
                r_addend: 0,
            };
            put_reloc(out, layout, &mut off, r);
        }
        for &(gidx, addr) in &d.copies {
            let r = Rela {
                r_offset: addr,
                r_info: ((d.dynsym_map.index(gidx) as u64) << 32) | layout.arch.r_copy() as u64,
                r_addend: 0,
            };
            put_reloc(out, layout, &mut off, r);
        }
        // A static PIE's IFUNC records: no loader, no JMPREL, so they ride
        // in `.rela.dyn` where the startup's own relocation loop finds them.
        if static_pie_irel {
            let igot = &layout.outsecs[layout.igot_sec.expect("ifuncs without an .igot") as usize];
            let word = layout.arch.word_size();
            for (i, &resolver) in layout.iplt_resolvers.iter().enumerate() {
                let r = Rela {
                    r_offset: igot.addr + i as u64 * word,
                    r_info: layout.arch.r_irelative() as u64,
                    r_addend: resolver as i64,
                };
                put_reloc(out, layout, &mut off, r);
            }
        }
        // TLS records derived from the GOT entries; predicates mirror the
        // sizing pass in bald-layout-dyn exactly. TpOff slots against
        // dynsym-bound symbols get TPOFF64(sym); module-local ones in a
        // shared library get TPOFF64(0, in-block addend). tls_index entries
        // (general-dynamic) get DTPMOD64(sym) + DTPOFF64(sym) when the
        // symbol may be interposed, else DTPMOD64(0) with the offset half
        // written at link time. The local-dynamic entry is DTPMOD64(0).
        {
            let tls_base = layout.tls.map(|t| t.vaddr).unwrap_or(0);
            let dynsym_of = |t: GotTarget| -> Option<u32> {
                let GotTarget::Global(g) = t else { return None };
                let bound = matches!(
                    resolution.globals[g as usize].def,
                    bald_resolve::Definition::Dynamic { .. }
                ) || d.preemptible.contains(&g);
                bound.then(|| d.dynsym_map.index(g))
            };
            let target_value = |t: GotTarget| -> u64 {
                match t {
                    GotTarget::Global(gidx) => resolution.globals[gidx as usize].value,
                    GotTarget::Local(f, sy) => layout.values[f as usize][sy as usize],
                }
            };
            let mut emit = |off: &mut usize, r: Rela| put_reloc(out, layout, off, r);
            for &(entry, goff) in &layout.got.entries {
                let at = layout.got_addr + goff;
                match entry {
                    GotEntry::TpOff(t) => {
                        let tpoff = layout.arch.r_tpoff64() as u64;
                        if let Some(idx) = dynsym_of(t) {
                            emit(
                                &mut off,
                                Rela {
                                    r_offset: at,
                                    r_info: ((idx as u64) << 32) | tpoff,
                                    r_addend: 0,
                                },
                            );
                        } else if layout.shared {
                            emit(
                                &mut off,
                                Rela {
                                    r_offset: at,
                                    r_info: tpoff,
                                    r_addend: target_value(t).wrapping_sub(tls_base) as i64,
                                },
                            );
                        }
                    }
                    GotEntry::TlsIndex(t) => {
                        let (dtpmod, dtpoff) =
                            (layout.arch.r_dtpmod() as u64, layout.arch.r_dtpoff() as u64);
                        if let Some(idx) = dynsym_of(t) {
                            emit(
                                &mut off,
                                Rela {
                                    r_offset: at,
                                    r_info: ((idx as u64) << 32) | dtpmod,
                                    r_addend: 0,
                                },
                            );
                            emit(
                                &mut off,
                                Rela {
                                    r_offset: at + 8,
                                    r_info: ((idx as u64) << 32) | dtpoff,
                                    r_addend: 0,
                                },
                            );
                        } else {
                            // Module-local: the offset half is a link-time
                            // constant (written by the GOT filler); only the
                            // module id needs the loader.
                            emit(
                                &mut off,
                                Rela {
                                    r_offset: at,
                                    r_info: dtpmod,
                                    r_addend: 0,
                                },
                            );
                        }
                    }
                    GotEntry::TlsLdIndex => {
                        emit(
                            &mut off,
                            Rela {
                                r_offset: at,
                                r_info: layout.arch.r_dtpmod() as u64,
                                r_addend: 0,
                            },
                        );
                    }
                    // TLSDESC: the loader installs the resolver and its
                    // argument; symbol-bound for interposable thread-locals,
                    // module-local with an in-block addend otherwise.
                    GotEntry::TlsDesc(t) => {
                        let (sym, addend) = match dynsym_of(t) {
                            Some(idx) => ((idx as u64) << 32, 0),
                            None => (0, target_value(t).wrapping_sub(tls_base) as i64),
                        };
                        emit(
                            &mut off,
                            Rela {
                                r_offset: at,
                                r_info: sym | layout.arch.r_tlsdesc() as u64,
                                r_addend: addend,
                            },
                        );
                    }
                    GotEntry::Addr(_) => {}
                }
            }
        }
        // Symbolic abs64 sites discovered by the classification walks
        // below: (place, global, addend), emitted after the IRELATIVE
        // block in exactly the old second-walk order.
        let mut abs64_symbolic: Vec<(u64, u32, i64)> = Vec::new();
        // R_X86_64_RELATIVE for every base-relative address baked into the
        // image (PIE): the loader adds the load bias. Order and predicates
        // mirror layout.rs's counting pass exactly.
        if layout.pie {
            // When `.relr.dyn` is present these base-relative relocs pack
            // there instead of into `.rela.dyn` (layout sized `.rela.dyn`
            // without them). The classification walk still runs — it also
            // collects the symbolic abs64 sites that DO stay in `.rela.dyn` —
            // but the RELATIVE emission is suppressed here and re-materialized
            // from `relr_addresses` into `.relr.dyn` below.
            let relr_active = d.relr_dyn_sec.is_some();
            let mut emit_relative = |off: &mut usize, at: u64, value: u64| {
                if relr_active {
                    return;
                }
                let r = Rela {
                    r_offset: at,
                    r_info: layout.arch.r_relative() as u64,
                    r_addend: value as i64,
                };
                put_reloc(out, layout, off, r);
            };
            // Absolute 64-bit data relocations: the scan already collected
            // every abs64 site under exactly this pass's section filter, so
            // walk the short list instead of every relocation in the link —
            // and classify each site ONCE. The symbolic pass below used to
            // re-walk the same list, re-loading the relocation and placement
            // and re-deriving the interposability verdict per site (the
            // second derivation alone was ~2M instructions on a mold-scale
            // link); both passes now read this prepass's scratch, in the
            // same order they walked before.
            for (fi, obj) in files.iter().enumerate() {
                for &(shndx, ri) in &layout.abs64_sites[fi] {
                    let shndx = shndx as usize;
                    let pl = &layout.placements[fi][shndx];
                    let osec = &layout.outsecs[pl.out_sec as usize];
                    {
                        let rela = &obj.relas_for(shndx)?[ri as usize];
                        let at = osec.addr + pl.offset + rela.r_offset;
                        if bald_reloc::base_relative_target_cached(
                            fi as u32,
                            obj,
                            resolution,
                            &layout.global_flags,
                            rela.sym(),
                        ) {
                            // A section-symbol reference into a SHF_MERGE section
                            // must map (st_value + addend) through the fragment
                            // table — the addend selects a deduplicated fragment,
                            // so it cannot be added to the section base directly.
                            let sym = &obj.symbols[rela.sym() as usize];
                            let eff = obj.sym_real_shndx(rela.sym() as usize);
                            let value = if sym.sym_type() == STT_SECTION
                                && eff.is_some_and(|x| {
                                    layout.placements[fi][x as usize].out_sec == MERGE_SEC
                                }) {
                                let p = &layout.placements[fi][eff.unwrap() as usize];
                                let fm = &layout.merge[p.offset as usize];
                                fm.map_addr(
                                    &layout.outsecs,
                                    sym.st_value.wrapping_add(rela.r_addend as u64),
                                )
                                .map_err(|e| anyhow::anyhow!("{}: {e}", obj.name))?
                            } else {
                                layout.values[fi][rela.sym() as usize]
                                    .wrapping_add(rela.r_addend as u64)
                            };
                            emit_relative(&mut rel_off, at, value);
                        } else if let Some(gidx) = bald_reloc::interposable_gidx(
                            fi as u32,
                            obj,
                            resolution,
                            &d.preemptible,
                            rela.sym(),
                        ) {
                            abs64_symbolic.push((at, gidx, rela.r_addend));
                        }
                    }
                }
            }
            // Local GOT slots holding base-relative addresses.
            for &(entry, goff) in &layout.got.entries {
                let GotEntry::Addr(target) = entry else {
                    continue;
                };
                let slot_at = layout.got_addr + goff;
                match target {
                    GotTarget::Global(gidx) => {
                        if d.glob_dat.contains(&gidx) {
                            continue;
                        }
                        if layout.global_flags[gidx as usize] & bald_reloc::GF_BASE_REL != 0 {
                            emit_relative(
                                &mut rel_off,
                                slot_at,
                                resolution.globals[gidx as usize].value,
                            );
                        }
                    }
                    GotTarget::Local(f, s) => {
                        let sym = &files[f as usize].symbols[s as usize];
                        if !sym.is_abs() && !sym.is_undef() {
                            emit_relative(
                                &mut rel_off,
                                slot_at,
                                layout.values[f as usize][s as usize],
                            );
                        }
                    }
                }
            }
        }
        // Symbolic R_X86_64_64: a 64-bit data pointer to an imported (or
        // preemptible) symbol. The loader resolves the symbol and writes S+A;
        // we keep the addend in the field's r_addend. Emitted for shared
        // libraries and for dynamic executables whose writable sections hold
        // such a pointer (e.g. the `DW.ref.*` C++ exception slots pointing at
        // libstdc++). `base_relative_target` covers the copy/canonical cases,
        // which take a RELATIVE reloc instead — so the guard keeps the two
        // paths disjoint. Mirrors layout's symbolic_count pass exactly.
        // PIE links classified every site in the RELATIVE walk above;
        // non-PIE dynamic executables classify here (their sites take no
        // RELATIVE, so this is each site's only walk either way).
        if d.rela_dyn_sec.is_some() {
            if !layout.pie {
                for (fi, obj) in files.iter().enumerate() {
                    for &(shndx, ri) in &layout.abs64_sites[fi] {
                        let shndx = shndx as usize;
                        let pl = &layout.placements[fi][shndx];
                        let osec = &layout.outsecs[pl.out_sec as usize];
                        let rela = &obj.relas_for(shndx)?[ri as usize];
                        let Some(gidx) = bald_reloc::interposable_gidx(
                            fi as u32,
                            obj,
                            resolution,
                            &d.preemptible,
                            rela.sym(),
                        ) else {
                            continue;
                        };
                        if bald_reloc::base_relative_target_cached(
                            fi as u32,
                            obj,
                            resolution,
                            &layout.global_flags,
                            rela.sym(),
                        ) {
                            continue;
                        }
                        let at = osec.addr + pl.offset + rela.r_offset;
                        abs64_symbolic.push((at, gidx, rela.r_addend));
                    }
                }
            }
            for &(at, gidx, addend) in &abs64_symbolic {
                let r = Rela {
                    r_offset: at,
                    r_info: ((d.dynsym_map.index(gidx) as u64) << 32)
                        | layout.arch.r_abs64() as u64,
                    r_addend: addend,
                };
                put_reloc(out, layout, &mut off, r);
            }
        }
    }

    // .relr.dyn: the base-relative sites (suppressed from .rela.dyn above)
    // packed as a DT_RELR bitmap. `relr_addresses` is the SAME source layout
    // sized the section from, so the encoded word count matches its size
    // exactly (asserted). Encoding is shift-invariant, so the addresses here
    // — final, post-pass-2 — pack into the same number of words.
    if let Some(relr_sec) = d.relr_dyn_sec {
        let mut addrs = bald_reloc::relr_addresses(files, resolution, layout)?;
        let words = bald_elf::encode_relr(&mut addrs);
        let rs = sec(relr_sec);
        debug_assert_eq!(words.len() as u64 * 8, rs.size, "relr size mismatch");
        let mut o = rs.offset as usize;
        for w in &words {
            out[o..o + 8].copy_from_slice(&w.to_le_bytes());
            o += 8;
        }
    }

    write_version_tables(out, d, layout);

    // .dynamic
    let mut dyns: Vec<Dyn> = Vec::with_capacity(d.dyn_count as usize);
    for &noff in &d.needed_off {
        dyns.push(Dyn {
            d_tag: DT_NEEDED,
            d_val: noff as u64,
        });
    }
    if let Some(off) = d.soname_off {
        dyns.push(Dyn {
            d_tag: DT_SONAME,
            d_val: off as u64,
        });
    }
    if let Some(off) = d.runpath_off {
        dyns.push(Dyn {
            d_tag: DT_RUNPATH,
            d_val: off as u64,
        });
    }
    // Filter before auxiliary, the order ld writes them in.
    for &off in &d.filter_offs {
        dyns.push(Dyn {
            d_tag: DT_FILTER,
            d_val: off as u64,
        });
    }
    for &off in &d.auxiliary_offs {
        dyns.push(Dyn {
            d_tag: DT_AUXILIARY,
            d_val: off as u64,
        });
    }
    if let Some(off) = d.audit_off {
        dyns.push(Dyn {
            d_tag: DT_AUDIT,
            d_val: off as u64,
        });
    }
    if let Some(off) = d.depaudit_off {
        dyns.push(Dyn {
            d_tag: DT_DEPAUDIT,
            d_val: off as u64,
        });
    }
    dyns.push(Dyn {
        d_tag: DT_SYMTAB,
        d_val: sec(d.dynsym_sec).addr,
    });
    dyns.push(Dyn {
        d_tag: DT_SYMENT,
        d_val: bald_layout_types::sym_size(layout.arch),
    });
    dyns.push(Dyn {
        d_tag: DT_STRTAB,
        d_val: sec(d.dynstr_sec).addr,
    });
    dyns.push(Dyn {
        d_tag: DT_STRSZ,
        d_val: d.dynstr.len() as u64,
    });
    if let Some(hash_sec) = d.hash_sec {
        dyns.push(Dyn {
            d_tag: DT_HASH,
            d_val: sec(hash_sec).addr,
        });
    }
    if let Some(gnu_hash_sec) = d.gnu_hash_sec {
        dyns.push(Dyn {
            d_tag: DT_GNU_HASH,
            d_val: sec(gnu_hash_sec).addr,
        });
    }
    if !layout.shared {
        dyns.push(Dyn {
            d_tag: DT_DEBUG,
            d_val: 0,
        });
    }
    if d.relacount > 0 {
        dyns.push(Dyn {
            // The count has its own tag per form, and a loader reads only
            // the one that matches the table it was given.
            d_tag: if class32 { DT_RELCOUNT } else { DT_RELACOUNT },
            d_val: d.relacount,
        });
    }
    // Init/fini: the dynamic loader runs these; DT_INIT_ARRAY is what makes
    // constructors fire in dynamic/PIE executables. A defined -init/-fini
    // symbol overrides the section address.
    match (&d.init_name, d.init_sec) {
        (Some(n), _) => {
            let g = resolution.lookup(n).context("-init symbol vanished")?;
            dyns.push(Dyn {
                d_tag: DT_INIT,
                d_val: g.value,
            });
        }
        (None, Some(s)) => dyns.push(Dyn {
            d_tag: DT_INIT,
            d_val: sec(s).addr,
        }),
        (None, None) => {}
    }
    match (&d.fini_name, d.fini_sec) {
        (Some(n), _) => {
            let g = resolution.lookup(n).context("-fini symbol vanished")?;
            dyns.push(Dyn {
                d_tag: DT_FINI,
                d_val: g.value,
            });
        }
        (None, Some(s)) => dyns.push(Dyn {
            d_tag: DT_FINI,
            d_val: sec(s).addr,
        }),
        (None, None) => {}
    }
    if let Some(s) = d.init_array_sec {
        dyns.push(Dyn {
            d_tag: DT_INIT_ARRAY,
            d_val: sec(s).addr,
        });
        dyns.push(Dyn {
            d_tag: DT_INIT_ARRAYSZ,
            d_val: sec(s).size,
        });
    }
    if let Some(s) = d.fini_array_sec {
        dyns.push(Dyn {
            d_tag: DT_FINI_ARRAY,
            d_val: sec(s).addr,
        });
        dyns.push(Dyn {
            d_tag: DT_FINI_ARRAYSZ,
            d_val: sec(s).size,
        });
    }
    if let Some(rd) = d.rela_dyn_sec {
        let (tag, size_tag, ent_tag, ent) = if class32 {
            (DT_REL, DT_RELSZ, DT_RELENT, 8)
        } else {
            (DT_RELA, DT_RELASZ, DT_RELAENT, 24)
        };
        dyns.push(Dyn {
            d_tag: tag,
            d_val: sec(rd).addr,
        });
        dyns.push(Dyn {
            d_tag: size_tag,
            d_val: sec(rd).size,
        });
        dyns.push(Dyn {
            d_tag: ent_tag,
            d_val: ent,
        });
    }
    // DT_RELR: the compact relative-reloc bitmap. The loader applies these
    // before DT_RELA, adding the load bias to each in-place value.
    if let Some(rr) = d.relr_dyn_sec {
        // Android's loader learned this feature before the generic ABI gave
        // it numbers, so `--use-android-relr-tags` spells the same three
        // tags the way that loader reads them.
        let (tag, size_tag, ent_tag) = if layout.android_relr_tags {
            (DT_ANDROID_RELR, DT_ANDROID_RELRSZ, DT_ANDROID_RELRENT)
        } else {
            (DT_RELR, DT_RELRSZ, DT_RELRENT)
        };
        dyns.push(Dyn {
            d_tag: tag,
            d_val: sec(rr).addr,
        });
        dyns.push(Dyn {
            d_tag: size_tag,
            d_val: sec(rr).size,
        });
        dyns.push(Dyn {
            d_tag: ent_tag,
            d_val: 8,
        });
    }
    if let (Some(rp), Some(gp)) = (d.rela_plt_sec, d.got_plt_sec) {
        dyns.push(Dyn {
            d_tag: DT_JMPREL,
            d_val: sec(rp).addr,
        });
        dyns.push(Dyn {
            d_tag: DT_PLTRELSZ,
            d_val: sec(rp).size,
        });
        dyns.push(Dyn {
            // Which form the PLT relocations are in: DT_REL (17) at 32
            // bits, DT_RELA (7) at 64.
            d_tag: DT_PLTREL,
            d_val: if class32 { 17 } else { 7 },
        });
        dyns.push(Dyn {
            d_tag: DT_PLTGOT,
            d_val: sec(gp).addr,
        });
    }
    if let Some(vs) = d.gnu_version_sec {
        dyns.push(Dyn {
            d_tag: DT_VERSYM,
            d_val: sec(vs).addr,
        });
    }
    if let Some(vr) = d.gnu_version_r_sec {
        dyns.push(Dyn {
            d_tag: DT_VERNEED,
            d_val: sec(vr).addr,
        });
        dyns.push(Dyn {
            d_tag: DT_VERNEEDNUM,
            d_val: d.verneeds.len() as u64,
        });
    }
    if let Some(vd) = d.gnu_version_d_sec {
        dyns.push(Dyn {
            d_tag: DT_VERDEF,
            d_val: sec(vd).addr,
        });
        dyns.push(Dyn {
            d_tag: DT_VERDEFNUM,
            d_val: d.verdefs.len() as u64,
        });
    }
    if d.dt_flags != 0 {
        // DF_BIND_NOW resolves every relocation at load so the whole RELRO
        // region (including .got.plt) can go read-only; DF_SYMBOLIC starts
        // lookup at this library; DF_STATIC_TLS demands static TLS space.
        dyns.push(Dyn {
            d_tag: DT_FLAGS,
            d_val: d.dt_flags,
        });
    }
    if d.dt_flags_1 != 0 {
        // DF_1_PIE tells glibc this ET_DYN is a main program, not a library
        // (affects argv[0] handling and refusing to be dlopen'd). A shared
        // library is also ET_DYN but must not carry this flag. DF_1_NOW
        // rides in the same word.
        dyns.push(Dyn {
            d_tag: DT_FLAGS_1,
            d_val: d.dt_flags_1,
        });
    }
    dyns.push(Dyn {
        d_tag: DT_NULL,
        d_val: 0,
    });
    // --spare-dynamic-tags: the terminator above ends the table; these are
    // the slots a post-link tool can claim without moving .dynamic. Layout
    // sized the section for them, so they have to be written or the section
    // ends short of what the headers promise.
    while (dyns.len() as u64) < d.dyn_count {
        dyns.push(Dyn {
            d_tag: DT_NULL,
            d_val: 0,
        });
    }
    if dyns.len() as u64 != d.dyn_count {
        bail!("internal error: .dynamic size mismatch");
    }
    let dynsec = sec(d.dynamic_sec);
    let narrowed_dyns: Vec<Dyn32>;
    let bytes: &[u8] = if class32 {
        narrowed_dyns = dyns.iter().map(Dyn32::from).collect();
        bytemuck::cast_slice(&narrowed_dyns)
    } else {
        bytemuck::cast_slice(&dyns)
    };
    out[dynsec.offset as usize..dynsec.offset as usize + bytes.len()].copy_from_slice(bytes);
    Ok(())
}
