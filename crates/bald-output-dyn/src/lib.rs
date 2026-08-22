//! The dynamic-linking tables of the output image: .interp, .dynsym and
//! its hash tables, PLT/.got.plt, .rela.dyn/.rela.plt, symbol versioning,
//! and .dynamic itself.

use anyhow::{Context, Result, bail};

use bald_elf::*;
use bald_input::FileRef;
use bald_layout_types::{DROPPED, EH_FRAME_SEC, GotEntry, GotTarget, Layout, MERGE_SEC};
use bald_output_apply::{write32, write64};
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

    // .interp
    if let Some(is) = d.interp_sec {
        let interp = sec(is);
        out[interp.offset as usize..interp.offset as usize + interp_path.len()]
            .copy_from_slice(interp_path.as_bytes());
    }

    // .dynstr
    let dynstr = sec(d.dynstr_sec);
    out[dynstr.offset as usize..dynstr.offset as usize + d.dynstr.len()].copy_from_slice(&d.dynstr);

    // .dynsym: null entry, then imports. Canonical-PLT functions are
    // UNDEF with st_value = their PLT entry (pointer-equality protocol);
    // COPY symbols are defined at their .bss copy.
    // Output section index (in the section header table) per outsec.
    let mut sec_shndx = vec![0u16; layout.outsecs.len()];
    for (pos, &i) in layout.order.iter().enumerate() {
        sec_shndx[i as usize] = (pos + 1) as u16;
    }
    let bss_shndx = layout
        .outsecs
        .iter()
        .position(|s| s.name == b".bss")
        .map(|i| sec_shndx[i])
        .unwrap_or(0);
    let tls_vaddr = layout.tls.map(|t| t.vaddr).unwrap_or(0);
    let mut dynsyms: Vec<Sym> = vec![bytemuck::Zeroable::zeroed()];
    // Incremental recording: every dynsym entry defined by a regular object
    // symbol gets an (input sym -> dynsym entry) slot, so the patcher can
    // repair an exported symbol's st_size in place — and treat absence as
    // proof a symbol isn't exported.
    let recording = bald_input::cache::incremental_recording();
    let mut dynsym_slots: Vec<Vec<(u32, u32)>> = if recording {
        vec![Vec::new(); files.len()]
    } else {
        Vec::new()
    };
    debug_assert_eq!(d.dynsyms.len(), d.dynsym_name_offs.len());
    for (&gidx, &name_off) in d.dynsyms.iter().zip(&d.dynsym_name_offs) {
        let g = &resolution.globals[gidx as usize];
        // Exports (defined symbols we publish for a shared library or to
        // satisfy versioned refs) get DEFINED entries pointing at their
        // output section; imports (Dynamic) are UNDEF or COPY.
        let (st_info, shndx, size, value) = match g.def {
            bald_resolve::Definition::Dynamic {
                sym_type: resolved_type,
                size,
                weak,
                ..
            } => {
                let (sym_type, size) = d
                    .dynsym_undef_overrides
                    .get(&gidx)
                    .copied()
                    .unwrap_or((resolved_type, size));
                let copy = d.copies.iter().find(|(gi, _)| *gi == gidx);
                let plt = d.plt_map.contains_key(&gidx);
                let (shndx, value, size) = match copy {
                    Some(&(_, addr)) => (bss_shndx, addr, size),
                    // Canonical PLT address: an executable publishes its
                    // PLT entry as the symbol's value so &func compares equal
                    // across the boundary. Executable-only — a shared
                    // library's UND imports must carry 0 — and only for the
                    // imports whose address is actually taken. To the loader
                    // an undefined symbol with a non-zero value *is* a
                    // definition, so publishing one for an ordinary call
                    // redirects every other object's reference to that symbol
                    // into this executable's stub.
                    None if plt && !layout.shared && d.canonical_plts.contains(&gidx) => {
                        (SHN_UNDEF, g.value, 0)
                    }
                    None => (SHN_UNDEF, 0, 0),
                };
                // Weakly-referenced imports are STB_WEAK so the loader binds
                // them to 0 instead of failing when undefined at runtime.
                let bind = if weak { STB_WEAK } else { STB_GLOBAL };
                ((bind << 4) | sym_type, shndx, size, value)
            }
            bald_resolve::Definition::Section(r) => {
                let obj = &files[r.file as usize];
                let sym = &obj.symbols[r.sym as usize];
                let eff = obj.sym_shndx(r.sym as usize);
                let shndx = if sym.is_abs() {
                    SHN_ABS
                } else {
                    let p = &layout.placements[r.file as usize][eff as usize];
                    if p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC {
                        SHN_ABS
                    } else if p.out_sec == MERGE_SEC {
                        let fm = &layout.merge[p.offset as usize];
                        sec_shndx[fm.outsec as usize]
                    } else {
                        sec_shndx[p.out_sec as usize]
                    }
                };
                let value = if sym.sym_type() == STT_TLS {
                    g.value - tls_vaddr
                } else {
                    g.value
                };
                (
                    plain_binding(sym.st_info, layout.gnu_unique),
                    shndx,
                    sym.st_size,
                    value,
                )
            }
            bald_resolve::Definition::Common { size, .. } => {
                ((STB_GLOBAL << 4) | STT_OBJECT, bss_shndx, size, g.value)
            }
            bald_resolve::Definition::LinkerDefined => {
                ((STB_GLOBAL << 4) | STT_NOTYPE, SHN_ABS, 0, g.value)
            }
            bald_resolve::Definition::Absolute(v) => {
                ((STB_GLOBAL << 4) | STT_NOTYPE, SHN_ABS, 0, v)
            }
            bald_resolve::Definition::WeakUndef | bald_resolve::Definition::DeferredUndef => {
                // A naked strong UND with no DSO definition ordinarily
                // disappears, but layout publishes it when a participating
                // DSO references the name. Preserve its original GLOBAL
                // binding; genuine weak undefined imports remain WEAK.
                let bind = if g.strong_reference().is_some() {
                    STB_GLOBAL
                } else {
                    STB_WEAK
                };
                let sym_type = d
                    .dynsym_undef_overrides
                    .get(&gidx)
                    .map(|metadata| metadata.0)
                    .unwrap_or_else(|| g.unresolved_type());
                ((bind << 4) | sym_type, SHN_UNDEF, 0, 0)
            }
        };
        // Resolution has already merged declaration visibility at the winning
        // binding. In particular, a protected declaration propagates to a
        // later definition and hidden/internal declarations suppress export.
        let st_other = g.visibility();
        if recording
            && let bald_resolve::Definition::Section(r) = g.def
        {
            dynsym_slots[r.file as usize].push((r.sym, dynsyms.len() as u32));
        }
        dynsyms.push(Sym {
            st_name: name_off,
            st_info,
            st_other,
            st_shndx: shndx,
            st_value: value,
            st_size: size,
        });
    }
    // DSO-side aliases of copy-relocated symbols, exported at the copy.
    for &(name_off, copy_idx, sym_type, size) in &d.copy_aliases {
        dynsyms.push(Sym {
            st_name: name_off,
            st_info: (STB_GLOBAL << 4) | sym_type,
            st_other: 0,
            st_shndx: bss_shndx,
            st_value: d.copies[copy_idx as usize].1,
            st_size: size,
        });
    }
    let dynsym = sec(d.dynsym_sec);
    // Narrowed at the point the table becomes bytes, like every other
    // structure the 32-bit target writes.
    let class32 = layout.arch.is_32bit();
    let word = layout.arch.word_size();
    let narrowed_dynsyms: Vec<Sym32>;
    let bytes: &[u8] = if class32 {
        narrowed_dynsyms = dynsyms.iter().map(Sym32::from).collect();
        bytemuck::cast_slice(&narrowed_dynsyms)
    } else {
        bytemuck::cast_slice(&dynsyms)
    };
    out[dynsym.offset as usize..dynsym.offset as usize + bytes.len()].copy_from_slice(bytes);
    if recording {
        bald_input::cache::record_dynsym_base(dynsym.offset);
        for (i, slots) in dynsym_slots.into_iter().enumerate() {
            if !slots.is_empty() {
                bald_input::cache::record_dynsym_slots(files[i].name, slots);
            }
        }
    }

    // .hash: nbucket = nsym, standard SysV chains (covers aliases too — the
    // loader must find them to bind DSO-internal writes to the copies).
    let nsym = dynsyms.len() as u32;
    let nbucket = nsym.max(1);
    let dynstr_name = |off: u32| -> &[u8] {
        let rest = &d.dynstr[off as usize..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        &rest[..end]
    };
    debug_assert!(d.dynsym_hashes.is_empty() || d.dynsym_hashes.len() + 1 == dynsyms.len());
    if let Some(hash_sec) = d.hash_sec {
        let hash = sec(hash_sec);
        let h0 = hash.offset as usize;
        write32(out, h0, nbucket);
        write32(out, h0 + 4, nsym);
        let buckets = h0 + 8;
        let chains = buckets + nbucket as usize * 4;
        for (i, sym) in dynsyms.iter().enumerate().skip(1) {
            let elf_h = if d.dynsym_hashes.is_empty() {
                elf_hash(dynstr_name(sym.st_name))
            } else {
                d.dynsym_hashes[i - 1].0
            };
            let b = buckets + (elf_h % nbucket) as usize * 4;
            let head = u32::from_le_bytes(out[b..b + 4].try_into().unwrap());
            write32(out, chains + i * 4, head);
            write32(out, b, i as u32);
        }
    }

    // .gnu.hash: single-bucket table over the exported symbols (the dynsym
    // tail from gnu_hash_symoffset onward). One bucket keeps them consecutive
    // so no dynsym sort is needed; the bloom filter still lets the loader
    // reject absent names in O(1).
    if let Some(gh_sec) = d.gnu_hash_sec {
        let g0 = sec(gh_sec).offset as usize;
        let symoffset = d.gnu_hash_symoffset;
        let nexp = d.gnu_hash_nexports;
        const BLOOM_SHIFT: u32 = 6;
        write32(out, g0, 1); // nbuckets
        write32(out, g0 + 4, symoffset); // symbol offset
        write32(out, g0 + 8, 1); // bloom_size (words)
        // The shift the loader applies for the second bloom bit: log2 of the
        // word's bit count, so 5 at 32 bits and 6 at 64.
        write32(out, g0 + 12, if class32 { 5 } else { BLOOM_SHIFT });
        let bloom_off = g0 + 16;
        // One bloom WORD: eight bytes at 64 bits, four at 32, which is the
        // width the loader reads and the width the header just declared.
        let bucket_off = bloom_off + word as usize;
        let chain_off = bucket_off + 4;
        let mut bloom: u64 = 0;
        for k in 0..nexp {
            let h = if d.dynsym_hashes.is_empty() {
                let sym = &dynsyms[(symoffset + k) as usize];
                gnu_hash(dynstr_name(sym.st_name))
            } else {
                d.dynsym_hashes[(symoffset + k - 1) as usize].1
            };
            let bits = word * 8;
            let shift = if class32 { 5 } else { BLOOM_SHIFT };
            bloom |= 1u64 << (h as u64 % bits);
            bloom |= 1u64 << ((h >> shift) as u64 % bits);
            // chain[k]: hash with low bit as the end-of-chain marker.
            let last = k + 1 == nexp;
            write32(out, chain_off + k as usize * 4, (h & !1) | last as u32);
        }
        out[bloom_off..bloom_off + word as usize]
            .copy_from_slice(&bloom.to_le_bytes()[..word as usize]);
        // bucket[0] points at the first exported symbol (0 if none).
        write32(out, bucket_off, if nexp > 0 { symoffset } else { 0 });
    }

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
    let static_pie_irel = layout.dynamic.as_ref().is_some_and(|d| {
        d.rela_plt_sec.is_none() && !layout.iplt_resolvers.is_empty()
    });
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
                            emit_relative(&mut rel_off, slot_at, layout.values[f as usize][s as usize]);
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

    // .gnu.version: one u16 per .dynsym entry (parallel to `dynsyms`).
    if let Some(vs) = d.gnu_version_sec {
        let off = sec(vs).offset as usize;
        for (i, &v) in d.versym.iter().enumerate() {
            out[off + i * 2..off + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
    }
    // .gnu.version_r: Verneed + Vernaux chains, one Verneed per DSO.
    if let Some(vr) = d.gnu_version_r_sec {
        let base = sec(vr).offset as usize;
        let mut off = base;
        for (vi, vn) in d.verneeds.iter().enumerate() {
            let last = vi + 1 == d.verneeds.len();
            let vn_rec = Verneed {
                vn_version: 1,
                vn_cnt: vn.auxes.len() as u16,
                vn_file: vn.soname_off,
                vn_aux: 16, // Vernaux immediately follows this Verneed
                vn_next: if last {
                    0
                } else {
                    (16 + vn.auxes.len() * 16) as u32
                },
            };
            out[off..off + 16].copy_from_slice(bytemuck::bytes_of(&vn_rec));
            let mut ao = off + 16;
            for (ai, &(hash, index, name_off)) in vn.auxes.iter().enumerate() {
                let alast = ai + 1 == vn.auxes.len();
                let aux = Vernaux {
                    vna_hash: hash,
                    vna_flags: 0,
                    vna_other: index,
                    vna_name: name_off,
                    vna_next: if alast { 0 } else { 16 },
                };
                out[ao..ao + 16].copy_from_slice(bytemuck::bytes_of(&aux));
                ao += 16;
            }
            off = ao;
        }
    }

    // .gnu.version_d: Verdef + Verdaux chains, one Verdef per defined version.
    if let Some(vd) = d.gnu_version_d_sec {
        let base = sec(vd).offset as usize;
        let mut off = base;
        for (vi, ver) in d.verdefs.iter().enumerate() {
            let last = vi + 1 == d.verdefs.len();
            let n_aux = 1 + ver.parent_name_off.is_some() as u16;
            let rec_len = 20 + n_aux as usize * 8;
            let vd_rec = Verdef {
                vd_version: 1,
                vd_flags: ver.flags,
                vd_ndx: ver.ndx,
                vd_cnt: n_aux,
                vd_hash: ver.hash,
                vd_aux: 20, // first Verdaux immediately follows the Verdef
                vd_next: if last { 0 } else { rec_len as u32 },
            };
            out[off..off + 20].copy_from_slice(bytemuck::bytes_of(&vd_rec));
            // Aux 0: this version's own name. Aux 1: the parent version, if any.
            let mut ao = off + 20;
            let names: Vec<u32> = std::iter::once(ver.name_off)
                .chain(ver.parent_name_off)
                .collect();
            for (ai, &name_off) in names.iter().enumerate() {
                let alast = ai + 1 == names.len();
                let aux = Verdaux {
                    vda_name: name_off,
                    vda_next: if alast { 0 } else { 8 },
                };
                out[ao..ao + 8].copy_from_slice(bytemuck::bytes_of(&aux));
                ao += 8;
            }
            off += rec_len;
        }
    }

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

/// Write the i386 PLT.
///
/// Two forms, because 32-bit x86 has no PC-relative addressing: an
/// executable's stubs name the GOT slot absolutely, while a shared library's
/// reach it through %ebx, which every PIC caller has already loaded with the
/// GOT base. Getting that wrong produces a library that jumps through a
/// pointer read from a fixed address that is not there at run time.
///
/// PLT0 pushes the loader's bookkeeping word and jumps to the resolver;
/// each entry jumps through its own slot, and — until the loader has filled
/// that slot — lands back in its own second instruction, which pushes the
/// relocation index and falls into PLT0.
fn write_plt_i386(
    out: &mut [u8],
    d: &bald_layout_types::DynInfo,
    plt: &bald_layout_types::OutputSection,
    gp: &bald_layout_types::OutputSection,
    rp: &bald_layout_types::OutputSection,
    layout: &Layout,
) {
    let pic = layout.shared || layout.pie;
    let p0 = plt.offset as usize;
    if pic {
        // ff b3 04 00 00 00   push 4(%ebx)
        // ff a3 08 00 00 00   jmp  *8(%ebx)
        out[p0..p0 + 2].copy_from_slice(&[0xff, 0xb3]);
        write32(out, p0 + 2, 4);
        out[p0 + 6..p0 + 8].copy_from_slice(&[0xff, 0xa3]);
        write32(out, p0 + 8, 8);
    } else {
        // ff 35 <got+4>       push .got.plt[1]
        // ff 25 <got+8>       jmp  *.got.plt[2]
        out[p0..p0 + 2].copy_from_slice(&[0xff, 0x35]);
        write32(out, p0 + 2, (gp.addr + 4) as u32);
        out[p0 + 6..p0 + 8].copy_from_slice(&[0xff, 0x25]);
        write32(out, p0 + 8, (gp.addr + 8) as u32);
    }
    out[p0 + 12..p0 + 16].fill(0x90);
    for (i, &gidx) in d.plt_syms.iter().enumerate() {
        let entry_addr = plt.addr + (1 + i as u64) * 16;
        let slot_off = (3 + i as u64) * 4;
        let slot_addr = gp.addr + slot_off;
        let e = (plt.offset + (1 + i as u64) * 16) as usize;
        if pic {
            // ff a3 <slot-GOT>    jmp *slot(%ebx)
            out[e..e + 2].copy_from_slice(&[0xff, 0xa3]);
            write32(out, e + 2, slot_off as u32);
        } else {
            // ff 25 <slot>        jmp *slot
            out[e..e + 2].copy_from_slice(&[0xff, 0x25]);
            write32(out, e + 2, slot_addr as u32);
        }
        // 68 <index>            push $reloc_index
        out[e + 6] = 0x68;
        // The index is a BYTE OFFSET into .rel.plt on i386, not an entry
        // number: the loader reads the relocation at that offset.
        write32(out, e + 7, (i as u64 * 8) as u32);
        // e9 <rel>              jmp PLT0
        out[e + 11] = 0xe9;
        write32(
            out,
            e + 12,
            (plt.addr as i64 - (entry_addr as i64 + 16)) as u32,
        );
        // The lazy slot points at the push, so the first call resolves.
        write_word(
            out,
            layout,
            (gp.offset + slot_off) as usize,
            entry_addr + 6,
        );
        let r = Rela {
            r_offset: slot_addr,
            r_info: ((d.dynsym_map.index(gidx) as u64) << 32) | layout.arch.r_jump_slot() as u64,
            r_addend: 0,
        };
        let mut at = (rp.offset + i as u64 * 8) as usize;
        put_reloc(out, layout, &mut at, r);
    }
}

/// Write the aarch64 PLT: a 32-byte PLT0 resolver trampoline plus a 16-byte
/// stub per import, each loading its function's address from a .got.plt slot
/// and branching. The slots get JUMP_SLOT relocations; in lazy mode they
/// start pointing at PLT0 so the first call resolves through the loader.
fn write_plt_aarch64(
    out: &mut [u8],
    d: &bald_layout_types::DynInfo,
    plt: &bald_layout_types::OutputSection,
    gp: &bald_layout_types::OutputSection,
    rp: &bald_layout_types::OutputSection,
    layout: &Layout,
) {
    // ADRP immediate: page delta >>12, split immlo(30:29)/immhi(23:5).
    let adrp = |rd: u32, from: u64, to: u64| -> u32 {
        let v = ((to as i64 & !0xfff) - (from as i64 & !0xfff)) >> 12;
        let immlo = (v as u32) & 0x3;
        let immhi = ((v as u32) >> 2) & 0x7_ffff;
        0x9000_0000 | rd | (immlo << 29) | (immhi << 5)
    };
    // LDR (unsigned imm, 64-bit): imm scaled by 8 at bits 21:10.
    let ldr = |rt: u32, rn: u32, off: u64| -> u32 {
        0xf940_0000 | rt | (rn << 5) | ((((off & 0xfff) >> 3) as u32) << 10)
    };
    // ADD (imm): 12-bit immediate at bits 21:10.
    let add = |rd: u32, rn: u32, off: u64| -> u32 {
        0x9100_0000 | rd | (rn << 5) | (((off & 0xfff) as u32) << 10)
    };

    // PLT0 targets .got.plt[2] (the loader-filled resolver).
    let p0 = plt.offset as usize;
    let got2 = gp.addr + 2 * 8;
    let a0 = plt.addr;
    write32(out, p0, 0xa9bf_7bf0); // stp x16, x30, [sp, #-16]!
    write32(out, p0 + 4, adrp(16, a0 + 4, got2));
    write32(out, p0 + 8, ldr(17, 16, got2));
    write32(out, p0 + 12, add(16, 16, got2));
    write32(out, p0 + 16, 0xd61f_0220); // br x17
    for k in 0..3 {
        write32(out, p0 + 20 + k * 4, 0xd503_201f); // nop
    }

    for (i, &gidx) in d.plt_syms.iter().enumerate() {
        let entry_addr = plt.addr + 32 + i as u64 * 16;
        let slot_addr = gp.addr + (3 + i as u64) * 8;
        let e = (plt.offset + 32 + i as u64 * 16) as usize;
        write32(out, e, adrp(16, entry_addr, slot_addr));
        write32(out, e + 4, ldr(17, 16, slot_addr));
        write32(out, e + 8, add(16, 16, slot_addr));
        write32(out, e + 12, 0xd61f_0220); // br x17
        // Lazy slot: initially points at PLT0 so the first call resolves.
        write64(out, (gp.offset + (3 + i as u64) * 8) as usize, plt.addr);
        let r = Rela {
            r_offset: slot_addr,
            r_info: ((d.dynsym_map.index(gidx) as u64) << 32) | layout.arch.r_jump_slot() as u64,
            r_addend: 0,
        };
        let off = (rp.offset + i as u64 * 24) as usize;
        out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
    }
}

/// Write the riscv64 PLT: a 32-byte PLT0 resolver trampoline plus 16-byte
/// entries, matching ld.lld. Each entry loads its .got.plt slot (via an
/// auipc/ld pair) and jumps; the slot starts pointing at PLT0 so the first
/// call resolves lazily. .got.plt reserves two loader-filled words ([0]
/// resolver, [1] link_map); entry slots begin at [2].
fn write_plt_riscv64(
    out: &mut [u8],
    d: &bald_layout_types::DynInfo,
    plt: &bald_layout_types::OutputSection,
    gp: &bald_layout_types::OutputSection,
    rp: &bald_layout_types::OutputSection,
    layout: &Layout,
) {
    // High 20 bits of `v` (auipc), with the +0x800 low-part carry.
    let hi20 = |insn: u32, v: i64| (insn & 0xfff) | (((v + 0x800) >> 12) as u32 & 0xf_ffff) << 12;
    // Low 12 bits of `v` into an I-type immediate (ld/addi).
    let lo12 = |insn: u32, v: i64| (insn & 0x000f_ffff) | ((v as u32 & 0xfff) << 20);

    // PLT0: derive &.got.plt PC-relatively from the first instruction.
    let p0 = plt.offset as usize;
    let v = gp.addr as i64 - plt.addr as i64;
    write32(out, p0, hi20(0x0000_0397, v)); // auipc t2, %pcrel_hi(.got.plt)
    write32(out, p0 + 4, 0x41c3_0333); // sub t1, t1, t3
    write32(out, p0 + 8, lo12(0x0003_be03, v)); // ld t3, %pcrel_lo(.got.plt)(t2)
    write32(out, p0 + 12, 0xfd43_0313); // addi t1, t1, -44
    write32(out, p0 + 16, lo12(0x0003_8293, v)); // addi t0, t2, %pcrel_lo(.got.plt)
    write32(out, p0 + 20, 0x0013_5313); // srli t1, t1, 1
    write32(out, p0 + 24, 0x0082_b283); // ld t0, 8(t0)
    write32(out, p0 + 28, 0x000e_0067); // jr t3

    let reserved = layout.arch.got_plt_reserved();
    for (i, &gidx) in d.plt_syms.iter().enumerate() {
        let entry_addr = plt.addr + 32 + i as u64 * 16;
        let slot_addr = gp.addr + (reserved + i as u64) * 8;
        let e = (plt.offset + 32 + i as u64 * 16) as usize;
        let v = slot_addr as i64 - entry_addr as i64;
        write32(out, e, hi20(0x0000_0e17, v)); // auipc t3, %pcrel_hi(slot)
        write32(out, e + 4, lo12(0x000e_3e03, v)); // ld t3, %pcrel_lo(slot)(t3)
        write32(out, e + 8, 0x000e_0367); // jalr t1, t3
        write32(out, e + 12, 0x0000_0013); // nop
        // Lazy slot: initially PLT0, so the first call resolves.
        write64(
            out,
            (gp.offset + (reserved + i as u64) * 8) as usize,
            plt.addr,
        );
        let r = Rela {
            r_offset: slot_addr,
            r_info: ((d.dynsym_map.index(gidx) as u64) << 32) | layout.arch.r_jump_slot() as u64,
            r_addend: 0,
        };
        let off = (rp.offset + i as u64 * 24) as usize;
        out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
    }
}

/// The file offset an allocated address lands at, for the one thing a REL
/// relocation cannot say: its addend.
///
/// i386's dynamic relocations have no addend field, so what a RELA would
/// have carried has to be in the bytes the loader will add to. Every such
/// target is an allocated, file-backed slot — a GOT entry, a pointer in
/// `.data` — so the address maps back to a place in the image.
fn addr_to_offset(layout: &Layout, addr: u64) -> Option<usize> {
    layout
        .outsecs
        .iter()
        .find(|o| {
            o.flags & SHF_ALLOC != 0
                && !o.is_nobits()
                && addr >= o.addr
                && addr < o.addr + o.size
        })
        .map(|o| (o.offset + (addr - o.addr)) as usize)
}

/// Write one dynamic relocation at the target's width, and — at 32 bits —
/// put the addend where REL keeps it: in the slot itself.
fn put_reloc(out: &mut [u8], layout: &Layout, off: &mut usize, r: Rela) {
    if layout.arch.is_32bit() {
        let rel = Rel32::from(&r);
        out[*off..*off + 8].copy_from_slice(bytemuck::bytes_of(&rel));
        *off += 8;
        if r.r_addend != 0
            && let Some(at) = addr_to_offset(layout, r.r_offset)
            && at + 4 <= out.len()
        {
            out[at..at + 4].copy_from_slice(&(r.r_addend as u32).to_le_bytes());
        }
    } else {
        out[*off..*off + 24].copy_from_slice(bytemuck::bytes_of(&r));
        *off += 24;
    }
}

/// A pointer-sized store: what a GOT slot or a `.got.plt` reserved entry
/// holds.
fn write_word(out: &mut [u8], layout: &Layout, off: usize, v: u64) {
    let w = layout.arch.word_size() as usize;
    out[off..off + w].copy_from_slice(&v.to_le_bytes()[..w]);
}
