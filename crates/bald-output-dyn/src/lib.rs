//! The dynamic-linking tables of the output image: .interp, .dynsym and
//! its hash tables, PLT/.got.plt, .rela.dyn/.rela.plt, symbol versioning,
//! and .dynamic itself.

use anyhow::{bail, Context, Result};

use bald_elf::*;
use bald_input::ObjectFile;
use bald_layout_types::{GotKey, GotTarget, Layout, DROPPED, EH_FRAME_SEC, MERGE_SEC};
use bald_output_apply::{write32, write64};
use bald_resolve::Resolution;

/// Write .interp, .dynsym/.dynstr/.hash, the lazy-binding PLT and .got.plt,
/// the dynamic relocation tables, and .dynamic.
pub fn write_dynamic(
    out: &mut [u8],
    files: &[ObjectFile],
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
    out[dynstr.offset as usize..dynstr.offset as usize + d.dynstr.len()]
        .copy_from_slice(&d.dynstr);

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
    for &gidx in &d.dynsyms {
        let g = &resolution.globals[gidx as usize];
        // Exports (defined symbols we publish for a shared library or to
        // satisfy versioned refs) get DEFINED entries pointing at their
        // output section; imports (Dynamic) are UNDEF or COPY.
        let (st_info, shndx, size, value) = match g.def {
            bald_resolve::Definition::Dynamic { sym_type, size, weak, .. } => {
                let copy = d.copies.iter().find(|(gi, _)| *gi == gidx);
                let plt = d.plt_map.contains_key(&gidx);
                let (shndx, value, size) = match copy {
                    Some(&(_, addr)) => (bss_shndx, addr, size),
                    None if plt => (SHN_UNDEF, g.value, 0), // canonical PLT address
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
                let shndx = if sym.is_abs() {
                    SHN_ABS
                } else {
                    let p = &layout.placements[r.file as usize][sym.st_shndx as usize];
                    if p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC {
                        SHN_ABS
                    } else if p.out_sec == MERGE_SEC {
                        let fm = &layout.merge[&(r.file, sym.st_shndx as u32)];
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
                (sym.st_info, shndx, sym.st_size, value)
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
            bald_resolve::Definition::WeakUndef
            | bald_resolve::Definition::DeferredUndef => {
                ((STB_WEAK << 4) | STT_NOTYPE, SHN_UNDEF, 0, 0)
            }
        };
        dynsyms.push(Sym {
            st_name: d.name_off[&gidx],
            st_info,
            st_other: 0,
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
    let bytes: &[u8] = bytemuck::cast_slice(&dynsyms);
    out[dynsym.offset as usize..dynsym.offset as usize + bytes.len()].copy_from_slice(bytes);

    // .hash: nbucket = nsym, standard SysV chains (covers aliases too — the
    // loader must find them to bind DSO-internal writes to the copies).
    let nsym = dynsyms.len() as u32;
    let nbucket = nsym.max(1);
    let hash = sec(d.hash_sec);
    let h0 = hash.offset as usize;
    write32(out, h0, nbucket);
    write32(out, h0 + 4, nsym);
    let buckets = h0 + 8;
    let chains = buckets + nbucket as usize * 4;
    let dynstr_name = |off: u32| -> &[u8] {
        let rest = &d.dynstr[off as usize..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        &rest[..end]
    };
    for (i, sym) in dynsyms.iter().enumerate().skip(1) {
        let b = buckets + (elf_hash(dynstr_name(sym.st_name)) % nbucket) as usize * 4;
        let head = u32::from_le_bytes(out[b..b + 4].try_into().unwrap());
        write32(out, chains + i * 4, head);
        write32(out, b, i as u32);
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
        write32(out, g0 + 12, BLOOM_SHIFT);
        let bloom_off = g0 + 16;
        let bucket_off = bloom_off + 8;
        let chain_off = bucket_off + 4;
        let mut bloom: u64 = 0;
        for k in 0..nexp {
            let sym = &dynsyms[(symoffset + k) as usize];
            let h = gnu_hash(dynstr_name(sym.st_name));
            bloom |= 1u64 << (h % 64);
            bloom |= 1u64 << ((h >> BLOOM_SHIFT) % 64);
            // chain[k]: hash with low bit as the end-of-chain marker.
            let last = k + 1 == nexp;
            write32(out, chain_off + k as usize * 4, (h & !1) | last as u32);
        }
        out[bloom_off..bloom_off + 8].copy_from_slice(&bloom.to_le_bytes());
        // bucket[0] points at the first exported symbol (0 if none).
        write32(out, bucket_off, if nexp > 0 { symoffset } else { 0 });
    }

    // PLT + .got.plt + .rela.plt (lazy binding).
    if let (Some(plt_sec), Some(gp_sec), Some(rp_sec)) =
        (d.plt_sec, d.got_plt_sec, d.rela_plt_sec)
    {
        let plt = sec(plt_sec);
        let gp = sec(gp_sec);
        let rp = sec(rp_sec);
        // PLT0: push .got.plt[1]; jmp *.got.plt[2]; pad
        let p0 = plt.offset as usize;
        out[p0] = 0xff;
        out[p0 + 1] = 0x35;
        write32(out, p0 + 2, (gp.addr as i64 + 8 - (plt.addr as i64 + 6)) as u32);
        out[p0 + 6] = 0xff;
        out[p0 + 7] = 0x25;
        write32(out, p0 + 8, (gp.addr as i64 + 16 - (plt.addr as i64 + 12)) as u32);
        out[p0 + 12..p0 + 16].fill(0x90);
        // .got.plt[0] = &.dynamic (loader convention); [1], [2] loader-filled.
        write64(out, gp.offset as usize, sec(d.dynamic_sec).addr);
        for (i, &gidx) in d.plt_syms.iter().enumerate() {
            let entry_addr = plt.addr + (1 + i as u64) * 16;
            let slot_addr = gp.addr + (3 + i as u64) * 8;
            let e = (plt.offset + (1 + i as u64) * 16) as usize;
            // jmp *slot(%rip); push $i; jmp PLT0
            out[e] = 0xff;
            out[e + 1] = 0x25;
            write32(out, e + 2, (slot_addr as i64 - (entry_addr as i64 + 6)) as u32);
            out[e + 6] = 0x68;
            write32(out, e + 7, i as u32);
            out[e + 11] = 0xe9;
            write32(out, e + 12, (plt.addr as i64 - (entry_addr as i64 + 16)) as u32);
            // Lazy slot: points at the push, so first call resolves.
            write64(out, (gp.offset + (3 + i as u64) * 8) as usize, entry_addr + 6);
            let r = Rela {
                r_offset: slot_addr,
                r_info: ((d.dynsym_map[&gidx] as u64) << 32) | R_X86_64_JUMP_SLOT as u64,
                r_addend: 0,
            };
            let off = (rp.offset + i as u64 * 24) as usize;
            out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
        }
    }

    // .rela.dyn: GLOB_DAT for loader-filled GOT slots, COPY for .bss copies.
    if let Some(rd_sec) = d.rela_dyn_sec {
        let rd = sec(rd_sec);
        let mut off = rd.offset as usize;
        for &gidx in &d.glob_dat {
            let key = GotKey {
                target: GotTarget::Global(gidx),
                tp_offset: false,
            };
            let slot = *layout.got.slots.get(&key).with_context(|| {
                format!(
                    "internal error: no GOT slot for import {}",
                    String::from_utf8_lossy(resolution.globals[gidx as usize].name)
                )
            })?;
            let r = Rela {
                r_offset: layout.got_addr + slot as u64 * 8,
                r_info: ((d.dynsym_map[&gidx] as u64) << 32) | R_X86_64_GLOB_DAT as u64,
                r_addend: 0,
            };
            out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
            off += 24;
        }
        for &(gidx, addr) in &d.copies {
            let r = Rela {
                r_offset: addr,
                r_info: ((d.dynsym_map[&gidx] as u64) << 32) | R_X86_64_COPY as u64,
                r_addend: 0,
            };
            out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
            off += 24;
        }
        // TPOFF64 for imported thread-locals: the loader computes the symbol's
        // offset relative to the thread pointer and writes it into the GOT.
        for &gidx in &d.tls_imports {
            let key = GotKey {
                target: GotTarget::Global(gidx),
                tp_offset: true,
            };
            let slot = *layout.got.slots.get(&key).with_context(|| {
                format!(
                    "internal error: no TLS GOT slot for import {}",
                    String::from_utf8_lossy(resolution.globals[gidx as usize].name)
                )
            })?;
            let r = Rela {
                r_offset: layout.got_addr + slot as u64 * 8,
                r_info: ((d.dynsym_map[&gidx] as u64) << 32) | R_X86_64_TPOFF64 as u64,
                r_addend: 0,
            };
            out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
            off += 24;
        }
        // Shared library: tp_offset slots for thread-locals resolved within
        // this module get symbol-0 TPOFF64 records — the loader adds the
        // module's TP offset to the in-block addend. Mirrors layout's
        // tls_local_count exactly.
        if layout.shared {
            let tls_import_set: rustc_hash::FxHashSet<u32> =
                d.tls_imports.iter().copied().collect();
            let tls_base = layout.tls.map(|t| t.vaddr).unwrap_or(0);
            for (i, key) in layout.got.keys.iter().enumerate() {
                if !key.tp_offset
                    || matches!(key.target,
                        GotTarget::Global(g) if tls_import_set.contains(&g))
                {
                    continue;
                }
                let value = match key.target {
                    GotTarget::Global(gidx) => resolution.globals[gidx as usize].value,
                    GotTarget::Local(f, s) => layout.values[f as usize][s as usize],
                };
                let r = Rela {
                    r_offset: layout.got_addr + i as u64 * 8,
                    r_info: R_X86_64_TPOFF64 as u64,
                    r_addend: value.wrapping_sub(tls_base) as i64,
                };
                out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
                off += 24;
            }
        }
        // R_X86_64_RELATIVE for every base-relative address baked into the
        // image (PIE): the loader adds the load bias. Order and predicates
        // mirror layout.rs's counting pass exactly.
        if layout.pie {
            let mut emit_relative = |off: &mut usize, at: u64, value: u64| {
                let r = Rela {
                    r_offset: at,
                    r_info: R_X86_64_RELATIVE as u64,
                    r_addend: value as i64,
                };
                out[*off..*off + 24].copy_from_slice(bytemuck::bytes_of(&r));
                *off += 24;
            };
            // Absolute 64-bit data relocations.
            for (fi, obj) in files.iter().enumerate() {
                for (shndx, pl) in layout.placements[fi].iter().enumerate() {
                    if pl.out_sec == DROPPED
                        || pl.out_sec == EH_FRAME_SEC
                        || pl.out_sec == MERGE_SEC
                        || layout.outsecs[pl.out_sec as usize].flags & SHF_ALLOC == 0
                    {
                        continue;
                    }
                    let osec = &layout.outsecs[pl.out_sec as usize];
                    for rela in obj.relas_for(shndx)? {
                        if rela.rtype() == R_X86_64_64
                            && bald_reloc::base_relative_target(
                                files,
                                fi as u32,
                                obj,
                                resolution,
                                Some(d),
                                rela.sym(),
                            )
                        {
                            let at = osec.addr + pl.offset + rela.r_offset;
                            // A section-symbol reference into a SHF_MERGE section
                            // must map (st_value + addend) through the fragment
                            // table — the addend selects a deduplicated fragment,
                            // so it cannot be added to the section base directly.
                            let sym = &obj.symbols[rela.sym() as usize];
                            let value = if sym.sym_type() == STT_SECTION
                                && sym.st_shndx < SHN_LORESERVE
                                && layout.placements[fi][sym.st_shndx as usize].out_sec
                                    == MERGE_SEC
                            {
                                let fm = &layout.merge[&(fi as u32, sym.st_shndx as u32)];
                                fm.map_addr(
                                    &layout.outsecs,
                                    sym.st_value.wrapping_add(rela.r_addend as u64),
                                )
                                .map_err(|e| anyhow::anyhow!("{}: {e}", obj.name))?
                            } else {
                                layout.values[fi][rela.sym() as usize]
                                    .wrapping_add(rela.r_addend as u64)
                            };
                            emit_relative(&mut off, at, value);
                        }
                    }
                }
            }
            // Local GOT slots holding base-relative addresses.
            for (i, key) in layout.got.keys.iter().enumerate() {
                if key.tp_offset {
                    continue;
                }
                let slot_at = layout.got_addr + i as u64 * 8;
                match key.target {
                    GotTarget::Global(gidx) => {
                        if d.glob_dat.contains(&gidx) {
                            continue;
                        }
                        if bald_reloc::base_relative_global(files, resolution, Some(d), gidx) {
                            emit_relative(&mut off, slot_at, resolution.globals[gidx as usize].value);
                        }
                    }
                    GotTarget::Local(f, s) => {
                        let sym = &files[f as usize].symbols[s as usize];
                        if !sym.is_abs() && !sym.is_undef() {
                            emit_relative(&mut off, slot_at, layout.values[f as usize][s as usize]);
                        }
                    }
                }
            }
        }
        // IFUNC IRELATIVE (dynamic/PIE): loader runs the resolver, stores the
        // result in the .igot slot. r_addend is the base-relative resolver.
        for (i, &resolver) in layout.iplt_resolvers.iter().enumerate() {
            let igot = &layout.outsecs[layout.igot_sec.unwrap() as usize];
            let r = Rela {
                r_offset: igot.addr + i as u64 * 8,
                r_info: R_X86_64_IRELATIVE as u64,
                r_addend: resolver as i64,
            };
            out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
            off += 24;
        }
        // Symbolic R_X86_64_64 (shared library): a 64-bit data pointer to an
        // imported symbol. The loader resolves the symbol and writes S+A; we
        // keep the addend in the field's r_addend. Mirrors layout's
        // symbolic_count pass exactly.
        if layout.shared {
            for (fi, obj) in files.iter().enumerate() {
                for (shndx, pl) in layout.placements[fi].iter().enumerate() {
                    if pl.out_sec == DROPPED
                        || pl.out_sec == EH_FRAME_SEC
                        || pl.out_sec == MERGE_SEC
                        || layout.outsecs[pl.out_sec as usize].flags & SHF_ALLOC == 0
                    {
                        continue;
                    }
                    let osec = &layout.outsecs[pl.out_sec as usize];
                    for rela in obj.relas_for(shndx)? {
                        if rela.rtype() != R_X86_64_64 {
                            continue;
                        }
                        let Some(gidx) = bald_reloc::interposable_gidx(
                            fi as u32,
                            obj,
                            resolution,
                            &d.preemptible,
                            rela.sym(),
                        ) else {
                            continue;
                        };
                        let at = osec.addr + pl.offset + rela.r_offset;
                        let r = Rela {
                            r_offset: at,
                            r_info: ((d.dynsym_map[&gidx] as u64) << 32) | R_X86_64_64 as u64,
                            r_addend: rela.r_addend,
                        };
                        out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
                        off += 24;
                    }
                }
            }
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
                vn_next: if last { 0 } else { (16 + vn.auxes.len() * 16) as u32 },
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
        dyns.push(Dyn { d_tag: DT_SONAME, d_val: off as u64 });
    }
    if let Some(off) = d.runpath_off {
        dyns.push(Dyn { d_tag: DT_RUNPATH, d_val: off as u64 });
    }
    dyns.push(Dyn { d_tag: DT_SYMTAB, d_val: sec(d.dynsym_sec).addr });
    dyns.push(Dyn { d_tag: DT_SYMENT, d_val: 24 });
    dyns.push(Dyn { d_tag: DT_STRTAB, d_val: sec(d.dynstr_sec).addr });
    dyns.push(Dyn { d_tag: DT_STRSZ, d_val: d.dynstr.len() as u64 });
    dyns.push(Dyn { d_tag: DT_HASH, d_val: sec(d.hash_sec).addr });
    dyns.push(Dyn {
        d_tag: DT_GNU_HASH,
        d_val: sec(d.gnu_hash_sec.unwrap()).addr,
    });
    dyns.push(Dyn { d_tag: DT_DEBUG, d_val: 0 });
    // Init/fini: the dynamic loader runs these; DT_INIT_ARRAY is what makes
    // constructors fire in dynamic/PIE executables. A defined -init/-fini
    // symbol overrides the section address.
    match (&d.init_name, d.init_sec) {
        (Some(n), _) => {
            let g = resolution.lookup(n).context("-init symbol vanished")?;
            dyns.push(Dyn { d_tag: DT_INIT, d_val: g.value });
        }
        (None, Some(s)) => dyns.push(Dyn { d_tag: DT_INIT, d_val: sec(s).addr }),
        (None, None) => {}
    }
    match (&d.fini_name, d.fini_sec) {
        (Some(n), _) => {
            let g = resolution.lookup(n).context("-fini symbol vanished")?;
            dyns.push(Dyn { d_tag: DT_FINI, d_val: g.value });
        }
        (None, Some(s)) => dyns.push(Dyn { d_tag: DT_FINI, d_val: sec(s).addr }),
        (None, None) => {}
    }
    if let Some(s) = d.init_array_sec {
        dyns.push(Dyn { d_tag: DT_INIT_ARRAY, d_val: sec(s).addr });
        dyns.push(Dyn { d_tag: DT_INIT_ARRAYSZ, d_val: sec(s).size });
    }
    if let Some(s) = d.fini_array_sec {
        dyns.push(Dyn { d_tag: DT_FINI_ARRAY, d_val: sec(s).addr });
        dyns.push(Dyn { d_tag: DT_FINI_ARRAYSZ, d_val: sec(s).size });
    }
    if let Some(rd) = d.rela_dyn_sec {
        dyns.push(Dyn { d_tag: DT_RELA, d_val: sec(rd).addr });
        dyns.push(Dyn { d_tag: DT_RELASZ, d_val: sec(rd).size });
        dyns.push(Dyn { d_tag: DT_RELAENT, d_val: 24 });
    }
    if let (Some(rp), Some(gp)) = (d.rela_plt_sec, d.got_plt_sec) {
        dyns.push(Dyn { d_tag: DT_JMPREL, d_val: sec(rp).addr });
        dyns.push(Dyn { d_tag: DT_PLTRELSZ, d_val: sec(rp).size });
        dyns.push(Dyn { d_tag: DT_PLTREL, d_val: 7 }); // DT_RELA
        dyns.push(Dyn { d_tag: DT_PLTGOT, d_val: sec(gp).addr });
    }
    if let Some(vs) = d.gnu_version_sec {
        dyns.push(Dyn { d_tag: DT_VERSYM, d_val: sec(vs).addr });
    }
    if let Some(vr) = d.gnu_version_r_sec {
        dyns.push(Dyn { d_tag: DT_VERNEED, d_val: sec(vr).addr });
        dyns.push(Dyn { d_tag: DT_VERNEEDNUM, d_val: d.verneeds.len() as u64 });
    }
    if let Some(vd) = d.gnu_version_d_sec {
        dyns.push(Dyn { d_tag: DT_VERDEF, d_val: sec(vd).addr });
        dyns.push(Dyn { d_tag: DT_VERDEFNUM, d_val: d.verdefs.len() as u64 });
    }
    if d.dt_flags != 0 {
        // DF_BIND_NOW resolves every relocation at load so the whole RELRO
        // region (including .got.plt) can go read-only; DF_SYMBOLIC starts
        // lookup at this library; DF_STATIC_TLS demands static TLS space.
        dyns.push(Dyn { d_tag: DT_FLAGS, d_val: d.dt_flags });
    }
    if layout.is_pie_exe {
        // DF_1_PIE tells glibc this ET_DYN is a main program, not a library
        // (affects argv[0] handling and refusing to be dlopen'd). A shared
        // library is also ET_DYN but must not carry this flag.
        dyns.push(Dyn { d_tag: DT_FLAGS_1, d_val: DF_1_PIE });
    }
    dyns.push(Dyn { d_tag: DT_NULL, d_val: 0 });
    if dyns.len() as u64 != d.dyn_count {
        bail!("internal error: .dynamic size mismatch");
    }
    let dynsec = sec(d.dynamic_sec);
    let bytes: &[u8] = bytemuck::cast_slice(&dyns);
    out[dynsec.offset as usize..dynsec.offset as usize + bytes.len()].copy_from_slice(bytes);
    Ok(())
}
