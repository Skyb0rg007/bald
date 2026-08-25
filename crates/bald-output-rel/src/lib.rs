//! -r/--relocatable output: merge the inputs into one ET_REL object.
//!
//! Sections are concatenated (binning ran with merging, .eh_frame
//! rebuilding, and common allocation disabled), relocations are kept and
//! rewritten — offsets rebased to the output section, symbol indices
//! remapped to the merged symbol table, section-symbol addends adjusted by
//! the input section's placement — and undefined symbols stay undefined for
//! the final link to resolve. COMDAT groups were already deduplicated, so
//! the surviving copy is emitted without its SHT_GROUP wrapper.

use anyhow::{Context, Result, bail};
use bald_elf::*;
use rustc_hash::FxHashMap;
use bald_input_types::FileRef;
use bald_layout_bin::Bin;
use bald_layout_types::{DROPPED, EHDR_SIZE, ehdr_size, shdr_size, sym_size};
use bald_resolve::{Definition, Resolution};
use std::path::Path;

fn align_up(v: u64, align: u64) -> u64 {
    let a = align.max(1);
    (v + a - 1) & !(a - 1)
}

pub fn write(
    path: &Path,
    files: &[FileRef],
    resolution: &Resolution,
    bin: &Bin,
    arch: Arch,
    e_flags: u32,
) -> Result<()> {
    let outsecs = &bin.outsecs.secs;
    let placements = &bin.placements;

    // Surviving COMDAT groups are re-emitted (SHT_GROUP before their member
    // sections, per convention) so a later link still deduplicates against
    // other objects. Count them first: they shift every header index.
    let surviving_group: Vec<Vec<u32>> = files
        .iter()
        .enumerate()
        .map(|(fi, obj)| {
            obj.sections
                .iter()
                .enumerate()
                .filter(|(_, shdr)| shdr.sh_type == SHT_GROUP)
                .map(|(gsec, _)| gsec as u32)
                .filter(|&gsec| {
                    obj.group_content(gsec as usize).is_ok_and(|c| {
                        c.first().is_some_and(|&f| f & GRP_COMDAT != 0)
                            && c[1..].iter().any(|&m| {
                                placements[fi]
                                    .get(m as usize)
                                    .is_some_and(|p| p.out_sec != DROPPED)
                            })
                    })
                })
                .collect()
        })
        .collect();
    let n_groups: usize = surviving_group.iter().map(Vec::len).sum();

    // --- Section header slots: null, SHT_GROUP sections, content sections,
    // .note.GNU-stack, then one .rela.X per relocated section, then
    // symtab/strtab/shstrtab. shndx_of[i] = header index of output section i.
    let n_content = outsecs.len();
    // Either a real output-section index — which may pass SHN_LORESERVE and
    // then has to be spelled SHN_XINDEX plus a .symtab_shndx entry — or one
    // of ELF's reserved values, which occupy the same numeric range and are
    // always written literally. Collapsing the two into one number is what
    // makes this encoding easy to get wrong.
    #[derive(Clone, Copy)]
    enum SecIdx {
        Real(u32),
        Reserved(u16),
    }

    // Real section indices, which are NOT u16: an ET_REL output with one
    // section per function passes 65535 on a large translation unit, and a
    // truncating cast silently wrote a corrupt object (70,013 sections came
    // back as 4,477). Anything at or past SHN_LORESERVE is encoded in a
    // symbol as SHN_XINDEX plus an entry in .symtab_shndx, which is what
    // Bald's own reader already expects to find.
    let mut shndx_of: Vec<u32> = Vec::with_capacity(n_content);
    for i in 0..n_content {
        shndx_of.push((n_groups + i + 1) as u32);
    }
    let _stack_note_shndx = (n_groups + n_content + 1) as u32;

    // --- Symbol table. Order: null, one STT_SECTION per output section,
    // named locals, then globals (sh_info = first global).
    let mut syms: Vec<Sym> = vec![bytemuck::Zeroable::zeroed()];
    // Parallel to `syms`: what each symbol's section really is, resolved to
    // st_shndx (and an extended table when needed) once the count is known.
    let mut sym_sec: Vec<SecIdx> = vec![SecIdx::Reserved(SHN_UNDEF)];
    let mut strtab: Vec<u8> = vec![0];
    let add_name = |strtab: &mut Vec<u8>, name: &[u8]| -> u32 {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name);
        strtab.push(0);
        off
    };
    // Section symbols (symtab index = 1 + outsec index).
    for (i, _) in outsecs.iter().enumerate() {
        sym_sec.push(SecIdx::Real(shndx_of[i]));
        syms.push(Sym {
            st_name: 0,
            st_info: STT_SECTION, // STB_LOCAL << 4 | STT_SECTION
            st_other: 0,
            st_shndx: 0, // resolved below
            st_value: 0,
            st_size: 0,
        });
    }
    let section_sym = |outsec: u32| -> u32 { 1 + outsec };

    // Named locals, with a per-file map from input symbol index to output
    // symtab index (section symbols map separately via placements).
    let mut local_map: Vec<Vec<u32>> = Vec::with_capacity(files.len());
    for (fi, obj) in files.iter().enumerate() {
        let mut map = vec![0u32; obj.first_global];
        for (i, sym) in obj.symbols.iter().take(obj.first_global).enumerate() {
            let ty = sym.sym_type();
            // STT_FILE stays. It names the source each following local came
            // from, and dropping it in a partial link spent that association
            // permanently: a staged build's final symbol table had no record
            // of which file any static belonged to, where a direct build did.
            // Its st_shndx is already SHN_ABS, so it takes the branch below
            // unchanged.
            if ty == STT_SECTION || sym.is_undef() {
                continue; // section refs remap via section_sym at reloc rewrite
            }
            let (shndx, value) = if sym.is_abs() {
                (SecIdx::Reserved(SHN_ABS), sym.st_value)
            } else {
                let p = &placements[fi][files[fi].sym_shndx(i) as usize];
                if p.out_sec == DROPPED {
                    continue; // COMDAT loser
                }
                (
                    SecIdx::Real(shndx_of[p.out_sec as usize]),
                    p.offset + sym.st_value,
                )
            };
            map[i] = syms.len() as u32;
            sym_sec.push(shndx);
            syms.push(Sym {
                st_name: add_name(&mut strtab, obj.sym_name(sym)),
                st_info: sym.st_info,
                st_other: sym.st_other,
                st_shndx: 0, // resolved below
                st_value: value,
                st_size: sym.st_size,
            });
        }
        local_map.push(map);
    }
    let first_global = syms.len() as u32;

    // Globals: one entry per merged global. Undefined stays undefined;
    // commons stay SHN_COMMON (the final link allocates them);
    // linker-magic names (__start_X, __tls_get_addr) stay undefined too.
    let mut global_map: Vec<u32> = Vec::with_capacity(resolution.globals.len());
    for g in &resolution.globals {
        let (st_info, st_other, shndx, value, size) = match g.def {
            Definition::Section(r) => {
                let obj = &files[r.file as usize];
                let sym = &obj.symbols[r.sym as usize];
                if sym.is_abs() {
                    (
                        sym.st_info,
                        (sym.st_other & !0x3) | g.visibility(),
                        SecIdx::Reserved(SHN_ABS),
                        sym.st_value,
                        sym.st_size,
                    )
                } else {
                    let p = &placements[r.file as usize][obj.sym_shndx(r.sym as usize) as usize];
                    if p.out_sec == DROPPED {
                        (
                            (STB_GLOBAL << 4) | STT_NOTYPE,
                            g.visibility(),
                            SecIdx::Reserved(SHN_UNDEF),
                            0,
                            0,
                        )
                    } else {
                        (
                            sym.st_info,
                            (sym.st_other & !0x3) | g.visibility(),
                            SecIdx::Real(shndx_of[p.out_sec as usize]),
                            p.offset + sym.st_value,
                            sym.st_size,
                        )
                    }
                }
            }
            Definition::Common { size, align } => {
                (
                    (STB_GLOBAL << 4) | STT_OBJECT,
                    g.visibility(),
                    SecIdx::Reserved(SHN_COMMON),
                    align,
                    size,
                )
            }
            Definition::Absolute(v) => (
                (STB_GLOBAL << 4) | STT_NOTYPE,
                g.visibility(),
                SecIdx::Reserved(SHN_ABS),
                v,
                0,
            ),
            // Preserve the strongest unresolved binding and the declaration
            // metadata so a later final link makes the same resolution choice.
            Definition::WeakUndef => (
                ((if g.strong_reference().is_some() {
                    STB_GLOBAL
                } else {
                    STB_WEAK
                }) << 4)
                    | g.unresolved_type(),
                g.visibility(),
                SecIdx::Reserved(SHN_UNDEF),
                0,
                0,
            ),
            Definition::Dynamic { weak, sym_type, .. } => {
                let bind = if weak { STB_WEAK } else { STB_GLOBAL };
                (
                    (bind << 4) | sym_type,
                    g.visibility(),
                    SecIdx::Reserved(SHN_UNDEF),
                    0,
                    0,
                )
            }
            Definition::LinkerDefined | Definition::DeferredUndef => (
                (STB_GLOBAL << 4) | g.unresolved_type(),
                g.visibility(),
                SecIdx::Reserved(SHN_UNDEF),
                0,
                0,
            ),
        };
        global_map.push(syms.len() as u32);
        sym_sec.push(shndx);
        syms.push(Sym {
            st_name: add_name(&mut strtab, g.name),
            st_info,
            st_other,
            st_shndx: 0, // resolved below
            st_value: value,
            st_size: size,
        });
    }

    // Every symbol exists, so the encoding is decidable. A real index at or
    // past SHN_LORESERVE becomes SHN_XINDEX with the true value in the
    // parallel .symtab_shndx table; reserved values are written as they are.
    let needs_xindex = sym_sec
        .iter()
        .any(|s| matches!(s, SecIdx::Real(i) if *i >= SHN_LORESERVE as u32));
    for (sym, sec) in syms.iter_mut().zip(&sym_sec) {
        sym.st_shndx = match *sec {
            SecIdx::Reserved(v) => v,
            SecIdx::Real(i) if i >= SHN_LORESERVE as u32 => SHN_XINDEX,
            SecIdx::Real(i) => i as u16,
        };
    }

    // --- Group records: signature symbol + member header indices. The
    // members' relocation sections join their group (a later link that
    // discards a duplicate group must discard those too); their header
    // indices are assigned below once the rela tables exist.
    struct OutGroup {
        sig_sym: u32,
        members: Vec<u32>,
        /// outsec indices whose .rela section (if any) also joins.
        rela_members: Vec<usize>,
    }
    let mut groups: Vec<OutGroup> = Vec::new();
    for (fi, obj) in files.iter().enumerate() {
        for &gsec in &surviving_group[fi] {
            let content = obj.group_content(gsec as usize)?;
            let mut members = Vec::new();
            let mut rela_members = Vec::new();
            for &m in &content[1..] {
                let Some(p) = placements[fi].get(m as usize) else {
                    continue;
                };
                if p.out_sec == DROPPED {
                    continue;
                }
                members.push(shndx_of[p.out_sec as usize]);
                rela_members.push(p.out_sec as usize);
            }
            let si = obj.sections[gsec as usize].sh_info as usize;
            let sig_sym = if si >= obj.first_global {
                global_map[resolution.file_globals[fi][si - obj.first_global] as usize]
            } else {
                local_map[fi].get(si).copied().unwrap_or(0)
            };
            groups.push(OutGroup {
                sig_sym,
                members,
                rela_members,
            });
        }
    }

    // --- Rewrite relocations into per-output-section tables.
    //
    // A reference into a COMDAT copy that lost its election still has a
    // surviving twin, and in a relocatable link that twin is where the
    // reference belongs: the debug info holding it is still in the output,
    // only its target moved. Neutralizing instead is a FINAL link's rule, and
    // applying it here spent the addresses — `.debug_addr` in the executable
    // came out with zero entries where an inline function's address belonged.
    // Built on the first miss only, since most links discard nothing.
    let mut kept_by_name: Option<FxHashMap<&'static [u8], (u32, u64)>> = None;
    let survivor = |kept: &mut Option<FxHashMap<&'static [u8], (u32, u64)>>,
                    name: &'static [u8]|
     -> Option<(u32, u64)> {
        let map = kept.get_or_insert_with(|| {
            let mut map: FxHashMap<&'static [u8], (u32, u64)> = FxHashMap::default();
            for (fi, obj) in files.iter().enumerate() {
                for (shndx, p) in placements[fi].iter().enumerate() {
                    if p.out_sec == DROPPED {
                        continue;
                    }
                    // First file wins, which is the COMDAT election order.
                    map.entry(obj.section_name(&obj.sections[shndx]))
                        .or_insert((p.out_sec, p.offset));
                }
            }
            map
        });
        map.get(name).copied()
    };
    let mut out_relas: Vec<Vec<Rela>> = vec![Vec::new(); n_content];
    for (fi, obj) in files.iter().enumerate() {
        for (shndx, p) in placements[fi].iter().enumerate() {
            if p.out_sec == DROPPED {
                continue;
            }
            for rela in obj.relas_for(shndx)? {
                let si = rela.sym() as usize;
                // Non-alloc (debug) relocations are exempt from parse-time
                // symbol validation; check here.
                let Some(sym) = obj.symbols.get(si) else {
                    bail!("{}: relocation references bad symbol index {si}", obj.name);
                };
                let (new_sym, extra_addend) = if si == 0 {
                    (0, 0)
                } else if si < obj.first_global {
                    if sym.sym_type() == STT_SECTION {
                        // Redirect to the output section's symbol; the input
                        // section's position inside it moves into the addend.
                        let Some(teff) = obj.sym_real_shndx(rela.sym() as usize) else {
                            bail!("{}: section symbol with reserved index", obj.name);
                        };
                        let tp = &placements[fi][teff as usize];
                        if tp.out_sec == DROPPED {
                            // Point at the copy that won the election — but
                            // only from a non-allocated section. `.eh_frame`
                            // is allocated and the surviving copy carries its
                            // own FDE, so redirecting there produces two FDEs
                            // for one function and the next link refuses the
                            // image outright ("overlapping FDEs"). Debug
                            // sections are the opposite: their reference is
                            // still in the output and still needs a target.
                            let holder_alloc =
                                obj.sections[shndx].sh_flags & SHF_ALLOC != 0;
                            let name = obj.section_name(&obj.sections[teff as usize]);
                            let redirect =
                                (!holder_alloc).then(|| survivor(&mut kept_by_name, name)).flatten();
                            match redirect {
                                Some((out_sec, offset)) => {
                                    (section_sym(out_sec), offset as i64)
                                }
                                None => {
                                    out_relas[p.out_sec as usize].push(Rela {
                                        r_offset: p.offset + rela.r_offset,
                                        r_info: R_X86_64_NONE as u64,
                                        r_addend: 0,
                                    });
                                    continue;
                                }
                            }
                        } else {
                            (section_sym(tp.out_sec), tp.offset as i64)
                        }
                    } else {
                        let mapped = local_map[fi][si];
                        if mapped == 0 {
                            // Local defined in a discarded COMDAT copy.
                            out_relas[p.out_sec as usize].push(Rela {
                                r_offset: p.offset + rela.r_offset,
                                r_info: R_X86_64_NONE as u64,
                                r_addend: 0,
                            });
                            continue;
                        }
                        (mapped, 0)
                    }
                } else {
                    let gidx = resolution.file_globals[fi][si - obj.first_global];
                    (global_map[gidx as usize], 0)
                };
                out_relas[p.out_sec as usize].push(Rela {
                    r_offset: p.offset + rela.r_offset,
                    r_info: ((new_sym as u64) << 32) | (rela.rtype() as u64),
                    r_addend: rela.r_addend + extra_addend,
                });
            }
        }
    }

    // --- Layout: headers, contents, note, rela tables, symtab, strtabs.
    let mut shstrtab: Vec<u8> = vec![0];
    let mut sec_name_off = Vec::with_capacity(n_content);
    for osec in outsecs.iter() {
        sec_name_off.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(osec.name);
        shstrtab.push(0);
    }
    // The target is settled before any offset is computed: a 32-bit output's
    // every table is a different size.
    let class32 = arch.is_32bit();
    // i386 relocations are REL: eight bytes, and the addend stays in the
    // section content where it has been since the input was widened.
    let rel_entsize = if class32 {
        REL32_SIZE
    } else {
        std::mem::size_of::<Rela>() as u64
    };
    let stack_note_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".note.GNU-stack\0");
    let group_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".group\0");
    let mut rela_name_off = Vec::with_capacity(n_content);
    for (i, osec) in outsecs.iter().enumerate() {
        if out_relas[i].is_empty() {
            rela_name_off.push(0);
        } else {
            rela_name_off.push(shstrtab.len() as u32);
            // The name says which form the table is in, and a reader that
            // finds `.rela.text` holding REL entries has been lied to.
            shstrtab.extend_from_slice(if class32 { b".rel".as_slice() } else { b".rela" });
            shstrtab.extend_from_slice(osec.name);
            shstrtab.push(0);
        }
    }
    let symtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    let strtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let shstrtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    let xindex_name = shstrtab.len() as u32;
    if needs_xindex {
        shstrtab.extend_from_slice(b".symtab_shndx\0");
    }

    let mut off = ehdr_size(arch);
    let mut sec_off = Vec::with_capacity(n_content);
    for osec in outsecs.iter() {
        if osec.is_nobits() {
            sec_off.push(off);
            continue;
        }
        off = align_up(off, osec.align);
        sec_off.push(off);
        off += osec.size;
    }
    let mut rela_off = Vec::with_capacity(n_content);
    off = align_up(off, 8);
    for relas in &out_relas {
        rela_off.push(off);
        off += relas.len() as u64 * rel_entsize;
    }
    // Assign header indices to the non-empty rela tables, then complete
    // each group's member list with its sections' rela headers.
    let first_rela_shndx = (1 + n_groups + n_content + 1) as u32;
    let mut rela_shndx_of: Vec<Option<u32>> = vec![None; n_content];
    {
        let mut next = first_rela_shndx;
        for (i, relas) in out_relas.iter().enumerate() {
            if !relas.is_empty() {
                rela_shndx_of[i] = Some(next);
                next += 1;
            }
        }
    }
    let groups: Vec<(u32, Vec<u32>)> = groups
        .into_iter()
        .map(|g| {
            let mut members = g.members;
            members.extend(g.rela_members.iter().filter_map(|&i| rela_shndx_of[i]));
            (g.sig_sym, members)
        })
        .collect();
    // Group contents: one GRP_COMDAT word + one per member.
    let mut group_off = Vec::with_capacity(groups.len());
    off = align_up(off, 4);
    for (_, members) in &groups {
        group_off.push(off);
        off += 4 + members.len() as u64 * 4;
    }
    let symtab_off = align_up(off, 8);
    let symtab_size = syms.len() as u64 * sym_size(arch);
    let strtab_off = symtab_off + symtab_size;
    let shstrtab_off = strtab_off + strtab.len() as u64;
    let xindex_off = align_up(shstrtab_off + shstrtab.len() as u64, 4);
    let xindex_size = if needs_xindex {
        (syms.len() * 4) as u64
    } else {
        0
    };
    let shoff = align_up(xindex_off + xindex_size, 8);
    // null + groups + contents + stack note + rela tables + symtab + strtab
    // + shstrtab [+ .symtab_shndx]
    let n_rela_secs = out_relas.iter().filter(|r| !r.is_empty()).count();
    let shnum = 1 + n_groups + n_content + 1 + n_rela_secs + 3 + needs_xindex as usize;
    let shstrndx = shnum - 1 - needs_xindex as usize;
    let total = shoff + (shnum as u64) * shdr_size(arch);

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("cannot create output file {}", path.display()))?;
    file.set_len(total)?;
    let mut map = unsafe { memmap2::MmapMut::map_mut(&file) }
        .with_context(|| format!("cannot mmap output file {}", path.display()))?;
    let out: &mut [u8] = &mut map;


    // Section contents. Padding between contributions of an executable
    // section is filled with no-ops rather than left zero: a reader that
    // decodes the section — objtool does, on the kernel's `vmlinux.o` —
    // desynchronises on a run of zeroes that is not a multiple of the
    // instruction they decode to. Contributions of one section are laid out
    // in increasing offset order, so this is a cursor per section rather
    // than a sort.
    let mut filled: Vec<u64> = vec![0; outsecs.len()];
    for (fi, obj) in files.iter().enumerate() {
        for (shndx, p) in placements[fi].iter().enumerate() {
            if p.out_sec == DROPPED {
                continue;
            }
            let osec = &outsecs[p.out_sec as usize];
            if osec.is_nobits() {
                continue;
            }
            let bytes = obj.section_bytes(shndx)?;
            let dst = (sec_off[p.out_sec as usize] + p.offset) as usize;
            if osec.flags & SHF_EXECINSTR != 0 {
                let gap = &mut filled[p.out_sec as usize];
                if p.offset > *gap {
                    let from = (sec_off[p.out_sec as usize] + *gap) as usize;
                    bald_elf::code_fill(arch, &mut out[from..dst]);
                }
                *gap = (*gap).max(p.offset + bytes.len() as u64);
            }
            out[dst..dst + bytes.len()].copy_from_slice(bytes);
        }
    }
    // REL has no explicit addend. Rewriting a section-symbol relocation can
    // change its addend when several input sections are concatenated, so put
    // every final addend back into the relocation site before narrowing the
    // table. Merely copying the input bytes is insufficient for that case.
    if class32 {
        for (i, relas) in out_relas.iter().enumerate() {
            if outsecs[i].is_nobits() {
                if relas.iter().any(|r| {
                    i386_rel_addend_width(r.rtype()).is_some() && r.r_addend != 0
                }) {
                    bail!("cannot encode a nonzero i386 REL addend in NOBITS section {}",
                        String::from_utf8_lossy(outsecs[i].name));
                }
                continue;
            }
            for rela in relas {
                let Some(width) = i386_rel_addend_width(rela.rtype()) else {
                    continue;
                };
                let rel_offset = rela.r_offset;
                let at = (sec_off[i] + rel_offset) as usize;
                let field = out.get_mut(at..at + width).ok_or_else(|| {
                    anyhow::anyhow!(
                        "i386 relocation at {:#x} is outside section {}",
                        rel_offset,
                        String::from_utf8_lossy(outsecs[i].name)
                    )
                })?;
                match width {
                    1 => field[0] = rela.r_addend as u8,
                    2 => field.copy_from_slice(&(rela.r_addend as u16).to_le_bytes()),
                    4 => field.copy_from_slice(&(rela.r_addend as u32).to_le_bytes()),
                    _ => unreachable!(),
                }
            }
        }
    }
    // Merged property note contents (bin sized it; we fill it).
    if let Some(gp) = bin.gnu_property_sec {
        let o = sec_off[gp as usize] as usize;
        out[o..o + 4].copy_from_slice(&4u32.to_le_bytes());
        out[o + 4..o + 8].copy_from_slice(&(bin.gnu_properties.len() as u32 * 16).to_le_bytes());
        out[o + 8..o + 12].copy_from_slice(&NT_GNU_PROPERTY_TYPE_0.to_le_bytes());
        out[o + 12..o + 16].copy_from_slice(b"GNU\0");
        for (k, &(pr_type, value)) in bin.gnu_properties.iter().enumerate() {
            let p = o + 16 + k * 16;
            out[p..p + 4].copy_from_slice(&pr_type.to_le_bytes());
            out[p + 4..p + 8].copy_from_slice(&4u32.to_le_bytes());
            out[p + 8..p + 12].copy_from_slice(&value.to_le_bytes());
        }
    }
    if let (Some(sec), Some(attributes)) = (bin.riscv_attributes_sec, &bin.riscv_attributes) {
        let offset = sec_off[sec as usize] as usize;
        out[offset..offset + attributes.len()].copy_from_slice(attributes);
    }
    // Relocation tables, symtab, string tables.
    for (i, relas) in out_relas.iter().enumerate() {
        let o = rela_off[i] as usize;
        if class32 {
            // Back to REL. The final addend was written into the section
            // content above, so it is now safe to drop the explicit field.
            let narrowed: Vec<Rel32> = relas.iter().map(Rel32::from).collect();
            let bytes: &[u8] = bytemuck::cast_slice(&narrowed);
            out[o..o + bytes.len()].copy_from_slice(bytes);
        } else {
            let bytes: &[u8] = bytemuck::cast_slice(relas);
            out[o..o + bytes.len()].copy_from_slice(bytes);
        }
    }
    for ((_, members), &goff) in groups.iter().zip(&group_off) {
        let mut o = goff as usize;
        out[o..o + 4].copy_from_slice(&GRP_COMDAT.to_le_bytes());
        o += 4;
        for &m in members {
            out[o..o + 4].copy_from_slice(&m.to_le_bytes());
            o += 4;
        }
    }
    let narrowed_syms: Vec<Sym32>;
    let sym_bytes: &[u8] = if class32 {
        narrowed_syms = syms.iter().map(Sym32::from).collect();
        bytemuck::cast_slice(&narrowed_syms)
    } else {
        bytemuck::cast_slice(&syms)
    };
    out[symtab_off as usize..symtab_off as usize + sym_bytes.len()].copy_from_slice(sym_bytes);
    out[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(&strtab);
    out[shstrtab_off as usize..shstrtab_off as usize + shstrtab.len()].copy_from_slice(&shstrtab);
    if needs_xindex {
        // One u32 per symbol, zero for everything that fitted in st_shndx.
        for (i, sec) in sym_sec.iter().enumerate() {
            let value = match *sec {
                SecIdx::Real(x) if x >= SHN_LORESERVE as u32 => x,
                _ => 0,
            };
            let o = xindex_off as usize + i * 4;
            out[o..o + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    // ELF header.
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    if files.iter().any(|f| f.gnu_osabi) {
        ident[EI_OSABI] = ELFOSABI_GNU;
    }
    let ehdr = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: arch.e_machine(),
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: shoff,
        e_flags,
        e_ehsize: ehdr_size(arch) as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: shdr_size(arch) as u16,
        // Past SHN_LORESERVE both fields escape into section header 0,
        // filled in below. A plain `as u16` here wrapped 70,013 sections to
        // 4,477 and produced an object readelf could not name a section in.
        e_shnum: if shnum >= SHN_LORESERVE as usize {
            0
        } else {
            shnum as u16
        },
        e_shstrndx: if shstrndx >= SHN_LORESERVE as usize {
            SHN_XINDEX
        } else {
            shstrndx as u16
        },
    };
    if class32 {
        let narrow = Ehdr32::from(&ehdr);
        out[..ehdr_size(arch) as usize].copy_from_slice(bytemuck::bytes_of(&narrow));
    } else {
        out[..EHDR_SIZE as usize].copy_from_slice(bytemuck::bytes_of(&ehdr));
    }

    // Section headers.
    let symtab_shndx = (shnum - 3 - needs_xindex as usize) as u32;
    let mut shdrs: Vec<Shdr> = vec![bytemuck::Zeroable::zeroed()];
    for ((sig_sym, members), &goff) in groups.iter().zip(&group_off) {
        shdrs.push(Shdr {
            sh_name: group_name,
            sh_type: SHT_GROUP,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: goff,
            sh_size: 4 + members.len() as u64 * 4,
            sh_link: symtab_shndx,
            sh_info: *sig_sym,
            sh_addralign: 4,
            sh_entsize: 4,
        });
    }
    for (i, osec) in outsecs.iter().enumerate() {
        shdrs.push(Shdr {
            sh_name: sec_name_off[i],
            sh_type: osec.sh_type,
            sh_flags: osec.flags,
            sh_addr: 0,
            sh_offset: sec_off[i],
            sh_size: osec.size,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: osec.align,
            sh_entsize: osec.entsize,
        });
    }
    // .note.GNU-stack: empty marker; executable flag mirrors the inputs.
    shdrs.push(Shdr {
        sh_name: stack_note_name,
        sh_type: SHT_PROGBITS,
        sh_flags: if bin.stack_exec { SHF_EXECINSTR } else { 0 },
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    for (i, relas) in out_relas.iter().enumerate() {
        if relas.is_empty() {
            continue;
        }
        shdrs.push(Shdr {
            sh_name: rela_name_off[i],
            sh_type: if class32 { SHT_REL } else { SHT_RELA },
            // A relocation section belongs to the same COMDAT group its
            // target does — it is listed as a member of that group — and ELF
            // requires every member to carry SHF_GROUP. Bald listed them and
            // left the flag off, which GNU ld sets.
            sh_flags: SHF_INFO_LINK | (outsecs[i].flags & SHF_GROUP),
            sh_addr: 0,
            sh_offset: rela_off[i],
            sh_size: relas.len() as u64 * rel_entsize,
            sh_link: symtab_shndx,
            sh_info: shndx_of[i],
            sh_addralign: arch.word_size(),
            sh_entsize: rel_entsize,
        });
    }
    shdrs.push(Shdr {
        sh_name: symtab_name,
        sh_type: SHT_SYMTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: symtab_off,
        sh_size: symtab_size,
        sh_link: symtab_shndx + 1, // .strtab follows
        sh_info: first_global,
        sh_addralign: arch.word_size(),
        sh_entsize: sym_size(arch),
    });
    shdrs.push(Shdr {
        sh_name: strtab_name,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: strtab_off,
        sh_size: strtab.len() as u64,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    shdrs.push(Shdr {
        sh_name: shstrtab_name,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: shstrtab_off,
        sh_size: shstrtab.len() as u64,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    if needs_xindex {
        shdrs.push(Shdr {
            sh_name: xindex_name,
            sh_type: SHT_SYMTAB_SHNDX,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: xindex_off,
            sh_size: xindex_size,
            sh_link: symtab_shndx, // the table it extends
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 4,
        });
    }
    // Section header 0 carries what the ELF header could not: the real
    // section count in sh_size, the real .shstrtab index in sh_link.
    if shnum >= SHN_LORESERVE as usize {
        shdrs[0].sh_size = shnum as u64;
    }
    if shstrndx >= SHN_LORESERVE as usize {
        shdrs[0].sh_link = shstrndx as u32;
    }
    debug_assert_eq!(shdrs.len(), shnum, "section header count");
    let narrowed_shdrs: Vec<Shdr32>;
    let shdr_bytes: &[u8] = if class32 {
        narrowed_shdrs = shdrs.iter().map(Shdr32::from).collect();
        bytemuck::cast_slice(&narrowed_shdrs)
    } else {
        bytemuck::cast_slice(&shdrs)
    };
    out[shoff as usize..shoff as usize + shdr_bytes.len()].copy_from_slice(shdr_bytes);
    Ok(())
}
