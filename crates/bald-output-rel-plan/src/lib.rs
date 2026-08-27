//! Symbol, COMDAT-group, and relocation planning for ELF -r output.

use anyhow::{Result, bail};
use bald_elf::{
    GRP_COMDAT, R_X86_64_NONE, SHF_ALLOC, SHN_ABS, SHN_COMMON, SHN_LORESERVE, SHN_UNDEF,
    SHN_XINDEX, SHT_GROUP, STB_GLOBAL, STB_WEAK, STT_NOTYPE, STT_OBJECT, STT_SECTION,
};
use bald_elf_abi::{Rela, Sym};
use rustc_hash::FxHashMap;

use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_bin_types::Bin;
use bald_layout_types::DROPPED;
use bald_resolve_types::{Definition, Resolution};

pub struct GroupPlan {
    pub sig_sym: u32,
    pub members: Vec<u32>,
    pub rela_members: Vec<usize>,
}

pub struct RelPlan {
    pub n_groups: usize,
    pub n_content: usize,
    pub shndx_of: Vec<u32>,
    pub syms: Vec<Sym>,
    pub strtab: Vec<u8>,
    pub first_global: u32,
    pub groups: Vec<GroupPlan>,
    pub out_relas: Vec<Vec<Rela>>,
    pub sym_xindex: Option<Vec<u32>>,
}

pub fn plan<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    bin: &Bin<'link>,
) -> Result<RelPlan> {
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
                    obj.group_content(storage, gsec as usize).is_ok_and(|c| {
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
                    SecIdx::Real(shndx_of[p.out_sec.output_index()]),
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
                let obj = &files[r.file.index()];
                let sym = &obj.symbols[r.sym.index()];
                if sym.is_abs() {
                    (
                        sym.st_info,
                        (sym.st_other & !0x3) | g.visibility(),
                        SecIdx::Reserved(SHN_ABS),
                        sym.st_value,
                        sym.st_size,
                    )
                } else {
                    let p = &placements[r.file.index()][obj.sym_shndx(r.sym.index()) as usize];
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
                            SecIdx::Real(shndx_of[p.out_sec.output_index()]),
                            p.offset + sym.st_value,
                            sym.st_size,
                        )
                    }
                }
            }
            Definition::Common { size, align } => (
                (STB_GLOBAL << 4) | STT_OBJECT,
                g.visibility(),
                SecIdx::Reserved(SHN_COMMON),
                align,
                size,
            ),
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
    let mut groups: Vec<GroupPlan> = Vec::new();
    for (fi, obj) in files.iter().enumerate() {
        for &gsec in &surviving_group[fi] {
            let content = obj.group_content(storage, gsec as usize)?;
            let mut members = Vec::new();
            let mut rela_members = Vec::new();
            for &m in &content[1..] {
                let Some(p) = placements[fi].get(m as usize) else {
                    continue;
                };
                if p.out_sec == DROPPED {
                    continue;
                }
                members.push(shndx_of[p.out_sec.output_index()]);
                rela_members.push(p.out_sec.output_index());
            }
            let si = obj.sections[gsec as usize].sh_info as usize;
            let sig_sym = if si >= obj.first_global {
                global_map[resolution.file_globals[fi][si - obj.first_global] as usize]
            } else {
                local_map[fi].get(si).copied().unwrap_or(0)
            };
            groups.push(GroupPlan {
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
    let mut kept_by_name: Option<FxHashMap<&'link [u8], (u32, u64)>> = None;
    let survivor = |kept: &mut Option<FxHashMap<&'link [u8], (u32, u64)>>,
                    name: &'link [u8]|
     -> Option<(u32, u64)> {
        let map = kept.get_or_insert_with(|| {
            let mut map: FxHashMap<&'link [u8], (u32, u64)> = FxHashMap::default();
            for (fi, obj) in files.iter().enumerate() {
                for (shndx, p) in placements[fi].iter().enumerate() {
                    let Some(output_section) = p.out_sec.output_section() else {
                        continue;
                    };
                    // First file wins, which is the COMDAT election order.
                    map.entry(obj.section_name(&obj.sections[shndx]))
                        .or_insert((output_section.get(), p.offset));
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
                            let holder_alloc = obj.sections[shndx].sh_flags & SHF_ALLOC != 0;
                            let name = obj.section_name(&obj.sections[teff as usize]);
                            let redirect = (!holder_alloc)
                                .then(|| survivor(&mut kept_by_name, name))
                                .flatten();
                            match redirect {
                                Some((out_sec, offset)) => (section_sym(out_sec), offset as i64),
                                None => {
                                    out_relas[p.out_sec.output_index()].push(Rela {
                                        r_offset: p.offset + rela.r_offset,
                                        r_info: R_X86_64_NONE as u64,
                                        r_addend: 0,
                                    });
                                    continue;
                                }
                            }
                        } else if let Some(output_section) = tp.out_sec.output_section() {
                            (section_sym(output_section.get()), tp.offset as i64)
                        } else {
                            (0, 0)
                        }
                    } else {
                        let mapped = local_map[fi][si];
                        if mapped == 0 {
                            // Local defined in a discarded COMDAT copy.
                            out_relas[p.out_sec.output_index()].push(Rela {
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
                out_relas[p.out_sec.output_index()].push(Rela {
                    r_offset: p.offset + rela.r_offset,
                    r_info: ((new_sym as u64) << 32) | (rela.rtype() as u64),
                    r_addend: rela.r_addend + extra_addend,
                });
            }
        }
    }

    let sym_xindex = needs_xindex.then(|| {
        sym_sec
            .iter()
            .map(|sec| match *sec {
                SecIdx::Real(index) if index >= SHN_LORESERVE as u32 => index,
                SecIdx::Real(_) | SecIdx::Reserved(_) => 0,
            })
            .collect()
    });
    Ok(RelPlan {
        n_groups,
        n_content,
        shndx_of,
        syms,
        strtab,
        first_global,
        groups,
        out_relas,
        sym_xindex,
    })
}
