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
use bald_input_types::FileRef;
use bald_layout_bin::Bin;
use bald_layout_types::{DROPPED, EHDR_SIZE, ehdr_size, shdr_size, sym_size};
use bald_output_rel_plan::{RelPlan, plan as plan_relocatable};
use bald_resolve::Resolution;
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

    let RelPlan {
        n_groups,
        n_content,
        shndx_of,
        syms,
        strtab,
        first_global,
        groups,
        out_relas,
        sym_xindex,
    } = plan_relocatable(files, resolution, bin)?;
    let needs_xindex = sym_xindex.is_some();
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
            shstrtab.extend_from_slice(if class32 {
                b".rel".as_slice()
            } else {
                b".rela"
            });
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
                if relas
                    .iter()
                    .any(|r| i386_rel_addend_width(r.rtype()).is_some() && r.r_addend != 0)
                {
                    bail!(
                        "cannot encode a nonzero i386 REL addend in NOBITS section {}",
                        String::from_utf8_lossy(outsecs[i].name)
                    );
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
    if let Some(sym_xindex) = &sym_xindex {
        // One u32 per symbol, zero for everything that fitted in st_shndx.
        for (i, &value) in sym_xindex.iter().enumerate() {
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
