use std::mem::size_of;

use rayon::prelude::*;

use bald_elf::{
    Arch, SHF_LINK_ORDER, SHT_ANDROID_RELR, SHT_DYNAMIC, SHT_DYNSYM, SHT_FINI_ARRAY, SHT_GNU_HASH,
    SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_HASH, SHT_INIT_ARRAY, SHT_PREINIT_ARRAY,
    SHT_REL, SHT_RELA, SHT_RELR, SHT_STRTAB, SHT_SYMTAB,
};
use bald_elf_abi::{Elf32RangeError, REL32_SIZE, Rela, Shdr, Shdr32, Sym, Sym32};
use bald_layout_merge_types::{LinkOrderTarget, OutputSection, OutputSectionId};
use bald_layout_types::{OutputRelocationSection, SymChunk, sym_size};
use bald_output_patch::{DIGEST_CHUNK, DigestPartial, digest_chunk_partial};

#[derive(Clone, Copy)]
pub struct TailLayout<'a> {
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub order: &'a [OutputSectionId],
    pub emit_relocs: &'a [OutputRelocationSection],
    pub link_order_targets: &'a [LinkOrderTarget],
    pub verneed_count: u32,
    pub verdef_count: u32,
}

pub struct TailRequest<'a, 'link> {
    pub layout: TailLayout<'a>,
    pub local_chunks: &'a [SymChunk<'link>],
    pub global_syms: &'a [(Sym, &'link [u8])],
    pub local_meta: &'a [usize],
    pub global_meta: &'a [usize],
    pub gchunk: usize,
    pub strip: bool,
    pub symtab_off: u64,
    pub symtab_size: u64,
    pub strtab_off: u64,
    pub strtab_size: u64,
    pub shstrtab_off: u64,
    pub shoff: u64,
    pub no_shdrs: bool,
    pub shstrtab: &'a [u8],
    pub name_offsets: &'a [u32],
    pub symtab_name: u32,
    pub strtab_name: u32,
    pub shstrtab_name: u32,
    pub first_global: u32,
    pub hash_id: bool,
    pub tail_chunk: usize,
    pub streaming_write: bool,
    pub giant_write: bool,
}

pub fn write_tail(
    request: TailRequest<'_, '_>,
    tail: &mut [u8],
) -> Result<Option<Vec<DigestPartial>>, Elf32RangeError> {
    let TailRequest {
        layout,
        local_chunks,
        global_syms,
        local_meta,
        global_meta,
        gchunk,
        strip,
        symtab_off,
        symtab_size,
        strtab_off,
        strtab_size,
        shstrtab_off,
        shoff,
        no_shdrs,
        shstrtab,
        name_offsets,
        symtab_name,
        strtab_name,
        shstrtab_name,
        first_global,
        hash_id,
        tail_chunk,
        streaming_write,
        giant_write,
    } = request;
    let tail_off = symtab_off as usize;
    // --- Symbol table and string table.
    if !strip {
        // Assemble .symtab/.strtab in place: [null sym] + locals +
        // globals, each name appended to the string table. Fresh mmap
        // pages are zero, so the null symbol and every NUL terminator
        // come for free. The per-chunk (count, name-bytes) totals give
        // every chunk its exact (symbol index, string offset) base, so
        // the scatter runs in PARALLEL — each unit writes a disjoint
        // range of both tables, and bytes land exactly where the serial
        // append put them (same file-then-global order).
        let (sym_region, str_region) =
            tail[..(shstrtab_off - symtab_off) as usize].split_at_mut(symtab_size as usize);
        // One entry's width in the FILE, which is the only place the two
        // ELF classes differ here: the table is built out of 64-bit
        // symbols either way and narrowed as each is stored.
        let stride = sym_size(layout.arch) as usize;
        let class32 = layout.arch.is_32bit();
        // On a reused mapping nothing is pre-zeroed: the null symbol,
        // the strtab's leading NUL, and every terminator are written
        // explicitly (free on a fresh mapping, required on reuse).
        sym_region[..stride].fill(0);
        str_region[0] = 0;
        // `st_name` is u32 in both ELF classes. Validate the largest
        // possible offset once so the parallel per-symbol loop stays
        // branch-free on the normal ELF64 path.
        u32::try_from(str_region.len().saturating_sub(1))
            .map_err(|_| Elf32RangeError::new("symbol-name offset"))?;
        struct SymtabUnit<'a, 'link> {
            entries: &'a [(Sym, &'link [u8])],
            symbol_index: usize,
            string_offset: usize,
        }
        let view = (
            bald_parallel_write::SharedMut::new(sym_region),
            bald_parallel_write::SharedMut::new(str_region),
        );
        let mut units = Vec::with_capacity(local_chunks.len() + global_meta.len());
        let (mut si, mut so) = (1usize, 1usize);
        for (i, chunk) in local_chunks.iter().enumerate() {
            units.push(SymtabUnit {
                entries: chunk,
                symbol_index: si,
                string_offset: so,
            });
            si += chunk.len();
            so += local_meta[i];
        }
        for (i, chunk) in global_syms.chunks(gchunk).enumerate() {
            units.push(SymtabUnit {
                entries: chunk,
                symbol_index: si,
                string_offset: so,
            });
            si += chunk.len();
            so += global_meta[i];
        }
        units
            .par_iter()
            .try_for_each(|unit| -> Result<(), Elf32RangeError> {
                let symp = view.0.as_mut_ptr();
                let strp = view.1.as_mut_ptr();
                let (mut si, mut so) = (unit.symbol_index, unit.string_offset);
                for &(mut sym, name) in unit.entries {
                    sym.st_name = so as u32;
                    let narrow = class32.then(|| Sym32::try_from(&sym)).transpose()?;
                    // SAFETY: unit ranges are disjoint by the prefix sums;
                    // each stays within the regions sized from the same
                    // sums. Names are copied with an inline word loop —
                    // the average symbol name is a few dozen bytes, and a
                    // memcpy call's fixed dispatch dominated at that size
                    // (~100k calls per large link).
                    unsafe {
                        let n = name.len();
                        let (s, d) = (name.as_ptr(), strp.add(so));
                        let mut i = 0;
                        if n >= 8 {
                            while i + 8 <= n {
                                d.add(i)
                                    .cast::<u64>()
                                    .write_unaligned(s.add(i).cast::<u64>().read_unaligned());
                                i += 8;
                            }
                            // Overlapping tail word covers the remainder.
                            d.add(n - 8)
                                .cast::<u64>()
                                .write_unaligned(s.add(n - 8).cast::<u64>().read_unaligned());
                        } else {
                            while i < n {
                                *d.add(i) = *s.add(i);
                                i += 1;
                            }
                        }
                        strp.add(so + n).write(0);
                        let slot = symp.add(si * stride);
                        if let Some(narrow) = narrow {
                            slot.cast::<Sym32>().write_unaligned(narrow);
                        } else {
                            slot.cast::<Sym>().write_unaligned(sym);
                        }
                    }
                    so += name.len() + 1;
                    si += 1;
                }
                Ok(())
            })?;
    }
    // -z nosectionheader: the file ends with the last section. No
    // header table, and none of the name and symbol tables that only
    // a header table could have pointed at.
    if !no_shdrs {
        tail[(shstrtab_off - symtab_off) as usize
            ..(shstrtab_off - symtab_off) as usize + shstrtab.len()]
            .copy_from_slice(shstrtab);
        // Alignment pad up to the section header table (<= 7 bytes).
        tail[(shstrtab_off - symtab_off) as usize + shstrtab.len()..(shoff - symtab_off) as usize]
            .fill(0);

        // Section metadata readers (readelf, gdb) expect: dynsym/rela link
        // to their string/symbol tables with the right entry sizes.
        let shdr_index = |name: &[u8]| -> u32 {
            layout
                .order
                .iter()
                .position(|section| layout.outsecs[section.index()].name.as_ref() == name)
                .map(|p| (p + 1) as u32)
                .unwrap_or(0)
        };
        let dynsym_shndx = shdr_index(b".dynsym");
        let dynstr_shndx = shdr_index(b".dynstr");

        // --emit-relocs sections point at the static symbol table and at the
        // section they describe, not at .dynsym like the loader's own.
        let symtab_shndx = layout.order.len() as u32 + 1;
        let shndx_of = |outsec: OutputSectionId| -> u32 {
            layout
                .order
                .iter()
                .position(|&section| section == outsec)
                .map(|p| (p + 1) as u32)
                .unwrap_or(0)
        };
        let emit_target: std::collections::BTreeMap<OutputSectionId, u32> = layout
            .emit_relocs
            .iter()
            .map(|relocations| (relocations.section, shndx_of(relocations.target)))
            .collect();

        let mut shdrs: Vec<Shdr> = vec![bytemuck::Zeroable::zeroed()];
        for (k, &i) in layout.order.iter().enumerate() {
            let osec = &layout.outsecs[i.index()];
            if let Some(&target) = emit_target.get(&i) {
                shdrs.push(Shdr {
                    sh_name: name_offsets[k],
                    sh_type: if layout.arch.is_32bit() {
                        SHT_REL
                    } else {
                        SHT_RELA
                    },
                    sh_flags: osec.flags,
                    sh_addr: 0,
                    sh_offset: osec.offset,
                    sh_size: osec.size,
                    sh_link: symtab_shndx,
                    sh_info: target,
                    sh_addralign: osec.align,
                    // i386 emits REL here, eight bytes an entry.
                    sh_entsize: if layout.arch.is_32bit() {
                        REL32_SIZE
                    } else {
                        size_of::<Rela>() as u64
                    },
                });
                continue;
            }
            let word = layout.arch.word_size();
            let (sh_link, sh_info, sh_entsize) = match osec.sh_type {
                SHT_DYNSYM => (dynstr_shndx, 1, sym_size(layout.arch)),
                // A 32-bit image's dynamic relocations are REL: eight
                // bytes, addend in the content.
                SHT_RELA => (dynsym_shndx, 0, 24),
                SHT_REL => (dynsym_shndx, 0, 8),
                // .relr.dyn: 8-byte entries, no symbol table (relative only).
                // sh_entsize MUST be 8 — bfd (gdb/objdump/strip) rejects the
                // whole file as "not recognized" if a SHT_RELR section has
                // entsize 0, even though the kernel loads it fine.
                SHT_RELR | SHT_ANDROID_RELR => (0, 0, 8),
                SHT_HASH => (dynsym_shndx, 0, 4),
                SHT_GNU_HASH => (dynsym_shndx, 0, 0),
                SHT_DYNAMIC => (dynstr_shndx, 0, word * 2),
                SHT_GNU_VERSYM => (dynsym_shndx, 0, 2),
                // sh_info = number of Verneed entries.
                SHT_GNU_VERNEED => (dynstr_shndx, layout.verneed_count, 0),
                // sh_info = number of Verdef entries.
                SHT_GNU_VERDEF => (dynstr_shndx, layout.verdef_count, 0),
                // The arrays are tables of pointers, and ld says so:
                // an entry size of 8 is what a reader uses to walk one.
                SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY => (0, 0, 8),
                _ => (0, 0, 0),
            };
            // SHF_LINK_ORDER survives into the output, pointing at the
            // output section this one describes — the header a reader
            // needs to know the two run in parallel.
            let (sh_flags, sh_link) = match layout
                .link_order_targets
                .iter()
                .find(|target| target.section == i)
            {
                Some(target) => (osec.flags | SHF_LINK_ORDER, shndx_of(target.target)),
                None => (osec.flags, sh_link),
            };
            shdrs.push(Shdr {
                sh_name: name_offsets[k],
                sh_type: osec.sh_type,
                sh_flags,
                sh_addr: osec.addr,
                sh_offset: osec.offset,
                sh_size: osec.size,
                sh_link,
                sh_info,
                sh_addralign: osec.align,
                sh_entsize,
            });
        }
        let strtab_shndx = layout.order.len() as u32 + 2;
        shdrs.push(Shdr {
            sh_name: symtab_name,
            sh_type: SHT_SYMTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: symtab_off,
            sh_size: symtab_size,
            sh_link: strtab_shndx,
            sh_info: first_global,
            sh_addralign: layout.arch.word_size(),
            sh_entsize: sym_size(layout.arch),
        });
        shdrs.push(Shdr {
            sh_name: strtab_name,
            sh_type: SHT_STRTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: strtab_off,
            sh_size: strtab_size,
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
        let narrowed: Vec<Shdr32>;
        let shdr_bytes: &[u8] = if layout.arch.is_32bit() {
            narrowed = shdrs
                .iter()
                .map(Shdr32::try_from)
                .collect::<Result<_, _>>()?;
            bytemuck::cast_slice(&narrowed)
        } else {
            bytemuck::cast_slice(&shdrs)
        };
        tail[shoff as usize - tail_off..shoff as usize - tail_off + shdr_bytes.len()]
            .copy_from_slice(shdr_bytes);
    }
    Ok(hash_id.then(|| {
        let tail_start = (tail_chunk * DIGEST_CHUNK - tail_off).min(tail.len());
        let r: Vec<DigestPartial> = tail[tail_start..]
            .par_chunks(DIGEST_CHUNK)
            .enumerate()
            .map(|(k, chunk)| {
                let partial = digest_chunk_partial(tail_chunk + k, chunk);
                #[cfg(target_os = "linux")]
                if streaming_write && !giant_write {
                    let discard = chunk.len() & !4095;
                    if discard != 0 {
                        unsafe {
                            libc::madvise(
                                chunk.as_ptr() as *mut libc::c_void,
                                discard,
                                libc::MADV_DONTNEED,
                            );
                        }
                    }
                }
                partial
            })
            .collect();
        r
    }))
}
