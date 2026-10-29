//! ELF dynamic hash and symbol-version table emission.

use anyhow::{Context, Result, bail};
use bald_binary_write::write_u32_le as write32;
use bald_elf_abi::Sym;
use bald_elf_abi::{Verdaux, Verdef, Vernaux, Verneed};
use bald_elf_hash::{GNU_HASH_SHIFT2, GnuHashShape, elf_hash, gnu_hash_cstr};
use bald_elf_types::Arch;
use bald_error::implementation::{
    integer_context as int_context, integer_context_message as int_context_message,
};
use bald_input_types::DynamicSymbolId;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{DynamicSymbolHash, VerDef, VerNeed};

#[derive(Clone, Copy)]
pub struct HashLayout<'a> {
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub dynstr: &'a [u8],
    pub dynsym_hashes: &'a [DynamicSymbolHash],
    pub hash_sec: Option<OutputSectionId>,
    pub gnu_hash_sec: Option<OutputSectionId>,
    pub gnu_hash_symoffset: DynamicSymbolId,
    pub gnu_hash_nexports: u32,
}

pub fn write_hash_tables(out: &mut [u8], layout: HashLayout<'_>, dynsyms: &[Sym]) -> Result<()> {
    let word = usize::try_from(layout.arch.word_size())
        .map_err(|e| int_context(e, "ELF word size exceeds usize"))?;
    // .hash: nbucket = nsym, standard SysV chains (covers aliases too — the
    // loader must find them to bind DSO-internal writes to the copies).
    let nsym = u32::try_from(dynsyms.len())
        .map_err(|e| int_context(e, "ELF dynamic-symbol count exceeds u32"))?;
    let nbucket = nsym.max(1);
    let dynstr_name = |off: u32| -> Result<&[u8]> {
        let off = usize::try_from(off)
            .map_err(|e| int_context(e, "dynamic-string offset exceeds usize"))?;
        let rest = layout
            .dynstr
            .get(off..)
            .context("dynamic-string offset is outside .dynstr")?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .context("unterminated dynamic-string name")?;
        Ok(&rest[..end])
    };
    if !layout.dynsym_hashes.is_empty()
        && layout.dynsym_hashes.len().checked_add(1) != Some(dynsyms.len())
    {
        bail!("dynamic-symbol hash count does not match .dynsym");
    }
    if let Some(hash_sec) = layout
        .hash_sec
        .filter(|&id| !layout.outsecs[id].is_nobits())
    {
        let nbucket_usize = usize::try_from(nbucket)
            .map_err(|e| int_context(e, "ELF hash bucket count exceeds usize"))?;
        let required = 8usize
            .checked_add(
                nbucket_usize
                    .checked_mul(4)
                    .context("ELF hash bucket table overflows usize")?,
            )
            .and_then(|size| {
                dynsyms
                    .len()
                    .checked_mul(4)
                    .and_then(|n| size.checked_add(n))
            })
            .context("ELF hash-table size overflows usize")?;
        let h0 = section_start(out, layout.outsecs, hash_sec, required, ".hash")?;
        write32(out, h0, nbucket);
        write32(out, h0 + 4, nsym);
        let buckets = h0 + 8;
        let chains = buckets + nbucket_usize * 4;
        for (i, sym) in dynsyms.iter().enumerate().skip(1) {
            let elf_h = if layout.dynsym_hashes.is_empty() {
                elf_hash(dynstr_name(sym.st_name)?)
            } else {
                layout.dynsym_hashes[i - 1].elf
            };
            let bucket = usize::try_from(elf_h % nbucket)
                .map_err(|e| int_context(e, "ELF hash bucket index exceeds usize"))?;
            let b = buckets + bucket * 4;
            let mut bucket = bald_output_field::Field::<4>::at(out, b)
                .context("ELF hash bucket is outside its validated table")?;
            let head = bucket.read_le();
            let symbol = u32::try_from(i)
                .map_err(|e| int_context(e, "ELF dynamic-symbol index exceeds u32"))?;
            bucket.write_le(symbol);
            write32(out, chains + i * 4, head);
        }
        // Widen the table in place to s390x's eight-byte words, last word
        // first so no word is read after being overwritten.
        if layout.arch == Arch::S390x {
            let words = 2 + nbucket_usize + dynsyms.len();
            if h0 + words * 8 > out.len() {
                bail!(".hash is too small for eight-byte words");
            }
            for i in (0..words).rev() {
                let value = bald_binary_read::read_u32_le(out, h0 + i * 4).unwrap_or(0);
                out[h0 + i * 8..h0 + i * 8 + 8].copy_from_slice(&u64::from(value).to_le_bytes());
            }
        }
    }

    // .gnu.hash over the exported symbols (the dynsym tail from
    // gnu_hash_symoffset onward), shaped as lld shapes it; layout ordered
    // that tail by bucket so each bucket's chain is one consecutive run.
    if let Some(gh_sec) = layout
        .gnu_hash_sec
        .filter(|&id| !layout.outsecs[id].is_nobits())
    {
        let symoffset = layout.gnu_hash_symoffset.get();
        let symoffset_usize = usize::try_from(symoffset)
            .map_err(|e| int_context(e, "GNU hash dynamic-symbol offset exceeds usize"))?;
        let nexp = layout.gnu_hash_nexports;
        let nexp_usize = usize::try_from(nexp)
            .map_err(|e| int_context(e, "GNU hash export count exceeds usize"))?;
        let export_end = symoffset_usize
            .checked_add(nexp_usize)
            .context("GNU hash export range overflows usize")?;
        if export_end > dynsyms.len() {
            bail!("GNU hash export range exceeds .dynsym");
        }
        if !layout.dynsym_hashes.is_empty() && nexp != 0 && symoffset == 0 {
            bail!("GNU hash exports cannot include the null dynamic symbol");
        }
        let bits =
            u32::try_from(word * 8).map_err(|e| int_context(e, "ELF bloom width exceeds u32"))?;
        let shape = GnuHashShape::new(nexp, bits);
        let mask_words = shape.mask_words as usize;
        let nbucket = shape.nbucket as usize;
        let required = usize::try_from(shape.table_size(nexp, word as u64))
            .map_err(|e| int_context(e, "GNU hash-table size overflows usize"))?;
        let g0 = section_start(out, layout.outsecs, gh_sec, required, ".gnu.hash")?;
        write32(out, g0, shape.nbucket);
        write32(out, g0 + 4, symoffset);
        write32(out, g0 + 8, shape.mask_words);
        write32(out, g0 + 12, GNU_HASH_SHIFT2);
        let bloom_off = g0 + 16;
        // Bloom WORDs: eight bytes at 64 bits, four at 32, which is the
        // width the loader reads.
        let bucket_off = bloom_off + word * mask_words;
        let chain_off = bucket_off + 4 * nbucket;
        let mut bloom = vec![0u64; mask_words];
        // Empty buckets hold 0; the output may be a reused file.
        out[bucket_off..chain_off].fill(0);
        let hash_of = |k: usize| -> Result<u32> {
            if layout.dynsym_hashes.is_empty() {
                let name = usize::try_from(dynsyms[symoffset_usize + k].st_name)
                    .map_err(|e| int_context(e, "dynamic-string offset exceeds usize"))?;
                Ok(gnu_hash_cstr(
                    layout
                        .dynstr
                        .get(name..)
                        .context("dynamic-string offset is outside .dynstr")?,
                ))
            } else {
                let hash_index = symoffset_usize
                    .checked_add(k)
                    .and_then(|index| index.checked_sub(1))
                    .context("GNU hash index precedes the first dynamic symbol")?;
                Ok(layout
                    .dynsym_hashes
                    .get(hash_index)
                    .context("GNU hash export range exceeds precomputed hashes")?
                    .gnu)
            }
        };
        let mut previous_bucket = None;
        for k in 0..nexp_usize {
            let h = hash_of(k)?;
            let bucket = h % shape.nbucket;
            if previous_bucket.is_some_and(|previous| previous > bucket) {
                bail!("GNU hash exports are not ordered by bucket");
            }
            if previous_bucket != Some(bucket) {
                // A new bucket ends the preceding chain. Mark it here so
                // each symbol's bucket is computed only once.
                if k != 0 {
                    out[chain_off + (k - 1) * 4] |= 1;
                }
                let symbol = u32::try_from(symoffset_usize + k)
                    .map_err(|e| int_context(e, "ELF dynamic-symbol index exceeds u32"))?;
                write32(out, bucket_off + 4 * bucket as usize, symbol);
            }
            previous_bucket = Some(bucket);
            let word_index = (h / bits) as usize & (mask_words - 1);
            bloom[word_index] |= 1u64 << (h % bits);
            bloom[word_index] |= 1u64 << ((h >> GNU_HASH_SHIFT2) % bits);
            write32(out, chain_off + k * 4, h & !1);
        }
        if nexp_usize != 0 {
            out[chain_off + (nexp_usize - 1) * 4] |= 1;
        }
        for (index, value) in bloom.iter().enumerate() {
            let at = bloom_off + index * word;
            out[at..at + word].copy_from_slice(&value.to_le_bytes()[..word]);
        }
    }
    Ok(())
}

fn section_start(
    out: &[u8],
    outsecs: &[OutputSection],
    section: OutputSectionId,
    required: usize,
    name: &str,
) -> Result<usize> {
    let section = outsecs
        .get(section.index())
        .with_context(|| format!("{name} output-section index is out of range"))?;
    let declared = usize::try_from(section.size).map_err(|conversion_error| {
        int_context_message(
            conversion_error,
            format!("{name} section size exceeds usize"),
        )
    })?;
    if required > declared {
        bail!("{name} reserved {declared} bytes, but emission needs {required}");
    }
    let start = usize::try_from(section.offset).map_err(|conversion_error| {
        int_context_message(
            conversion_error,
            format!("{name} section offset exceeds usize"),
        )
    })?;
    let end = start
        .checked_add(required)
        .with_context(|| format!("{name} output range overflows usize"))?;
    if end > out.len() {
        bail!("{name} output range exceeds the image");
    }
    Ok(start)
}

#[derive(Clone, Copy)]
pub struct VersionLayout<'a> {
    pub outsecs: &'a [OutputSection],
    pub gnu_version_sec: Option<OutputSectionId>,
    pub gnu_version_r_sec: Option<OutputSectionId>,
    pub gnu_version_d_sec: Option<OutputSectionId>,
    pub versym: &'a [u16],
    pub verneeds: &'a [VerNeed],
    pub verdefs: &'a [VerDef],
}

pub fn write_version_tables(out: &mut [u8], layout: VersionLayout<'_>) -> Result<()> {
    // .gnu.version: one u16 per .dynsym entry (parallel to `dynsyms`).
    if let Some(vs) = layout.gnu_version_sec {
        let required = layout
            .versym
            .len()
            .checked_mul(2)
            .context(".gnu.version size overflows usize")?;
        let off = section_start(out, layout.outsecs, vs, required, ".gnu.version")?;
        for (i, &v) in layout.versym.iter().enumerate() {
            out[off + i * 2..off + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
    }
    // .gnu.version_r: Verneed + Vernaux chains, one Verneed per DSO.
    if let Some(vr) = layout.gnu_version_r_sec {
        let required = layout.verneeds.iter().try_fold(0usize, |total, need| {
            u16::try_from(need.auxes.len())
                .map_err(|e| int_context(e, "ELF version-need aux count exceeds u16"))?;
            let record = need
                .auxes
                .len()
                .checked_mul(16)
                .and_then(|size| size.checked_add(16))
                .context("ELF version-need record size overflows usize")?;
            u32::try_from(record)
                .map_err(|e| int_context(e, "ELF version-need record size exceeds u32"))?;
            total
                .checked_add(record)
                .context("ELF version-need table size overflows usize")
        })?;
        let base = section_start(out, layout.outsecs, vr, required, ".gnu.version_r")?;
        let mut off = base;
        for (vi, vn) in layout.verneeds.iter().enumerate() {
            let last = vi + 1 == layout.verneeds.len();
            let vn_rec = Verneed {
                vn_version: 1,
                vn_cnt: u16::try_from(vn.auxes.len()).map_err(|error| {
                    int_context(error, "ELF version-need aux count exceeds u16")
                })?,
                vn_file: vn.soname_off.get(),
                vn_aux: 16, // Vernaux immediately follows this Verneed
                vn_next: if last {
                    0
                } else {
                    u32::try_from(16 + vn.auxes.len() * 16).map_err(|error| {
                        int_context(error, "ELF version-need record size exceeds u32")
                    })?
                },
            };
            out[off..off + 16].copy_from_slice(bytemuck::bytes_of(&vn_rec));
            let mut ao = off + 16;
            for (ai, requirement) in vn.auxes.iter().enumerate() {
                let alast = ai + 1 == vn.auxes.len();
                let aux = Vernaux {
                    vna_hash: requirement.hash,
                    vna_flags: requirement.flags,
                    vna_other: requirement.index,
                    vna_name: requirement.name.get(),
                    vna_next: if alast { 0 } else { 16 },
                };
                out[ao..ao + 16].copy_from_slice(bytemuck::bytes_of(&aux));
                ao += 16;
            }
            off = ao;
        }
    }

    // .gnu.version_d: Verdef + Verdaux chains, one Verdef per defined version.
    if let Some(vd) = layout.gnu_version_d_sec {
        let required = layout.verdefs.iter().try_fold(0usize, |total, ver| {
            total
                .checked_add(28 + ver.parent_name_offsets.len() * 8)
                .context("ELF version-definition table size overflows usize")
        })?;
        let base = section_start(out, layout.outsecs, vd, required, ".gnu.version_d")?;
        let mut off = base;
        for (vi, ver) in layout.verdefs.iter().enumerate() {
            let last = vi + 1 == layout.verdefs.len();
            let n_aux = u16::try_from(ver.parent_name_offsets.len() + 1).map_err(|error| {
                int_context(error, "ELF version-definition auxiliary count exceeds u16")
            })?;
            let rec_len = 20 + usize::from(n_aux) * 8;
            let vd_rec = Verdef {
                vd_version: 1,
                vd_flags: ver.flags,
                vd_ndx: ver.ndx,
                vd_cnt: n_aux,
                vd_hash: ver.hash,
                vd_aux: 20, // first Verdaux immediately follows the Verdef
                vd_next: if last {
                    0
                } else {
                    u32::try_from(rec_len).map_err(|error| {
                        int_context(error, "ELF version-definition record size exceeds u32")
                    })?
                },
            };
            out[off..off + 20].copy_from_slice(bytemuck::bytes_of(&vd_rec));
            // Aux 0: this version's own name. Aux 1: the parent version, if any.
            let own_name = Verdaux {
                vda_name: ver.name_off.get(),
                vda_next: if !ver.parent_name_offsets.is_empty() {
                    8
                } else {
                    0
                },
            };
            out[off + 20..off + 28].copy_from_slice(bytemuck::bytes_of(&own_name));
            for (index, parent_name) in ver.parent_name_offsets.iter().enumerate() {
                let parent = Verdaux {
                    vda_name: parent_name.get(),
                    vda_next: if index + 1 == ver.parent_name_offsets.len() {
                        0
                    } else {
                        8
                    },
                };
                let at = off + 28 + index * 8;
                out[at..at + 8].copy_from_slice(bytemuck::bytes_of(&parent));
            }
            off += rec_len;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_address_domains::FileOffset;
    use bald_address_domains::Lma;

    fn section(offset: u64, size: u64) -> OutputSection {
        OutputSection {
            mbind_node: 0,
            name: Box::default(),
            flags: 0,
            sh_type: 0,
            align: 1,
            size,
            entsize: 0,
            addr: 0,
            lma: Lma::new(0),
            offset: FileOffset::new(offset),
            rank: 0,
            inputs: bald_output_section_bits::HostedInputs::NONE,
            script_command: None,
            script_name_primary: true,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        }
    }

    fn symbol(name: u32) -> Sym {
        Sym {
            st_name: name,
            st_info: 0,
            st_other: 0,
            st_shndx: 0,
            st_value: 0,
            st_size: 0,
        }
    }

    #[test]
    fn writes_checked_sysv_and_gnu_hash_tables() {
        let sections = [section(0, 24), section(24, 32)];
        let symbols = [symbol(0), symbol(1)];
        let mut out = vec![0; 56];
        write_hash_tables(
            &mut out,
            HashLayout {
                arch: Arch::X86_64,
                outsecs: &sections,
                dynstr: b"\0foo\0",
                dynsym_hashes: &[],
                hash_sec: Some(OutputSectionId::from_u32(0)),
                gnu_hash_sec: Some(OutputSectionId::from_u32(1)),
                gnu_hash_symoffset: DynamicSymbolId::from_u32(1),
                gnu_hash_nexports: 1,
            },
            &symbols,
        )
        .unwrap();
        assert_eq!(&out[..8], &[2, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(&out[24..32], &[1, 0, 0, 0, 1, 0, 0, 0]);
    }

    #[test]
    fn rejects_bad_hash_ranges_and_names() {
        let symbols = [symbol(0), symbol(2)];
        let sections = [section(0, 8)];
        let mut out = vec![0; 8];
        let layout = HashLayout {
            arch: Arch::X86_64,
            outsecs: &sections,
            dynstr: b"\0x",
            dynsym_hashes: &[],
            hash_sec: Some(OutputSectionId::from_u32(0)),
            gnu_hash_sec: None,
            gnu_hash_symoffset: DynamicSymbolId::from_u32(0),
            gnu_hash_nexports: 0,
        };
        assert!(write_hash_tables(&mut out, layout, &symbols).is_err());

        let sections = [section(0, 24)];
        let layout = HashLayout {
            outsecs: &sections,
            ..layout
        };
        assert!(write_hash_tables(&mut [0; 24], layout, &symbols).is_err());
    }

    #[test]
    fn writes_checked_version_symbol_table() {
        let sections = [section(0, 4)];
        let mut out = vec![0; 4];
        write_version_tables(
            &mut out,
            VersionLayout {
                outsecs: &sections,
                gnu_version_sec: Some(OutputSectionId::from_u32(0)),
                gnu_version_r_sec: None,
                gnu_version_d_sec: None,
                versym: &[0, 2],
                verneeds: &[],
                verdefs: &[],
            },
        )
        .unwrap();
        assert_eq!(out, [0, 0, 2, 0]);
    }
}
