//! ELF dynamic hash and symbol-version table emission.

use bald_elf::{Arch, Verdaux, Verdef, Vernaux, Verneed, elf_hash, gnu_hash};
use bald_elf_abi::Sym;
use bald_input_types::DynamicSymbolId;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{VerDef, VerNeed};
use bald_output_apply_util::write32;

#[derive(Clone, Copy)]
pub struct HashLayout<'a> {
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub dynstr: &'a [u8],
    pub dynsym_hashes: &'a [(u32, u32)],
    pub hash_sec: Option<OutputSectionId>,
    pub gnu_hash_sec: Option<OutputSectionId>,
    pub gnu_hash_symoffset: DynamicSymbolId,
    pub gnu_hash_nexports: u32,
}

pub fn write_hash_tables(out: &mut [u8], layout: HashLayout<'_>, dynsyms: &[Sym]) {
    let sec = |section: OutputSectionId| &layout.outsecs[section.index()];
    let class32 = layout.arch.is_32bit();
    let word = layout.arch.word_size();
    // .hash: nbucket = nsym, standard SysV chains (covers aliases too — the
    // loader must find them to bind DSO-internal writes to the copies).
    let nsym = dynsyms.len() as u32;
    let nbucket = nsym.max(1);
    let dynstr_name = |off: u32| -> &[u8] {
        let rest = &layout.dynstr[off as usize..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        &rest[..end]
    };
    debug_assert!(
        layout.dynsym_hashes.is_empty() || layout.dynsym_hashes.len() + 1 == dynsyms.len()
    );
    if let Some(hash_sec) = layout.hash_sec {
        let hash = sec(hash_sec);
        let h0 = hash.offset as usize;
        write32(out, h0, nbucket);
        write32(out, h0 + 4, nsym);
        let buckets = h0 + 8;
        let chains = buckets + nbucket as usize * 4;
        for (i, sym) in dynsyms.iter().enumerate().skip(1) {
            let elf_h = if layout.dynsym_hashes.is_empty() {
                elf_hash(dynstr_name(sym.st_name))
            } else {
                layout.dynsym_hashes[i - 1].0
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
    if let Some(gh_sec) = layout.gnu_hash_sec {
        let g0 = sec(gh_sec).offset as usize;
        let symoffset = layout.gnu_hash_symoffset.get();
        let nexp = layout.gnu_hash_nexports;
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
            let h = if layout.dynsym_hashes.is_empty() {
                let sym = &dynsyms[(symoffset + k) as usize];
                gnu_hash(dynstr_name(sym.st_name))
            } else {
                layout.dynsym_hashes[(symoffset + k - 1) as usize].1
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

pub fn write_version_tables(out: &mut [u8], layout: VersionLayout<'_>) {
    let sec = |section: OutputSectionId| &layout.outsecs[section.index()];
    // .gnu.version: one u16 per .dynsym entry (parallel to `dynsyms`).
    if let Some(vs) = layout.gnu_version_sec {
        let off = sec(vs).offset as usize;
        for (i, &v) in layout.versym.iter().enumerate() {
            out[off + i * 2..off + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
    }
    // .gnu.version_r: Verneed + Vernaux chains, one Verneed per DSO.
    if let Some(vr) = layout.gnu_version_r_sec {
        let base = sec(vr).offset as usize;
        let mut off = base;
        for (vi, vn) in layout.verneeds.iter().enumerate() {
            let last = vi + 1 == layout.verneeds.len();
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
    if let Some(vd) = layout.gnu_version_d_sec {
        let base = sec(vd).offset as usize;
        let mut off = base;
        for (vi, ver) in layout.verdefs.iter().enumerate() {
            let last = vi + 1 == layout.verdefs.len();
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
            let own_name = Verdaux {
                vda_name: ver.name_off,
                vda_next: if ver.parent_name_off.is_some() { 8 } else { 0 },
            };
            out[off + 20..off + 28].copy_from_slice(bytemuck::bytes_of(&own_name));
            if let Some(parent_name) = ver.parent_name_off {
                let parent = Verdaux {
                    vda_name: parent_name,
                    vda_next: 0,
                };
                out[off + 28..off + 36].copy_from_slice(bytemuck::bytes_of(&parent));
            }
            off += rec_len;
        }
    }
}
