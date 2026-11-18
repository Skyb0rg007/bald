//! Canonical output names of SHF_MERGE inputs, shared by the dedup routes.
use anyhow::Result;
use rayon::prelude::*;

use bald_elf_types::SHF_ALLOC;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_merge_core::MergeInputId;
use bald_layout_bin_names::{OrphanNaming, decompressed_debug_suffix, output_name};

/// Index of one canonical output name within an SHF_MERGE dedup pass.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MergeNameId(u32);

impl MergeNameId {
    #[inline(always)]
    pub const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= u32::MAX as usize);
        Self(value as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); std::mem::size_of::<u32>()] = [(); std::mem::size_of::<MergeNameId>()];

/// A name group's cold header identity; MBIND uses the tuple's former padding.
#[derive(Clone, Copy)]
pub struct MergeMetadata {
    pub flags: u64,
    pub kind: u32,
    /// Zero for ordinary groups, otherwise node+1 and permission identity.
    pub mbind: u32,
}
const _: [(); 16] = [(); std::mem::size_of::<MergeMetadata>()];

/// Merge inputs per chunk of the parallel header pass.
const NAME_CHUNK: usize = 1024;

/// One canonical output name as one chunk of merge inputs first saw it.
struct NameStats<'link> {
    name: &'link [u8],
    /// First-seen (sh_flags, sh_type) — what get_sec creation saw.
    meta: MergeMetadata,
    align: u64,
    /// Fragments and bytes of whole-section representatives.
    frags: usize,
    bytes: u64,
    /// Some contributing section is SHF_ALLOC, so section GC may filter it.
    alloc: bool,
}

#[inline]
pub fn same_name(a: &[u8], b: &[u8]) -> bool {
    std::ptr::eq(a, b) || a == b
}

/// Every merge input's canonical output name, alignment and bytes, and per
/// name its first-seen metadata, alignment, representative fragment count
/// and whether any contributor is allocated. `frags_of(si)` counts the
/// fragments a whole-section representative scanned.
pub struct MergeNames<'link> {
    pub sec_align: Vec<u64>,
    pub merge_data: Vec<&'link [u8]>,
    pub names: Vec<&'link [u8]>,
    pub name_meta: Vec<MergeMetadata>,
    pub name_align: Vec<u64>,
    pub representative_frags_by_name: Vec<usize>,
    pub name_alloc: Vec<bool>,
    pub representative_bytes: u64,
    pub sec_ni: Vec<MergeNameId>,
}

pub fn merge_names<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
    naming: OrphanNaming,
    representatives: &[MergeInputId],
    frags_of: &(dyn Fn(usize) -> usize + Sync),
) -> Result<MergeNames<'link>> {
    let nsec = merge_inputs.len();
    // Each section's header, name and bytes are cold: read them in parallel
    // (Chrome has a quarter of a million merge inputs). Each chunk interns
    // its names locally; merging the chunks' short lists in order then
    // interns them in first-occurrence order without a serial walk over
    // every section.
    let mut sec_align = vec![0u64; nsec];
    let mut merge_data: Vec<&'link [u8]> = vec![&[]; nsec];
    let mut sec_local = vec![0u32; nsec];
    let chunk_names: Vec<Vec<NameStats<'link>>> = sec_align
        .par_chunks_mut(NAME_CHUNK)
        .zip(merge_data.par_chunks_mut(NAME_CHUNK))
        .zip(sec_local.par_chunks_mut(NAME_CHUNK))
        .enumerate()
        .map(|(chunk, ((aligns, data), locals))| {
            let mut stats: Vec<NameStats<'link>> = Vec::new();
            for k in 0..aligns.len() {
                let si = chunk * NAME_CHUNK + k;
                let section = merge_inputs[si];
                let obj = &files[section.file().index()];
                let shdr = &obj.sections[section.section().index()];
                // output_name yields canonical constants for almost every
                // merge section, so the pointer fast path resolves repeats;
                // the content compare keeps two spellings of one name in one
                // group (the dedup below MUST group exactly as get_sec's
                // by-content map will).
                // A legacy `.zdebug_*` section was decompressed at parse
                // and is named `.debug_*`, as the placement pass names it.
                let raw_name = obj.section_name(shdr);
                let index = section.section().index();
                let mbind = !naming.lld && shdr.sh_flags & bald_layout_mbind::FLAG != 0;
                let identity = if mbind {
                    anyhow::ensure!(
                        shdr.sh_flags & SHF_ALLOC != 0 && shdr.sh_info <= 4096,
                        "invalid GNU MBIND merge section"
                    );
                    (shdr.sh_info + 1) | ((shdr.sh_flags as u32 & 0x405) << 16)
                } else {
                    0
                };
                let oname = if naming.relocatable {
                    raw_name
                } else if mbind {
                    bald_layout_mbind::output_name(shdr.sh_flags, shdr.sh_type)
                } else {
                    match decompressed_debug_suffix(obj, index, raw_name) {
                        Some(suffix) => output_name(storage.retain([b".debug_", suffix].concat())),
                        None if matches!(raw_name.get(1), Some(b's' | b'g')) => {
                            bald_layout_bin_names::scripted_orphan_name(obj, raw_name, shdr, naming)
                        }
                        None => output_name(raw_name),
                    }
                };
                let align = obj.section_geometry(index).1;
                let local = match stats.iter().position(|n| n.meta.mbind == identity && same_name(n.name, oname)) {
                    Some(i) => i,
                    None => {
                        stats.push(NameStats {
                            name: oname,
                            meta: MergeMetadata { flags: shdr.sh_flags, kind: shdr.sh_type, mbind: identity },
                            align: 1,
                            frags: 0,
                            bytes: 0,
                            alloc: false,
                        });
                        stats.len() - 1
                    }
                };
                let name = &mut stats[local];
                name.meta.flags |= shdr.sh_flags;
                name.align = name.align.max(align);
                name.alloc |= shdr.sh_flags & SHF_ALLOC != 0;
                if representatives[si].index() == si {
                    name.frags += frags_of(si);
                    name.bytes += shdr.sh_size;
                }
                aligns[k] = align;
                data[k] = obj.section_bytes(section.section().index())?;
                locals[k] = local as u32;
            }
            Ok(stats)
        })
        .collect::<Result<_>>()?;
    let mut names: Vec<&'link [u8]> = Vec::new();
    let mut name_meta: Vec<MergeMetadata> = Vec::new();
    let mut name_align: Vec<u64> = Vec::new();
    let mut representative_frags_by_name: Vec<usize> = Vec::new();
    let mut name_alloc: Vec<bool> = Vec::new();
    let mut representative_bytes = 0u64;
    let remap: Vec<Vec<MergeNameId>> = chunk_names
        .iter()
        .map(|stats| {
            stats
                .iter()
                .map(|stat| {
                    let ni = match names
                        .iter()
                        .enumerate()
                        .position(|(i, n)| name_meta[i].mbind == stat.meta.mbind && same_name(n, stat.name))
                    {
                        Some(i) => i,
                        None => {
                            names.push(stat.name);
                            name_meta.push(stat.meta);
                            name_align.push(1);
                            representative_frags_by_name.push(0);
                            name_alloc.push(false);
                            names.len() - 1
                        }
                    };
                    name_align[ni] = name_align[ni].max(stat.align);
                    name_meta[ni].flags |= stat.meta.flags;
                    representative_frags_by_name[ni] += stat.frags;
                    name_alloc[ni] |= stat.alloc;
                    representative_bytes += stat.bytes;
                    MergeNameId::from_usize_unchecked(ni)
                })
                .collect()
        })
        .collect();
    let sec_ni: Vec<MergeNameId> =
        sec_local.par_iter().enumerate().map(|(si, &local)| remap[si / NAME_CHUNK][local as usize]).collect();
    Ok(MergeNames {
        sec_align,
        merge_data,
        names,
        name_meta,
        name_align,
        representative_frags_by_name,
        name_alloc,
        representative_bytes,
        sec_ni,
    })
}
