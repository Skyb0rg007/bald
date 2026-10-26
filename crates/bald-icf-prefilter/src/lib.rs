//! Reject code fingerprints that occur once before resolving ICF targets.
//! A fingerprint is only a necessary condition for equality: all relocation
//! fields are ignored, including their surviving instruction bits. Collisions
//! keep extra candidates; they never decide that two sections may fold.
use bald_elf_types::Arch;
use bald_input_types::{FileId, FileRef, InputSectionId, SectionId};
use bald_reloc_records::Relocations;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;

const SHARDS: usize = 256;

fn fingerprint(arch: Arch, bytes: &[u8], relas: &Relocations<'_>, widths: &[usize]) -> u64 {
    let mut hash = FxHasher::default();
    hash.write_usize(bytes.len());
    let mut position = 0usize;
    for rela in relas {
        let Ok(offset) = usize::try_from(rela.r_offset) else {
            return 0;
        };
        let end = offset.min(bytes.len());
        hash.write(&bytes[position.min(end)..end]);
        hash.write_u64(rela.r_offset);
        hash.write_u32(rela.rtype());
        let width = widths
            .get(rela.rtype() as usize)
            .copied()
            .unwrap_or_else(|| bald_icf_relocations::field(arch, rela.rtype()).0);
        let Some(next) = offset.checked_add(width) else {
            return 0;
        };
        position = position.max(next);
    }
    hash.write(&bytes[position.min(bytes.len())..]);
    // Zero means unpriced or too small. Coalescing zero with one can only
    // keep extra candidates, just like any other fingerprint collision.
    hash.finish().max(1)
}

fn repeated(hashes: &[u64]) -> Vec<bool> {
    let batches: Vec<_> = hashes
        .par_chunks(16_384)
        .map(|chunk| {
            let mut shards: [Vec<u64>; SHARDS] = std::array::from_fn(|_| Vec::new());
            for &hash in chunk {
                if hash != 0 {
                    shards[(hash >> 56) as usize].push(hash);
                }
            }
            shards
        })
        .collect();
    let counts: Vec<_> = (0..SHARDS)
        .into_par_iter()
        .map(|shard| {
            let capacity = batches.iter().map(|batch| batch[shard].len()).sum();
            let mut counts =
                FxHashMap::<u64, u8>::with_capacity_and_hasher(capacity, Default::default());
            for batch in &batches {
                for &hash in &batch[shard] {
                    counts
                        .entry(hash)
                        .and_modify(|count| *count = 2)
                        .or_insert(1);
                }
            }
            counts
        })
        .collect();
    hashes
        .par_iter()
        .map(|&hash| hash == 0 || counts[(hash >> 56) as usize][&hash] != 1)
        .collect()
}

/// Preserve order while pruning uniquely fingerprinted, nontrivial sections.
/// Tiny sections remain on the original path: they are cheap to analyze and
/// common short instruction sequences are especially likely to repeat.
/// Return fingerprints in surviving order, or empty when the filter is off.
pub fn retain(files: &[FileRef<'_>], per_file: &mut [Vec<SectionId>], arch: Arch) -> Vec<u64> {
    let count: usize = per_file.iter().map(Vec::len).sum();
    if count < 65_536 {
        return Vec::new();
    }
    // Decode the architecture once per large pass. Unusual relocation kinds
    // still use the authoritative field decoder; fingerprints stay identical.
    let widths: [usize; 2048] =
        std::array::from_fn(|kind| bald_icf_relocations::field(arch, kind as u32).0);
    let mut starts = Vec::with_capacity(per_file.len());
    let mut total = 0;
    for sections in &*per_file {
        starts.push(total);
        total += sections.len();
    }
    let sections = bald_parallel_write::par_flatten(
        per_file
            .par_iter()
            .enumerate()
            .map(|(file, sections)| {
                sections
                    .iter()
                    .map(|&section| {
                        InputSectionId::new(FileId::from_usize_unchecked(file), section)
                    })
                    .collect()
            })
            .collect(),
    );
    let mut hashes: Vec<_> = sections
        .par_iter()
        .map(|section| {
            let object = files[section.file().index()];
            let Ok(bytes) = object.section_bytes(section.section().index()) else {
                return 0;
            };
            if bytes.len() < 64 {
                return 0;
            }
            let Ok(relas) = object.relas_for(section.section().index()) else {
                return 0;
            };
            fingerprint(arch, bytes, relas, &widths)
        })
        .collect();
    let keep = repeated(&hashes);
    per_file
        .par_iter_mut()
        .zip(starts.par_iter())
        .for_each(|(sections, &start)| {
            let mut position = start;
            sections.retain(|_| {
                let keep = keep[position];
                position += 1;
                keep
            });
        });
    // Compact in the same file/section order as the retained candidate list.
    // Zero remains an unpriced entry and takes the original hashing path.
    let mut position = 0;
    hashes.retain(|_| {
        let retained = keep[position];
        position += 1;
        retained
    });
    hashes
}

#[cfg(test)]
mod tests {
    use super::{fingerprint, repeated};
    use bald_elf_abi::Rela;
    use bald_elf_types::{Arch, R_AARCH64_CALL26};
    use bald_reloc_records::Relocations;

    #[test]
    fn cached_widths_preserve_fingerprints_across_architectures_and_fallbacks() {
        let bytes: Vec<u8> = (0..128).map(|i| (i * 37) as u8).collect();
        for arch in [
            Arch::X86_64,
            Arch::Aarch64,
            Arch::Aarch64Be,
            Arch::Riscv64,
            Arch::LoongArch64,
            Arch::Ppc64,
            Arch::Sh4,
            Arch::Arm,
        ] {
            let widths: [usize; 2048] =
                std::array::from_fn(|kind| bald_icf_relocations::field(arch, kind as u32).0);
            for kind in (0..2051).chain([u32::MAX]) {
                // Include overlapping and decreasing sites. The prefilter's
                // coarse byte masking must remain identical even there.
                let records = [
                    Rela {
                        r_offset: 4,
                        r_info: u64::from(kind),
                        r_addend: 9,
                    },
                    Rela {
                        r_offset: 2,
                        r_info: u64::from(kind),
                        r_addend: -1,
                    },
                ];
                let relas = Relocations::Full(&records);
                assert_eq!(
                    fingerprint(arch, &bytes, &relas, &widths),
                    fingerprint(arch, &bytes, &relas, &[]),
                    "{arch:?}, {kind}"
                );
            }
        }
    }

    #[test]
    fn collisions_and_unpriced_sections_survive_every_partition() {
        let mut hashes: Vec<_> = (1..70_001).collect();
        hashes[0] = 0;
        hashes[3] = hashes[60_000];
        hashes[16_383] = hashes[16_384];
        hashes[40_000] = u64::MAX;
        hashes[40_001] = u64::MAX;
        let mut expected = vec![false; hashes.len()];
        for index in [0, 3, 60_000, 16_383, 16_384, 40_000, 40_001] {
            expected[index] = true;
        }
        for threads in [1, 4, 16] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            assert_eq!(pool.install(|| repeated(&hashes)), expected);
        }
    }

    #[test]
    fn relocation_fields_targets_and_addends_are_only_coarse_filters() {
        let mut left = [0u8; 64];
        let mut right = left;
        left[4..8].copy_from_slice(&0x9400_0000u32.to_le_bytes());
        right[4..8].copy_from_slice(&0x17ff_ffffu32.to_le_bytes());
        let a = Rela {
            r_offset: 4,
            r_info: (17u64 << 32) | u64::from(R_AARCH64_CALL26),
            r_addend: 0,
        };
        let b = Rela {
            r_info: (29u64 << 32) | u64::from(R_AARCH64_CALL26),
            r_addend: 91,
            ..a
        };
        assert_eq!(
            fingerprint(Arch::Aarch64, &left, &Relocations::Full(&[a]), &[]),
            fingerprint(Arch::Aarch64, &right, &Relocations::Full(&[b]), &[])
        );
        right[32] = 1;
        assert_ne!(
            fingerprint(Arch::Aarch64, &left, &Relocations::Full(&[a]), &[]),
            fingerprint(Arch::Aarch64, &right, &Relocations::Full(&[b]), &[])
        );
        assert_ne!(
            fingerprint(Arch::Aarch64, &left, &Relocations::Full(&[a]), &[]),
            fingerprint(Arch::Aarch64, &left[..63], &Relocations::Full(&[a]), &[])
        );
    }
}
