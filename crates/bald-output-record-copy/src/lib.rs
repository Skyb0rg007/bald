//! Commit independently owned runs of initialized, fully rendered RELA records.
pub mod coverage;

use bald_elf_abi::Rela;
use rayon::prelude::*;

pub fn write(pieces: Vec<(&mut [u8], &[Rela])>, compare_reused: bool) {
    if compare_reused {
        pieces.into_par_iter().for_each(|(bytes, relocations)| {
            let source: &[u8] = bytemuck::cast_slice(relocations);
            assert_eq!(bytes.len(), source.len());
            if bytes != source {
                for (old, new) in bytes.chunks_mut(4096).zip(source.chunks(4096)) {
                    if old != new {
                        old.copy_from_slice(new);
                    }
                }
            }
        });
    } else {
        pieces.into_par_iter().for_each(|(bytes, relocations)| {
            bytes.copy_from_slice(bytemuck::cast_slice(relocations));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::write;
    use bald_elf_abi::Rela;
    #[test]
    fn exact_records_and_changed_cross_page_records_keep_surrounding_bytes() {
        for count in [0, 1, 170, 171, 172, 1000, 21846] {
            let records: Vec<Rela> = (0..count)
                .map(|i| Rela {
                    r_offset: i as u64 * 17,
                    r_info: i as u64 * 23,
                    r_addend: -(i as i64) - 9,
                })
                .collect();
            let source: &[u8] = bytemuck::cast_slice(&records);
            for compare in [false, true] {
                let mut output = vec![0xa5; source.len() + 2];
                write(vec![(&mut output[1..1 + source.len()], &records)], compare);
                assert_eq!(&output[1..1 + source.len()], source);
                write(vec![(&mut output[1..1 + source.len()], &records)], compare);
                for offset in [0, 4094, 4095, 4096, source.len().saturating_sub(1)] {
                    if offset < source.len() {
                        output[offset + 1] ^= 0x73;
                    }
                }
                write(vec![(&mut output[1..1 + source.len()], &records)], compare);
                assert_eq!(&output[1..1 + source.len()], source);
                assert_eq!(output[0], 0xa5);
                assert_eq!(output[source.len() + 1], 0xa5);
            }
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn unchanged_mapped_records_do_not_dirty_the_output() {
        use std::io::Write;
        use std::time::{Duration, UNIX_EPOCH};
        let records = vec![
            Rela {
                r_offset: 19,
                r_info: 27,
                r_addend: -35
            };
            1000
        ];
        let source: &[u8] = bytemuck::cast_slice(&records);
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(source).unwrap();
        file.sync_all().unwrap();
        // SAFETY: the exclusively owned file stays mapped and is never resized.
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        let old = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        file.set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        write(vec![(&mut map, &records)], true);
        assert_eq!(&map[..], source);
        assert_eq!(file.metadata().unwrap().modified().unwrap(), old);
    }
}
