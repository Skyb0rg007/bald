#![cfg(target_os = "linux")]

use bald_output_prepare::{MapRequest, map_output};
use std::os::unix::fs::MetadataExt as _;

#[test]
fn explicit_sparse_output_keeps_unwritten_pages_unallocated() {
    for workers in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        pool.install(|| {
            let file = tempfile::NamedTempFile::new().unwrap();
            file.as_file().set_len(64 << 20).unwrap();
            let allocated = file.as_file().metadata().unwrap().blocks();
            let mapped = map_output(MapRequest {
                compare_reused: false,
                path: file.path(),
                file: file.as_file(),
                prepared_map: None,
                total_size: 64 << 20,
                symtab_off: 64 << 20,
                section_bytes: 64 << 20,
                sparse_output: true,
                reused: false,
                streaming_write: false,
                upfront: &[],
                upfront_code: (&[], bald_elf_types::Arch::X86_64, false),
            })
            .unwrap();
            mapped.population.stop().unwrap();
            assert_eq!(file.as_file().metadata().unwrap().blocks(), allocated);
            assert_eq!(mapped.map[0], 0);
            assert_eq!(mapped.map[(64 << 20) - 1], 0);
        });
    }
}
