use super::nonallocated;
use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHT_NOBITS, SHT_PROGBITS};

fn section(offset: u64, size: u64, flags: u64) -> Shdr {
    Shdr {
        sh_offset: offset,
        sh_size: size,
        sh_flags: flags,
        sh_type: SHT_PROGBITS,
        sh_name: 0,
        sh_addr: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    }
}

#[test]
fn full_field_coverage_excludes_allocated_aliases_and_boundary_crossings() {
    let debug = section(32, 16, 0);
    assert!(nonallocated(&[debug], 32, 8));
    assert!(nonallocated(&[debug], 40, 8));
    assert!(!nonallocated(&[debug], 41, 8));
    assert!(!nonallocated(&[debug], 31, 8));
    assert!(!nonallocated(&[debug, section(39, 1, SHF_ALLOC)], 32, 8));
    assert!(!nonallocated(&[section(39, 1, SHF_ALLOC), debug], 32, 8));
    assert!(nonallocated(&[debug, section(40, 1, SHF_ALLOC)], 32, 8));
    assert!(nonallocated(&[debug, section(31, 1, SHF_ALLOC)], 32, 8));
}

#[test]
fn nobits_and_overflow_cannot_prove_a_physical_field() {
    let mut zero = section(32, 16, 0);
    zero.sh_type = SHT_NOBITS;
    assert!(!nonallocated(&[zero], 32, 8));
    assert!(!nonallocated(&[section(u64::MAX, 8, 0)], u64::MAX, 8));
    assert!(!nonallocated(
        &[section(u64::MAX, 8, 0), section(32, 16, 0)],
        32,
        8
    ));
    assert!(!nonallocated(&[], 32, 8));
}

#[test]
fn every_partial_landing_pad_overlap_is_rejected_for_flat_and_paged_state() {
    use super::overlaps;
    use bald_elf_incr_cet_state::key;
    use bald_env::CacheMode;
    use bald_input_cache_state::{CacheHandles, open_for_output};
    use bald_input_storage::LinkStorage;
    use bald_relink_reuse::Session;
    use bald_relink_state_map::{Tree, initial_local};

    let dir = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(dir.path().join("cache")),
        &dir.path().join("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    let session = Session::open_proven(
        CacheHandles::new(Some(&cache)).commit().read(),
        "scalar-pad-boundaries",
    )
    .unwrap();
    for paged in [false, true] {
        for offset in [0u64, 16, 4096] {
            for width in [4u64, 8] {
                let end = offset + width;
                for delta in -4i64..=width as i64 + 1 {
                    let Some(start) = offset.checked_add_signed(delta) else {
                        continue;
                    };
                    let mut items = vec![(key(start), vec![1])];
                    if paged {
                        items.extend((0u128..512).map(|n| ((6u128 << 64) | n, vec![7; 32])));
                    }
                    let root = initial_local(&session, items).unwrap();
                    let tree = Tree::new(&session, root).unwrap();
                    assert_eq!(
                        overlaps(&tree, offset, end),
                        Some(start < end && offset < start + 4),
                        "offset={offset} width={width} head={start} paged={paged}"
                    );
                }
            }
        }
    }
}
