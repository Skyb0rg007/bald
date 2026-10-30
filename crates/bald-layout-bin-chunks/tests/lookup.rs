use bald_elf_types::{SHT_NOTE, SHT_PROGBITS};
use bald_layout_bin_chunks::lookup::ChunkLookup;
use bald_layout_bin_chunks::{Chunk, Chunks};
use bald_layout_bin_script::ContribRank;
use bald_script_sections::InputSpecId;

#[test]
fn hashed_chunks_preserve_name_equality_and_note_payload_class() {
    let mut chunks = Chunks::new();
    let mut lookup = ChunkLookup::default();
    for index in 0..40 {
        let name: &'static [u8] =
            Box::leak(format!(".custom.{index}").into_bytes().into_boxed_slice());
        for sh_type in [SHT_NOTE, SHT_PROGBITS] {
            assert_eq!(
                lookup.find(&chunks, name, ContribRank::ORPHAN, sh_type, 0),
                None
            );
            let inserted = chunks.push(Chunk {
                name,
                rank: ContribRank::ORPHAN,
                first_flags: 0,
                wx: 0,
                sh_type,
                size: 0,
                align: 1,
            });
            lookup.inserted(&chunks, inserted, (index + 1) * 2, 4096);
            assert_eq!(
                lookup.find(&chunks, name, ContribRank::ORPHAN, sh_type, 0),
                Some(inserted)
            );
        }
    }
    let distinct: &'static [u8] = Box::leak(b".custom.7".to_vec().into_boxed_slice());
    assert_eq!(
        lookup.find(&chunks, distinct, ContribRank::ORPHAN, SHT_NOTE, 0),
        Some(14)
    );
    assert_eq!(
        lookup.find(&chunks, distinct, ContribRank::ORPHAN, SHT_PROGBITS, 0),
        Some(15)
    );
}

#[test]
fn hashed_chunks_keep_script_ranks_distinct_from_note_classes() {
    let mut chunks = Chunks::new();
    let mut lookup = ChunkLookup::default();
    for spec in 0..40 {
        let rank = ContribRank::named(InputSpecId::from_u32(spec)).unwrap();
        for sh_type in [SHT_NOTE, SHT_PROGBITS] {
            assert_eq!(lookup.find(&chunks, b"same", rank, sh_type, 0), None);
            let index = chunks.push(Chunk {
                name: b"same",
                rank,
                first_flags: 0,
                wx: 0,
                sh_type,
                size: 0,
                align: 1,
            });
            lookup.inserted(&chunks, index, (spec as usize + 1) * 2, 4096);
            assert_eq!(lookup.find(&chunks, b"same", rank, sh_type, 0), Some(index));
        }
    }
    let rank = ContribRank::named(InputSpecId::from_u32(7)).unwrap();
    assert_eq!(lookup.find(&chunks, b"same", rank, SHT_NOTE, 0), Some(14));
    assert_eq!(
        lookup.find(&chunks, b"same", rank, SHT_PROGBITS, 0),
        Some(15)
    );
    assert_eq!(
        lookup.find(&chunks, b"same", ContribRank::ORPHAN, SHT_NOTE, 0),
        None
    );
}

#[test]
fn capacity_hints_preserve_chunks_after_growth_and_sparse_observations() {
    let names: Vec<Vec<u8>> = (0..160)
        .map(|i| format!(".wide.{i}").into_bytes())
        .collect();
    for (stride, hint) in [(1, 8), (1, 64), (4, 64)] {
        let mut chunks = Chunks::new();
        let mut lookup = ChunkLookup::default();
        for (index, name) in names.iter().enumerate() {
            let kind = if index % 2 == 0 {
                SHT_NOTE
            } else {
                SHT_PROGBITS
            };
            let id = chunks.push(Chunk {
                name,
                rank: ContribRank::ORPHAN,
                first_flags: 0,
                wx: 0,
                sh_type: kind,
                size: 0,
                align: 1,
            });
            lookup.inserted(&chunks, id, (index + 1) * stride, hint);
        }
        assert_eq!(chunks.as_slice().len(), names.len());
        for (index, name) in names.iter().enumerate() {
            let kind = if index % 2 == 0 {
                SHT_NOTE
            } else {
                SHT_PROGBITS
            };
            assert_eq!(
                lookup.find(&chunks, name, ContribRank::ORPHAN, kind, 0),
                Some(index)
            );
        }
    }
}

#[test]
fn compatibility_classes_survive_hash_promotion_and_lld_keeps_merging() {
    use bald_elf_types::{SHF_ALLOC, SHF_EXCLUDE, SHT_NOBITS};
    let classes = [
        (SHF_ALLOC, SHT_NOBITS),
        (SHF_ALLOC, SHT_PROGBITS),
        (0, SHT_PROGBITS),
        (SHF_ALLOC | SHF_EXCLUDE, SHT_PROGBITS),
    ];
    for lld in [false, true] {
        let mut chunks = Chunks::new();
        let mut lookup = ChunkLookup::new(lld, false);
        for n in 0..40 {
            let name: &'static [u8] =
                Box::leak(format!(".classes.{n}").into_bytes().into_boxed_slice());
            for (flags, sh_type) in classes {
                if let Some(index) = lookup.find(&chunks, name, ContribRank::ORPHAN, sh_type, flags)
                {
                    assert!(lld);
                    assert_eq!(index, n);
                    continue;
                }
                let index = chunks.push(Chunk {
                    name,
                    rank: ContribRank::ORPHAN,
                    first_flags: flags,
                    wx: 0,
                    sh_type,
                    size: 1,
                    align: 1,
                });
                lookup.inserted(&chunks, index, n + 1, 4096);
            }
        }
        assert_eq!(chunks.as_slice().len(), if lld { 40 } else { 160 });
        for (n, chunk) in chunks.as_slice().iter().enumerate() {
            assert_eq!(
                lookup.find(
                    &chunks,
                    chunk.name,
                    chunk.rank,
                    chunk.sh_type,
                    chunk.first_flags
                ),
                Some(n)
            );
        }
    }
}
