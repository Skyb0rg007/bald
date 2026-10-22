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
                lookup.find(&chunks, name, ContribRank::ORPHAN, sh_type),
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
            lookup.inserted(&chunks, inserted);
            assert_eq!(
                lookup.find(&chunks, name, ContribRank::ORPHAN, sh_type),
                Some(inserted)
            );
        }
    }
    let distinct: &'static [u8] = Box::leak(b".custom.7".to_vec().into_boxed_slice());
    assert_eq!(
        lookup.find(&chunks, distinct, ContribRank::ORPHAN, SHT_NOTE),
        Some(14)
    );
    assert_eq!(
        lookup.find(&chunks, distinct, ContribRank::ORPHAN, SHT_PROGBITS),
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
            assert_eq!(lookup.find(&chunks, b"same", rank, sh_type), None);
            let index = chunks.push(Chunk {
                name: b"same",
                rank,
                first_flags: 0,
                wx: 0,
                sh_type,
                size: 0,
                align: 1,
            });
            lookup.inserted(&chunks, index);
            assert_eq!(lookup.find(&chunks, b"same", rank, sh_type), Some(index));
        }
    }
    let rank = ContribRank::named(InputSpecId::from_u32(7)).unwrap();
    assert_eq!(lookup.find(&chunks, b"same", rank, SHT_NOTE), Some(14));
    assert_eq!(lookup.find(&chunks, b"same", rank, SHT_PROGBITS), Some(15));
    assert_eq!(
        lookup.find(&chunks, b"same", ContribRank::ORPHAN, SHT_NOTE),
        None
    );
}
