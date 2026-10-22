use bald_elf_types::{SHT_NOTE, SHT_PROGBITS};
use bald_layout_bin_chunks::lookup::ChunkLookup;
use bald_layout_bin_chunks::{Chunk, Chunks};
use bald_layout_bin_script::ContribRank;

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
