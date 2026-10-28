//! Index file-local chunks by name, script rank and NOTE payload class.
use crate::Chunks;
use bald_layout_bin_script::ContribRank;
use rustc_hash::FxHashMap;
type ChunkKey<'link> = (&'link [u8], u64);

#[inline]
fn rank_key(rank: ContribRank, class: u8) -> u64 {
    rank.spec().map_or(0, |spec| u64::from(spec.get()) + 1) | (u64::from(class) << 32)
}
const HASHED_NAME_LOOKUP_THRESHOLD: usize = 32;
#[derive(Default)]
pub struct ChunkLookup<'link> {
    hashed: Option<FxHashMap<ChunkKey<'link>, usize>>,
}

impl<'link> ChunkLookup<'link> {
    #[inline(always)]
    pub fn find(
        &self,
        chunks: &Chunks<'link>,
        name: &'link [u8],
        rank: ContribRank,
        sh_type: u32,
        flags: u64,
    ) -> Option<usize> {
        let wanted = bald_layout_section_init::orphan_class_key(flags, sh_type);
        if let Some(hashed) = &self.hashed {
            return hashed.get(&(name, rank_key(rank, wanted))).copied();
        }
        chunks.as_slice().iter().position(|chunk| {
            (std::ptr::eq(chunk.name, name) || chunk.name == name)
                && chunk.rank == rank
                && bald_layout_section_init::orphan_class_key(chunk.first_flags, chunk.sh_type)
                    == wanted
        })
    }

    #[inline(always)]
    pub fn inserted(
        &mut self,
        chunks: &Chunks<'link>,
        index: usize,
        sections_seen: usize,
        total_sections: usize,
    ) {
        if let Some(hashed) = &mut self.hashed {
            let chunk = &chunks.as_slice()[index];
            hashed.insert(
                (
                    chunk.name,
                    rank_key(
                        chunk.rank,
                        bald_layout_section_init::orphan_class_key(
                            chunk.first_flags,
                            chunk.sh_type,
                        ),
                    ),
                ),
                index,
            );
        } else if total_sections >= HASHED_NAME_LOOKUP_THRESHOLD
            && chunks.as_slice().len() == HASHED_NAME_LOOKUP_THRESHOLD
        {
            let capacity = if sections_seen <= HASHED_NAME_LOOKUP_THRESHOLD * 2 {
                total_sections.clamp(HASHED_NAME_LOOKUP_THRESHOLD, 16_384)
            } else {
                HASHED_NAME_LOOKUP_THRESHOLD
            };
            self.promote(chunks, capacity);
        }
    }

    #[cold]
    #[inline(never)]
    fn promote(&mut self, chunks: &Chunks<'link>, capacity: usize) {
        let mut hashed = FxHashMap::with_capacity_and_hasher(capacity, Default::default());
        hashed.extend(chunks.as_slice().iter().enumerate().map(|(index, chunk)| {
            (
                (
                    chunk.name,
                    rank_key(
                        chunk.rank,
                        bald_layout_section_init::orphan_class_key(
                            chunk.first_flags,
                            chunk.sh_type,
                        ),
                    ),
                ),
                index,
            )
        }));
        self.hashed = Some(hashed);
    }
}
