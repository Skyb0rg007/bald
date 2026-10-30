//! Index file-local chunks by name, script rank and orphan compatibility class.
use crate::Chunks;
use bald_elf_types::SHT_NOTE;
use bald_layout_bin_script::ContribRank;
use rustc_hash::FxHashMap;
type ChunkKey<'link> = (&'link [u8], u64);

#[inline]
fn rank_key(rank: ContribRank, sh_type: u32, flags: u64, lld: bool) -> u64 {
    let class = if lld {
        u8::from(sh_type == SHT_NOTE)
    } else {
        bald_layout_section_init::compatibility(flags, sh_type)
    };
    rank.spec().map_or(0, |spec| u64::from(spec.get()) + 1) | (u64::from(class) << 32)
}
const HASHED_NAME_LOOKUP_THRESHOLD: usize = 32;
#[derive(Default)]
pub struct ChunkLookup<'link> {
    lld: bool,
    default_script: bool,
    hashed: Option<FxHashMap<ChunkKey<'link>, usize>>,
}

impl<'link> ChunkLookup<'link> {
    #[inline(always)]
    pub fn new(lld: bool, default_script: bool) -> Self {
        Self {
            lld,
            default_script: default_script && !lld,
            hashed: None,
        }
    }
    #[inline(always)]
    pub fn find(
        &mut self,
        chunks: &Chunks<'link>,
        name: &'link [u8],
        rank: ContribRank,
        sh_type: u32,
        flags: u64,
    ) -> Option<usize> {
        let found = if let Some(hashed) = &self.hashed {
            hashed
                .get(&(name, rank_key(rank, sh_type, flags, self.lld)))
                .copied()
        } else {
            chunks.as_slice().iter().position(|chunk| {
                (std::ptr::eq(chunk.name, name) || chunk.name == name)
                    && chunk.rank == rank
                    && if self.lld {
                        (chunk.sh_type == SHT_NOTE) == (sh_type == SHT_NOTE)
                    } else {
                        bald_layout_section_init::compatible(
                            chunk.first_flags,
                            chunk.sh_type,
                            flags,
                            sh_type,
                        )
                    }
            })
        };
        found.or_else(|| self.default_match(chunks, name, rank, sh_type, flags))
    }
    #[cold]
    #[inline(never)]
    fn default_match(
        &mut self,
        chunks: &Chunks<'link>,
        name: &'link [u8],
        rank: ContribRank,
        sh_type: u32,
        flags: u64,
    ) -> Option<usize> {
        if !self.default_script || !bald_layout_section_init::default_statement(name) {
            return None;
        }
        let index = chunks
            .as_slice()
            .iter()
            .position(|chunk| chunk.name == name && chunk.rank == rank)?;
        if let Some(hashed) = &mut self.hashed {
            // Keep each encountered compatibility key as an alias to this
            // statement's chunk. Ordinary hits retain the original hot path.
            hashed.insert((name, rank_key(rank, sh_type, flags, self.lld)), index);
        }
        Some(index)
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
                    rank_key(chunk.rank, chunk.sh_type, chunk.first_flags, self.lld),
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
                    rank_key(chunk.rank, chunk.sh_type, chunk.first_flags, self.lld),
                ),
                index,
            )
        }));
        self.hashed = Some(hashed);
    }
}
