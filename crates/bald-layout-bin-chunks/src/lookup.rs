//! Index file-local chunks by name, script rank and NOTE payload class.
use crate::Chunks;
use bald_elf_types::SHT_NOTE;
use bald_layout_bin_script::ContribRank;
use rustc_hash::FxHashMap;
type ChunkKey<'link> = (&'link [u8], u64);

#[inline]
fn rank_key(rank: ContribRank, sh_type: u32) -> u64 {
    rank.spec().map_or(0, |spec| u64::from(spec.get()) + 1) | (u64::from(sh_type == SHT_NOTE) << 32)
}
const HASHED_NAME_LOOKUP_THRESHOLD: usize = 32;
#[derive(Default)]
pub struct ChunkLookup<'link> {
    hashed: Option<FxHashMap<ChunkKey<'link>, usize>>,
}

impl<'link> ChunkLookup<'link> {
    #[inline]
    pub fn find(
        &self,
        chunks: &Chunks<'link>,
        name: &'link [u8],
        rank: ContribRank,
        sh_type: u32,
    ) -> Option<usize> {
        if let Some(hashed) = &self.hashed {
            return hashed.get(&(name, rank_key(rank, sh_type))).copied();
        }
        chunks.as_slice().iter().position(|chunk| {
            (std::ptr::eq(chunk.name, name) || chunk.name == name)
                && chunk.rank == rank
                && (chunk.sh_type == SHT_NOTE) == (sh_type == SHT_NOTE)
        })
    }

    #[inline]
    pub fn inserted(&mut self, chunks: &Chunks<'link>, index: usize) {
        let chunk = &chunks.as_slice()[index];
        if let Some(hashed) = &mut self.hashed {
            hashed.insert((chunk.name, rank_key(chunk.rank, chunk.sh_type)), index);
        } else if chunks.as_slice().len() == HASHED_NAME_LOOKUP_THRESHOLD {
            self.hashed = Some(
                chunks
                    .as_slice()
                    .iter()
                    .enumerate()
                    .map(|(index, chunk)| {
                        ((chunk.name, rank_key(chunk.rank, chunk.sh_type)), index)
                    })
                    .collect(),
            );
        }
    }
}
