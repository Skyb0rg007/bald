//! Where planned addresses land once thunk islands are in. Each island is
//! padded to its output's alignment, so every input after it moves by
//! exactly the island and pad bytes before it: routing can move a planned
//! branch instead of resolving its symbol again.
use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_veneer_pads::Pads;

pub struct Moves<'a> {
    planned: &'a [(u64, u64)],
    outsecs: &'a [OutputSection],
    pads: &'a Pads,
    /// Each output's islands: (position, bytes of the islands up to and
    /// including it).
    islands: Vec<Vec<(u64, u64)>>,
    /// Allocated outputs with file contents by planned address: (start,
    /// end, output, whether it grew by exactly its islands and pads).
    starts: Vec<(u64, u64, usize, bool)>,
    exact: Vec<bool>,
}

impl<'a> Moves<'a> {
    /// `planned` holds each output's (address, size) in the island-free
    /// layout; `islands` each island output's (position, bytes) spans.
    /// `None` if outputs with file contents overlap. An output that did not
    /// grow by exactly its islands and pads (`.relr.dyn`, sized after
    /// planning) is not mapped.
    pub fn new(
        planned: &'a [(u64, u64)],
        outsecs: &'a [OutputSection],
        islands: impl Iterator<Item = (OutputSectionId, Vec<(u64, u64)>)>,
        pads: &'a Pads,
    ) -> Option<Self> {
        if planned.len() != outsecs.len() {
            return None;
        }
        let mut by_output = vec![Vec::new(); outsecs.len()];
        let mut grown = vec![0u64; outsecs.len()];
        for (output, spans) in islands {
            let mut total = 0;
            for (position, bytes) in spans {
                total += bytes;
                by_output[output.index()].push((position, total));
            }
            grown[output.index()] += total;
        }
        for section in pads.sections() {
            grown[section.output.index()] += section.total();
        }
        let mut starts = Vec::new();
        let mut exact = vec![false; outsecs.len()];
        for (output, (now, &(addr, size))) in outsecs.iter().zip(planned).enumerate() {
            if now.flags & SHF_ALLOC == 0 {
                continue;
            }
            exact[output] = now.size == size + grown[output];
            // `.tbss` shares its addresses, and no branch goes into NOBITS.
            if size != 0 && !now.is_nobits() {
                starts.push((addr, addr + size, output, exact[output]));
            }
        }
        starts.sort_unstable();
        if starts.windows(2).any(|pair| pair[1].0 < pair[0].1) {
            return None;
        }
        Some(Self { planned, outsecs, pads, islands: by_output, starts, exact })
    }

    /// Where `offset` into `output`'s planned contents is now: an island at
    /// the offset precedes the input there.
    fn at(&self, output: usize, offset: u64) -> u64 {
        let spans = &self.islands[output];
        let before = spans.partition_point(|&(position, _)| position <= offset);
        let islands = before.checked_sub(1).map_or(0, |at| spans[at].1);
        let pads = self.pads.shift(OutputSectionId::from_usize_unchecked(output), offset, true);
        self.outsecs[output].addr + offset + islands + pads
    }

    /// A planned branch site in `output`, unless `output` is not mapped.
    pub fn site(&self, output: OutputSectionId, site: u64) -> Option<u64> {
        let output = output.index();
        self.exact[output].then(|| self.at(output, site - self.planned[output].0))
    }

    /// A planned target, or `None` where its output is not mapped, is
    /// ambiguous (the end of one output and the start of the next), or is
    /// none.
    pub fn target(&self, target: u64) -> Option<u64> {
        let at = self.starts.partition_point(|&(start, ..)| start <= target).checked_sub(1)?;
        let (start, end, output, exact) = self.starts[at];
        let ambiguous = target == start && at > 0 && self.starts[at - 1].1 == target;
        (exact && target < end && !ambiguous).then(|| self.at(output, target - start))
    }
}
