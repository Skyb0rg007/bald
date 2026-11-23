//! Repeated exact boundary queries over immutable, possibly folded placements.
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::Placement;
use bald_veneer_calls::VeneerLayout;
use rayon::prelude::*;
use std::cell::OnceCell;

struct Chunk<'a> {
    placements: &'a [Placement],
    min: u64,
    max: u64,
}
impl Chunk<'_> {
    fn below(&self, output: OutputSectionId, limit: u64) -> Option<u64> {
        if self.min >= limit {
            None
        } else if self.max < limit {
            Some(self.max)
        } else {
            self.placements
                .iter()
                .filter(|p| p.out_sec.output_section() == Some(output))
                .map(|p| p.offset)
                .filter(|&offset| offset < limit)
                .max()
        }
    }
}
// Each fold owns its buckets. Retaining these parts avoids a second full
// summary allocation and serial regrouping copy at the end of construction.
struct Part<'a> {
    buckets: [Vec<Chunk<'a>>; 64],
    maxima: [Option<u64>; 64],
    broad: Vec<Chunk<'a>>,
}
impl<'a> Part<'a> {
    fn new() -> Self {
        Self { buckets: std::array::from_fn(|_| Vec::new()), maxima: [None; 64], broad: Vec::new() }
    }
    fn add(&mut self, placements: &'a [Placement], output: OutputSectionId) {
        let mut minima = [0u64; 64];
        let mut maxima = [0u64; 64];
        for chunk in placements.chunks(256) {
            let mut touched = 0u64;
            let mut broad = false;
            for p in chunk {
                if p.out_sec.output_section() != Some(output) {
                    continue;
                }
                let offset = p.offset;
                let bucket = offset >> 25;
                if bucket >= 64 {
                    broad = true;
                    break;
                }
                let bucket = bucket as usize;
                let bit = 1u64 << bucket;
                if touched & bit == 0 {
                    minima[bucket] = offset;
                    maxima[bucket] = offset;
                    touched |= bit;
                } else {
                    minima[bucket] = minima[bucket].min(offset);
                    maxima[bucket] = maxima[bucket].max(offset);
                }
            }
            if broad {
                // Keep all members, including earlier in-domain offsets.
                self.broad.push(Chunk { placements: chunk, min: 0, max: u64::MAX });
            } else {
                while touched != 0 {
                    let bucket = touched.trailing_zeros() as usize;
                    touched &= touched - 1;
                    self.maxima[bucket] = self.maxima[bucket].max(Some(maxima[bucket]));
                    self.buckets[bucket].push(Chunk { placements: chunk, min: minima[bucket], max: maxima[bucket] });
                }
            }
        }
    }
    fn below(&self, bucket: usize, output: OutputSectionId, limit: u64) -> Option<u64> {
        self.buckets
            .get(bucket)
            .into_iter()
            .flatten()
            .chain(self.broad.iter())
            .filter_map(|chunk| chunk.below(output, limit))
            .max()
    }
}
struct Index<'a> {
    // Parts move their metadata once; their summary buffers remain in place.
    parts: Vec<Part<'a>>,
    maxima: [Option<u64>; 64],
}
impl<'a> Index<'a> {
    fn of(parts: Vec<Part<'a>>) -> Self {
        let mut maxima = [None; 64];
        for part in &parts {
            for (all, value) in maxima.iter_mut().zip(&part.maxima) {
                *all = (*all).max(*value);
            }
        }
        Index { parts, maxima }
    }
}
/// One output's boundary index, built beside its inputs' end.
pub struct Prebuilt<'a>(Index<'a>);

/// Where the last nonempty input of each of `outputs` ends (the output's
/// size when it has none), and each output's boundary index: one pass over
/// the placements serves both (Chrome debug arm64: 41M placements).
pub fn inputs_ends<'view>(
    layout: VeneerLayout<'view, '_>,
    files: &[FileRef<'_>],
    outputs: &[OutputSectionId],
) -> (Vec<u64>, Vec<Prebuilt<'view>>) {
    let slot = |output: OutputSectionId| outputs.iter().position(|&o| o == output);
    let fresh = || (vec![None::<u64>; outputs.len()], outputs.iter().map(|_| Part::new()).collect::<Vec<_>>());
    // Each fold keeps its own 64-bucket part per output, and boundary queries
    // walk every part: let a fold span many files (Chrome arm64: ~10k folds).
    let folds: Vec<(Vec<Option<u64>>, Vec<Part<'view>>)> = (layout.placements.par_iter().zip(files))
        .with_min_len(64)
        .fold(fresh, |(mut ends, mut parts), (placements, file)| {
            for (part, &output) in parts.iter_mut().zip(outputs) {
                part.add(placements, output);
            }
            for (index, placement) in placements.iter().enumerate() {
                let Some(at) = placement.out_sec.output_section().and_then(slot) else { continue };
                let size = file.section_geometry(index).0;
                if size != 0 {
                    let end = placement.offset + size;
                    ends[at] = Some(ends[at].map_or(end, |e: u64| e.max(end)));
                }
            }
            (ends, parts)
        })
        .collect();
    let mut ends = vec![None; outputs.len()];
    let mut parts: Vec<Vec<Part<'view>>> = outputs.iter().map(|_| Vec::with_capacity(folds.len())).collect();
    for (fold_ends, fold_parts) in folds {
        for ((end, fold_end), (all, part)) in ends.iter_mut().zip(fold_ends).zip(parts.iter_mut().zip(fold_parts)) {
            *end = (*end).max(fold_end);
            all.push(part);
        }
    }
    let ends = ends.iter().zip(outputs).map(|(end, &output)| end.unwrap_or(layout.outsecs[output].size)).collect();
    (ends, parts.into_iter().map(|parts| Prebuilt(Index::of(parts))).collect())
}

/// Cache exact chunk summaries by address bucket. Query earlier maxima and
/// only the bucket containing the limit, with an exact out-of-domain fallback.
pub struct BoundarySearch<'view, 'link> {
    layout: VeneerLayout<'view, 'link>,
    output: OutputSectionId,
    end: u64,
    enabled: bool,
    chunks: OnceCell<Index<'view>>,
    ends: Vec<u64>,
}
impl<'view, 'link> BoundarySearch<'view, 'link> {
    pub fn new(layout: VeneerLayout<'view, 'link>, output: OutputSectionId, end: u64, range: u64) -> Self {
        // The direct table covers 2 GiB. Huge/sparse scripts keep the scan.
        let enabled = end < 2 << 30
            && end > range.saturating_mul(2)
            && layout.placements.iter().map(|p| p.len()).sum::<usize>() >= 65_536;
        Self { layout, output, end, enabled, chunks: OnceCell::new(), ends: Vec::new() }
    }
    /// Ends before script-created gaps are boundaries too. Ordinary layouts
    /// need only starts, keeping their construction and query costs unchanged.
    pub fn with_ends(mut self, ends: impl IntoIterator<Item = u64>) -> Self {
        self.ends = ends.into_iter().filter_map(|end| end.checked_next_multiple_of(4)).collect();
        self.ends.sort_unstable();
        self.ends.dedup();
        self
    }
    /// Use an index [`inputs_ends`] built for this output.
    pub fn with_index(self, index: Prebuilt<'view>) -> Self {
        if self.enabled {
            let _ = self.chunks.set(index.0);
        }
        self
    }
    fn build(&self) -> Index<'view> {
        let output = self.output;
        let parts: Vec<Part<'view>> = self
            .layout
            .placements
            .par_iter()
            .fold(
                || Box::new(Part::new()),
                |mut part, placements| {
                    part.add(placements, output);
                    part
                },
            )
            .map(|part| *part)
            .collect();
        Index::of(parts)
    }
    pub fn below(&self, limit: u64) -> Option<u64> {
        // Empty orphan inputs can sit after a script's trailing assignments.
        // A veneer follows the last payload, ahead of those assignments.
        let limit = limit.min(self.end.next_multiple_of(4).saturating_add(1));
        let count = self.ends.partition_point(|&end| end < limit);
        let input_end = count.checked_sub(1).map(|i| self.ends[i]);
        if !self.enabled {
            return self.layout.boundary_below(self.output, limit, self.end).max(input_end);
        }
        let output = self.output;
        let index = self.chunks.get_or_init(|| self.build());
        let bucket = (limit >> 25).min(64) as usize;
        let earlier = index.maxima[..bucket].iter().flatten().copied().max();
        let near = index.parts.par_iter().filter_map(|part| part.below(bucket, output, limit)).max();
        earlier.max(near).max(input_end).max(Some(self.end.next_multiple_of(4)).filter(|&end| end < limit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC};

    fn view<'a, 'link>(placements: &'a [&'link mut [Placement]]) -> VeneerLayout<'a, 'link> {
        VeneerLayout {
            ppc64_thunks: bald_elf_ppc64::ThunkPolicy { toc: 0, power10: true, save_restore: None },
            outsecs: &[],
            placements,
            values: &[],
            symbol_flags: &[],
            arm: None,
            resolution: None,
            ppc64: None,
            ppc32: None,
            shared_plt: None,
            weak_plt: None,
            bti: false,
            lld: false,
            lazy_locals: None,
        }
    }

    #[test]
    fn summaries_match_full_scan_for_folded_sparse_and_extreme_boundaries() {
        let output = OutputSectionId::from_u32(0);
        let other = OutputSectionId::from_u32(1);
        let mut data: Vec<_> = (0..1024)
            .map(|i| Placement {
                out_sec: match i % 7 {
                    0 => DROPPED,
                    1 => MERGE_SEC,
                    2 => EH_FRAME_SEC,
                    3 => other.into(),
                    _ => output.into(),
                },
                // Nonmonotonic, including far aliases and many in-range buckets.
                offset: (((i * 137 % 61) as u64) << 25) + (i % 5) as u64,
            })
            .collect();
        data.extend([0, 0, 2, 3, 4, u64::MAX - 1, u64::MAX].map(|offset| Placement { out_sec: output.into(), offset }));
        for workers in [1, 4] {
            rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
                let placements = [data.as_mut_slice()];
                let layout = view(&placements);
                for end in [0, 2, 3, 4, u64::MAX - 3] {
                    let search = BoundarySearch { enabled: true, ..BoundarySearch::new(layout, output, end, 1) };
                    assert!(search.chunks.get().is_none());
                    for limit in [
                        0,
                        1,
                        2,
                        3,
                        4,
                        5,
                        1 << 25,
                        (1 << 25) + 1,
                        (2 << 30) - 1,
                        2 << 30,
                        (2 << 30) + 1,
                        1 << 32,
                        u64::MAX - 1,
                        u64::MAX,
                    ] {
                        let reachable = limit.min(end.next_multiple_of(4).saturating_add(1));
                        assert_eq!(search.below(limit), layout.boundary_below(output, reachable, end));
                    }
                    assert!(search.chunks.get().is_some());
                }
            });
        }
    }

    #[test]
    fn empty_files_and_absent_outputs_keep_the_padded_end_boundary() {
        let output = OutputSectionId::from_u32(0);
        let mut empty = [];
        let mut absent = [Placement { out_sec: DROPPED, offset: u64::MAX }];
        let placements = [empty.as_mut_slice(), absent.as_mut_slice()];
        let layout = view(&placements);
        let search = BoundarySearch { enabled: true, ..BoundarySearch::new(layout, output, 2, 1) };
        assert_eq!(search.below(4), None);
        assert_eq!(search.below(5), Some(4));
        let index = search.chunks.get().unwrap();
        assert!(index.parts.iter().all(|part| part.broad.is_empty() && part.buckets.iter().all(Vec::is_empty)));
    }

    #[test]
    fn many_files_merge_exact_maxima_across_parallel_fold_parts() {
        let output = OutputSectionId::from_u32(0);
        let other = OutputSectionId::from_u32(1);
        let mut files: Vec<Vec<Placement>> = (0..64)
            .map(|file| {
                (0..1024)
                    .map(|symbol| Placement {
                        out_sec: if symbol % 7 == 0 { other.into() } else { output.into() },
                        offset: (((file * 37 + symbol * 17) % 61) as u64) * (1 << 25) + (symbol % 11) as u64,
                    })
                    .collect()
            })
            .collect();
        files[31][513].offset = u64::MAX;
        for workers in [1, 4] {
            rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
                let placements: Vec<_> = files.iter_mut().map(Vec::as_mut_slice).collect();
                let layout = view(&placements);
                let search = BoundarySearch::new(layout, output, 1 << 30, 1 << 27);
                for limit in [0, 1, 2, (1 << 25) - 1, 1 << 25, (1 << 25) + 1, 1 << 29, (2 << 30) - 1, 2 << 30, u64::MAX]
                {
                    assert_eq!(search.below(limit), layout.boundary_below(output, limit.min((1 << 30) + 1), 1 << 30));
                }
                assert!(search.chunks.get().is_some());
            });
        }
    }

    #[test]
    fn ordinary_bucket_queries_and_small_fallback_match_full_scan() {
        let output = OutputSectionId::from_u32(0);
        let mut data: Vec<_> =
            (0..65_536).map(|i| Placement { out_sec: output.into(), offset: (i % 4096) as u64 * 32769 }).collect();
        let placements = [data.as_mut_slice()];
        let layout = view(&placements);
        let large = BoundarySearch::new(layout, output, 1 << 30, 1 << 27);
        let small = BoundarySearch::new(layout, output, 2, 1 << 27);
        let huge = BoundarySearch::new(layout, output, 2 << 30, 1 << 27);
        assert!(large.chunks.get().is_none());
        for limit in [0, 1, 2, 3, 4, 1 << 25, (1 << 25) + 1, 1 << 27, (1 << 30) + 1] {
            assert_eq!(large.below(limit), layout.boundary_below(output, limit, 1 << 30));
            assert_eq!(small.below(limit), layout.boundary_below(output, limit.min(5), 2));
        }
        assert!(large.chunks.get().is_some());
        assert!(small.chunks.get().is_none());
        assert_eq!(huge.below(u64::MAX), layout.boundary_below(output, u64::MAX, 2 << 30));
        assert!(huge.chunks.get().is_none());
    }

    #[test]
    fn trailing_empty_inputs_do_not_offer_boundaries_past_the_payload() {
        let output = OutputSectionId::from_u32(0);
        let mut data =
            [Placement { out_sec: output.into(), offset: 0 }, Placement { out_sec: output.into(), offset: 1 << 28 }];
        let placements = [data.as_mut_slice()];
        let layout = view(&placements);
        for enabled in [false, true] {
            let search =
                BoundarySearch { enabled, ..BoundarySearch::new(layout, output, 6, 1) }.with_ends([6, 1 << 28]);
            assert_eq!(search.below(8), Some(0));
            assert_eq!(search.below(9), Some(8));
            assert_eq!(search.below(u64::MAX), Some(8));
        }
    }
}

#[cfg(test)]
mod gap_tests {
    use super::BoundarySearch;
    use bald_layout_merge_types::OutputSectionId;
    use bald_layout_placement::Placement;
    use bald_veneer_calls::VeneerLayout;

    #[test]
    fn input_ends_before_script_holes_are_reachable_boundaries() {
        let output = OutputSectionId::from_u32(0);
        let mut pieces =
            [Placement { out_sec: output.into(), offset: 0 }, Placement { out_sec: output.into(), offset: 0x8000008 }];
        let placements = [pieces.as_mut_slice()];
        let layout = VeneerLayout {
            ppc64_thunks: bald_elf_ppc64::ThunkPolicy { toc: 0, power10: true, save_restore: None },
            outsecs: &[],
            placements: &placements,
            values: &[],
            symbol_flags: &[],
            arm: None,
            resolution: None,
            ppc64: None,
            ppc32: None,
            shared_plt: None,
            weak_plt: None,
            bti: false,
            lld: true,
            lazy_locals: None,
        };
        // The addressed layout anchors beyond an ALIGN gap to the second
        // input, even when a fresh provisional bin places it elsewhere.
        assert_eq!(layout.insertion_anchor(output, 0x8000010), Some((0, 1, 8)));
        assert_eq!(layout.insertion_anchor(output, 0x8000008), Some((0, 1, 0)));
        let search = BoundarySearch::new(layout, output, 0x8000010, 1 << 27).with_ends([8, 0x8000010]);
        assert_eq!(search.below(0x7f00000), Some(8));
        assert_eq!(search.below(8), Some(0));
    }
}
