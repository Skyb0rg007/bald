//! Personality rules for FDE targets and unwind search tables.
pub mod errors;
use anyhow::Result;
use bald_input_types::{FileId, FileRef, GlobalId, InputSectionId};
use bald_resolve_types::{Definition, Global, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Table {
    #[default]
    All,
    Unique,
    Omit,
    Empty,
}
#[derive(Clone, Copy, Default)]
pub struct Policy {
    pub lld: bool,
    pub pic: bool,
    pub header: bool,
}

/// Follow global resolution before asking which section an FDE describes.
#[inline]
pub fn section_target(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    file: FileId,
    symbol: u32,
) -> Option<(InputSectionId, u64)> {
    section_target_from(
        files,
        &resolution.globals,
        &resolution.file_globals,
        file,
        symbol,
    )
}

/// The same target resolution before the final Resolution aggregate exists.
#[inline]
pub fn section_target_from(
    files: &[FileRef<'_>],
    globals: &[Global<'_>],
    file_globals: &[&mut [GlobalId]],
    file: FileId,
    symbol: u32,
) -> Option<(InputSectionId, u64)> {
    let object = &files[file.index()];
    let index = symbol as usize;
    object.symbols.get(index)?;
    let (file, index) = if index >= object.first_global {
        let id = *file_globals
            .get(file.index())?
            .get(index - object.first_global)?;
        let Definition::Section(definition) = globals.get(id.index())?.def else {
            return None;
        };
        (definition.file, definition.sym.index())
    } else {
        (file, index)
    };
    let object = &files[file.index()];
    let section = object.sym_real_section(index)?;
    Some((
        InputSectionId::new(file, section),
        object.symbols[index].st_value,
    ))
}

/// Mirror the parser's known-dead target decisions; missing evidence stays live.
pub fn dead_target(
    files: &[FileRef<'_>],
    globals: &[Global<'_>],
    file_globals: &[&mut [GlobalId]],
    file: FileId,
    symbol: u32,
    lld: bool,
    dropped: impl Fn(InputSectionId) -> bool,
) -> bool {
    let Some(object) = files.get(file.index()) else {
        return false;
    };
    let Some(sym) = object.symbols.get(symbol as usize) else {
        return false;
    };
    if symbol == 0 || sym.is_abs() {
        return true;
    }
    match section_target_from(files, globals, file_globals, file, symbol) {
        Some((section, _)) => dropped(section),
        None => lld,
    }
}

/// Conservative function-PC coordinates, one entry per output section.
#[derive(Clone)]
pub struct Span {
    pub section: usize,
    pub low: u64,
    pub high: u64,
}
#[derive(Clone)]
pub enum Location {
    Omit,
    Unknown,
    Known(usize, u64, bool),
}
pub struct HeaderPlan {
    pub table: Table,
    pub count: usize,
    pub spans: Vec<Span>,
    pub exact: bool,
}
/// Cold layout proof, retained only when an unwind search table is requested.
#[derive(Clone, Default)]
pub struct HeaderProof {
    pub rewrites: Option<Box<bald_eh_frame_rewrite::Plan>>,
    pub spans: Vec<Span>,
    pub exact: bool,
}
/// Index compact span rows without allocating a hash table for small inputs.
#[derive(Default)]
struct SpanIndex {
    last: usize,
    large: Option<FxHashMap<usize, usize>>,
}
impl SpanIndex {
    #[inline]
    fn find(&mut self, spans: &[Span], section: usize) -> Option<usize> {
        if spans
            .get(self.last)
            .is_some_and(|span| span.section == section)
        {
            return Some(self.last);
        }
        let found = if let Some(index) = &self.large {
            index.get(&section).copied()
        } else {
            spans.iter().position(|span| span.section == section)
        };
        if let Some(slot) = found {
            self.last = slot;
        }
        found
    }

    fn inserted(&mut self, spans: &[Span]) {
        self.last = spans.len() - 1;
        if let Some(index) = &mut self.large {
            index.insert(spans[self.last].section, self.last);
        } else if spans.len() > 8 {
            self.large = Some(
                spans
                    .iter()
                    .enumerate()
                    .map(|(i, span)| (span.section, i))
                    .collect(),
            );
        }
    }
}

/// Streaming coordinates need no per-FDE storage while each section is monotonic.
#[derive(Default)]
pub struct HeaderPlanBuilder {
    count: usize,
    spans: Vec<Span>,
    index: SpanIndex,
    unordered: bool,
    exact: bool,
    omitted: bool,
}

impl HeaderPlanBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline(always)]
    pub fn push_known(&mut self, section: usize, offset: u64, exact: bool) {
        self.push_span(
            1,
            Span {
                section,
                low: offset,
                high: offset,
            },
            exact,
            false,
        );
    }

    /// Add a nonempty run for one output. Low/high are its first/last
    /// coordinates; flag any non-increasing step within the run as unordered.
    #[inline(always)]
    pub fn push_span(&mut self, count: usize, incoming: Span, exact: bool, unordered: bool) {
        debug_assert_ne!(count, 0);
        self.count += count;
        self.exact |= exact;
        self.unordered |= unordered;
        self.merge_span(incoming);
    }

    #[inline]
    fn merge_span(&mut self, incoming: Span) {
        if let Some(slot) = self.index.find(&self.spans, incoming.section) {
            let span = &mut self.spans[slot];
            self.unordered |= incoming.low <= span.high;
            span.high = incoming.high;
        } else {
            self.spans.push(incoming);
            self.index.inserted(&self.spans);
        }
    }

    #[inline(always)]
    pub fn push_unknown(&mut self) {
        self.count += 1;
        self.exact = true;
    }

    /// Append one input's unfinalized stream in link order. Raw row counts are
    /// retained so a later unordered replay can deduplicate across inputs.
    pub fn append(&mut self, other: Self) {
        self.count += other.count;
        self.exact |= other.exact;
        self.omitted |= other.omitted;
        self.unordered |= other.unordered;
        for incoming in other.spans {
            self.merge_span(incoming);
        }
    }

    pub fn push_omit(&mut self) {
        self.omitted = true;
    }

    pub fn omit(self) -> HeaderPlan {
        HeaderPlan {
            table: Table::Omit,
            count: 0,
            spans: Vec::new(),
            exact: false,
        }
    }

    /// Retain the raw upper-bound count and defer uncertain coordinates to the
    /// actual relocated writer. Layout settlement will refine the table size.
    pub fn finish(self) -> HeaderPlan {
        if self.omitted {
            return self.omit();
        }
        HeaderPlan {
            table: Table::All,
            count: self.count,
            spans: self.spans,
            exact: self.exact || self.unordered,
        }
    }

    /// Replay is requested only when coordinates were repeated or reordered.
    pub fn finish_with(
        self,
        replay: impl FnOnce(&mut HeaderReplay) -> Result<()>,
    ) -> Result<HeaderPlan> {
        if self.omitted {
            return Ok(self.omit());
        }
        if !self.unordered {
            return Ok(HeaderPlan {
                table: Table::All,
                count: self.count,
                spans: self.spans,
                exact: self.exact,
            });
        }
        let mut state = HeaderReplay {
            seen: FxHashSet::with_capacity_and_hasher(self.count, Default::default()),
            unknown: 0,
            spans: self.spans,
            index: self.index,
        };
        for span in &mut state.spans {
            span.low = u64::MAX;
            span.high = 0;
        }
        replay(&mut state)?;
        let unique = state.seen.len() + state.unknown;
        Ok(HeaderPlan {
            table: if unique == self.count {
                Table::All
            } else {
                Table::Unique
            },
            count: unique,
            spans: state.spans,
            exact: self.exact,
        })
    }
}

/// Second-pass state for a previously validated coordinate stream.
/// Feed exactly the same known and unknown facts as the builder's first pass.
pub struct HeaderReplay {
    seen: FxHashSet<(usize, u64)>,
    unknown: usize,
    spans: Vec<Span>,
    index: SpanIndex,
}

impl HeaderReplay {
    #[inline(always)]
    pub fn push_known(&mut self, section: usize, offset: u64) {
        self.seen.insert((section, offset));
        let slot = self
            .index
            .find(&self.spans, section)
            .expect("validated FDE output section");
        let span = &mut self.spans[slot];
        span.low = span.low.min(offset);
        span.high = span.high.max(offset);
    }

    #[inline(always)]
    pub fn push_unknown(&mut self) {
        self.unknown += 1;
    }
}

/// Iterator compatibility entry point; fused callers can feed the builder directly.
pub fn header_plan<I>(locations: I) -> Result<HeaderPlan>
where
    I: Iterator<Item = Result<Location>> + Clone,
{
    let mut builder = HeaderPlanBuilder::new();
    for location in locations.clone() {
        match location? {
            Location::Omit => return Ok(builder.omit()),
            Location::Unknown => builder.push_unknown(),
            Location::Known(section, offset, exact) => builder.push_known(section, offset, exact),
        }
    }
    builder.finish_with(|replay| {
        for location in locations {
            match location? {
                Location::Known(section, offset, _) => replay.push_known(section, offset),
                Location::Unknown => replay.push_unknown(),
                Location::Omit => unreachable!("validated FDE location"),
            }
        }
        Ok(())
    })
}

/// Called only for GNU PIC absolute fields. Decode this section once, lazily.
pub fn converted_field(
    object: &bald_input_types::ObjectFile<'_>,
    section: usize,
    relocation: bald_elf_abi::Rela,
    resolution: &Resolution<'_>,
    globals: &[bald_input_types::GlobalId],
    fields: &mut Option<Vec<u64>>,
) -> Result<bool> {
    let symbol = relocation.sym() as usize;
    let defined = if symbol < object.first_global {
        object.sym_real_section(symbol).is_some()
    } else {
        globals
            .get(symbol - object.first_global)
            .is_some_and(|global| {
                matches!(
                    resolution.globals[global.index()].def,
                    Definition::Section(_)
                )
            })
    };
    if !defined {
        return Ok(false);
    }
    if fields.is_none() {
        *fields = Some(bald_eh_frame_rewrite::fields(
            object.section_bytes(section)?,
            if object.elf32 { 4 } else { 8 },
            object.big_endian,
        )?);
    }
    Ok(fields
        .as_ref()
        .unwrap()
        .binary_search(&{ relocation.r_offset })
        .is_ok())
}

/// Input EH presence and personality for linker-generated unwind policy.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Input {
    #[default]
    None,
    Gnu,
    Lld,
}

#[inline]
pub const fn input(records: usize, lld: bool) -> Input {
    if records == 0 {
        Input::None
    } else if lld {
        Input::Lld
    } else {
        Input::Gnu
    }
}

#[cfg(test)]
mod tests {
    use super::{HeaderPlan, HeaderPlanBuilder, Location, Span, Table, header_plan};

    fn span(plan: &HeaderPlan, section: usize) -> &Span {
        plan.spans
            .iter()
            .find(|span| span.section == section)
            .unwrap()
    }

    #[test]
    fn monotonic_sparse_stream_never_replays() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_known(3, 4, false);
        plan.push_unknown();
        plan.push_known(3, 9, true);
        plan.push_known(1, 2, false);
        let plan = plan
            .finish_with(|_| panic!("monotonic stream replayed"))
            .unwrap();
        assert!(plan.table == Table::All);
        assert_eq!(plan.count, 4);
        assert!(plan.exact);
        assert_eq!(plan.spans.len(), 2);
        assert!(plan.spans.iter().all(|span| span.section != usize::MAX));
        assert_eq!((span(&plan, 3).low, span(&plan, 3).high), (4, 9));
        assert_eq!((span(&plan, 1).low, span(&plan, 1).high), (2, 2));
    }

    #[test]
    fn reordered_stream_deduplicates_and_restores_extrema() {
        let mut plan = HeaderPlanBuilder::new();
        for offset in [9, 4, 9, 6] {
            plan.push_known(2, offset, false);
        }
        plan.push_unknown();
        let plan = plan
            .finish_with(|replay| {
                for offset in [9, 4, 9, 6] {
                    replay.push_known(2, offset);
                }
                replay.push_unknown();
                Ok(())
            })
            .unwrap();
        assert!(plan.table == Table::Unique);
        assert_eq!(plan.count, 4);
        assert!(plan.exact);
        assert_eq!((span(&plan, 2).low, span(&plan, 2).high), (4, 9));
        assert!(plan.spans.iter().all(|span| span.section != usize::MAX));
    }

    #[test]
    fn unordered_unique_stream_retains_all_rows() {
        let plan = header_plan(
            [9, 4, 6]
                .into_iter()
                .map(|offset| Ok(Location::Known(0, offset, offset == 6))),
        )
        .unwrap();
        assert!(plan.table == Table::All);
        assert_eq!(plan.count, 3);
        assert!(plan.exact);
        assert_eq!((span(&plan, 0).low, span(&plan, 0).high), (4, 9));
    }

    #[test]
    fn omission_overrides_facts_without_replay() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_known(1, 9, true);
        plan.push_known(1, 4, false);
        plan.push_omit();
        plan.push_unknown();
        let plan = plan
            .finish_with(|_| panic!("omitted stream replayed"))
            .unwrap();
        assert!(plan.table == Table::Omit);
        assert_eq!(plan.count, 0);
        assert!(!plan.exact);
        assert!(plan.spans.is_empty());
        let plan = header_plan([Location::Omit, Location::Unknown].into_iter().map(Ok)).unwrap();
        assert!(plan.table == Table::Omit);
    }

    #[test]
    fn append_preserves_sparse_streams_and_unknown_count() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_known(2, 4, false);
        let mut next = HeaderPlanBuilder::new();
        next.push_known(2, 9, false);
        next.push_known(5, 3, false);
        next.push_unknown();
        plan.append(next);
        let plan = plan
            .finish_with(|_| panic!("monotonic append replayed"))
            .unwrap();
        assert!(plan.table == Table::All);
        assert_eq!(plan.count, 4);
        assert!(plan.exact);
        assert_eq!((span(&plan, 2).low, span(&plan, 2).high), (4, 9));
        assert_eq!((span(&plan, 5).low, span(&plan, 5).high), (3, 3));
        assert!(plan.spans.iter().all(|span| span.section != usize::MAX));
    }

    #[test]
    fn append_detects_equal_boundary_and_keeps_raw_count() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_known(0, 4, false);
        let mut next = HeaderPlanBuilder::new();
        next.push_known(0, 4, false);
        next.push_known(0, 9, false);
        plan.append(next);
        let plan = plan
            .finish_with(|replay| {
                for offset in [4, 4, 9] {
                    replay.push_known(0, offset);
                }
                Ok(())
            })
            .unwrap();
        assert!(plan.table == Table::Unique);
        assert_eq!(plan.count, 2);
        assert_eq!((span(&plan, 0).low, span(&plan, 0).high), (4, 9));
    }

    #[test]
    fn append_preserves_reordered_and_omitted_inputs() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_known(0, 1, false);
        let mut next = HeaderPlanBuilder::new();
        next.push_known(0, 9, true);
        next.push_known(0, 4, false);
        plan.append(next);
        let plan = plan
            .finish_with(|replay| {
                for offset in [1, 9, 4] {
                    replay.push_known(0, offset);
                }
                Ok(())
            })
            .unwrap();
        assert!(plan.table == Table::All);
        assert!(plan.exact);
        assert_eq!((span(&plan, 0).low, span(&plan, 0).high), (1, 9));
        let mut plan = HeaderPlanBuilder::new();
        let mut next = HeaderPlanBuilder::new();
        next.push_omit();
        plan.append(next);
        let plan = plan
            .finish_with(|_| panic!("omitted append replayed"))
            .unwrap();
        assert!(plan.table == Table::Omit);
    }

    #[test]
    fn batched_runs_preserve_boundary_collisions_and_raw_counts() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_span(
            3,
            Span {
                section: 2,
                low: 1,
                high: 5,
            },
            false,
            false,
        );
        plan.push_span(
            2,
            Span {
                section: 2,
                low: 5,
                high: 7,
            },
            true,
            false,
        );
        let plan = plan
            .finish_with(|replay| {
                for offset in [1, 3, 5, 5, 7] {
                    replay.push_known(2, offset);
                }
                Ok(())
            })
            .unwrap();
        assert!(plan.table == Table::Unique);
        assert_eq!(plan.count, 4);
        assert!(plan.exact);
        assert_eq!((span(&plan, 2).low, span(&plan, 2).high), (1, 7));
    }

    #[test]
    fn internally_reordered_run_replays_its_actual_extrema() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_span(
            3,
            Span {
                section: 1,
                low: 4,
                high: 6,
            },
            false,
            true,
        );
        let plan = plan
            .finish_with(|replay| {
                for offset in [4, 9, 6] {
                    replay.push_known(1, offset);
                }
                Ok(())
            })
            .unwrap();
        assert!(plan.table == Table::All);
        assert_eq!(plan.count, 3);
        assert_eq!((span(&plan, 1).low, span(&plan, 1).high), (4, 9));
    }

    #[test]
    fn conservative_finish_defers_duplicates_and_keeps_raw_count() {
        let mut plan = HeaderPlanBuilder::new();
        for offset in [9, 4, 9] {
            plan.push_known(0, offset, false);
        }
        let plan = plan.finish();
        assert!(plan.table == Table::All);
        assert_eq!(plan.count, 3);
        assert!(plan.exact);
        let mut plan = HeaderPlanBuilder::new();
        plan.push_unknown();
        plan.push_omit();
        let plan = plan.finish();
        assert!(plan.table == Table::Omit);
        assert_eq!(plan.count, 0);
    }

    #[test]
    fn conservative_finish_preserves_trusted_monotonic_spans() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_known(1, 2, false);
        plan.push_known(1, 8, false);
        let plan = plan.finish();
        assert!(plan.table == Table::All);
        assert_eq!(plan.count, 2);
        assert!(!plan.exact);
        assert_eq!((span(&plan, 1).low, span(&plan, 1).high), (2, 8));
    }

    #[test]
    fn high_section_indices_allocate_only_actual_rows_across_many_inputs() {
        let mut combined = HeaderPlanBuilder::new();
        let mut allocated_slots = 0;
        for offset in 0..1000 {
            let mut input = HeaderPlanBuilder::new();
            input.push_known(1_000_000, offset, false);
            assert_eq!(input.spans.len(), 1);
            assert!(input.index.large.is_none());
            allocated_slots += input.spans.capacity();
            combined.append(input);
        }
        assert!(allocated_slots <= 4000);
        assert_eq!(combined.spans.len(), 1);
        assert!(combined.index.large.is_none());
        let plan = combined.finish();
        assert_eq!(plan.count, 1000);
        assert!(!plan.exact);
        assert_eq!(
            (span(&plan, 1_000_000).low, span(&plan, 1_000_000).high),
            (0, 999)
        );
    }

    #[test]
    fn many_distinct_outputs_use_a_sparse_index_for_append_and_replay() {
        let mut combined = HeaderPlanBuilder::new();
        for offset in 0..1000 {
            let mut input = HeaderPlanBuilder::new();
            input.push_known(1_000_000 + offset * 100, offset as u64, false);
            combined.append(input);
        }
        assert_eq!(combined.spans.len(), 1000);
        assert_eq!(combined.index.large.as_ref().unwrap().len(), 1000);
        assert!(combined.index.large.as_ref().unwrap().capacity() < 4000);
        assert!(combined.spans.capacity() < 4000);
        for offset in 0..1000 {
            combined.push_known(1_000_000 + offset * 100, offset as u64, false);
        }
        let plan = combined
            .finish_with(|replay| {
                for _ in 0..2 {
                    for offset in 0..1000 {
                        replay.push_known(1_000_000 + offset * 100, offset as u64);
                    }
                }
                Ok(())
            })
            .unwrap();
        assert!(plan.table == Table::Unique);
        assert_eq!(plan.count, 1000);
        assert_eq!(plan.spans.len(), 1000);
        for row in &plan.spans {
            let offset = (row.section - 1_000_000) / 100;
            assert_eq!((row.low, row.high), (offset as u64, offset as u64));
        }
    }

    #[test]
    fn small_output_sets_do_not_allocate_an_index() {
        let mut plan = HeaderPlanBuilder::new();
        for section in 0..8 {
            plan.push_known(section * 1000, 0, false);
        }
        for section in (0..8).rev() {
            plan.push_known(section * 1000, 1, false);
        }
        assert!(plan.index.large.is_none());
        let plan = plan.finish();
        assert_eq!(plan.count, 16);
        assert!(!plan.exact);
    }

    #[test]
    fn replay_errors_propagate() {
        let mut plan = HeaderPlanBuilder::new();
        plan.push_known(0, 1, false);
        plan.push_known(0, 1, false);
        assert_eq!(
            plan.finish_with(|_| anyhow::bail!("replay failed"))
                .err()
                .unwrap()
                .to_string(),
            "replay failed"
        );
    }
}

/// GNU loader-supported absolute CFI pointer encodings.
#[inline]
pub fn absolute_cfi(machine: u16, rtype: u32) -> bool {
    use bald_elf_types::{
        EM_386, EM_AARCH64, EM_ARM, EM_LOONGARCH, EM_PPC64, EM_RISCV, EM_S390, EM_X86_64,
    };
    match machine {
        EM_X86_64 => rtype == bald_elf_types::R_X86_64_64,
        EM_386 => rtype == bald_elf_types::R_386_32,
        EM_AARCH64 => rtype == bald_elf_types::R_AARCH64_ABS64,
        EM_ARM => rtype == bald_elf_types::R_ARM_ABS32,
        EM_RISCV => rtype == bald_elf_types::R_RISCV_64,
        EM_LOONGARCH => rtype == bald_elf_loongarch::R_LARCH_64,
        EM_PPC64 => rtype == bald_elf_ppc64_abi::R_PPC64_ADDR64,
        EM_S390 => rtype == bald_elf_types::R_390_64,
        _ => false,
    }
}

/// GNU partial links remove a terminator and its trailing alignment bytes,
/// so the next input's FDEs remain visible to the final link's record walk.
pub fn partial_deletions(
    files: &[FileRef<'_>],
    deletions: &mut bald_layout_placement::Deletions,
) -> Result<()> {
    use bald_layout_placement::SectionDels;
    for (fi, file) in files.iter().enumerate() {
        for (si, section) in file.sections.iter().enumerate() {
            let name = file.section_name(section);
            if name != b".eh_frame" && !name.starts_with(b".eh_frame.") {
                continue;
            }
            let bytes = file.section_bytes(si)?;
            for entry in bald_eh_frame_read::records_in(bytes, file.big_endian) {
                match entry {
                    Ok(bald_eh_frame_read::Entry::Terminator { offset }) => {
                        let id = InputSectionId::from_usize_unchecked(fi, si);
                        let mut ranges = deletions.ranges(id).to_vec();
                        ranges.push((u32::try_from(offset)?, u32::try_from(bytes.len() - offset)?));
                        deletions.insert(id, SectionDels::new(ranges));
                        break;
                    }
                    // BFD preserves an input it cannot parse.
                    Err(_) => break,
                    Ok(bald_eh_frame_read::Entry::Record(_)) => {}
                }
            }
        }
    }
    Ok(())
}
