use rayon::prelude::*;

use bald_elf::{Arch, SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Deletions;
use bald_layout_placement::Placement;

#[derive(Clone, Copy)]
pub struct CodeFillLayout<'view, 'link> {
    pub arch: Arch,
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub deletions: &'view Deletions,
    /// Range-extension veneers and erratum stubs sit in exactly the kind of
    /// gap this fills, and the closure that writes them runs beside it.
    pub stubs: bald_output_synthetic::VeneerLayout<'view>,
}

pub fn write_code_fill(out: &mut [u8], files: &[FileRef], layout: CodeFillLayout<'_, '_>) {
    let exec: Vec<bool> = layout
        .outsecs
        .iter()
        .map(|o| o.flags & SHF_EXECINSTR != 0 && !o.is_nobits() && o.size > 0)
        .collect();
    if !exec.iter().any(|&e| e) {
        return;
    }
    let size_of = |fi: usize, shndx: usize| {
        files[fi].section_geometry(shndx).0
            - layout
                .deletions
                .total(InputSectionId::from_usize_unchecked(fi, shndx))
    };
    // Reading each contribution's size touches its section header again,
    // which is the expensive half. Files are walked in parallel and find the
    // gaps between their own contributions; only the cursor over each file's
    // per-section extent is serial.
    let per_file: Vec<FileFill> = layout
        .placements
        .par_iter()
        .enumerate()
        .map(|(fi, file)| {
            let mut fill = FileFill::default();
            for (shndx, p) in file.iter().enumerate() {
                let Some(section) = p.out_sec.output_section() else {
                    continue;
                };
                if !exec[section.index()] {
                    continue;
                }
                let size = size_of(fi, shndx);
                if size > 0 {
                    fill.add(section, p.offset, size);
                }
            }
            fill
        })
        .collect();
    let mut cursor = vec![0u64; layout.outsecs.len()];
    // A section whose contributions did NOT come out in ascending order
    // — `--symbol-ordering-file`, `--reverse-sections`, the constructor
    // sort — cannot be read with a cursor, and reading it wrong would
    // fill over real code. Those few are collected and sorted below.
    let mut jumbled = vec![false; layout.outsecs.len()];
    let mut fills: Vec<(OutputSectionId, u64, u64)> = Vec::new();
    for file in &per_file {
        for &(sec, first, end, local_jumbled) in &file.extents {
            let at = &mut cursor[sec.index()];
            if first < *at || local_jumbled {
                jumbled[sec.index()] = true;
            } else if first > *at {
                fills.push((sec, *at, first - *at));
            }
            *at = (*at).max(end);
        }
    }
    // The tail — the slack `--incremental` leaves after the last
    // contribution is padding too. Only for sections that received one:
    // the linker's own executable sections (`.plt`, `.iplt`) have none,
    // and their bytes are written by the code that knows what they are.
    for (i, at) in cursor.iter().enumerate() {
        if exec[i] && *at > 0 && layout.outsecs[i].size > *at && !jumbled[i] {
            fills.push((
                OutputSectionId::from_usize_unchecked(i),
                *at,
                layout.outsecs[i].size - *at,
            ));
        }
    }
    if jumbled.iter().any(|&j| j) {
        fills.retain(|&(sec, _, _)| !jumbled[sec.index()]);
        // Keyed by file position: sections occupy disjoint file ranges, so
        // each section's pieces stay together, in offset order.
        let mut pieces: Vec<(u64, u64, OutputSectionId)> = per_file
            .par_iter()
            .flat_map_iter(|file| {
                file.found
                    .iter()
                    .filter(|&&(sec, _, _)| jumbled[sec.index()])
                    .map(|&(sec, off, size)| (layout.outsecs[sec.index()].offset + off, size, sec))
            })
            .collect();
        bald_bucket_sort::sort_by_position(&mut pieces, |&(at, _, _)| at);
        let mut current: Option<(OutputSectionId, u64)> = None;
        for (at, size, s) in pieces {
            let off = at - layout.outsecs[s.index()].offset;
            if current.is_none_or(|(section, _)| section != s) {
                if let Some((section, at)) = current
                    && layout.outsecs[section.index()].size > at
                {
                    fills.push((section, at, layout.outsecs[section.index()].size - at));
                }
                current = Some((s, 0));
            }
            // `get_or_insert` makes the active-section state explicit even if
            // this loop's grouping logic changes later.
            let (_, at) = current.get_or_insert((s, 0));
            if off > *at {
                fills.push((s, *at, off - *at));
            }
            *at = (*at).max(off + size);
        }
        if let Some((section, at)) = current
            && layout.outsecs[section.index()].size > at
        {
            fills.push((section, at, layout.outsecs[section.index()].size - at));
        }
    }
    let stubs = layout
        .stubs
        .veneers
        .iter()
        .map(|veneer| (veneer.address, 16));
    let patches = layout.stubs.patches.iter().map(|patch| (patch.stub, 8));
    let mut veneer_spans: Vec<(usize, usize)> = stubs
        .chain(patches)
        .filter_map(|(addr, len)| {
            let sec = layout.outsecs.iter().find(|s| {
                s.flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC | SHF_EXECINSTR
                    && !s.is_nobits()
                    && addr >= s.addr
                    && addr - s.addr < s.size
            })?;
            let at = (sec.offset + (addr - sec.addr)) as usize;
            Some((at, at + len))
        })
        .collect();
    veneer_spans.sort_unstable();
    let local_gaps = per_file.iter().flat_map(|file| &file.gaps);
    let local_gaps: Vec<_> = local_gaps
        .filter(|&&(sec, _, _)| !jumbled[sec.index()])
        .collect();
    let output = bald_parallel_write::SharedMut::new(out);
    let out_len = output.len();
    let arch = layout.arch;
    let outsecs = &layout.outsecs;
    let veneer_spans = &veneer_spans;
    let fill_gap = |&(sec, offset, len): &(OutputSectionId, u64, u64)| {
        let osec = &outsecs[sec.index()];
        let start = (osec.offset + offset) as usize;
        let end = (start + len as usize).min(out_len);
        let mut at = start;
        // SAFETY: `start..end` is a gap between two contributions of one
        // output section, so no copy job and no other worker writes it.
        let fill = |from: usize, to: usize| {
            if to > from {
                let slice = unsafe { output.range(from..to) };
                bald_elf::code_fill(arch, slice);
            }
        };
        // Veneer spans are sorted and disjoint, so their ends ascend too.
        let first = veneer_spans.partition_point(|&(_, ve)| ve <= at);
        for &(vs, ve) in &veneer_spans[first..] {
            if vs >= end {
                break;
            }
            fill(at, vs);
            at = at.max(ve);
        }
        fill(at, end);
    };
    rayon::join(
        || fills.par_iter().for_each(fill_gap),
        || local_gaps.par_iter().for_each(|gap| fill_gap(gap)),
    );
}

/// One file's executable contributions, the gaps between them, and per
/// output section its first offset, end, and whether it went backwards.
#[derive(Default)]
struct FileFill {
    found: Vec<(OutputSectionId, u64, u64)>,
    gaps: Vec<(OutputSectionId, u64, u64)>,
    extents: Vec<(OutputSectionId, u64, u64, bool)>,
}

impl FileFill {
    fn add(&mut self, section: OutputSectionId, offset: u64, size: u64) {
        self.found.push((section, offset, size));
        // A file contributes to very few executable output sections.
        match self.extents.iter_mut().find(|extent| extent.0 == section) {
            Some((_, _, at, jumbled)) => {
                if offset < *at {
                    *jumbled = true;
                } else if offset > *at {
                    self.gaps.push((section, *at, offset - *at));
                }
                *at = (*at).max(offset + size);
            }
            None => self.extents.push((section, offset, offset + size, false)),
        }
    }
}
