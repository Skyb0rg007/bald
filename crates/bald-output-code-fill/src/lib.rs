use rayon::prelude::*;

use bald_elf::{Arch, SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Deletions;
use bald_layout_placement::Placement;
use bald_layout_types::Veneer;

#[derive(Clone, Copy)]
pub struct CodeFillLayout<'view, 'link> {
    pub arch: Arch,
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub deletions: &'view Deletions,
    pub veneers: &'view [Veneer],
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
    // which is the expensive half; the files are walked in parallel and
    // only the cursor over what they found is serial.
    let per_file: Vec<Vec<(OutputSectionId, u64, u64)>> = layout
        .placements
        .par_iter()
        .enumerate()
        .map(|(fi, file)| {
            let mut found = Vec::new();
            for (shndx, p) in file.iter().enumerate() {
                let Some(section) = p.out_sec.output_section() else {
                    continue;
                };
                if !exec[section.index()] {
                    continue;
                }
                let size = size_of(fi, shndx);
                if size > 0 {
                    found.push((section, p.offset, size));
                }
            }
            found
        })
        .collect();
    let mut cursor = vec![0u64; layout.outsecs.len()];
    // A section whose contributions did NOT come out in ascending order
    // — `--symbol-ordering-file`, `--reverse-sections`, the constructor
    // sort — cannot be read with a cursor, and reading it wrong would
    // fill over real code. Those few are collected and sorted below.
    let mut jumbled = vec![false; layout.outsecs.len()];
    let mut fills: Vec<(OutputSectionId, u64, u64)> = Vec::new();
    for (sec, offset, size) in per_file.iter().flatten().copied() {
        let at = &mut cursor[sec.index()];
        if offset < *at {
            jumbled[sec.index()] = true;
        } else if offset > *at {
            fills.push((sec, *at, offset - *at));
        }
        *at = (*at).max(offset + size);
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
        let mut pieces: Vec<(OutputSectionId, u64, u64)> = per_file
            .par_iter()
            .flat_map_iter(|file| {
                file.iter()
                    .copied()
                    .filter(|&(sec, _, _)| jumbled[sec.index()])
            })
            .collect();
        pieces.par_sort_unstable();
        let mut current: Option<(OutputSectionId, u64)> = None;
        for (s, off, size) in pieces {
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
    // A range-extension veneer sits in exactly the kind of gap this
    // fills, and the closure that writes those runs beside this one.
    let mut veneer_spans: Vec<(usize, usize)> = layout
        .veneers
        .iter()
        .filter_map(|veneer| {
            let addr = veneer.address;
            let sec = layout.outsecs.iter().find(|s| {
                s.flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC | SHF_EXECINSTR
                    && !s.is_nobits()
                    && addr >= s.addr
                    && addr - s.addr < s.size
            })?;
            let at = (sec.offset + (addr - sec.addr)) as usize;
            Some((at, at + 16))
        })
        .collect();
    veneer_spans.sort_unstable();
    let output = bald_parallel_write::SharedMut::new(out);
    let out_len = output.len();
    let arch = layout.arch;
    let outsecs = &layout.outsecs;
    let veneer_spans = &veneer_spans;
    fills.par_iter().for_each(|&(sec, offset, len)| {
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
        for &(vs, ve) in veneer_spans {
            if ve <= at || vs >= end {
                continue;
            }
            fill(at, vs);
            at = at.max(ve);
        }
        fill(at, end);
    });
}
