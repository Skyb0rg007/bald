use rayon::prelude::*;

use bald_elf::{Arch, SHF_EXECINSTR};
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_types::{Deletions, MERGE_SEC, Placement};

#[derive(Clone, Copy)]
pub struct CodeFillLayout<'view, 'link> {
    pub arch: Arch,
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub deletions: &'view Deletions,
    pub veneers: &'view [(u64, u64)],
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
        files[fi].section_geometry(shndx).0 - layout.deletions.total(fi as u32, shndx as u32)
    };
    // Reading each contribution's size touches its section header again,
    // which is the expensive half; the files are walked in parallel and
    // only the cursor over what they found is serial.
    let per_file: Vec<Vec<(u32, u64, u64)>> = layout
        .placements
        .par_iter()
        .enumerate()
        .map(|(fi, file)| {
            let mut found = Vec::new();
            for (shndx, p) in file.iter().enumerate() {
                if p.out_sec >= MERGE_SEC || !exec[p.out_sec as usize] {
                    continue;
                }
                let size = size_of(fi, shndx);
                if size > 0 {
                    found.push((p.out_sec, p.offset, size));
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
    let mut fills: Vec<(u32, u64, u64)> = Vec::new();
    for (sec, offset, size) in per_file.iter().flatten().copied() {
        let at = &mut cursor[sec as usize];
        if offset < *at {
            jumbled[sec as usize] = true;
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
            fills.push((i as u32, *at, layout.outsecs[i].size - *at));
        }
    }
    if jumbled.iter().any(|&j| j) {
        fills.retain(|&(sec, _, _)| !jumbled[sec as usize]);
        let mut pieces: Vec<(u32, u64, u64)> = per_file
            .iter()
            .flatten()
            .copied()
            .filter(|&(sec, _, _)| jumbled[sec as usize])
            .collect();
        pieces.sort_unstable();
        let (mut sec, mut at) = (u32::MAX, 0u64);
        for (s, off, size) in pieces {
            if s != sec {
                if sec != u32::MAX && layout.outsecs[sec as usize].size > at {
                    fills.push((sec, at, layout.outsecs[sec as usize].size - at));
                }
                (sec, at) = (s, 0);
            }
            if off > at {
                fills.push((s, at, off - at));
            }
            at = at.max(off + size);
        }
        if sec != u32::MAX && layout.outsecs[sec as usize].size > at {
            fills.push((sec, at, layout.outsecs[sec as usize].size - at));
        }
    }
    // A range-extension veneer sits in exactly the kind of gap this
    // fills, and the closure that writes those runs beside this one.
    let mut veneer_spans: Vec<(usize, usize)> = layout
        .veneers
        .iter()
        .filter_map(|&(addr, _)| {
            let sec = layout
                .outsecs
                .iter()
                .find(|s| addr >= s.addr && addr < s.addr + s.size)?;
            let at = (sec.offset + (addr - sec.addr)) as usize;
            Some((at, at + 12))
        })
        .collect();
    veneer_spans.sort_unstable();
    let output = bald_parallel_write::SharedMut::new(out);
    let out_len = output.len();
    let arch = layout.arch;
    let outsecs = &layout.outsecs;
    let veneer_spans = &veneer_spans;
    fills.par_iter().for_each(|&(sec, offset, len)| {
        let osec = &outsecs[sec as usize];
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
