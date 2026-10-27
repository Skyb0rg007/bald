//! BE8: the big-endian ARM image ARMv6 and later run, whose data is
//! big-endian and whose instructions are little-endian.
//!
//! Big-endian objects are BE32 — their code is big-endian too — and the
//! linker turns the code around, as mold's `arm32be_swap_bytes` does. The
//! bytes of a section are told apart by its mapping symbols: `$a` starts ARM
//! code (32-bit words to swap), `$t` Thumb code (16-bit halfwords, a Thumb-2
//! instruction being two of them), `$d` data (left alone), each running to
//! the next mapping symbol or the end of the section. So this runs once the
//! sections are copied and relocated, which happens in the BE32 order the
//! objects and their relocations share. Code the linker writes itself (PLT,
//! thunks, IFUNC stubs) is little-endian to begin with.

use rayon::prelude::*;

use bald_elf_types::{SHF_EXECINSTR, STB_LOCAL};
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;

/// What a mapping symbol says about the bytes that follow it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Arm,
    Thumb,
    Data,
}

fn kind(name: &[u8]) -> Option<Kind> {
    let (head, rest) = name.split_at_checked(2)?;
    if !rest.is_empty() && rest[0] != b'.' {
        return None;
    }
    match head {
        b"$a" => Some(Kind::Arm),
        b"$t" => Some(Kind::Thumb),
        b"$d" => Some(Kind::Data),
        _ => None,
    }
}

/// Byte ranges of one object's code in the output file, each with the
/// width of the units to reverse.
fn code_ranges(
    obj: &FileRef,
    placements: &[Placement],
    outsecs: &[OutputSection],
) -> Vec<(usize, usize, usize)> {
    // (section, value, kind), in symbol-table order for a stable sort.
    let mut marks: Vec<(usize, u64, Kind)> = obj.symbols[..obj.first_global]
        .iter()
        .enumerate()
        .filter(|(_, sym)| sym.binding() == STB_LOCAL)
        .filter_map(|(index, sym)| {
            let kind = kind(obj.sym_name(sym))?;
            let section = obj.sym_real_section(index)?.index();
            let code = obj.sections.get(section)?.sh_flags & SHF_EXECINSTR != 0;
            let placed = placements.get(section)?.out_sec.output_section().is_some();
            (code && placed).then_some((section, sym.st_value, kind))
        })
        .collect();
    marks.sort_by_key(|&(section, value, _)| (section, value));
    let mut ranges = Vec::new();
    for (i, &(section, value, kind)) in marks.iter().enumerate() {
        let width = match kind {
            Kind::Arm => 4,
            Kind::Thumb => 2,
            Kind::Data => continue,
        };
        let size = obj.section_geometry(section).0;
        let end = marks
            .get(i + 1)
            .filter(|next| next.0 == section)
            .map_or(size, |next| next.1)
            .min(size);
        let placement = placements[section];
        let Some(output) = placement.out_sec.output_section() else {
            continue;
        };
        let base = outsecs[output.index()].offset + placement.offset;
        if value < end {
            ranges.push((
                (base + value).get() as usize,
                (base + end).get() as usize,
                width,
            ));
        }
    }
    ranges
}

/// Turn every input section's code in `out` (the image, indexed by file
/// offset) little-endian.
pub fn swap_code(
    out: &mut [u8],
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &[OutputSection],
) {
    let mut ranges: Vec<(usize, usize, usize)> = files
        .par_iter()
        .zip(placements)
        .flat_map_iter(|(obj, placements)| code_ranges(obj, placements, outsecs))
        .collect();
    ranges.par_sort_unstable_by_key(|&(start, _, _)| start);
    // Carve the image into the disjoint ranges, then swap them in parallel.
    let mut pieces = Vec::with_capacity(ranges.len());
    let mut rest = out;
    let mut at = 0;
    for (start, end, width) in ranges {
        if start < at || end > at + rest.len() {
            continue;
        }
        let (_, tail) = rest.split_at_mut(start - at);
        let (piece, tail) = tail.split_at_mut(end - start);
        pieces.push((piece, width));
        rest = tail;
        at = end;
    }
    pieces.into_par_iter().for_each(|(piece, width)| {
        bald_elf_byteorder::swap_words(piece, width);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_symbol_names() {
        assert!(kind(b"$a") == Some(Kind::Arm));
        assert!(kind(b"$t.42") == Some(Kind::Thumb));
        assert!(kind(b"$d.realdata") == Some(Kind::Data));
        assert!(kind(b"$x").is_none());
        assert!(kind(b"$abc").is_none());
        assert!(kind(b"$").is_none());
    }
}
