use crate::discarded;
use crate::object::{Chunk, Object, Reloc, relocations};
use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::Reader;
pub fn parse_relocations(
    object: &mut Object<'_>,
    sections: &[u8],
    mut relocations: Vec<&[u8]>,
    strip_debug: bool,
) -> Result<()> {
    object.code_ref_funcs = false;
    object.custom_type_relocs = false;
    if strip_debug {
        discarded::filter(object, sections.len(), &mut relocations);
    }
    if !decode_relocations::<relocations::Narrow>(object, sections, &relocations)? {
        // A wide addend is rare. Replay from the same input and reset only
        // provisional chunk ranges; no parsed records have been published.
        for chunk in object
            .code
            .iter_mut()
            .chain(&mut object.data)
            .chain(&mut object.defined_globals)
            .chain(object.custom.iter_mut().map(|c| &mut c.chunk))
        {
            chunk.relocs = 0..0;
        }
        let complete = decode_relocations::<relocations::Wide>(object, sections, &relocations)?;
        debug_assert!(complete);
    }
    Ok(())
}

// Keep the relocation loop's live state separate from section/type parsing.
// Large objects spend most parser time here; sharing its register pressure
// with the full object decoder causes repeated spills in optimized builds.
#[inline(never)]
fn decode_relocations<R: relocations::Representation>(
    o: &mut Object<'_>,
    sections: &[u8],
    relocations: &[&[u8]],
) -> Result<bool> {
    let mut custom_by_section = vec![None; sections.len()];
    for (index, custom) in o.custom.iter().enumerate() {
        custom_by_section[custom.section] = Some(index);
    }
    let data_base = o.code.len();
    let global_base = data_base + o.data.len();
    let custom_base = global_base + o.defined_globals.len();
    let mut decoded = Vec::new();
    let mut seen_targets = vec![false; sections.len()];
    let mut disjoint = true;
    let mut extra_runs: Vec<(usize, std::ops::Range<usize>)> = Vec::new();
    for bytes in relocations {
        let mut s = Reader::new(bytes);
        let target = s.u32()? as usize;
        let section = *sections
            .get(target)
            .context("invalid relocation section index")?;
        let custom = custom_by_section.get(target).copied().flatten();
        if section == 0 && custom.is_none() {
            continue;
        }
        ensure!(
            matches!(section, 0 | 6 | 10 | 11),
            "invalid relocation target"
        );
        // The target section is constant for this entire relocation list.
        let (base, chunks): (usize, &mut [Chunk]) = if let Some(index) = custom {
            (
                custom_base + index,
                std::slice::from_mut(&mut o.custom[index].chunk),
            )
        } else if section == 6 {
            (global_base, &mut o.defined_globals)
        } else if section == 10 {
            (0, &mut o.code)
        } else {
            (data_base, &mut o.data)
        };
        // A monotonic list proves disjointness while its bounds are hot.
        // Repeated target sections and unordered records keep the general
        // per-chunk check below, including its diagnostic precedence.
        disjoint &= !std::mem::replace(&mut seen_targets[target], true);
        let mut previous_end = 0;
        let mut last_chunk: Option<(usize, usize, usize)> = None;
        let count = s.u32()? as usize;
        // Every record needs at least kind, offset and index bytes. Do not
        // let an unchecked declared count request an enormous allocation.
        decoded.reserve(count.min((s.bytes.len() - s.pos) / 3));
        for _ in 0..count {
            let kind = s.byte()?;
            ensure!(kind <= 27, "unsupported WebAssembly relocation {kind}");
            let offset = s.u32()? as usize;
            let index = s.u32()? as usize;
            let addend = if matches!(kind, 3..=5 | 8 | 9 | 11 | 21 | 23) {
                i64::from(s.i32()?)
            } else if matches!(kind, 14..=17 | 22 | 25 | 27) {
                s.i64()?
            } else {
                0
            };
            if kind == 6 {
                ensure!(index < o.type_info.len(), "invalid relocation type index");
                o.custom_type_relocs |= section == 0;
            } else {
                let sym = o
                    .symbols
                    .get(index)
                    .context("invalid relocation symbol index")?;
                let expected = match kind {
                    0..=2 | 8 | 12 | 18 | 19 | 22 | 24 | 26 => 0,
                    3..=5 | 11 | 14..=17 | 21 | 23 | 25 | 27 => 1,
                    7 | 13 => 2,
                    20 => 5,
                    10 => 4,
                    9 => 3,
                    _ => unreachable!(),
                };
                ensure!(
                    sym.kind == expected || (matches!(kind, 7 | 13) && matches!(sym.kind, 0 | 1)),
                    "relocation/symbol kind mismatch"
                );
            }
            let width = Reloc::width_for(kind);
            let end = offset
                .checked_add(width)
                .context("relocation offset overflow")?;
            disjoint &= previous_end <= offset;
            previous_end = end;
            // Relocations usually cluster within a function or segment.
            // Reuse its checked range or the adjacent chunk's range before
            // binary search. Compiler output commonly advances one body
            // at a time; arbitrary order and skipped bodies still work.
            let chunk = match last_chunk {
                Some((index, start, limit)) if start <= offset && end <= limit => index,
                previous => {
                    let chunk = previous
                        .filter(|_| section == 10)
                        .and_then(|(index, _, _)| {
                            let next = index + 1;
                            let c = chunks.get(next)?;
                            (c.start as usize <= offset && end <= c.start as usize + c.bytes.len())
                                .then_some(next)
                        })
                        .or_else(|| {
                            chunks
                                .partition_point(|c| c.start as usize <= offset)
                                .checked_sub(1)
                                .filter(|&index| {
                                    end <= chunks[index].start as usize + chunks[index].bytes.len()
                                })
                        })
                        .context("relocation outside function/data body")?;
                    let c = &chunks[chunk];
                    last_chunk = Some((chunk, c.start as usize, c.start as usize + c.bytes.len()));
                    chunk
                }
            };
            let c = &mut chunks[chunk];
            // Alignment uses at most six bits, even for memory64. Retain
            // this classification in the same byte for later layout scans.
            if matches!(kind, 1 | 2 | 7 | 12 | 13 | 18 | 19 | 24) {
                c.alignment_and_flags |= 0x80;
            }
            let offset = offset - c.start as usize;
            // A valid ref.func operand is relocated just after opcode 0xd2.
            // Classify it while its field is hot, avoiding another code scan
            // for ordinary objects that only make direct calls.
            if section == 10 && kind == 0 && offset != 0 && c.bytes[offset - 1] == 0xd2 {
                o.code_ref_funcs = true;
            }
            if width == 5 || width == 10 {
                let field = &c.bytes[offset..offset + width];
                ensure!(
                    field[..width - 1].iter().all(|b| b & 128 != 0) && field[width - 1] & 128 == 0,
                    "relocation requires padded LEB128"
                );
            }
            let position = decoded.len();
            if c.relocs.is_empty() {
                c.relocs = position..position + 1;
            } else if c.relocs.end == position {
                c.relocs.end += 1;
            } else if let Some((key, range)) = extra_runs.last_mut()
                && *key == base + chunk
                && range.end == position
            {
                range.end += 1;
            } else {
                extra_runs.push((base + chunk, position..position + 1));
            }
            // Both section-relative positions are ULEB32; the checked
            // containing range above proves start <= offset. Their
            // difference therefore retains the encoded u32 domain.
            let Some(record) = R::encode(kind, offset as u32, index as u32, addend) else {
                return Ok(false);
            };
            decoded.push(record);
        }
        s.finish()?;
    }
    // Ordinary chunks already have ranges into the final allocation.
    // Only inputs that revisit a chunk need regrouping. Sort runs, rather
    // than individual relocations, preserving original per-chunk order.
    if !extra_runs.is_empty() {
        let mut runs: Vec<_> = o
            .code
            .iter()
            .chain(&o.data)
            .chain(&o.defined_globals)
            .chain(o.custom.iter().map(|custom| &custom.chunk))
            .enumerate()
            .filter(|(_, chunk)| !chunk.relocs.is_empty())
            .map(|(index, chunk)| (index, chunk.relocs.clone()))
            .collect();
        runs.extend(extra_runs);
        runs.sort_by_key(|(index, _)| *index);
        let mut ordered_ranges = Vec::with_capacity(runs.len());
        let mut position = 0;
        let mut runs = runs.into_iter().peekable();
        for (index, chunk) in o
            .code
            .iter_mut()
            .chain(&mut o.data)
            .chain(&mut o.defined_globals)
            .chain(o.custom.iter_mut().map(|custom| &mut custom.chunk))
            .enumerate()
        {
            let start = position;
            while runs.peek().is_some_and(|(key, _)| *key == index) {
                let (_, range) = runs.next().unwrap();
                position += range.len();
                ordered_ranges.push(range);
            }
            chunk.relocs = start..position;
        }
        debug_assert!(runs.next().is_none());
        debug_assert_eq!(position, decoded.len());
        let mut regrouped = Vec::with_capacity(decoded.len());
        for range in ordered_ranges {
            regrouped.extend_from_slice(&decoded[range]);
        }
        decoded = regrouped;
    }
    o.relocations = R::finish(decoded);
    if disjoint {
        return Ok(true);
    }
    // Preserve input relocation order, but validate overlap in offset
    // order. Large C++ debug sections can have thousands of relocations;
    // rescanning every earlier relocation for each one is quadratic.
    for chunk in o
        .code
        .iter()
        .chain(&o.data)
        .chain(&o.defined_globals)
        .chain(o.custom.iter().map(|custom| &custom.chunk))
    {
        // Compiler-produced relocations are normally already ordered.
        // Prove disjointness directly without allocating/sorting a second
        // range list; unordered inputs still take the general path below.
        let mut previous_end = 0;
        if o.relocs(chunk).into_iter().all(|rel| {
            let disjoint = previous_end <= rel.offset;
            previous_end = rel.offset + rel.width();
            disjoint
        }) {
            continue;
        }
        let mut ranges: Vec<_> = o
            .relocs(chunk)
            .iter()
            .map(|reloc| (reloc.offset, reloc.offset + reloc.width()))
            .collect();
        ranges.sort_unstable();
        ensure!(
            ranges.windows(2).all(|pair| pair[0].1 <= pair[1].0),
            "overlapping relocations"
        );
    }
    Ok(true)
}
