//! What a patch proof compares between an object's cached and current
//! bytes. A patch may change only function bodies and data payloads,
//! outside their relocated fields; everything else must hash the same.

use bald_input_fingerprint::probe_hash;
use bald_wasm_object::object::{Chunk, Object};

/// Every byte of the object but its code and data contents: the types,
/// imports, symbols, data relocations, segment headers and custom sections,
/// the size of every data payload, and the number of functions. Equal
/// structures mean equal resolution, liveness and data layout. The code
/// section and its relocations are left to [`relocations`] per function,
/// since a body's size moves every later function's relocation offsets.
/// Zero when the object cannot be patched.
pub fn structure(object: &Object<'_>) -> u64 {
    // Validated typed-reference operands have explicit type relocations.
    // Equal type metadata proves their saved output values remain valid.
    if object.file.is_empty() {
        return 0;
    }
    let data = object.file;
    let Some(code) = code_sections(data) else {
        return 0;
    };
    let base = data.as_ptr() as usize;
    let mut ranges: Vec<(usize, usize, bool)> = code.iter().map(|&(a, b)| (a, b, false)).collect();
    for chunk in object.data.iter().filter(|chunk| !chunk.bytes.is_empty()) {
        let start = (chunk.bytes.as_ptr() as usize).wrapping_sub(base);
        let end = start.wrapping_add(chunk.bytes.len());
        if start > data.len() || end > data.len() || end < start {
            return 0;
        }
        ranges.push((start, end, true));
    }
    ranges.sort_unstable();
    let mut hash = probe_hash(&(object.code.len() as u64).to_le_bytes());
    let mut at = 0;
    for (start, end, sized) in ranges {
        if start < at {
            return 0;
        }
        hash = mix(hash, probe_hash(&data[at..start]));
        if sized {
            hash = mix(hash, (end - start) as u64);
        }
        at = end;
    }
    mix(hash, probe_hash(&data[at..])).max(1)
}

/// The byte ranges of the code section and of the custom section holding
/// its relocations, whole; `None` for a malformed module.
fn code_sections(data: &[u8]) -> Option<Vec<(usize, usize)>> {
    let mut at = 8;
    let mut index = 0u64;
    let mut code = None;
    let mut ranges = Vec::new();
    let uleb = |at: &mut usize| -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..35).step_by(7) {
            let byte = *data.get(*at)?;
            *at += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    };
    while at < data.len() {
        let start = at;
        let id = data[at];
        at += 1;
        let size = usize::try_from(uleb(&mut at)?).ok()?;
        let payload = at;
        let end = payload.checked_add(size).filter(|&end| end <= data.len())?;
        if id == 10 {
            code = Some(index);
            ranges.push((start, end));
        } else if id == 0 {
            let mut cursor = payload;
            let len = usize::try_from(uleb(&mut cursor)?).ok()?;
            let name = data.get(cursor..cursor.checked_add(len)?)?;
            cursor += len;
            if name.starts_with(b"reloc.") && cursor < end && Some(uleb(&mut cursor)?) == code {
                ranges.push((start, end));
            }
        }
        index += 1;
        at = end;
    }
    Some(ranges)
}

/// A function's relocations without their offsets: kind, symbol and
/// addend, in order. Equal for a body that only moved them.
pub fn relocations(object: &Object<'_>, chunk: &Chunk<'_>) -> u64 {
    let mut hash = 0x9E37_79B9_7F4A_7C15u64;
    for relocation in object.relocs(chunk).iter() {
        // Hash the tuple before combining it: two edited 64-bit addends
        // can otherwise cancel exactly in the reversible multiply-xor chain.
        let mut tuple = [0; 16];
        tuple[..4].copy_from_slice(&u32::from(relocation.kind).to_le_bytes());
        tuple[4..8].copy_from_slice(&relocation.index.to_le_bytes());
        tuple[8..].copy_from_slice(&relocation.addend.to_le_bytes());
        hash = mix(hash, probe_hash(&tuple));
    }
    hash
}

/// Function-index relocations also classify declarations as directly called,
/// even in collected code. Other dead-code edges do not affect selection.
pub fn direct_call_relocations(object: &Object<'_>, chunk: &Chunk<'_>) -> u64 {
    let mut hash = 0;
    object
        .relocs(chunk)
        .each_of_kind(0, |index| hash = mix(hash, u64::from(index) + 1));
    hash
}

/// Relocated values and runtime-segment bindings in instruction order. A new
/// segment edge can change liveness, even when its operand has the same width.
pub fn code_relocations(object: &Object<'_>, ci: usize, chunk: &Chunk<'_>) -> u64 {
    let mut hash = relocations(object, chunk);
    for refs in [&object.code_data_refs, &object.code_element_refs] {
        let refs = refs.get(ci).map_or(&[][..], Vec::as_slice);
        hash = mix(hash, refs.len() as u64);
        for &(_, index) in refs {
            hash = mix(hash, index as u64);
        }
    }
    hash
}

/// Each of a function's relocations' offset in it, in order.
pub fn offsets(object: &Object<'_>, chunk: &Chunk<'_>) -> Vec<u32> {
    (object.relocs(chunk).iter())
        .map(|relocation| relocation.offset as u32)
        .collect()
}

/// Whether the link pads this object's function bodies to their
/// [`slot`]s: under `--incremental`, when none of its code has segment
/// indices to renumber.
pub fn padded(object: &Object<'_>, incremental: bool) -> bool {
    incremental
        && object
            .code_data_refs
            .iter()
            .take(object.code.len())
            .all(Vec::is_empty)
        && object
            .code_element_refs
            .iter()
            .take(object.code.len())
            .all(Vec::is_empty)
}

/// [`structure`], whether the object's bodies are [`padded`], and whether
/// its code needs function declarations. A patch cannot change these without
/// moving bodies or rebuilding the element section. Imported-memory links
/// also prove raw zero-fill classification where relocations can obscure it.
pub fn structure_for(object: &Object<'_>, opts: &bald_wasm_options::Options) -> u64 {
    match structure(object) {
        0 => 0,
        structure => {
            let mut structure = mix(
                structure,
                1 + u64::from(padded(object, opts.incremental && !opts.relocatable))
                    + 2 * u64::from(object.code_ref_funcs),
            );
            if !opts.relocatable
                && opts.import_memory.is_some()
                && !opts.emit_relocs
                && !opts.shared_memory
            {
                // Imported-memory initializer planning reads raw BSS bytes,
                // before relocations make an otherwise zero payload nonzero.
                // Prove this separately from the emitted segment's zero test.
                for (di, chunk) in object.data.iter().enumerate() {
                    if !chunk.relocs.is_empty()
                        && !object.runtime_data(di)
                        && object.data_names[di].starts_with(".bss")
                    {
                        structure = mix(structure, u64::from(chunk.bytes.iter().all(|&b| b == 0)));
                    }
                }
            }
            structure.max(1)
        }
    }
}

/// The output span a body of `len` bytes gets under `--incremental`: half
/// as much again plus 24 bytes, rounded up a 1-1.5-2 ladder from 32, so that
/// it can grow in place. The padding is `nop`s before its `end`. A body
/// keeps its place while its new length rounds to the same rung.
pub fn slot(len: u64) -> u64 {
    let need = len + len / 2 + 24;
    let mut rung = 32u64;
    loop {
        if rung >= need {
            return rung;
        }
        if rung + rung / 2 >= need {
            return rung + rung / 2;
        }
        rung *= 2;
    }
}

/// A fixed chunk's bytes and relocations, all of which reach the output.
pub fn content(object: &Object<'_>, chunk: &Chunk<'_>) -> u64 {
    let mut hash = probe_hash(chunk.bytes);
    for relocation in object.relocs(chunk).iter() {
        hash = mix(hash, relocation.offset as u64);
    }
    mix(hash, relocations(object, chunk))
}

/// The chunk-relative byte ranges the linker writes: its relocated fields.
/// Their bytes in the output are what the link made of each relocation,
/// whatever the object held there.
pub fn windows(object: &Object<'_>, chunk: &Chunk<'_>, partial: bool) -> Vec<(usize, usize)> {
    let mut windows: Vec<(usize, usize)> = (object.relocs(chunk).iter())
        .filter(|r| !partial || !r.preserves_partial_field())
        .map(|relocation| (relocation.offset, relocation.offset + relocation.width()))
        .collect();
    windows.sort_unstable();
    windows
}

/// Whether a code chunk's bytes reach the output verbatim, apart from
/// relocated fields: data and element segment indices are renumbered.
pub fn plain_code(object: &Object<'_>, index: usize) -> bool {
    object.code_data_refs.get(index).is_none_or(Vec::is_empty)
        && object
            .code_element_refs
            .get(index)
            .is_none_or(Vec::is_empty)
}

/// What selecting a lazy member reads: the names it defines. A member the
/// link left out stays out while these are unchanged.
pub fn definitions(name: &str, data: &[u8]) -> u64 {
    let Ok(lazy) = bald_wasm_archive::archive::Lazy::new(name, data) else {
        return u64::MAX;
    };
    let mut hash = 0x243F_6A88_85A3_08D3u64;
    for definition in lazy.definitions() {
        hash = mix(hash, probe_hash(definition.as_bytes()));
    }
    hash
}

fn mix(hash: u64, value: u64) -> u64 {
    (hash ^ value)
        .wrapping_mul(0x0000_0100_0000_01B3)
        .rotate_left(29)
}
