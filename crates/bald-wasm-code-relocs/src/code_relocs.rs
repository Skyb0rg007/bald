use crate::types::*;
use anyhow::{Context, Result, ensure};
use hashbrown::HashMap;
use wasm_encoder::reencode::Reencode;
pub fn check_code_relocations(object: &mut crate::object::Object<'_>) -> Result<()> {
    let mut code_data_refs = Vec::new();
    let mut code_element_refs = Vec::new();
    for chunk in &object.code {
        let mut data_refs = Vec::new();
        let mut element_refs = Vec::new();
        let relocs: HashMap<_, _> = object.relocs(chunk).iter().map(|r| (r.offset, r)).collect();
        let checked = std::cell::Cell::new(0usize);
        let check = |r: &mut wasmparser::BinaryReader<'_>, signed: bool| -> Result<()> {
            let start = r.original_position() as usize;
            let index = if signed {
                r.read_var_s33()?
            } else {
                i64::from(r.read_var_u32()?)
            };
            if index < 0 {
                return Ok(());
            }
            checked.set(checked.get() + 1);
            ensure!(
                index < object.type_info.len() as i64,
                "invalid code type index {index}"
            );
            let reloc = relocs.get(&start).context("GC/typed-reference code type index requires a padded R_WASM_TYPE_INDEX_LEB relocation")?;
            ensure!(
                reloc.kind == 6
                    && reloc.index() == index as usize
                    && r.original_position() as usize - start == 5,
                "code type index and relocation disagree"
            );
            Ok(())
        };
        let check_value = |r: &mut wasmparser::BinaryReader<'_>| -> Result<()> {
            let mut heap = r.clone();
            let _: wasmparser::ValType = r.read()?;
            if matches!(heap.read_u8()?, 0x63 | 0x64) {
                check(&mut heap, true)?;
            }
            Ok(())
        };
        let mut r = wasmparser::BinaryReader::new(chunk.bytes, 0);
        for _ in 0..r.read_var_u32()? {
            r.read_var_u32()?;
            check_value(&mut r)?;
        }
        let body = wasmparser::FunctionBody::new(wasmparser::BinaryReader::new(chunk.bytes, 0));
        let mut ops = body.get_operators_reader()?;
        while !ops.eof() {
            let (op, start) = ops.read_with_offset()?;
            checked.set(0);
            let mut expected = 0;
            Remap(|i| {
                expected += 1;
                Ok(i)
            })
            .instruction(op)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let mut r = wasmparser::BinaryReader::new(&chunk.bytes[start as usize..], start);
            match r.read_u8()? {
                0x02 | 0x03 | 0x04 | 0x06 | 0x1f => {
                    if matches!(r.clone().read_u8()?, 0x63 | 0x64) {
                        check_value(&mut r)?;
                    } else {
                        check(&mut r, true)?;
                    }
                }
                0x11 | 0x13 | 0x14 | 0x15 => check(&mut r, false)?,
                0x1c => {
                    for _ in 0..r.read_var_u32()? {
                        check_value(&mut r)?;
                    }
                }
                0xd0 => check(&mut r, true)?,
                0xd2 => {
                    let offset = r.original_position() as usize;
                    let index = r.read_var_u32()?;
                    let reloc = relocs
                        .get(&offset)
                        .context("ref.func requires a function-index relocation")?;
                    ensure!(
                        reloc.kind == 0 && object.symbols[reloc.index()].index == index,
                        "ref.func and relocation disagree"
                    );
                }
                0xfb => match r.read_var_u32()? {
                    0..=8 | 11..=14 | 16 => check(&mut r, false)?,
                    17 => {
                        check(&mut r, false)?;
                        check(&mut r, false)?;
                    }
                    20..=23 => check(&mut r, true)?,
                    24 | 25 => {
                        r.read_u8()?; // cast flags
                        r.read_var_u32()?; // branch depth
                        check(&mut r, true)?;
                        check(&mut r, true)?;
                    }
                    9 | 18 => {
                        check(&mut r, false)?;
                        check_segment_index(object, chunk, &mut r, &mut data_refs, false)?;
                    }
                    10 | 19 => {
                        check(&mut r, false)?;
                        check_segment_index(object, chunk, &mut r, &mut element_refs, true)?;
                    }
                    _ => {}
                },
                0xfc => match r.read_var_u32()? {
                    8 | 9 => check_segment_index(object, chunk, &mut r, &mut data_refs, false)?,
                    12 => {
                        check_segment_index(object, chunk, &mut r, &mut element_refs, true)?;
                        let offset = r.original_position() as usize;
                        let index = r.read_var_u32()?;
                        let reloc = relocs
                            .get(&offset)
                            .context("table.init requires a padded table-number relocation")?;
                        ensure!(
                            reloc.kind == 20
                                && object.symbols[reloc.index()].index == index
                                && r.original_position() as usize - offset == 5,
                            "table.init table index and relocation disagree"
                        );
                    }
                    13 => check_segment_index(object, chunk, &mut r, &mut element_refs, true)?,
                    _ => {}
                },
                _ => {}
            }
            ensure!(
                expected == checked.get(),
                "unsupported type-bearing instruction in GC object"
            );
        }
        code_data_refs.push(data_refs);
        code_element_refs.push(element_refs);
    }
    object.code_data_refs = code_data_refs;
    object.code_element_refs = code_element_refs;
    Ok(())
}

fn check_segment_index(
    object: &crate::object::Object<'_>,
    chunk: &crate::object::Chunk<'_>,
    reader: &mut wasmparser::BinaryReader<'_>,
    refs: &mut Vec<(usize, usize)>,
    element: bool,
) -> Result<()> {
    let kind = if element { "element" } else { "data" };
    let start = reader.original_position() as usize;
    let index = reader.read_var_u32()? as usize;
    ensure!(
        index
            < if element {
                object.elements.len()
            } else {
                object.data.len()
            },
        "invalid runtime {kind} segment index"
    );
    ensure!(
        if element {
            object.elements[index].is_some()
        } else {
            object.runtime_data(index)
        },
        "runtime {kind} indices require passive {kind} segments"
    );
    let end = reader.original_position() as usize;
    ensure!(
        !object
            .relocs(chunk)
            .iter()
            .any(|r| r.offset < end && start < r.offset + r.width()),
        "runtime {kind} index overlaps a relocation"
    );
    refs.push((start, index));
    Ok(())
}
