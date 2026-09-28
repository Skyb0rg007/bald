use anyhow::{Context, Result, ensure};
use bald_wasm_instructions::{Kind, Operand};
use bald_wasm_object::object::{Chunk, Object};
use hashbrown::HashMap;

pub fn check_code_relocations(object: &mut Object<'_>) -> Result<()> {
    let mut code_data_refs = Vec::new();
    let mut code_element_refs = Vec::new();
    for chunk in &object.code {
        let mut data_refs = Vec::new();
        let mut element_refs = Vec::new();
        let relocs: HashMap<_, _> = object.relocs(chunk).iter().map(|r| (r.offset, r)).collect();
        bald_wasm_instructions::scan(chunk.bytes, |operand| {
            let Operand {
                kind,
                start,
                end,
                index,
            } = operand;
            match kind {
                Kind::Type => {
                    ensure!(
                        (index as usize) < object.type_info.len(),
                        "invalid code type index {index}"
                    );
                    let reloc = relocs.get(&start).context("GC/typed-reference code type index requires a padded R_WASM_TYPE_INDEX_LEB relocation")?;
                    ensure!(
                        reloc.kind == 6 && reloc.index() == index as usize && end - start == 5,
                        "code type index and relocation disagree"
                    );
                }
                Kind::Function | Kind::Table => {
                    let table = kind == Kind::Table;
                    let reloc = relocs.get(&start).context(if table {
                        "table.init requires a padded table-number relocation"
                    } else {
                        "ref.func requires a function-index relocation"
                    })?;
                    ensure!(
                        reloc.kind == if table { 20 } else { 0 }
                            && object.symbols[reloc.index()].index == index
                            && (!table || end - start == 5),
                        "{} and relocation disagree",
                        if table {
                            "table.init table index"
                        } else {
                            "ref.func"
                        }
                    );
                }
                Kind::Data => check_segment_index(object, chunk, operand, &mut data_refs, false)?,
                Kind::Element => {
                    check_segment_index(object, chunk, operand, &mut element_refs, true)?
                }
            }
            Ok(())
        })?;
        code_data_refs.push(data_refs);
        code_element_refs.push(element_refs);
    }
    object.code_data_refs = code_data_refs;
    object.code_element_refs = code_element_refs;
    Ok(())
}

fn check_segment_index(
    object: &Object<'_>,
    chunk: &Chunk<'_>,
    operand: Operand,
    refs: &mut Vec<(usize, usize)>,
    element: bool,
) -> Result<()> {
    let kind = if element { "element" } else { "data" };
    let start = operand.start;
    let index = operand.index as usize;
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
    let end = operand.end;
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
