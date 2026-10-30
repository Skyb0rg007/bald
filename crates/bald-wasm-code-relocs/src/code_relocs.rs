use anyhow::{Context, Result, ensure};
use bald_wasm_instructions::{Kind, Operand};
use bald_wasm_object::object::relocations::Relocs;
use bald_wasm_object::object::{Chunk, Object, Reloc};
use hashbrown::HashMap;

pub fn check_code_relocations(object: &mut Object<'_>) -> Result<()> {
    let mut code_data_refs = Vec::new();
    let mut code_element_refs = Vec::new();
    for chunk in &object.code {
        let mut data_refs = Vec::new();
        let mut element_refs = Vec::new();
        let rows = object.relocs(chunk);
        // Ordinary direct calls need no operand lookup. Defer the per-body
        // map until the scanner reports an operand that queries it.
        let relocs = std::cell::OnceCell::new();
        bald_wasm_instructions::scan(chunk.bytes, |operand| {
            let Operand {
                kind,
                start,
                end,
                index,
            } = operand;
            let relocs = relocs.get_or_init(|| {
                rows.iter()
                    .map(|r| (r.offset, r))
                    .collect::<HashMap<_, _>>()
            });
            match kind {
                Kind::TableUse => {}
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
                Kind::Data => {
                    check_segment_index(object, chunk, relocs, operand, &mut data_refs, false)?
                }
                Kind::Element => {
                    check_segment_index(object, chunk, relocs, operand, &mut element_refs, true)?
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
    relocs: &HashMap<usize, Reloc>,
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
        !overlaps(object.relocs(chunk), relocs, start, end),
        "runtime {kind} index overlaps a relocation"
    );
    refs.push((start, index));
    Ok(())
}

#[inline]
fn overlaps(rows: Relocs<'_>, indexed: &HashMap<usize, Reloc>, start: usize, end: usize) -> bool {
    // Small tables keep their linear scan. Duplicate starts are rejected by
    // parsing, but preserve the scan's behavior for synthesized objects too.
    if rows.iter().len() <= 128 || indexed.len() != rows.iter().len() {
        return rows
            .iter()
            .any(|r| r.offset < end && start < r.offset + r.width());
    }
    // Relocation fields are at most ten bytes wide. Reuse the map already
    // built for type/function operands, probing only starts that can overlap.
    // A segment-index operand is at most five bytes, so at most 14 probes.
    (start.saturating_sub(9)..end).any(|offset| {
        indexed
            .get(&offset)
            .is_some_and(|r| start < offset + r.width())
    })
}

#[cfg(test)]
mod tests;
