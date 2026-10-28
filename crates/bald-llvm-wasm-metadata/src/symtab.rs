//! Checked reader for LLVM's serialized IRSymtab storage layout.
//! This is LLVM's existing format number, not a Bald protocol version.
use crate::wasm_metadata::Metadata;
use anyhow::{ensure, Result};
use bald_llvm_irsymtab::{has_symbol_layout, range, word};
use bald_llvm_lto_types::ModuleMetadata;
use std::borrow::Cow;

fn compatible(table: &[u8], strings: &[u8], producer: &[u8], modules: usize) -> Result<bool> {
    // Unknown or missing layouts and producers must go through LLVM's upgrade
    // path. Never infer symbol order from a table produced by another runtime.
    if !has_symbol_layout(table) {
        return Ok(false);
    }
    let Ok(actual_producer) = range(table, 4, strings, 1) else {
        return Ok(false);
    };
    Ok(actual_producer == producer && word(table, 16)? == modules)
}

/// Runtime hints need every name, including format-specific intrinsic entries
/// deliberately excluded from linker resolution metadata.
pub(super) fn names<'a>(
    table: &[u8],
    strings: &'a [u8],
    producer: &[u8],
    modules: usize,
) -> Result<Option<Vec<&'a [u8]>>> {
    if !compatible(table, strings, producer, modules)? {
        return Ok(None);
    }
    let symbols = range(table, 28, table, 24)?;
    symbols
        .as_chunks::<24>()
        .0
        .iter()
        .map(|symbol| range(symbol, 0, strings, 1))
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

pub(super) fn read<'a>(
    table: &[u8],
    strings: &'a [u8],
    producer: &[u8],
    modules: usize,
) -> Result<Option<Metadata<'a>>> {
    if !compatible(table, strings, producer, modules)? {
        return Ok(None);
    }
    let module_records = range(table, 12, table, 12)?;
    let symbols = range(table, 28, table, 24)?;
    let triple = range(table, 44, strings, 1)?;
    ensure!(!triple.is_empty(), "missing Wasm metadata target triple");
    let mut metadata = ModuleMetadata {
        adapter_symbols_ordered: true,
        triple: triple.to_vec(),
        linker_options: vec![],
        symbols: vec![],
    };
    for module in module_records.as_chunks::<12>().0 {
        let begin = word(module, 0)?;
        let end = word(module, 4)?;
        ensure!(
            begin <= end && end <= symbols.len() / 24,
            "invalid LLVM module symbol range"
        );
        for symbol in symbols[begin * 24..end * 24].as_chunks::<24>().0 {
            let flags = word(symbol, 20)? as u32;
            // LLVM storage::Symbol::FlagBits: visibility=0..1, undefined=3,
            // weak=4, common=5, global=10, format-specific=11.
            if flags & (1 << 10) == 0 || flags & (1 << 11) != 0 {
                continue;
            }
            let name = range(symbol, 0, strings, 1)?;
            let weak = flags & (1 << 4) != 0;
            let attributes = if flags & (1 << 3) != 0 {
                if weak {
                    0x500
                } else {
                    0x400
                }
            } else {
                let definition = if flags & (1 << 5) != 0 {
                    0x200
                } else if weak {
                    0x300
                } else {
                    0x100
                };
                let visibility = match flags & 3 {
                    0 => 0x1800,
                    1 => 0x1000,
                    2 => 0x2000,
                    _ => anyhow::bail!("invalid LLVM symbol visibility"),
                };
                definition | visibility
            };
            metadata.symbols.push((
                Cow::Borrowed(name),
                attributes
                    | if word(symbol, 16)? != u32::MAX as usize {
                        crate::wasm_metadata::COMDAT
                    } else {
                        0
                    },
            ));
        }
    }
    Ok(Some(metadata))
}

#[cfg(test)]
mod tests;
