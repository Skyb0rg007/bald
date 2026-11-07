//! Native archive demand follows the bitcode file's serialized linker-symbol order.
use bald_llvm_irsymtab::SymbolKind;

/// Supported tables contain global linker names with target decoration applied.
/// Fall back to LLVM reconstruction when this reader cannot interpret the table.
pub fn ordered(bytes: &[u8]) -> Option<Vec<(&[u8], i16, u32)>> {
    Some(
        bald_llvm_irsymtab::linker_symbols(bytes)?
            .into_iter()
            .map(|(name, kind)| {
                let section = match kind {
                    SymbolKind::Undefined | SymbolKind::WeakUndefined | SymbolKind::Common => 0,
                    SymbolKind::Defined | SymbolKind::WeakDefined => 1,
                };
                (name, section, u32::from(kind == SymbolKind::Common))
            })
            .collect(),
    )
}
