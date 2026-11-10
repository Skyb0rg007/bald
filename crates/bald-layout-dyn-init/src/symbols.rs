//! Local dynamic-symbol prefix for load-bias relocations that have no RELATIVE form.
use bald_input_types::DynamicSymbolId;
use bald_layout_types::{DynamicMetadata, DynamicSymbolHash, DynsymMap};

/// Reserve index one before global symbols. Existing indices must move
/// together: relocations, aliases, version rows and both hash tables.
#[cold]
pub fn prefix_load_bias(metadata: &mut DynamicMetadata) {
    let shift = |index: &mut DynamicSymbolId| {
        if index.get() != 0 {
            *index = DynamicSymbolId::from_usize_unchecked(index.index() + 1);
        }
    };
    match &mut metadata.dynsym_map {
        DynsymMap::Sparse(map) => map.values_mut().for_each(shift),
        DynsymMap::Dense(map) => map.iter_mut().for_each(shift),
    }
    for alias in &mut metadata.copy_aliases {
        shift(&mut alias.index);
    }
    for (index, _) in &mut metadata.sparc_registers {
        shift(index);
    }
    shift(&mut metadata.gnu_hash_symoffset);
    if !metadata.dynsym_hashes.is_empty() {
        metadata.dynsym_hashes.insert(0, DynamicSymbolHash { elf: 0, gnu: 5381 });
    }
    if !metadata.versym.is_empty() {
        metadata.versym.insert(1, 0);
    }
    metadata.unaligned_base = Some(DynamicSymbolId::from_u32(1));
}
