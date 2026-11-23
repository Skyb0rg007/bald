//! LLD's input-order history of COFF common allocations.
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::{FxHashMap, FxHashSet};
pub type Chunk<'a> = (&'a [u8], u64, u64, bool);

// LLD retains every common chunk that prevailed when it was read, even
// after a larger common or a real definition supersedes its public name.
pub fn collect<'a>(
    objects: &'a [CoffObject<'a>],
    placements: &[Vec<bald_pe_write_plan::Placement>],
    max_align: u64,
) -> Vec<Chunk<'a>> {
    if !objects.iter().any(|o| o.symbols.iter().any(|s| s.common_size().is_some())) {
        return Vec::new();
    }
    // Only names some object makes COMMON matter: hashing every strong name
    // serially cost Godot 43 ms. Each object's relevant symbols, in order.
    let common: FxHashSet<&[u8]> = (objects.iter())
        .flat_map(|object| {
            (object.symbols.iter())
                .filter(|s| s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.common_size().is_some())
                .map(|s| object.symbol_name(s))
        })
        .collect();
    let relevant: Vec<Vec<&bald_coff_types::Symbol>> = (objects.par_iter())
        .map(|object| {
            (object.symbols.iter())
                .filter(|s| s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && common.contains(object.symbol_name(s)))
                .collect()
        })
        .collect();
    let mut chunks: Vec<(&[u8], u64, u64, bool)> = Vec::new();
    let mut active: FxHashMap<&[u8], usize> = FxHashMap::default();
    let mut strong = FxHashSet::default();
    for (oi, object) in objects.iter().enumerate() {
        for &symbol in &relevant[oi] {
            let name = object.symbol_name(symbol);
            if let Some(size) = symbol.common_size() {
                let size = u64::from(size);
                if strong.contains(name) || active.get(name).is_some_and(|&i| chunks[i].1 >= size) {
                    continue;
                }
                if let Some(old) = active.insert(name, chunks.len()) {
                    chunks[old].3 = false;
                }
                chunks.push((name, size, size.next_power_of_two().clamp(1, max_align), true));
            } else if symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                || symbol.section_number > 0 && !placements[oi][symbol.section_number as usize - 1].dropped
            {
                strong.insert(name);
                if let Some(old) = active.remove(name) {
                    chunks[old].3 = false;
                }
            }
        }
    }
    chunks
}
