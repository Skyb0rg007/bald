use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, SymbolId};
use rayon::iter::{IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::{FxHashMap, FxHashSet};

/// lld-link's duplicate weak definitions, without `/lld-allow-duplicate-weak`
/// (outside its MinGW mode): a name two objects give weak definitions
/// (weak externals) with different fallbacks, and no strong definition, is
/// a duplicate symbol, as GCC's `.weak.<name>.<other>` fallbacks make it.
pub fn definitions(objects: &[CoffObject<'_>], live: impl Fn(usize, usize) -> bool + Sync) -> Vec<String> {
    #[derive(PartialEq)]
    enum Target<'a> {
        External(&'a [u8]),
        Local(*const bald_coff_types::Symbol),
    }
    let is_weak =
        |symbol: &bald_coff_types::Symbol| symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL;
    // Only names with a weak definition are looked up below: a large link has
    // millions of strong names, which hashed serially cost Godot 40 ms.
    // Each object's weak externals, found once in parallel; the ordered pass
    // below visits only these instead of every symbol again.
    let weak_by_object: Vec<Vec<usize>> = (objects.par_iter())
        .map(|object| (object.symbols.iter().enumerate()).filter(|(_, s)| is_weak(s)).map(|(i, _)| i).collect())
        .collect();
    let weak: FxHashSet<&[u8]> = (objects.iter().zip(&weak_by_object))
        .flat_map(|(object, indices)| indices.iter().map(|&i| object.symbol_name(&object.symbols[i])))
        .collect();
    if weak.is_empty() {
        return Vec::new();
    }
    let strong_by_object: Vec<Vec<&[u8]>> = (objects.par_iter().enumerate())
        .map(|(oi, object)| {
            (object.symbols.iter())
                .filter(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                            || symbol.common_size().is_some()
                            || symbol.section_number > 0 && live(oi, symbol.section_number as usize - 1))
                })
                .map(|symbol| object.symbol_name(symbol))
                .filter(|name| weak.contains(name))
                .collect()
        })
        .collect();
    let mut first = FxHashMap::default();
    let mut strong = FxHashSet::default();
    let mut duplicates = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        // Ordinary definitions in this object precede its weak aux records;
        // definitions in later objects cannot undo an existing duplicate.
        strong.extend(strong_by_object[oi].iter().copied());
        for &index in &weak_by_object[oi] {
            let symbol = &object.symbols[index];
            let Some((id, search)) = object.weak_external(SymbolId::from_usize_unchecked(index)) else {
                continue;
            };
            if search == bald_coff_types::IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY {
                continue;
            }
            let Some(fallback) = object.symbols.get(id.index()) else {
                continue;
            };
            let target = if fallback.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
                Target::External(object.symbol_name(fallback))
            } else {
                Target::Local(fallback as *const _)
            };
            let name = object.symbol_name(symbol);
            match first.get(name) {
                None => _ = first.insert(name, target),
                Some(previous) if *previous != target && !strong.contains(name) => duplicates.push(format!(
                    "duplicate symbol: {}\n>>> defined at {}",
                    String::from_utf8_lossy(name),
                    object.name
                )),
                Some(_) => {}
            }
        }
    }
    duplicates
}
