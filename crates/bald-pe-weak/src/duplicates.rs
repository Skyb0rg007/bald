use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, SymbolId};
use rustc_hash::{FxHashMap, FxHashSet};

/// lld-link's duplicate weak definitions, without `/lld-allow-duplicate-weak`
/// (outside its MinGW mode): a name two objects give weak definitions
/// (weak externals) with different fallbacks, and no strong definition, is
/// a duplicate symbol, as GCC's `.weak.<name>.<other>` fallbacks make it.
pub fn definitions(objects: &[CoffObject<'_>], live: impl Fn(usize, usize) -> bool) -> Vec<String> {
    #[derive(PartialEq)]
    enum Target<'a> {
        External(&'a [u8]),
        Local(*const bald_coff_types::Symbol),
    }
    let mut first = FxHashMap::default();
    let mut strong = FxHashSet::default();
    let mut duplicates = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        // Ordinary definitions in this object precede its weak aux records;
        // definitions in later objects cannot undo an existing duplicate.
        strong.extend(
            object
                .symbols
                .iter()
                .filter(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                            || symbol.common_size().is_some()
                            || symbol.section_number > 0 && live(oi, symbol.section_number as usize - 1))
                })
                .map(|symbol| object.symbol_name(symbol)),
        );
        for (index, symbol) in object.symbols.iter().enumerate() {
            if symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                continue;
            }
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
