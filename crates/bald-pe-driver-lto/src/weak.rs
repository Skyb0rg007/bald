use anyhow::Result;
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC, IMAGE_SYM_CLASS_WEAK_EXTERNAL, SymbolId,
};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub struct Selection {
    losers: FxHashMap<usize, Vec<(usize, usize)>>,
}
impl Selection {
    pub fn apply(&mut self, object: &mut CoffObject<'_>) {
        if let Some(losers) = self.losers.get(&(object.data.as_ptr() as usize)) {
            for &(alias, target) in losers {
                object.symbols[alias].storage_class = IMAGE_SYM_CLASS_EXTERNAL;
                object.symbols[alias].section_number = 0;
                object.symbols[alias].value = 0;
                object.symbols[target].storage_class = IMAGE_SYM_CLASS_STATIC;
            }
        }
    }
    pub fn select(
        &mut self,
        native: &[&CoffObject<'_>],
        bindings: &bald_pe_lto_support::symbols::Bindings,
        positions: &[usize],
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        self.losers.clear();
        let (weak, ir_strong) = (&bindings.weak, &bindings.strong);
        let names: FxHashSet<_> = weak
            .iter()
            .flat_map(|names| names.iter().map(Vec::as_slice))
            .chain(bindings.strong_positions.keys().map(Vec::as_slice))
            .collect();
        let mut strong = FxHashSet::default();
        for (native_index, object) in native.iter().enumerate() {
            for (index, symbol) in object.symbols.iter().enumerate() {
                let name = object.symbol_name(symbol);
                if !names.contains(name) {
                    continue;
                }
                if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0 {
                    strong.insert(name);
                } else if symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    && let Some((target, _)) = object.weak_external(SymbolId::from_usize_unchecked(index))
                    // An optional native declaration may use absolute zero
                    // as its fallback; a real IR weak definition replaces it.
                    && (object.symbols[target.index()].section_number > 0
                        || object.symbols[target.index()].section_number == IMAGE_SYM_ABSOLUTE
                            && object.symbols[target.index()].value == 0)
                {
                    if bindings.strong_positions.get(name).is_some_and(|&position| position >= positions[native_index])
                    {
                        continue;
                    }
                    self.losers.entry(object.data.as_ptr() as usize).or_default().push((index, target.index()));
                }
            }
        }
        let strong = &strong;
        Ok(weak
            .iter()
            .enumerate()
            .flat_map(|(module, names)| {
                names
                    .iter()
                    .filter(move |name| {
                        strong.contains(name.as_slice())
                            || ir_strong.contains(name.as_slice())
                            || bindings.weak_winners.get(name.as_slice()) != Some(&module)
                    })
                    .map(move |name| (module, [b"\0".as_slice(), name].concat()))
            })
            .collect())
    }
}
