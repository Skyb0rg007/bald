use anyhow::Result;
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC, IMAGE_SYM_CLASS_WEAK_EXTERNAL, SymbolId,
};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub struct Selection {
    msvc_weak: bool,
    losers: FxHashMap<usize, Vec<(usize, usize)>>,
    commons: FxHashMap<usize, Vec<usize>>,
    pub duplicates: Vec<bald_pe_warning::Warning>,
}
impl Selection {
    pub fn msvc(msvc_weak: bool) -> Self {
        Self { msvc_weak, ..Self::default() }
    }

    pub fn apply(&mut self, object: &mut CoffObject<'_>) {
        if let Some(commons) = self.commons.get(&(object.data.as_ptr() as usize)) {
            for &index in commons {
                // A real IR weak definition replaces tentative native storage.
                // Retain the name as an undefined reference to the winner.
                object.symbols[index].value = 0;
            }
        }
        if let Some(losers) = self.losers.get(&(object.data.as_ptr() as usize)) {
            for &(alias, target) in losers {
                object.symbols[alias].storage_class = IMAGE_SYM_CLASS_EXTERNAL;
                object.symbols[alias].section_number = 0;
                object.symbols[alias].value = 0;
                object.symbols[target].storage_class = IMAGE_SYM_CLASS_STATIC;
                let section = object.symbols[target].section_number;
                if section > 0
                    && object.sections[section as usize - 1].characteristics & bald_coff_types::IMAGE_SCN_LNK_COMDAT
                        != 0
                {
                    object.selected_comdats.resize(object.sections.len(), None);
                    object.selected_comdats[section as usize - 1] = Some(false);
                }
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
        self.commons.clear();
        self.duplicates.clear();
        #[derive(PartialEq)]
        enum Target<'a> {
            External(&'a [u8]),
            Local(*const bald_coff_types::Symbol),
        }
        let mut first = FxHashMap::default();
        let mut earlier_strong = FxHashSet::default();
        let (weak, ir_strong) = (&bindings.weak, &bindings.strong);
        let names: FxHashSet<_> = weak
            .iter()
            .flat_map(|names| names.iter().map(Vec::as_slice))
            .chain(bindings.strong_positions.keys().map(Vec::as_slice))
            .collect();
        let mut strong = FxHashSet::default();
        for (native_index, object) in native.iter().enumerate() {
            earlier_strong.extend(
                object
                    .symbols
                    .iter()
                    .filter(|symbol| {
                        symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                            && (symbol.section_number > 0
                                || symbol.section_number == IMAGE_SYM_ABSOLUTE
                                || symbol.common_size().is_some())
                    })
                    .map(|symbol| object.symbol_name(symbol))
                    .filter(|name| names.contains(*name)),
            );
            for (index, symbol) in object.symbols.iter().enumerate() {
                let name = object.symbol_name(symbol);
                if !names.contains(name) {
                    continue;
                }
                if symbol.common_size().is_some() && bindings.weak_winners.contains_key(name) {
                    self.commons.entry(object.data.as_ptr() as usize).or_default().push(index);
                }
                if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0 {
                    strong.insert(name);
                } else if symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    && let Some((target, search)) = object.weak_external(SymbolId::from_usize_unchecked(index))
                    // An optional native declaration may use absolute zero
                    // as its fallback; a real IR weak definition replaces it.
                    && (object.symbols[target.index()].section_number > 0
                        || object.symbols[target.index()].section_number == IMAGE_SYM_ABSOLUTE
                            && object.symbols[target.index()].value == 0)
                {
                    let Some(&defined_at) = bindings.definition_positions.get(name) else { continue };
                    let fallback = &object.symbols[target.index()];
                    let target_name = if fallback.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
                        Target::External(object.symbol_name(fallback))
                    } else {
                        Target::Local(fallback as *const _)
                    };
                    if let Some(previous) = first.get_mut(name) {
                        if bald_coff_types::conflicting_weak_default(previous, (target_name, search), self.msvc_weak)
                            && !earlier_strong.contains(name)
                            && defined_at >= positions[native_index]
                        {
                            self.duplicates.push(bald_pe_warning::Warning::DuplicateWeak {
                                symbol: String::from_utf8_lossy(name).into_owned(),
                                file: object.name.to_string(),
                            });
                        }
                    } else {
                        first.insert(name, (target_name, search));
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
