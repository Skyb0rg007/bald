//! Intern imported global identities during their existing name lookup.
use bald_wasm_binary::Ref;
use bald_wasm_values::values::ResolutionCache;
use hashbrown::HashMap;

struct Import {
    index: u32,
    ty: u32,
    representative: usize,
}
pub struct FunctionImports<'a, 'symbols> {
    names: HashMap<&'a str, Import>,
    symbols: &'symbols [Ref],
    aliases: Vec<(Ref, Ref)>,
}
pub struct Aliases(Vec<(Ref, Ref)>);
impl<'a, 'symbols> FunctionImports<'a, 'symbols> {
    pub fn new(symbols: &'symbols [Ref]) -> Self {
        Self {
            names: HashMap::new(),
            symbols,
            aliases: Vec::new(),
        }
    }
    pub fn insert(&mut self, name: &'a str, (index, ty): (u32, u32), position: Option<usize>) {
        self.names.insert(
            name,
            Import {
                index,
                ty,
                representative: position.unwrap_or(usize::MAX),
            },
        );
    }
    pub fn get(&mut self, name: &str, position: usize) -> Option<(u32, u32)> {
        let import = self.names.get_mut(name)?;
        if import.representative == usize::MAX {
            import.representative = position;
        } else if import.representative != position {
            self.aliases
                .push((self.symbols[position], self.symbols[import.representative]));
        }
        Some((import.index, import.ty))
    }
    /// Release the input-vector borrow before address-only symbols are removed.
    pub fn finish(self) -> Aliases {
        Aliases(self.aliases)
    }
}
impl Aliases {
    /// Publish only after signature, import and relocation validation succeeds.
    pub fn publish(self, cache: &ResolutionCache) {
        for (reference, canonical) in self.0 {
            cache.set(reference, canonical);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FunctionImports;
    use bald_wasm_values::values::ResolutionCache;

    #[test]
    fn identity_is_global_name_and_not_shared_import_index() {
        let symbols = [(0, 0), (0, 1), (1, 0), (1, 1)];
        let mut imports = FunctionImports::new(&symbols);
        imports.insert("left", (0, 7), Some(0));
        imports.insert("right", (0, 7), Some(1));
        assert_eq!(imports.get("left", 2), Some((0, 7)));
        assert_eq!(imports.get("right", 3), Some((0, 7)));
        let aliases = imports.finish();
        let cache = ResolutionCache::new([2, 2]);
        assert_eq!(cache.resolve((1, 0), || (1, 0)), (1, 0));
        aliases.publish(&cache);
        assert_eq!(cache.resolve((1, 0), || panic!()), (0, 0));
        assert_eq!(cache.resolve((1, 1), || panic!()), (0, 1));
    }

    #[test]
    fn synthetic_import_uses_first_actual_reference_as_representative() {
        let symbols = [(0, 0), (1, 0)];
        let mut imports = FunctionImports::new(&symbols);
        imports.insert("__wasm_get_tls_base", (0, 7), None);
        assert_eq!(imports.get("__wasm_get_tls_base", 0), Some((0, 7)));
        assert_eq!(imports.get("__wasm_get_tls_base", 1), Some((0, 7)));
        let cache = ResolutionCache::new([1, 1]);
        imports.finish().publish(&cache);
        assert_eq!(cache.resolve((1, 0), || panic!()), (0, 0));
    }
}
