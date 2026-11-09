//! One weak-external choice shared by PE reachability and address resolution.
use anyhow::{Context, Result};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL, IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY,
    SymbolId,
};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Clone, Copy)]
pub struct Alias<'a> {
    pub name: &'a [u8],
    pub fallback: &'a [u8],
    pub object: usize,
    pub target: SymbolId,
    pub search: u32,
}

impl<'a> Alias<'a> {
    #[inline]
    pub fn at(object: &'a CoffObject<'a>, oi: usize, index: usize) -> Result<Option<Self>> {
        if object.symbols[index].storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            return Ok(None);
        }
        let Some((target, search)) = object.weak_external(SymbolId::from_usize_unchecked(index)) else {
            return Ok(None);
        };
        let fallback = object.symbols.get(target.index()).with_context(|| {
            format!(
                "{}: weak symbol {} names missing fallback {}",
                object.name,
                String::from_utf8_lossy(object.symbol_name(&object.symbols[index])),
                target.get()
            )
        })?;
        Ok(Some(Self {
            name: object.symbol_name(&object.symbols[index]),
            fallback: object.symbol_name(fallback),
            object: oi,
            target,
            search,
        }))
    }
}

/// Ordinary aliases need just the existing name map. Track object-qualified
/// local targets, and optional-zero choices, only when such aliases occur.
#[derive(Default)]
pub struct Selection<'a> {
    pub names: FxHashMap<&'a [u8], &'a [u8]>,
    pub local: Vec<Alias<'a>>,
    pub ordered: Vec<(&'a [u8], &'a [u8])>,
    zero: FxHashMap<&'a [u8], (Alias<'a>, usize, usize)>,
    anti: FxHashMap<&'a [u8], (Alias<'a>, usize, usize)>,
    nonzero: Option<FxHashSet<&'a [u8]>>,
    last: bool,
    gnu_ld: bool,
    imports: std::cell::OnceCell<FxHashMap<Vec<u8>, usize>>,
}
impl<'a> Selection<'a> {
    /// LLD permits an anti-dependency as the starting alias, but does not
    /// traverse one reached through another weak alias. Preserve this boundary
    /// in the ordinary name map, after later real definitions are known.
    pub fn finish(&mut self, objects: &'a [CoffObject<'a>]) {
        if self.gnu_ld || self.anti.is_empty() {
            return;
        }
        let definitions: FxHashSet<&[u8]> = objects
            .iter()
            .flat_map(|object| {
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
            })
            .collect();
        for (&name, fallback) in &mut self.names {
            if self.anti.contains_key(*fallback) && !definitions.contains(*fallback) {
                *fallback = name;
            }
        }
        for (name, fallback) in &mut self.ordered {
            *fallback = self.names[*name];
        }
    }

    /// Strict lld-link weak aliases replace an earlier conflicting fallback,
    /// even when /FORCE:MULTIPLE turns their duplicate error into a warning.
    pub fn last_wins(mut self, last: bool) -> Self {
        self.last = last;
        self
    }
    /// GNU direct-DLL exports replace optional aliases after the input scan.
    pub fn gnu_ld(mut self, gnu: bool) -> Self {
        self.gnu_ld = gnu;
        self
    }
    /// Replay one object's aliases with the same import ownership as GC.
    pub fn add_object<const ORDERED: bool>(
        &mut self,
        objects: &'a [CoffObject<'a>],
        object: usize,
        prefer_nonzero: bool,
        imports: Option<&[bald_coff_archive::ShortImport]>,
    ) -> Result<()> {
        for index in 0..objects[object].symbols.len() {
            if let Some(alias) = Alias::at(&objects[object], object, index)? {
                self.insert_imported::<ORDERED>(objects, alias, prefer_nonzero, imports);
            }
        }
        Ok(())
    }
    /// A previously loaded import is a definition that a later weak alias
    /// cannot displace. Build this small index only when an alias occurs.
    pub fn insert_imported<const ORDERED: bool>(
        &mut self,
        objects: &'a [CoffObject<'a>],
        alias: Alias<'a>,
        prefer_nonzero: bool,
        imports: Option<&[bald_coff_archive::ShortImport]>,
    ) {
        if let Some(imports) = imports
            && self
                .imports
                .get_or_init(|| {
                    let mut ranks = FxHashMap::<Vec<u8>, usize>::default();
                    for import in imports.iter().filter(|import| {
                        import.import_type == bald_coff_archive::IMPORT_TYPE_CODE && (!self.gnu_ld || import.direct_dll)
                    }) {
                        ranks
                            .entry(import.name.to_vec())
                            .and_modify(|rank| *rank = (*rank).min(import.member.0))
                            .or_insert(import.member.0);
                    }
                    ranks
                })
                .get(alias.name)
                .is_some_and(|&rank| self.gnu_ld || rank < objects[alias.object].origin.rank() as usize)
        {
            return;
        }
        self.insert::<ORDERED>(objects, alias, prefer_nonzero);
    }
    #[inline]
    pub fn insert<const ORDERED: bool>(
        &mut self,
        objects: &'a [CoffObject<'a>],
        alias: Alias<'a>,
        prefer_nonzero: bool,
    ) {
        let target = &objects[alias.object].symbols[alias.target.index()];
        let zero = target.section_number == IMAGE_SYM_ABSOLUTE && target.value == 0;
        let position;
        let mut local_position = usize::MAX;
        match self.names.entry(alias.name) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(alias.fallback);
                position = if ORDERED { self.ordered.len() } else { 0 };
                if ORDERED {
                    self.ordered.push((alias.name, alias.fallback));
                }
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if alias.search == IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY {
                    return;
                }
                let replacement = if !self.anti.is_empty() { self.anti.remove(alias.name) } else { None };
                let anti = replacement.is_some();
                let replacement = replacement
                    .or_else(|| (self.last || prefer_nonzero && !zero).then(|| self.zero.remove(alias.name)).flatten());
                let Some((old, index, local)) = replacement else {
                    return;
                };
                self.zero.remove(alias.name);
                // Resolve public fallback strength once, lazily, rather than
                // scanning all input symbols for each optional hook.
                if !anti
                    && !self.last
                    && objects[old.object].symbols[old.target.index()].storage_class == IMAGE_SYM_CLASS_EXTERNAL
                    && self.nonzero.get_or_insert_with(|| nonzero_definitions(objects)).contains(old.fallback)
                {
                    return;
                }
                entry.insert(alias.fallback);
                position = index;
                if ORDERED {
                    self.ordered[index].1 = alias.fallback;
                }
                local_position = local;
                if local != usize::MAX {
                    self.local[local] = alias;
                }
            }
        }
        if target.storage_class != IMAGE_SYM_CLASS_EXTERNAL
            && (target.section_number > 0 || target.section_number == IMAGE_SYM_ABSOLUTE)
            && local_position == usize::MAX
        {
            local_position = self.local.len();
            self.local.push(alias);
        }
        if self.last || prefer_nonzero && zero {
            self.zero.insert(alias.name, (alias, position, local_position));
        }
        if alias.search == IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY {
            self.anti.insert(alias.name, (alias, position, local_position));
        }
    }
}

// Only public absolute-zero fallbacks whose aliases are replaced need this
// index. Regular/common definitions override absolutes; the first absolute
// wins when /FORCE:MULTIPLE permits conflicting values.
#[cold]
fn nonzero_definitions<'a>(objects: &'a [CoffObject<'a>]) -> FxHashSet<&'a [u8]> {
    let mut definitions = FxHashMap::default();
    for object in objects {
        for symbol in &object.symbols {
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                continue;
            }
            let name = object.symbol_name(symbol);
            if symbol.section_number > 0 || symbol.common_size().is_some() {
                definitions.insert(name, true);
            } else if symbol.section_number == IMAGE_SYM_ABSOLUTE {
                definitions.entry(name).or_insert(symbol.value != 0);
            }
        }
    }
    definitions.into_iter().filter_map(|(name, nonzero)| nonzero.then_some(name)).collect()
}

/// Only links with weak aliases need an import-name rank index.
pub fn import_precedence<'a>(imports: impl Iterator<Item = (&'a [u8], usize)> + Clone) -> impl Fn(&[u8], u32) -> bool {
    let ranks = std::cell::OnceCell::new();
    move |name, rank| {
        ranks
            .get_or_init(|| {
                let mut ranks = FxHashMap::default();
                for (name, rank) in imports.clone() {
                    ranks.entry(name).and_modify(|first: &mut usize| *first = (*first).min(rank)).or_insert(rank);
                }
                ranks
            })
            .get(name)
            .is_some_and(|&first| first < rank as usize)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn repeated_import_names_keep_the_earliest_owner() {
        for ranks in [[2, 5], [5, 2]] {
            let imported = super::import_precedence(ranks.into_iter().map(|rank| (b"hook".as_slice(), rank)));
            assert!(!imported(b"hook", 2));
            assert!(imported(b"hook", 3));
            assert!(!imported(b"other", 6));
        }
    }
}

/// lld-link's duplicate weak definitions, without `/lld-allow-duplicate-weak`
/// (outside its MinGW mode): a name two objects give weak definitions
/// (weak externals) with different fallbacks, and no strong definition, is
/// a duplicate symbol, as GCC's `.weak.<name>.<other>` fallbacks make it.
pub fn duplicate_weak_definitions(objects: &[CoffObject<'_>], absolute_names: &FxHashSet<&[u8]>) -> Vec<String> {
    #[derive(PartialEq)]
    enum Target<'a> {
        External(&'a [u8]),
        Local(*const bald_coff_types::Symbol),
    }
    let mut first = FxHashMap::default();
    let weak_names: FxHashSet<&[u8]> = objects
        .iter()
        .flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|symbol| symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL)
                .map(|symbol| object.symbol_name(symbol))
        })
        .collect();
    if weak_names.is_empty() {
        return Vec::new();
    }
    let mut absolute = FxHashSet::default();
    let mut strong = FxHashSet::default();
    let mut duplicates = Vec::new();
    for object in objects {
        // COFF reads all ordinary definitions before applying this object's
        // weak auxiliary records, irrespective of their symbol-table order.
        if !absolute_names.is_empty() {
            absolute.extend(
                object
                    .symbols
                    .iter()
                    .filter(|symbol| {
                        symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                            && symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                    })
                    .map(|symbol| object.symbol_name(symbol)),
            );
        }
        strong.extend(
            object
                .symbols
                .iter()
                .filter(|symbol| symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number > 0)
                .map(|symbol| object.symbol_name(symbol))
                .filter(|name| weak_names.contains(name)),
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
                Some(previous) if *previous != target && !strong.contains(name) && !absolute.contains(name) => {
                    duplicates.push(format!(
                        "duplicate symbol: {}\n>>> defined at {}",
                        String::from_utf8_lossy(name),
                        object.name
                    ))
                }
                Some(_) => {}
            }
        }
    }
    duplicates
}
