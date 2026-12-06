pub mod duplicates;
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
    msvc: bool,
    gnu_ld: bool,
    auto_imports_loaded: bool,
    imports: std::cell::OnceCell<FxHashSet<Vec<u8>>>,
}
impl<'a> Selection<'a> {
    /// Strict lld-link weak aliases replace an earlier conflicting fallback,
    /// even when /FORCE:MULTIPLE turns their duplicate error into a warning.
    pub fn last_wins(mut self, last: bool) -> Self {
        self.last = last;
        self
    }
    /// LINK keeps the first library-search default. Only SEARCH_ALIAS can
    /// supersede an existing anti-dependency.
    pub fn for_link(gnu_ld: bool, prefer_nonzero: bool, msvc: bool) -> Self {
        Self { last: !gnu_ld && !prefer_nonzero && !msvc, gnu_ld, msvc, ..Self::default() }
    }
    /// GNU direct-DLL exports replace optional aliases after the input scan.
    pub fn gnu_ld(mut self, gnu: bool) -> Self {
        self.gnu_ld = gnu;
        self
    }
    /// Anti-dependencies can resolve directly, but cannot be traversed
    /// from another weak alias, or an `/ALTERNATENAME` (whose pair is
    /// dropped), unless a real definition supplants them.
    pub fn stop_anti_chains(&mut self, alternates: &mut Vec<(&[u8], &[u8])>, resolved: impl Fn(&[u8]) -> bool) {
        if self.anti.is_empty() {
            return;
        }
        alternates.retain(|&(_, to)| !self.anti.contains_key(to) || resolved(to));
        for (&name, target) in &mut self.names {
            if self.anti.contains_key(*target) && !resolved(target) {
                *target = name;
            }
        }
        for (name, target) in &mut self.ordered {
            *target = self.names[*name];
        }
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
            if objects[object].symbols[index].storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                continue;
            }
            if let Some(alias) = Alias::at(&objects[object], object, index)? {
                self.insert_imported::<ORDERED>(objects, alias, prefer_nonzero, imports);
            }
        }
        Ok(())
    }
    /// [`Self::add_object`] for every object in order. The weak externals are
    /// found in parallel and inserted in input order.
    pub fn add_objects<const ORDERED: bool>(
        &mut self,
        objects: &'a [CoffObject<'a>],
        prefer_nonzero: bool,
        imports: Option<&[bald_coff_archive::ShortImport]>,
    ) -> Result<()> {
        use rayon::iter::{IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _};
        let found: Vec<Vec<Alias<'a>>> = (objects.par_iter().enumerate())
            .map(|(oi, object)| {
                (0..object.symbols.len())
                    .filter(|&index| object.symbols[index].storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL)
                    .filter_map(|index| Alias::at(object, oi, index).transpose())
                    .collect()
            })
            .collect::<Result<_>>()?;
        for alias in found.into_iter().flatten() {
            self.insert_imported::<ORDERED>(objects, alias, prefer_nonzero, imports);
        }
        Ok(())
    }
    /// A loaded code import defines its thunk; a weak external is only an
    /// alias and cannot replace that definition, regardless of input order.
    /// Build this small index only when an alias occurs.
    pub fn insert_imported<const ORDERED: bool>(
        &mut self,
        objects: &'a [CoffObject<'a>],
        alias: Alias<'a>,
        prefer_nonzero: bool,
        imports: Option<&[bald_coff_archive::ShortImport]>,
    ) {
        // Generated GNU auto-import aliases replace a COFF weak default. Replay
        // them first so GC and final address resolution make the same choice.
        if self.gnu_ld && !self.auto_imports_loaded {
            self.auto_imports_loaded = true;
            for (oi, object) in objects
                .iter()
                .enumerate()
                .filter(|(_, object)| bald_coff_types::SyntheticObject::AutoImport.is(&object.name))
            {
                for index in 0..object.symbols.len() {
                    if let Ok(Some(alias)) = Alias::at(object, oi, index) {
                        self.insert::<ORDERED>(objects, alias, prefer_nonzero);
                    }
                }
            }
        }
        if let Some(imports) = imports
            && self
                .imports
                .get_or_init(|| {
                    imports
                        .iter()
                        .filter(|import| {
                            import.import_type == bald_coff_archive::IMPORT_TYPE_CODE
                                && (!self.gnu_ld || import.direct_dll)
                        })
                        .map(|import| import.name.to_vec())
                        .collect()
                })
                .contains(alias.name)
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
                if alias.search == IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY
                    || self.msvc && alias.search != bald_coff_types::IMAGE_WEAK_EXTERN_SEARCH_ALIAS
                {
                    return;
                }
                let replacement = if !self.anti.is_empty() { self.anti.remove(alias.name) } else { None };
                let anti = replacement.is_some();
                // GNU's generated data-import alias supplants an optional
                // weak default just as a real archive definition does.
                if self.gnu_ld && alias.fallback.strip_prefix(b"__imp_") == Some(alias.name) {
                    entry.insert(alias.fallback);
                    if ORDERED {
                        for (name, target) in &mut self.ordered {
                            if *name == alias.name {
                                *target = alias.fallback;
                            }
                        }
                    }
                    self.zero.remove(alias.name);
                    if let Some(index) = self.local.iter().position(|old| old.name == alias.name) {
                        self.local.remove(index);
                        for (_, _, local) in self.zero.values_mut().chain(self.anti.values_mut()) {
                            if *local == index {
                                *local = usize::MAX;
                            } else if *local != usize::MAX && *local > index {
                                *local -= 1;
                            }
                        }
                    }
                    return;
                }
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

#[cfg(test)]
/// Only links with weak aliases need an import-name rank index.
fn import_precedence<'a>(imports: impl Iterator<Item = (&'a [u8], usize)> + Clone) -> impl Fn(&[u8], u32) -> bool {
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
