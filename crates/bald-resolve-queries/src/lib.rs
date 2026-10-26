//! Conservative union of all names that may query an archive namespace.
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use rayon::prelude::*;

const WORDS: usize = 1 << 14;
const MASK: usize = WORDS * 64 - 1;
pub struct NameQueries {
    words: Vec<u64>,
    commons: [u64; 4],
}
impl NameQueries {
    fn new() -> Self {
        Self {
            words: vec![0; WORDS],
            commons: [0; 4],
        }
    }
    fn insert(&mut self, confirm: u64) {
        for bit in [confirm as usize & MASK, (confirm >> 32) as usize & MASK] {
            self.words[bit / 64] |= 1 << (bit % 64);
        }
    }
    fn name(&mut self, keys: &NameHashKeys, name: &[u8]) {
        self.insert(name_confirm(keys, name));
    }
    #[inline]
    pub fn relevant(&self, meta: &GsymMeta) -> bool {
        // A default-version spelling also supplies two aliases whose hashes
        // differ from the original. Keep these rare definitions unconditionally.
        meta.flags & GsymMeta::DEFAULT_VERSION != 0 || self.may_contain(meta.c)
    }
    /// Conservative membership of one literal query spelling, not its aliases.
    #[inline]
    pub fn may_contain(&self, confirm: u64) -> bool {
        [confirm as usize & MASK, (confirm >> 32) as usize & MASK]
            .into_iter()
            .all(|bit| self.words[bit / 64] & (1 << (bit % 64)) != 0)
    }
    /// COMMON references use their literal spelling, without --wrap mapping.
    #[inline]
    pub fn may_contain_common(&self, confirm: u64) -> bool {
        [confirm as usize & 255, (confirm >> 32) as usize & 255]
            .into_iter()
            .all(|bit| self.commons[bit / 64] & (1 << (bit % 64)) != 0)
    }
    pub fn has_commons(&self) -> bool {
        self.commons.iter().any(|&word| word != 0)
    }
    pub fn collect_if_worthwhile<'link, T, R>(
        keys: &NameHashKeys,
        files: &[T],
        roots: &[bald_script_name::Name],
        rename: &R,
        definitions: usize,
    ) -> Option<Self>
    where
        T: ExtractionInput<'link>,
        R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    {
        let symbols = files
            .iter()
            .map(|file| match file.extraction_view() {
                ExtractionView::Summary { syms, .. } => syms.len(),
                ExtractionView::Object(object) => {
                    object.symbols.len().saturating_sub(object.first_global)
                }
                ExtractionView::Dso(dso) => dso.refs.len().saturating_add(dso.strong_undefs.len()),
            })
            .fold(0usize, usize::saturating_add);
        bald_performance_policy::extraction::PRODUCTION
            .prune_lazy_definitions(definitions, symbols)
            .then(|| Self::collect(keys, files, roots, rename))
    }
    pub fn collect<'link, T, R>(
        keys: &NameHashKeys,
        files: &[T],
        roots: &[bald_script_name::Name],
        rename: &R,
    ) -> Self
    where
        T: ExtractionInput<'link>,
        R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    {
        // Bound fold allocations by pool width; every potential member counts,
        // whether or not the eventual ordered walk selects it.
        let chunk = (files.len() / (rayon::current_num_threads() * 4).max(1)).max(1);
        let mut result = files
            .par_iter()
            .with_min_len(chunk)
            .fold(Self::new, |mut q, file| {
                q.input(keys, file, rename);
                q
            })
            .reduce(Self::new, |mut a, b| {
                for (left, right) in a.words.iter_mut().zip(b.words) {
                    *left |= right;
                }
                for (left, right) in a.commons.iter_mut().zip(b.commons) {
                    *left |= right;
                }
                a
            });
        for name in roots {
            result.name(keys, name.as_bytes());
        }
        result
    }
    fn input<'link>(
        &mut self,
        keys: &NameHashKeys,
        file: &impl ExtractionInput<'link>,
        rename: &impl Fn(&[u8]) -> Option<&'link [u8]>,
    ) {
        if !file.extraction_queries_complete() {
            self.words.fill(u64::MAX);
            self.commons.fill(u64::MAX);
            return;
        }
        let mut reference = |name: &[u8], confirm, common| {
            self.insert(confirm);
            if common {
                for bit in [confirm as usize & 255, (confirm >> 32) as usize & 255] {
                    self.commons[bit / 64] |= 1 << (bit % 64);
                }
            }
            if let Some(renamed) = rename(name) {
                self.name(keys, renamed);
            }
        };
        match file.extraction_view() {
            ExtractionView::Summary { syms, meta, .. } => {
                if syms.len() != meta.len() {
                    self.words.fill(u64::MAX);
                    self.commons.fill(u64::MAX);
                    return;
                }
                for (symbol, meta) in syms.iter().zip(meta) {
                    match symbol {
                        LazySym::StrongUndef(name) => reference(name, meta.c, false),
                        LazySym::Common(_) => reference(symbol_name(symbol), meta.c, true),
                        LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::StrongDef(_) => {}
                    }
                }
            }
            ExtractionView::Object(object) => {
                let symbols = &object.symbols[object.first_global.min(object.symbols.len())..];
                let meta = object.gsym_meta_all();
                if symbols.len() != meta.len() {
                    self.words.fill(u64::MAX);
                    self.commons.fill(u64::MAX);
                    return;
                }
                for (index, (symbol, meta)) in symbols.iter().zip(meta).enumerate() {
                    if symbol.is_common()
                        || (symbol.is_undef() && symbol.binding() != bald_elf_types::STB_WEAK)
                    {
                        // The parser already bounded this global name. Reuse
                        // its length instead of scanning the string table again.
                        let (name, _, _) =
                            object.sym_name_hashed2_at(keys, object.first_global + index);
                        reference(name, meta.c, symbol.is_common());
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                // Including weak/versioned plain references is conservative.
                for entry in &dso.refs {
                    self.name(keys, entry.name);
                }
                let mut qualified = Vec::new();
                for &(name, version) in &dso.strong_undefs {
                    let Some(version) = version else {
                        continue;
                    };
                    qualified.clear();
                    qualified.extend_from_slice(name);
                    qualified.push(b'@');
                    qualified.extend_from_slice(version.name);
                    self.name(keys, &qualified);
                }
            }
        }
    }
}
fn symbol_name<'a>(symbol: &LazySym<'a>) -> &'a [u8] {
    match symbol {
        LazySym::Common(n)
        | LazySym::StrongUndef(n)
        | LazySym::WeakUndef(n)
        | LazySym::Def(n)
        | LazySym::StrongDef(n) => n,
    }
}

#[cfg(test)]
mod tests;
