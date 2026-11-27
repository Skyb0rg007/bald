//! LLD loads ordinary inputs before introducing wrapped-symbol demands.
use anyhow::Result;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_pe_extract_types::{ExtractionCache, MemberRewrite, ParsedCoff};
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;

pub struct Stage<'a> {
    rewrite: &'a MemberRewrite<'a>,
    roots: FxHashMap<Vec<u8>, Vec<u8>>,
    requested: FxHashSet<Vec<u8>>,
    rewritten: FxHashMap<(usize, u32, u32), ParsedCoff<'a>>,
}
impl<'a> Stage<'a> {
    pub fn new(rewrite: &'a MemberRewrite<'a>, wrap: &[String], i386: bool) -> Self {
        let prefix = if i386 { "_" } else { "" };
        let mut roots = FxHashMap::default();
        for name in wrap {
            for import in ["", "__imp_"] {
                roots
                    .entry(format!("{import}{prefix}{name}").into_bytes())
                    .or_insert_with(|| format!("{import}{prefix}__wrap_{name}").into_bytes());
                roots
                    .entry(format!("{import}{prefix}__real_{name}").into_bytes())
                    .or_insert_with(|| format!("{import}{prefix}{name}").into_bytes());
            }
        }
        Self { rewrite, roots, requested: FxHashSet::default(), rewritten: FxHashMap::default() }
    }
    /// Optional roots run after the extractor's ordinary native closure.
    pub fn activate(&mut self, objects: &[ParsedCoff<'_>], cache: &mut ExtractionCache<'_>) -> bool {
        let mut pending = Vec::new();
        for object in objects {
            for symbol in &object.symbols {
                if !matches!(symbol.storage_class, IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL) {
                    continue;
                }
                let Some(target) = self.roots.get(object.symbol_name(symbol)) else { continue };
                if !self.requested.contains(target)
                    && cache.names.lookup(target).and_then(|id| cache.definers.get(id)).is_some_and(Option::is_some)
                {
                    self.requested.insert(target.clone());
                    pending.push(target.clone());
                }
            }
        }
        if pending.is_empty() {
            return false;
        }
        cache.optional_roots.extend(pending);
        cache.completed = None;
        true
    }
    /// Reuse changed parses on default-library and LTO restarts. Return the
    /// original identities used to commit native archive selection before LTO.
    pub fn rewrite(
        &mut self,
        objects: &mut [ParsedCoff<'a>],
        is_ir: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<ParsedCoff<'a>>> {
        let originals = objects.to_vec();
        for object in objects {
            if is_ir(object.data) {
                continue;
            }
            let key = (object.data.as_ptr() as usize, object.origin.rank(), object.origin.load_order());
            if let Some(rewritten) = self.rewritten.get(&key) {
                *object = rewritten.clone();
                continue;
            }
            let replacement = if let Some(data) = (self.rewrite)(object.data) {
                let mut parsed =
                    CoffObject::parse(object.name.clone(), data).map_err(bald_error_core::Error::into_anyhow)?;
                parsed.origin = object.origin;
                parsed.hotpatch_padding = object.hotpatch_padding;
                parsed.selected_comdats = object.selected_comdats.clone();
                Arc::new(parsed)
            } else {
                object.clone()
            };
            self.rewritten.insert(key, replacement.clone());
            *object = replacement;
        }
        Ok(originals)
    }
}
