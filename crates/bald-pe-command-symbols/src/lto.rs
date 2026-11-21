//! Preserve original wrapped IR definitions when an LLVM backend emits weak aliases.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL, SymbolId};
use rustc_hash::{FxHashMap, FxHashSet};

/// Summaries rewrite references; codegen retains and redirects wrapped definitions.
#[derive(Default)]
pub struct Wrap {
    pub renames: FxHashMap<Vec<u8>, Vec<u8>>,
    pub definitions: FxHashMap<Vec<u8>, Vec<u8>>,
    pub visible: Vec<String>,
    pub strong: StrongAliases,
}
impl Wrap {
    pub fn new(wrap: &[String], i386: bool, gnu: bool) -> Self {
        let prefix = if i386 { "_" } else { "" };
        Self {
            renames: crate::import_wrap::renames(wrap, i386, !gnu),
            definitions: crate::redirect::wrapped_definitions(wrap, i386),
            visible: wrap
                .iter()
                .flat_map(|name| ["", "__wrap_", "__real_"].map(|kind| format!("{prefix}{kind}{name}")))
                .collect(),
            strong: StrongAliases::default(),
        }
    }
}

#[derive(Default)]
pub struct StrongAliases {
    names: FxHashSet<Vec<u8>>,
}
impl StrongAliases {
    pub fn note(&mut self, wrapped: &[String], symbols: &[(Vec<u8>, u32)]) {
        if wrapped.is_empty() {
            return;
        }
        let wrapped: FxHashSet<_> = wrapped.iter().map(String::as_bytes).collect();
        for (name, flags) in symbols {
            if (flags & 0x700 == 0x100 || flags & 0x700 == 0x300 && flags & 0x4000 != 0)
                && wrapped.contains(name.as_slice())
            {
                self.names.insert(name.clone());
            }
        }
    }
    /// The weak records belong to backend interposition machinery, rather than
    /// weak source definitions. Keep record indices and auxiliary payloads intact.
    pub(crate) fn apply(&self, object: &mut CoffObject<'_>) {
        if self.names.is_empty() {
            return;
        }
        for index in 0..object.symbols.len() {
            let symbol = &object.symbols[index];
            if symbol.storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL || !self.names.contains(object.symbol_name(symbol))
            {
                continue;
            }
            let Some((target, _)) = object.weak_external(SymbolId::from_usize_unchecked(index)) else {
                continue;
            };
            let target = object.symbols[target.index()];
            if target.section_number <= 0 {
                continue;
            }
            let symbol = &mut object.symbols[index];
            symbol.storage_class = IMAGE_SYM_CLASS_EXTERNAL;
            symbol.section_number = target.section_number;
            symbol.value = target.value;
            symbol.sym_type = target.sym_type;
        }
    }
}

/// Immutable metadata shared with the native parsing stage after codegen.
pub struct GeneratedAliases<'a> {
    pub generated: &'a FxHashSet<usize>,
    pub definitions: &'a StrongAliases,
}
impl GeneratedAliases<'_> {
    pub fn restore(&self, object: &mut std::sync::Arc<CoffObject<'_>>) -> bool {
        if !self.generated.contains(&(object.data.as_ptr() as usize))
            || !object.symbols.iter().any(|symbol| {
                symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    && self.definitions.names.contains(object.symbol_name(symbol))
            })
        {
            return false;
        }
        self.definitions.apply(std::sync::Arc::make_mut(object));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{GeneratedAliases, StrongAliases};
    use bald_coff::CoffObject;
    use rustc_hash::FxHashSet;
    use std::sync::Arc;

    fn object(kind: u16, section: i16) -> Vec<u8> {
        let mut bytes = vec![0u8; 119];
        bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&61u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&3u32.to_le_bytes());
        bytes[20..25].copy_from_slice(b".text");
        bytes[36..40].copy_from_slice(&1u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
        bytes[56..60].copy_from_slice(&0x60000020u32.to_le_bytes());
        bytes[61] = b'f';
        bytes[77] = 105;
        bytes[78] = 1;
        bytes[79..83].copy_from_slice(&2u32.to_le_bytes());
        bytes[83..87].copy_from_slice(&3u32.to_le_bytes());
        bytes[97..105].copy_from_slice(b"fallback");
        bytes[109..111].copy_from_slice(&section.to_le_bytes());
        bytes[111..113].copy_from_slice(&kind.to_le_bytes());
        bytes[113] = 2;
        bytes[115..119].copy_from_slice(&4u32.to_le_bytes());
        bytes
    }

    #[test]
    fn generated_restoration_keeps_native_cached_views_unchanged() {
        let bytes = object(0x20, 1);
        let native = Arc::new(CoffObject::parse("native", &bytes).unwrap());
        let mut generated = native.clone();
        let mut definitions = StrongAliases::default();
        definitions.note(&["f".into()], &[(b"f".to_vec(), 0x100)]);
        let mut ids = FxHashSet::default();
        assert!(!GeneratedAliases { generated: &ids, definitions: &definitions }.restore(&mut generated));
        ids.insert(bytes.as_ptr() as usize);
        let plan = GeneratedAliases { generated: &ids, definitions: &definitions };
        assert!(plan.restore(&mut generated));
        assert_eq!(native.symbols[0].storage_class, 105);
        assert_eq!(generated.symbols[0].storage_class, 2);
        assert!(!plan.restore(&mut generated));
    }

    #[test]
    fn only_source_definitions_gain_their_concrete_fallback_type() {
        for kind in [0, 0x20] {
            let bytes = object(kind, 1);
            let mut parsed = CoffObject::parse("generated", &bytes).unwrap();
            let mut aliases = StrongAliases::default();
            aliases.note(&["f".into()], &[(b"f".to_vec(), 0x100)]);
            aliases.apply(&mut parsed);
            assert_eq!(
                (parsed.symbols[0].storage_class, parsed.symbols[0].section_number, parsed.symbols[0].sym_type),
                (2, 1, kind)
            );
            assert_eq!(parsed.data, bytes);
        }
        for (flags, section) in [(0x300, 1), (0x100, -1)] {
            let bytes = object(0x20, section);
            let mut parsed = CoffObject::parse("unchanged", &bytes).unwrap();
            let mut aliases = StrongAliases::default();
            aliases.note(&["f".into()], &[(b"f".to_vec(), flags)]);
            aliases.apply(&mut parsed);
            assert_eq!(parsed.symbols[0].storage_class, 105);
        }
    }
}
