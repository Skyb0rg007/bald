//! Use ordinary weak aliases to select IAT providers and retain their sections.
use anyhow::{Context, Result};
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_pe_extract_types::{ExtractionCache, ParsedCoff};
use rustc_hash::FxHashSet;
use std::sync::Arc;

#[derive(Default)]
pub struct Aliases {
    pub names: Vec<String>,
    seen: FxHashSet<String>,
}
impl Aliases {
    pub fn discover(
        &mut self,
        objects: &[ParsedCoff<'_>],
        imports: &[coff_archive::ShortImport],
        cache: &ExtractionCache<'_>,
    ) -> Result<Option<Vec<String>>> {
        let defined: FxHashSet<_> = objects
            .iter()
            .flat_map(|o| {
                o.symbols.iter().filter_map(|s| {
                    (s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (s.section_number != 0 || s.value != 0))
                        .then_some(o.symbol_name(s))
                })
            })
            .collect();
        let mappings = coff::alternate_names(objects.iter().map(Arc::as_ref))?;
        let aliases: FxHashSet<_> = mappings
            .iter()
            .map(|&(from, _)| from)
            .chain(objects.iter().flat_map(|o| {
                o.symbols.iter().filter_map(|s| {
                    (s.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL).then_some(o.symbol_name(s))
                })
            }))
            .collect();
        // A CONST import's bare name is its slot, which needs no fixup.
        let data_imports: FxHashSet<_> = imports
            .iter()
            .filter(|i| i.import_type == coff_archive::IMPORT_TYPE_DATA)
            .map(|i| i.name.as_bytes())
            .collect();
        let code_imports: FxHashSet<_> = imports
            .iter()
            .filter(|i| i.import_type == coff_archive::IMPORT_TYPE_CODE)
            .map(|i| i.name.as_bytes())
            .collect();
        let mut directives = Vec::new();
        let candidates = objects
            .iter()
            .flat_map(|o| {
                o.symbols.iter().filter_map(|s| {
                    (s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && s.section_number == 0
                        && s.value == 0)
                        .then_some(o.symbol_name(s))
                })
            })
            .chain(mappings.iter().map(|&(_, to)| to))
            .chain(objects.iter().flat_map(|o| o.directive_values(b"include")));
        for name in candidates {
            if name.starts_with(b"__imp_")
                || defined.contains(name)
                || aliases.contains(name)
                || code_imports.contains(name)
            {
                continue;
            }
            let name = std::str::from_utf8(name).context("auto-import symbol is not UTF-8")?;
            if self.seen.contains(name) {
                continue;
            }
            // A name an archive defines, such as a CONST import's bare
            // name (its slot), loads rather than auto-imports, as in lld.
            let archived = |name: &[u8]| {
                (cache.names.lookup(name))
                    .is_some_and(|i| cache.definers.get(i).is_some_and(Option::is_some))
            };
            if archived(name.as_bytes()) && !data_imports.contains(name.as_bytes()) {
                continue;
            }
            let indirect = format!("__imp_{name}");
            let available = data_imports.contains(name.as_bytes())
                || defined.contains(indirect.as_bytes())
                || archived(indirect.as_bytes());
            if !available {
                continue;
            }
            self.seen.insert(name.to_owned());
            self.names.push(name.to_owned());
            directives.push(format!("/alternatename:{name}={indirect}"));
        }
        Ok((!directives.is_empty()).then_some(directives))
    }
}
