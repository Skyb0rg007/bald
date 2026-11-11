//! Gather input-specific archive shadows.
use bald_input_name::NameHashKeys;
use bald_resolve_extract_seed_inputs::FileSeed;
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_lazy_table::LazyTable;
use std::ops::Range;
/// Gather the shared definitions that follow an archive provider.
pub fn dso_shadows<'link, T, R>(
    name_hash_keys: &NameHashKeys,
    lazy: &LazyTable,
    files: &[T],
    file_seeds: &[FileSeed<'link, '_>],
    (lto_objects, lto_references): (Range<usize>, &[String]),
    rename: &R,
) -> DsoShadows
where
    T: bald_resolve_extract_types::ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    let mut shadows = DsoShadows::default();
    let gnu = !lazy.order().is_lld();
    if gnu {
        shadows.plugin_inputs.extend(lto_objects.clone());
    }
    let mut aliases: Vec<Option<bool>> = Vec::new();
    for (file_index, file) in file_seeds.iter().enumerate() {
        if gnu && files[file_index].is_plugin_input() {
            shadows.plugin_input(name_hash_keys, lazy, file_index, &files[file_index], rename);
        }
        for entry in &file.shadows {
            shadows.first.entry(entry.key()).or_insert(file_index);
            if !file.dso {
                shadows.regular.entry(entry.key()).or_insert(file_index);
            }
        }
        if !file.codegen_shadows.is_empty() && shadows.needed.is_empty() {
            shadows.needed.reserve(file.codegen_shadows.len());
        }
        for &(entry, _) in &file.codegen_shadows {
            let unaliased = if entry.dup() || entry.multi() {
                false
            } else {
                if aliases.is_empty() {
                    aliases.resize(files.len(), None);
                }
                let member = entry.as_match(lazy).member.index();
                !*aliases[member].get_or_insert_with(|| {
                    !files[member].extraction_queries_complete()
                        || matches!(files[member].extraction_view(),
                        bald_resolve_extract_types::ExtractionView::Summary { meta, .. }
                        if meta.iter().any(|meta| meta.flags & bald_input_types::GsymMeta::DEFAULT_VERSION != 0))
                })
            };
            shadows.conditional(lazy, entry, file_index, unaliased);
        }
        // GNU rolls back unused as-needed definitions before the plugin rescan.
        // They may activate again in input order, after earlier archives.
        if lazy.order().is_lld() && !lto_objects.is_empty() {
            shadows.codegen.extend(file.codegen_shadows.iter().map(|(entry, _)| entry.key()));
        }
    }
    if !shadows.plugin_inputs.is_empty() && !lazy.order().is_lld() {
        for (index, seed) in file_seeds.iter().enumerate() {
            shadows
                .plugin_version_aliases
                .extend(seed.codegen_shadows.iter().filter(|(_, alias)| *alias).map(|(entry, _)| (entry.key(), index)));
        }
    }
    shadows.lto_objects = lto_objects;
    if (shadows.first.is_empty() && shadows.needed.is_empty()) || shadows.lto_objects.is_empty() {
        return shadows;
    }
    for name in lto_references {
        let name = rename(name.as_bytes()).unwrap_or(name.as_bytes());
        if let Some(entry) = lazy.entry_by_name(name_hash_keys, name) {
            shadows.lto_references.insert(entry.key());
        }
    }
    shadows
}
