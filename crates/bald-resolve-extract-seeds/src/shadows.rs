//! Gather input-specific archive shadows.
use crate::FileSeed;
use bald_input_name::NameHashKeys;
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_lazy_table::LazyTable;
use std::ops::Range;
/// Gather the shared definitions that follow an archive provider.
pub fn dso_shadows<'link, R>(
    name_hash_keys: &NameHashKeys,
    lazy: &LazyTable,
    file_seeds: &[FileSeed<'link, '_>],
    (lto_objects, lto_references): (Range<usize>, &[String]),
    rename: &R,
) -> DsoShadows
where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    let mut shadows = DsoShadows::default();
    for (file_index, file) in file_seeds.iter().enumerate() {
        for entry in &file.shadows {
            shadows.first.entry(entry.key()).or_insert(file_index);
            if !file.dso {
                shadows.regular.entry(entry.key()).or_insert(file_index);
            }
        }
        for entry in &file.codegen_shadows {
            shadows
                .needed
                .entry(entry.key())
                .or_default()
                .push(file_index);
        }
        if !lto_objects.is_empty() {
            shadows
                .codegen
                .extend(file.codegen_shadows.iter().map(|entry| entry.key()));
        }
    }
    if (shadows.first.is_empty() && shadows.needed.is_empty()) || lto_objects.is_empty() {
        return shadows;
    }
    shadows.lto_objects = lto_objects;
    for name in lto_references {
        let name = rename(name.as_bytes()).unwrap_or(name.as_bytes());
        if let Some(entry) = lazy.entry_by_name(name_hash_keys, name) {
            shadows.lto_references.insert(entry.key());
        }
    }
    shadows
}
