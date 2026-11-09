//! Materialize the native half of a plugin-claimed GNU partial object.
use anyhow::{Result, ensure};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GsymMeta, ObjectFile};

fn mark_native_payload(object: &mut ObjectFile<'_>) {
    let mut metadata = object.gsym_meta.to_vec();
    if let Some(first) = metadata.first_mut() {
        first.flags |= GsymMeta::NATIVE_PLUGIN_OBJECT;
        object.gsym_meta = object.storage.retain(metadata).as_slice();
    }
}

/// Rewriting native bytes must retain their original archive-reference boundary.
pub fn preserve_native_payload(parsed: &mut ObjectFile<'_>, original: &ObjectFile<'_>) {
    if original.symbol_features.lto_generated() {
        parsed.symbol_features.mark_lto_generated();
    }
    if original.gsym_meta.first().is_some_and(|meta| meta.flags & GsymMeta::NATIVE_PLUGIN_OBJECT != 0) {
        mark_native_payload(parsed);
    }
}

/// The payload joins at its container's original file/member position.
pub fn load<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    (archive_name_len, rank): (u32, u32),
) -> Result<Vec<FileRef<'link>>> {
    let payloads = bald_input_scan::object_only::payloads(storage, name, data)?;
    let mut objects = Vec::with_capacity(payloads.len());
    for (index, payload) in payloads.into_iter().enumerate() {
        let name = storage.retain(format!("{name}(.gnu_object_only.{index})")).as_str();
        let scan = bald_input_scan::scan_elf_member(storage, name, payload)?;
        ensure!(!scan.is_lto && !scan.has_object_only, "{name}: expected a native relocatable payload");
        let object = super::parse_object_prehashed(storage, name, payload, scan.metadata)?;
        mark_native_payload(object);
        object.origin = object.origin.with_archive_name_len(archive_name_len).with_rank(rank);
        objects.push(&*object);
    }
    Ok(objects)
}

/// The native-only pass is cold: ordinary links never build this subset.
/// Standalone files and embedded payloads precede selected archive members,
/// which retain physical input/member order rather than extraction order.
pub fn native_inputs<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    file_indices: &[usize],
    unclaimed: &[usize],
) -> Result<Option<Vec<FileRef<'link>>>> {
    let ir: std::collections::HashSet<_> = unclaimed.iter().copied().collect();
    let mut ordered: Vec<_> = files.iter().copied().zip(file_indices.iter().copied()).collect();
    ordered.sort_by_key(|(_, index)| *index);
    let mut standalone = Vec::new();
    let mut archived = Vec::new();
    let mut selected_ir = false;
    for (file, index) in ordered {
        if ir.contains(&index) {
            selected_ir = true;
            standalone.extend(load(
                storage,
                file.name,
                file.data,
                (file.origin.archive_name_len(), file.origin.rank()),
            )?);
        } else {
            // This separate native pass uses the subset's order. Outer archive
            // arrival ranks must not override its weak/COMDAT ownership.
            let file = if file.origin.load_order() == 0 {
                file
            } else {
                // SAFETY: the descriptor borrows retained input and teardown
                // never reads it. Only this pass's shallow copy changes order.
                unsafe {
                    storage.retain_borrowed(bald_input_types::ObjectFile {
                        origin: file.origin.with_load_order(0, false),
                        ..(*file).clone()
                    })
                }
            };
            if file.origin.archive_name_len() == 0 {
                standalone.push(file);
            } else {
                archived.push(file);
            }
        }
    }
    standalone.extend(archived);
    Ok((selected_ir && !standalone.is_empty()).then_some(standalone))
}
