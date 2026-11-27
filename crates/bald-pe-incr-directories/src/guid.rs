use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::{DIRECTORY_DEBUG, Headers};

/// The file offset of the image's CodeView GUID (in its RSDS record).
pub fn offset(image: &[u8], headers: &Headers) -> Option<usize> {
    let (rva, size) = headers.directory(image, DIRECTORY_DEBUG)?;
    let base = headers.file_offset(u64::from(rva))? as usize;
    (0..size as usize / 28).find_map(|i| {
        let entry = image.get(base + i * 28..base + i * 28 + 28)?;
        let kind = u32::from_le_bytes(entry[12..16].try_into().ok()?);
        let at = u32::from_le_bytes(entry[24..28].try_into().ok()?) as usize;
        (kind == 2 && image.get(at..at + 4)? == b"RSDS").then_some(at + 4)
    })
}

/// The GUID a full link of the state's objects hashes
/// (`codeview_guid_and_digests`), when the image's GUID is such a hash.
pub fn hashed(state: &State) -> Option<[u8; 16]> {
    let (imports, policy) = bald_pe_guid::codec::split_policy(state.guid_imports.as_ref()?)?;
    let mut hash = bald_pe_guid::GuidHash::new();
    if let Some(order) = state.roots.as_ref().and_then(|r| r.selection_order.as_ref()).filter(|o| o.active()) {
        let owners = order.owners.as_deref()?;
        let mut selected = 0;
        for original in &state.objects {
            if original.is_removed() {
                continue;
            }
            let object = if matches!(
                bald_coff_types::SyntheticObject::of(&original.name),
                Some(bald_coff_types::SyntheticObject::AutoImport | bald_coff_types::SyntheticObject::Incremental)
            ) {
                original
            } else {
                let index = *owners.get(selected)? as usize;
                selected += 1;
                state.objects.get(index)?
            };
            hash.object(&object.name, &object.digest);
        }
        if selected != owners.len() {
            return None;
        }
    } else {
        for object in state.objects.iter().filter(|o| !o.is_removed()) {
            hash.object(&object.name, &object.digest);
        }
    }
    let (records, remainder) = imports.as_chunks::<7>();
    if !remainder.is_empty() {
        return None;
    }
    let mut import_hash = bald_pe_guid::GuidImports::default();
    for record in records {
        import_hash.record(record.iter().map(Vec::as_slice));
    }
    import_hash.mix_into(&mut hash);
    let guid = hash.finish();
    Some(policy.map_or(guid, |policy| bald_pe_guid::codec::mix_policy(guid, policy)))
}
