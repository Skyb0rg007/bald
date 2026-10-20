//! The image's CodeView GUID, which a patch keeps what a full link writes.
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
    let imports = state.guid_imports.as_ref()?;
    let mut hash = bald_pe_guid::GuidHash::new();
    for object in state.objects.iter().filter(|o| o.name != "<removed>") {
        hash.object(&object.name, &object.digest);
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
    Some(hash.finish())
}
