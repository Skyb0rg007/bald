//! GNU mixed partial links keep native relocatable objects beside their IR.
use super::{MemberScan, checked_elf64_view, elf32, scan_member_impl};
use anyhow::{Context, Result, ensure};
use bald_elf_types::SHT_GNU_OBJECT_ONLY;
use bald_input_storage::LinkStorage;
use bald_input_types::GsymMeta;

/// Read only when the existing section scan found the native container.
/// A full transcode preserves payload bytes for ELF32/big-endian inputs.
pub fn payloads<'link>(storage: &'link LinkStorage, name: &str, data: &'link [u8]) -> Result<Vec<&'link [u8]>> {
    let data = if elf32::needs_transcoding(data) { elf32::transcode(storage, name, data)? } else { data };
    let view = checked_elf64_view(name, data)?;
    let mut payloads = Vec::new();
    // A linker script can rename an older metadata section while retaining
    // its GNU type. GNU consumes only the canonical native container.
    for section in view.sections().filter(|section| {
        section.section_type() == SHT_GNU_OBJECT_ONLY && view.section_name_eq(*section, b".gnu_object_only")
    }) {
        let range =
            section.file_range(data.len()).with_context(|| format!("{name}: native partial payload exceeds file"))?;
        let payload = &data[range];
        ensure!(!payload.is_empty(), "{name}: empty native partial payload");
        payloads.push(payload);
    }
    Ok(payloads)
}

/// Native definitions must also extract a mixed member from an archive.
/// Keep each original IR/native metadata row, including its binding flags.
pub(super) fn with_native_symbols<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    mut scan: MemberScan<'link>,
) -> Result<MemberScan<'link>> {
    let mut symbols = scan.symbols.to_vec();
    let mut metadata = scan.metadata.to_vec();
    for payload in payloads(storage, name, data)? {
        let native = scan_member_impl::<false>(storage, name, payload, false, &[], 0, &mut false)?;
        ensure!(
            !native.is_lto && !native.has_object_only,
            "{name}: native partial payload contains IR or nested payloads"
        );
        symbols.extend_from_slice(native.symbols);
        metadata.extend_from_slice(native.metadata);
        scan.has_deplibs |= native.has_deplibs;
    }
    // This combined summary is not a plain native member, even when the
    // IR part has no symbol rows and the first row came from its payload.
    if let Some(first) = metadata.first_mut() {
        first.flags = (first.flags & !GsymMeta::PLAIN_NATIVE_MEMBER) | GsymMeta::NATIVE_PLUGIN_SUMMARY;
    }
    // SAFETY: symbol names borrow retained input bytes; dropping these rows
    // never reads the borrowed content, and link storage outlives the view.
    scan.symbols = unsafe { storage.retain_borrowed(symbols) }.as_slice();
    scan.metadata = storage.retain(metadata).as_slice();
    Ok(scan)
}
