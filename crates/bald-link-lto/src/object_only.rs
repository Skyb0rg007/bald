//! Native payloads retained by GNU's mixed IR/ordinary partial links.
use anyhow::{Context, Result};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, LtoUnit};

const SHT_GNU_OBJECT_ONLY: u32 = 0x6fff_fff9;

pub(super) fn extract<'link>(storage: &'link LinkStorage, unit: &LtoUnit<'link>) -> Result<Option<FileRef<'link>>> {
    // LLVM bitcode has no ELF section container. The normal GCC ELF64 route
    // visits headers only, without parsing or copying the IR or symbol tables.
    if !unit.data.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    let payload = if unit.data.get(4..6) == Some(&[2, 1]) {
        let view = bald_elf64_view::Elf64View::parse(unit.data)?;
        view.sections()
            .find(|section| section.section_type() == SHT_GNU_OBJECT_ONLY)
            .map(|section| {
                section
                    .file_range(unit.data.len())
                    .map(|range| &unit.data[range])
                    .context(".gnu_object_only outside input")
            })
            .transpose()?
    } else {
        // The widening parser supplies the same bounds and byte-order checks
        // for ELF32 and big-endian GCC containers.
        let object = bald_input_parse::parse_relocatable_lto_object(storage, unit.name, unit.data)?;
        object
            .sections
            .iter()
            .position(|section| section.sh_type == SHT_GNU_OBJECT_ONLY)
            .map(|index| object.section_bytes(index))
            .transpose()?
    };
    let Some(payload) = payload else { return Ok(None) };
    let name = storage.retain(format!("{}(.gnu_object_only)", unit.name));
    let object = bald_input_parse::parse_object(storage, name.as_str(), payload)?;
    object.origin = object.origin.with_rank(unit.rank).with_archive_name_len(unit.archive_name_len);
    Ok(Some(object))
}
