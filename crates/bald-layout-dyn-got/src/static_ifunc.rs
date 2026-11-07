use anyhow::Result;
use bald_input_types::{FileId, FileRef, InputSymbolId, SectionRelocationId, SymbolId};
use bald_reloc::irelative_site;
use bald_resolve_types::Resolution;
/// Static startup processes the IPLT table too: non-canonical x86-64
/// address words need their own resolver record alongside the GOT slots.
pub fn static_ifunc_words(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    global_flags: &[u8],
    iplt: &bald_layout_types::IpltTable,
    sites: &[Vec<SectionRelocationId>],
) -> Result<u64> {
    let mut count = 0;
    for (file, object) in files.iter().enumerate() {
        for site in &sites[file] {
            let relocation = object.relas_for(site.section().index())?.at(site.relocation().index());
            if relocation.rtype() == bald_elf_types::R_X86_64_64 && relocation.r_addend == 0 {
                let target =
                    InputSymbolId::new(FileId::from_usize_unchecked(file), SymbolId::from_u32(relocation.sym()));
                count += u64::from(irelative_site(object, resolution, (global_flags, Some(iplt)), target).is_some());
            }
        }
    }
    Ok(count)
}
