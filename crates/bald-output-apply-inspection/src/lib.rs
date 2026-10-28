//! LLD keeps original fields of forbidden text relocations in inspection images.
use anyhow::Result;
use bald_elf_types::{Arch, R_X86_64_64, SHF_ALLOC, SHF_WRITE};
use bald_error::implementation::{integer_context, missing};
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_reloc_scan::{GF_BASE_REL, GF_DYNAMIC, GF_INTERPOSABLE};
use bald_resolve_types::Resolution;
#[cold]
pub fn restore_text_fields(
    dst: &mut [u8],
    src: &[u8],
    job: &Job,
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
) -> Result<()> {
    let section = job.section.section().index();
    if !(layout.pie || layout.shared)
        || layout.dynamic.is_none()
        || layout.arch != Arch::X86_64
        || obj.sections[section].sh_flags & (SHF_ALLOC | SHF_WRITE) != SHF_ALLOC
    {
        return Ok(());
    }
    let relas = obj.relas_scratch(section)?;
    for rela in relas.view().iter() {
        if rela.rtype() != R_X86_64_64 {
            continue;
        }
        let index = rela.sym() as usize;
        let moving = match index.checked_sub(obj.first_global) {
            Some(global) => {
                let global = resolution.file_globals[job.section.file().index()][global];
                layout.global_flags[global.index()] & (GF_BASE_REL | GF_DYNAMIC | GF_INTERPOSABLE)
                    != 0
            }
            None => obj
                .symbols
                .get(index)
                .is_some_and(|symbol| !symbol.is_abs() && !symbol.is_undef()),
        };
        if !moving {
            continue;
        }
        let offset = layout.deletions.remap(job.section, rela.r_offset);
        let offset = usize::try_from(offset).map_err(|error| {
            integer_context(error, "inspection relocation offset exceeds usize")
        })?;
        let original = src
            .get(rela.r_offset as usize..)
            .and_then(|tail| tail.get(..8))
            .ok_or_else(|| missing("inspection source field is out of bounds"))?;
        dst.get_mut(offset..)
            .and_then(|tail| tail.get_mut(..8))
            .ok_or_else(|| missing("inspection destination field is out of bounds"))?
            .copy_from_slice(original);
    }
    Ok(())
}
