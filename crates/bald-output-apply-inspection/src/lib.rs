//! LLD keeps original fields of forbidden relocations in inspection images.
use anyhow::Result;
use bald_elf_types::{
    Arch, R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_GOTOFF64,
    R_X86_64_PC8, R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_TPOFF32, R_X86_64_TPOFF64,
    SHF_ALLOC, SHF_WRITE,
};
use bald_error::implementation::{integer_context, missing};
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_reloc_scan::{GF_BASE_REL, GF_DYNAMIC, GF_INTERPOSABLE};
use bald_resolve_types::Resolution;
#[cold]
pub fn restore_fields(
    dst: &mut [u8],
    src: &[u8],
    job: &Job,
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
) -> Result<()> {
    let section = job.section.section().index();
    let flags = obj.sections[section].sh_flags;
    if layout.arch != Arch::X86_64 || flags & SHF_ALLOC == 0 {
        return Ok(());
    }
    let relas = obj.relas_scratch(section)?;
    for rela in relas.view().iter() {
        if layout
            .deletions
            .section(job.section)
            .is_some_and(|deletions| deletions.erased(rela.r_offset))
        {
            continue;
        }
        if !matches!(
            rela.rtype(),
            R_X86_64_8
                | R_X86_64_16
                | R_X86_64_32
                | R_X86_64_32S
                | R_X86_64_64
                | R_X86_64_PC32
                | R_X86_64_PC64
                | R_X86_64_PC16
                | R_X86_64_PC8
                | R_X86_64_GOTOFF64
                | R_X86_64_TPOFF32
                | R_X86_64_TPOFF64
        ) {
            continue;
        }
        let index = rela.sym() as usize;
        let global = index
            .checked_sub(obj.first_global)
            .map(|index| resolution.file_globals[job.section.file().index()][index]);
        let global_flags = global.map_or(0, |global| layout.global_flags[global.index()]);
        let width = match rela.rtype() {
            R_X86_64_TPOFF32 | R_X86_64_TPOFF64 if layout.shared => {
                if rela.rtype() == R_X86_64_TPOFF32 {
                    4
                } else {
                    8
                }
            }
            R_X86_64_8 | R_X86_64_16 | R_X86_64_32 | R_X86_64_32S
                if layout.pie || layout.shared =>
            {
                let moving = if global.is_some() {
                    global_flags & (GF_BASE_REL | GF_DYNAMIC | GF_INTERPOSABLE) != 0
                } else {
                    obj.symbols
                        .get(index)
                        .is_some_and(|symbol| !symbol.is_abs() && !symbol.is_undef())
                };
                if !moving {
                    continue;
                }
                match rela.rtype() {
                    R_X86_64_8 => 1,
                    R_X86_64_16 => 2,
                    _ => 4,
                }
            }
            R_X86_64_64
                if layout.suppress_textrel
                    && (layout.pie || layout.shared)
                    && layout.dynamic.is_some()
                    && flags & SHF_WRITE == 0 =>
            {
                let moving = if global.is_some() {
                    global_flags & (GF_BASE_REL | GF_DYNAMIC | GF_INTERPOSABLE) != 0
                } else {
                    obj.symbols
                        .get(index)
                        .is_some_and(|symbol| !symbol.is_abs() && !symbol.is_undef())
                };
                if !moving {
                    continue;
                }
                8
            }
            R_X86_64_PC32 | R_X86_64_PC64 | R_X86_64_PC16 | R_X86_64_PC8 | R_X86_64_GOTOFF64
                if layout.shared && global_flags & GF_INTERPOSABLE != 0 =>
            {
                match rela.rtype() {
                    R_X86_64_PC32 => 4,
                    R_X86_64_PC16 => 2,
                    R_X86_64_PC8 => 1,
                    _ => 8,
                }
            }
            _ => continue,
        };
        let offset = layout.deletions.remap(job.section, rela.r_offset);
        let offset = usize::try_from(offset).map_err(|error| {
            integer_context(error, "inspection relocation offset exceeds usize")
        })?;
        let original = src
            .get(rela.r_offset as usize..)
            .and_then(|tail| tail.get(..width))
            .ok_or_else(|| missing("inspection source field is out of bounds"))?;
        dst.get_mut(offset..)
            .and_then(|tail| tail.get_mut(..width))
            .ok_or_else(|| missing("inspection destination field is out of bounds"))?
            .copy_from_slice(original);
    }
    Ok(())
}
