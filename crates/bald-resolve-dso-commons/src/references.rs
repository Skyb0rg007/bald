//! A weak DSO definition supplies COMMON initialization only for copy sites.
use anyhow::Result;
use bald_elf_types::{
    EM_X86_64, R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_GOTOFF64,
    R_X86_64_GOTPC32, R_X86_64_GOTPC64, R_X86_64_PC8, R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64,
    SHF_ALLOC, SHF_EXCLUDE, SHF_WRITE,
};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::Resolution;
use rustc_hash::FxHashSet;

pub fn needs_copy(
    cache: &mut Option<FxHashSet<GlobalId>>,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    global: GlobalId,
    discarded: &[Option<Vec<bool>>],
) -> Result<bool> {
    // Preserve the existing policy on other targets.
    if files.iter().any(|file| file.e_machine != EM_X86_64) {
        return Ok(true);
    }
    if cache.is_none() {
        let mut direct = FxHashSet::default();
        for (fi, file) in files.iter().enumerate() {
            for (si, section) in file.sections.iter().enumerate() {
                if section.sh_flags & (SHF_ALLOC | SHF_EXCLUDE) != SHF_ALLOC
                    || discarded[fi].as_ref().is_some_and(|mask| mask[si])
                {
                    continue;
                }
                for rela in file.relas_scratch(si)?.iter() {
                    let copy = matches!(
                        rela.rtype(),
                        R_X86_64_PC8
                            | R_X86_64_PC16
                            | R_X86_64_PC32
                            | R_X86_64_PC64
                            | R_X86_64_8
                            | R_X86_64_16
                            | R_X86_64_32
                            | R_X86_64_32S
                            | R_X86_64_GOTOFF64
                            | R_X86_64_GOTPC32
                            | R_X86_64_GOTPC64
                    ) || rela.rtype() == R_X86_64_64
                        && section.sh_flags & SHF_WRITE == 0;
                    if copy
                        && let Some(local) = (rela.sym() as usize).checked_sub(file.first_global)
                        && let Some(&target) = resolution.file_globals[fi].get(local)
                    {
                        direct.insert(target);
                    }
                }
            }
        }
        *cache = Some(direct);
    }
    Ok(cache.as_ref().unwrap().contains(&global))
}
