//! A weak DSO definition supplies COMMON initialization only for copy sites.
use anyhow::Result;
use bald_elf_types::{
    EM_AARCH64, EM_RISCV, EM_X86_64, R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_ADD_ABS_LO12_NC,
    R_AARCH64_ADR_PREL_LO21, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_ADR_PREL_PG_HI21_NC, R_AARCH64_LDST8_ABS_LO12_NC,
    R_AARCH64_LDST16_ABS_LO12_NC, R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_LDST64_ABS_LO12_NC,
    R_AARCH64_LDST128_ABS_LO12_NC, R_RISCV_32, R_RISCV_64, R_RISCV_HI20, R_RISCV_LO12_I, R_RISCV_LO12_S,
    R_RISCV_PCREL_HI20, R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_GOTOFF64,
    R_X86_64_GOTPC32, R_X86_64_GOTPC64, R_X86_64_PC8, R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64, SHF_ALLOC,
    SHF_EXCLUDE, SHF_WRITE,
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
    is_candidate: impl Fn(GlobalId) -> bool,
) -> Result<bool> {
    if files.iter().any(|file| !matches!(file.e_machine, EM_X86_64 | EM_AARCH64 | EM_RISCV)) {
        return Ok(true);
    }
    if cache.is_none() {
        let mut direct = FxHashSet::default();
        for (fi, file) in files.iter().enumerate() {
            if !resolution.file_globals[fi].iter().any(|id| is_candidate(*id)) {
                continue;
            }
            for (si, section) in file.sections.iter().enumerate() {
                if section.sh_flags & (SHF_ALLOC | SHF_EXCLUDE) != SHF_ALLOC
                    || discarded[fi].as_ref().is_some_and(|mask| mask[si])
                {
                    continue;
                }
                for rela in file.relas_scratch(si)?.iter() {
                    let read_only = section.sh_flags & SHF_WRITE == 0;
                    let copy = match file.e_machine {
                        EM_AARCH64 => {
                            matches!(
                                rela.rtype(),
                                R_AARCH64_ADR_PREL_LO21
                                    | R_AARCH64_ADR_PREL_PG_HI21
                                    | R_AARCH64_ADR_PREL_PG_HI21_NC
                                    | R_AARCH64_ADD_ABS_LO12_NC
                                    | R_AARCH64_LDST8_ABS_LO12_NC
                                    | R_AARCH64_LDST16_ABS_LO12_NC
                                    | R_AARCH64_LDST32_ABS_LO12_NC
                                    | R_AARCH64_LDST64_ABS_LO12_NC
                                    | R_AARCH64_LDST128_ABS_LO12_NC
                            ) || read_only
                                && matches!(rela.rtype(), R_AARCH64_ABS16 | R_AARCH64_ABS32 | R_AARCH64_ABS64)
                        }
                        EM_RISCV => {
                            matches!(rela.rtype(), R_RISCV_HI20 | R_RISCV_PCREL_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S)
                                || read_only && matches!(rela.rtype(), R_RISCV_32 | R_RISCV_64)
                        }
                        _ => {
                            matches!(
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
                            ) || rela.rtype() == R_X86_64_64 && read_only
                        }
                    };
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

/// GC can remove the last direct access that justified a weak provider's COPY.
pub fn after_gc(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    dsos: &[bald_dynamic::SharedObject<'_>],
    discarded: &[Option<Vec<bool>>],
) -> Result<()> {
    use bald_resolve_types::{Definition, PositionalHistory, RANK_COMMON};
    if !resolution.has_common || dsos.is_empty() {
        return Ok(());
    }
    let mut cache = None;
    let mut candidates = None;
    let mut restored = FxHashSet::default();
    for event in &resolution.positional_history {
        let PositionalHistory::CommonDefinition { global, copy_alignment } = *event else {
            continue;
        };
        if copy_alignment == 0 {
            continue;
        }
        let symbol = &resolution.globals[global.index()];
        let Definition::Dynamic { source, size, .. } = symbol.def else {
            continue;
        };
        let Some(provider) = source.dso() else {
            continue;
        };
        if !dsos[provider.index()].definition(symbol.name()).is_some_and(|definition| definition.weak) {
            continue;
        }
        let candidates = candidates.get_or_insert_with(|| {
            resolution
                .positional_history
                .iter()
                .filter_map(|event| {
                    if let PositionalHistory::CommonDefinition { global, .. } = *event { Some(global) } else { None }
                })
                .collect::<FxHashSet<_>>()
        });
        if needs_copy(&mut cache, files, resolution, global, discarded, |id| candidates.contains(&id))? {
            continue;
        }
        let symbol = &mut resolution.globals[global.index()];
        symbol.def = Definition::Common { size, align: 1u64 << (copy_alignment - 1) };
        symbol.rank = RANK_COMMON;
        restored.insert(global);
    }
    resolution.strong_dynamic_references.retain(|id| !restored.contains(id));
    Ok(())
}
