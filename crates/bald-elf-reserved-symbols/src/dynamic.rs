//! AUTH relocations can create dynamic metadata after ordinary image policy was settled.
use anyhow::Result;
use bald_elf_types::{EM_AARCH64, SHF_ALLOC, SHF_EXCLUDE};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, RANK_UNDEF, Resolution, lookup_gidx};

/// Strong static `_DYNAMIC` references need a cold check before undefined diagnostics.
/// Weak references stay unresolved until assignment knows whether metadata was emitted.
pub fn bind<'link>(
    resolution: &mut Resolution<'link>,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    script: Option<&bald_script_sections::Sections>,
    lld: bool,
    relocatable: bool,
) -> Result<()> {
    if relocatable || files.first().is_none_or(|f| f.e_machine != EM_AARCH64) {
        return Ok(());
    }
    let Some(index) = lookup_gidx(&resolution.shards, resolution.name_hash_keys, b"_DYNAMIC")
    else {
        return Ok(());
    };
    let global = &resolution.globals[index.index()];
    if global.rank != RANK_UNDEF
        || global.strong_ref.is_none()
        || !matches!(global.def, Definition::WeakUndef)
    {
        return Ok(());
    }
    let script = script.filter(|s| bald_layout_script_flags::may_discard_relocations(s));
    for (file_index, file) in files.iter().enumerate() {
        for (section, sh) in file.sections.iter().enumerate() {
            if sh.sh_flags & (SHF_ALLOC | SHF_EXCLUDE) != SHF_ALLOC
                || discarded[file_index]
                    .as_ref()
                    .is_some_and(|mask| mask[section])
                || script.is_some_and(|s| {
                    lld && bald_layout_script_flags::input_relocations_discarded(
                        s,
                        file.origin.source(file.name),
                        file.section_name(sh),
                        sh.sh_flags,
                    )
                })
            {
                continue;
            }
            for relocation in file.relas_for(section)? {
                if !(580..=598).contains(&relocation.rtype()) {
                    continue;
                }
                let symbol = relocation.sym() as usize;
                let null = if symbol >= file.first_global {
                    let target = resolution.file_globals[file_index][symbol - file.first_global];
                    is_null(resolution, index, target)
                } else {
                    symbol != 0 && file.symbols[symbol].is_undef()
                };
                if !null {
                    resolution.globals[index.index()].def = Definition::LinkerDefined;
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

fn is_null(resolution: &Resolution<'_>, dynamic: GlobalId, target: GlobalId) -> bool {
    target != dynamic
        && matches!(
            resolution.globals[target.index()].def,
            Definition::WeakUndef | Definition::DeferredUndef
        )
}
