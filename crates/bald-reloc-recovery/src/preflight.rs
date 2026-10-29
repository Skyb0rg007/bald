//! Diagnose recoverable discarded references once, before writing or chaining.
use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_elf_types::{SHF_ALLOC, SHF_COMPRESSED, SHT_NOBITS};
use bald_input_storage::LinkStorage;
use bald_input_types::symbol_flags::{DISCARDED, RECOVER_DISCARDED};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_types::Layout;

#[cold]
pub fn discarded<'link>(
    diagnostics: &Diagnostics,
    lld: bool,
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    layout: &mut Layout<'link>,
) -> Result<()> {
    for (file, object) in files.iter().enumerate() {
        let flags = layout.symbols.symbol_flags[file];
        if !flags.iter().any(|flags| flags & DISCARDED != 0) {
            continue;
        }
        let mut recovered = Vec::new();
        for (section, header) in object.sections.iter().enumerate() {
            if (lld && header.sh_flags & SHF_ALLOC == 0)
                || (!lld
                    && bald_output_apply_routing::discarded::gnu_ignored(
                        object.section_name(header),
                    ))
                || header.sh_type == SHT_NOBITS
                || header.sh_size == 0
            {
                continue;
            }
            let id = InputSectionId::from_usize_unchecked(file, section);
            let Some(output) = layout.sections.placements[file][section]
                .out_sec
                .output_section()
            else {
                continue;
            };
            let output = &layout.sections.outsecs[output.index()];
            if output.is_nobits()
                || output.ignores_input_contents()
                || output.flags & SHF_COMPRESSED != 0
                || layout.sections.icf_folded.contains(&id)
            {
                continue;
            }
            for relocation in object.relas_for(section)? {
                let symbol = relocation.sym() as usize;
                if flags
                    .get(symbol)
                    .is_some_and(|flags| flags & DISCARDED != 0)
                    && let Err(error) = bald_output_apply_routing::discarded_target(
                        object,
                        section,
                        symbol,
                        relocation.r_offset,
                        false,
                    )
                {
                    if lld {
                        diagnostics.warn(format_args!("{error}"));
                    } else {
                        diagnostics.recovered_error(format_args!("{error}"));
                    }
                    recovered.push(symbol);
                }
            }
        }
        if !recovered.is_empty() {
            let flags = storage.with_arena(|arena| arena.copy_slice(flags));
            for symbol in recovered {
                flags[symbol] |= RECOVER_DISCARDED;
            }
            layout.symbols.symbol_flags[file] = flags;
        }
    }
    Ok(())
}

/// GNU resolves a NONE relocation's symbol even though it writes no bytes.
#[cold]
#[inline(never)]
pub fn none(
    object: &bald_input_types::ObjectFile<'_>,
    job: &bald_output_apply_types::Job,
    layout: &bald_output_apply_types::RelocationLayout<'_, '_>,
    (symbol, offset): (usize, u64),
) -> Result<()> {
    if layout.symbol_flags[job.section.file().index()]
        .get(symbol)
        .is_some_and(|flags| flags & DISCARDED != 0)
    {
        bald_output_apply_routing::discarded::check(object, job, layout, symbol, offset)?;
    }
    Ok(())
}
