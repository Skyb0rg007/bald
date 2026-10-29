//! Cold recovery for relocations whose original target was discarded.

use anyhow::Result;
use bald_elf_types::SHF_ALLOC;
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};

/// The replacement for S+A, after the caller has checked DISCARDED.
/// Allocated references must not silently become null pointers. Debug
/// references either follow a surviving debug-group twin or take the
/// configured tombstone, independently of the original addend.
#[cold]
#[inline(never)]
pub fn value(
    job: &Job,
    obj: &ObjectFile<'_>,
    layout: &RelocationLayout<'_, '_>,
    symbol: usize,
    offset: u64,
    addend: i64,
) -> Result<u64> {
    let section = job.section.section().index();
    if obj.sections[section].sh_flags & SHF_ALLOC != 0
        || !layout.lld && !gnu_ignored(obj.section_name(&obj.sections[section]))
    {
        return Ok(if check(obj, job, layout, symbol, offset)? {
            0
        } else {
            addend as u64
        });
    }
    if !uses_tombstone(obj, section, layout.dead_reloc, layout.lld) {
        return Ok(addend as u64);
    }
    if let Some(twin) = crate::kept_twin(obj, layout, job, symbol) {
        return Ok(twin.wrapping_add_signed(addend));
    }
    Ok(tombstone(obj, section, layout.dead_reloc, layout.lld))
}

/// The value ld writes for a non-allocated section's reference to a
/// discarded section: 1 in `.debug_ranges` and DWARF 4 `.debug_loc` (as lld
/// does) so a range or location list does not end early at a 0,0 pair, else
/// 0. lld's `-z dead-reloc-in-nonalloc=GLOB=VALUE` chooses the value
/// instead, the last rule matching the section's name. A legacy
/// `.zdebug_X` section is matched as the `.debug_X` it decompresses to.
#[cold]
pub fn tombstone(
    obj: &ObjectFile<'_>,
    section: usize,
    dead_reloc: &[(String, u64)],
    lld: bool,
) -> u64 {
    named_tombstone(obj.section_name(&obj.sections[section]), dead_reloc, lld)
}

/// LLD limits tombstones to DWARF metadata and explicitly matched sections.
#[cold]
pub fn uses_tombstone(
    obj: &ObjectFile<'_>,
    section: usize,
    rules: &[(String, u64)],
    lld: bool,
) -> bool {
    let name = obj.section_name(&obj.sections[section]);
    !lld || name.starts_with(b".debug_")
        || name.starts_with(b".zdebug_")
        || rules
            .iter()
            .any(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, name))
}

fn named_tombstone(raw: &[u8], dead_reloc: &[(String, u64)], lld: bool) -> u64 {
    let renamed;
    let name = match raw.strip_prefix(b".zdebug_") {
        Some(suffix) => {
            renamed = [b".debug_".as_slice(), suffix].concat();
            renamed.as_slice()
        }
        None => raw,
    };
    dead_reloc
        .iter()
        .rev()
        .find(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, name))
        .map_or_else(
            || {
                if lld && name == b".debug_names" {
                    u64::MAX
                } else {
                    u64::from(matches!(name, b".debug_ranges" | b".debug_loc"))
                }
            },
            |&(_, value)| value,
        )
}

/// ICF aliases keep their runtime address but LLD clears their debug ranges.
/// Global relocations can name a definition in another input file.
pub fn folded_target(
    obj: &ObjectFile<'_>,
    layout: &RelocationLayout<'_, '_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    job: &Job,
    symbol: usize,
) -> bool {
    let section = if symbol < obj.first_global {
        obj.sym_real_section(symbol)
            .map(|s| bald_input_types::InputSectionId::new(job.section.file(), s))
    } else {
        let id = resolution.file_globals[job.section.file().index()][symbol - obj.first_global];
        match resolution.globals[id.index()].def {
            bald_resolve_types::Definition::Section(r) => layout.files[r.file.index()]
                .sym_real_section(r.sym.index())
                .map(|s| bald_input_types::InputSectionId::new(r.file, s)),
            bald_resolve_types::Definition::Common { .. }
            | bald_resolve_types::Definition::LinkerDefined
            | bald_resolve_types::Definition::Absolute { .. }
            | bald_resolve_types::Definition::WeakUndef
            | bald_resolve_types::Definition::DeferredUndef
            | bald_resolve_types::Definition::Dynamic { .. }
            | bald_resolve_types::Definition::DiscardedCommon { .. } => None,
        }
    };
    section.is_some_and(|section| layout.icf_folded.contains(&section))
}

/// GNU's ignored metadata references may follow a kept COMDAT twin or tombstone.
pub fn gnu_ignored(name: &[u8]) -> bool {
    name.starts_with(b".debug")
        || name.starts_with(b".zdebug")
        || name.starts_with(b".stab")
        || matches!(name, b".eh_frame" | b".gcc_except_table")
}

/// Validate a discarded reference and report whether to clear its whole S+A.
pub fn check(
    obj: &ObjectFile<'_>,
    job: &Job,
    layout: &RelocationLayout<'_, '_>,
    symbol: usize,
    offset: u64,
) -> Result<bool> {
    let section = job.section.section().index();
    let ignored = gnu_ignored(obj.section_name(&obj.sections[section]));
    let recovered = layout.symbol_flags[job.section.file().index()][symbol]
        & bald_input_types::symbol_flags::RECOVER_DISCARDED
        != 0;
    if layout.lld || !ignored {
        crate::discarded_target(obj, section, symbol, offset, recovered)?;
    }
    Ok(crate::opd_tombstone(obj, section) || !layout.lld && (ignored || recovered))
}

#[cfg(test)]
mod tests {
    use super::named_tombstone;

    #[test]
    fn zdebug_sections_take_their_debug_tombstones() {
        assert_eq!(named_tombstone(b".zdebug_ranges", &[], true), 1);
        assert_eq!(named_tombstone(b".zdebug_loc", &[], true), 1);
        assert_eq!(named_tombstone(b".zdebug_info", &[], true), 0);
        assert_eq!(named_tombstone(b".debug_ranges", &[], true), 1);
        assert_eq!(named_tombstone(b".debug_names", &[], true), u64::MAX);
        assert_eq!(named_tombstone(b".zdebug_names", &[], true), u64::MAX);
        assert_eq!(named_tombstone(b".debug_names", &[], false), 0);
        let rules = [(".debug_*".to_owned(), 42)];
        assert_eq!(named_tombstone(b".zdebug_info", &rules, true), 42);
        assert_eq!(named_tombstone(b".zdebug_ranges", &rules, true), 42);
        assert_eq!(named_tombstone(b".foo", &rules, true), 0);
    }
}
