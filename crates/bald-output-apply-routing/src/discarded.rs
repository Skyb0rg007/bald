use anyhow::Result;
use bald_elf_types::SHF_ALLOC;
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};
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
        return Ok(if check(obj, job, layout, symbol, offset)? { 0 } else { addend as u64 });
    }
    let Some(value) = tombstone(obj, section, layout.dead_reloc, layout.lld) else {
        return Ok(addend as u64);
    };
    if let Some(twin) = crate::kept_twin(obj, layout, job, symbol) {
        return Ok(twin.wrapping_add_signed(addend));
    }
    Ok(value)
}
#[cold]
pub fn tombstone(obj: &ObjectFile<'_>, section: usize, dead_reloc: &[(String, u64)], lld: bool) -> Option<u64> {
    named_tombstone(obj.section_name(&obj.sections[section]), dead_reloc, lld)
}
fn named_tombstone(raw: &[u8], dead_reloc: &[(String, u64)], lld: bool) -> Option<u64> {
    let renamed;
    let name = match raw.strip_prefix(b".zdebug_") {
        Some(suffix) => {
            renamed = [b".debug_".as_slice(), suffix].concat();
            renamed.as_slice()
        }
        None => raw,
    };
    if let Some(&(_, value)) =
        dead_reloc.iter().rev().find(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, name))
    {
        return Some(value);
    }
    if lld && !name.starts_with(b".debug") && !name.starts_with(b".zdebug") {
        return None;
    }
    Some(if lld && name == b".debug_names" {
        u64::MAX
    } else {
        u64::from(name == b".debug_ranges" || lld && name == b".debug_loc")
    })
}
pub fn folded_target(
    obj: &ObjectFile<'_>,
    layout: &RelocationLayout<'_, '_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    job: &Job,
    symbol: usize,
) -> bool {
    let section = if symbol < obj.first_global {
        obj.sym_real_section(symbol).map(|s| bald_input_types::InputSectionId::new(job.section.file(), s))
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
pub fn gnu_ignored(name: &[u8]) -> bool {
    bald_layout_bin_names::gnu_debugging_section(name)
        || matches!(name, b".eh_frame" | b".gcc_except_table" | b".sframe")
}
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
    if (layout.lld || !ignored)
        && let Err(error) = crate::discarded_target(obj, section, symbol, offset, recovered)
    {
        if layout.lld && layout.noinhibit_exec {
            eprintln!("bald: warning: {error}");
        } else {
            return Err(error);
        }
    }
    Ok(crate::opd_tombstone(obj, section) || !layout.lld && (ignored || recovered && symbol < obj.first_global))
}
/// After absolute/DTPREL tombstone stores, LLD evaluates other fields with S=0.
#[cold]
pub fn nonalloc_value(
    job: &Job,
    obj: &ObjectFile<'_>,
    layout: &RelocationLayout<'_, '_>,
    symbol: usize,
    offset: u64,
    addend: i64,
) -> Result<u64> {
    if layout.lld && obj.sections[job.section.section().index()].sh_flags & SHF_ALLOC == 0 {
        return Ok(crate::kept_twin(obj, layout, job, symbol).unwrap_or(0).wrapping_add_signed(addend));
    }
    value(job, obj, layout, symbol, offset, addend)
}
#[cfg(test)]
mod tests {
    use super::named_tombstone;
    #[test]
    fn zdebug_sections_take_their_debug_tombstones() {
        assert_eq!(named_tombstone(b".zdebug_ranges", &[], true), Some(1));
        assert_eq!(named_tombstone(b".zdebug_loc", &[], true), Some(1));
        assert_eq!(named_tombstone(b".zdebug_info", &[], true), Some(0));
        assert_eq!(named_tombstone(b".debug_ranges", &[], true), Some(1));
        assert_eq!(named_tombstone(b".debug_names", &[], true), Some(u64::MAX));
        assert_eq!(named_tombstone(b".zdebug_names", &[], true), Some(u64::MAX));
        assert_eq!(named_tombstone(b".debug_names", &[], false), Some(0));
        assert_eq!(named_tombstone(b".debug_loc", &[], false), Some(0));
        assert_eq!(named_tombstone(b".zdebug_loc", &[], false), Some(0));
        assert_eq!(named_tombstone(b".debug_ranges", &[], false), Some(1));
        let rules = [(".debug_*".to_owned(), 42)];
        assert_eq!(named_tombstone(b".zdebug_info", &rules, true), Some(42));
        assert_eq!(named_tombstone(b".zdebug_ranges", &rules, true), Some(42));
        assert_eq!(named_tombstone(b".foo", &rules, true), None);
    }
}
