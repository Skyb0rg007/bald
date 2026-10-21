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
    if obj.sections[section].sh_flags & SHF_ALLOC != 0 {
        crate::discarded_target(obj, section, symbol, offset)?;
        return Ok(addend as u64);
    }
    if let Some(twin) = crate::kept_twin(obj, layout, job, symbol) {
        return Ok(twin.wrapping_add_signed(addend));
    }
    Ok(tombstone(obj, section, layout.dead_reloc))
}

/// The value ld writes for a non-allocated section's reference to a
/// discarded section: 1 in `.debug_ranges` and DWARF 4 `.debug_loc` (as lld
/// does) so a range or location list does not end early at a 0,0 pair, else
/// 0. lld's `-z dead-reloc-in-nonalloc=GLOB=VALUE` chooses the value
/// instead, the last rule matching the section's name. A legacy
/// `.zdebug_X` section is matched as the `.debug_X` it decompresses to.
#[cold]
pub fn tombstone(obj: &ObjectFile<'_>, section: usize, dead_reloc: &[(String, u64)]) -> u64 {
    named_tombstone(obj.section_name(&obj.sections[section]), dead_reloc)
}

fn named_tombstone(raw: &[u8], dead_reloc: &[(String, u64)]) -> u64 {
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
            || u64::from(matches!(name, b".debug_ranges" | b".debug_loc")),
            |&(_, value)| value,
        )
}

#[cfg(test)]
mod tests {
    use super::named_tombstone;

    #[test]
    fn zdebug_sections_take_their_debug_tombstones() {
        assert_eq!(named_tombstone(b".zdebug_ranges", &[]), 1);
        assert_eq!(named_tombstone(b".zdebug_loc", &[]), 1);
        assert_eq!(named_tombstone(b".zdebug_info", &[]), 0);
        assert_eq!(named_tombstone(b".debug_ranges", &[]), 1);
        let rules = [(".debug_*".to_owned(), 42)];
        assert_eq!(named_tombstone(b".zdebug_info", &rules), 42);
        assert_eq!(named_tombstone(b".zdebug_ranges", &rules), 42);
        assert_eq!(named_tombstone(b".foo", &rules), 0);
    }
}
