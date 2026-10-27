// Frozen pre-optimization public validator, for complete result/diagnostic comparison.
use anyhow::Result;
use bald_elf_types::{SHF_ALLOC, SHF_TLS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
pub fn validate_tls_adjacent(outsecs: &[OutputSection], order: &[OutputSectionId]) -> Result<()> {
    let placed: Vec<&OutputSection> = order
        .iter()
        .map(|section| &outsecs[section.index()])
        .filter(|s| {
            s.flags & SHF_ALLOC != 0 && (s.size != 0 || s.flags & SHF_TLS != 0 && s.inputs.any())
        })
        .collect();
    let is_tls = |s: &&OutputSection| s.flags & SHF_TLS != 0;
    let (Some(first), Some(last)) = (
        placed.iter().position(is_tls),
        placed.iter().rposition(is_tls),
    ) else {
        return Ok(());
    };
    if let Some(intruder) = placed[first..=last].iter().find(|s| !is_tls(s)) {
        return Err(bald_error::invalid_invocation(format!(
            "TLS sections are not adjacent: non-TLS section {} lies between them",
            String::from_utf8_lossy(&intruder.name)
        )));
    }
    // Nor between them in memory: a `--section-start=.tbss=` placed apart
    // would stretch the PT_TLS template over everything in between, which
    // GNU ld refuses the same way.
    for pair in placed[first..=last].windows(2) {
        let (end, next) = (pair[0].addr + pair[0].size, pair[1]);
        if next.addr <= end.next_multiple_of(next.align.max(1)) {
            continue;
        }
        if let Some(intruder) = (placed.iter())
            .find(|s| !is_tls(s) && s.size != 0 && (end..=next.addr).contains(&s.addr))
        {
            return Err(bald_error::invalid_invocation(format!(
                "TLS sections are not adjacent: non-TLS section {} lies between {} and {} \
                 in memory",
                String::from_utf8_lossy(&intruder.name),
                String::from_utf8_lossy(&pair[0].name),
                String::from_utf8_lossy(&next.name)
            )));
        }
    }
    Ok(())
}
