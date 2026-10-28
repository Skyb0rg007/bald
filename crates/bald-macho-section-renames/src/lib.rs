//! ld64 output section and segment rename application.
use anyhow::Result;
use bald_macho_core::OutSec;

/// `-rename_section`, then `-rename_segment`, as lld applies them to output
/// sections. __TEXT holds the header and __LINKEDIT is not a section's, so
/// neither may be renamed or be a new name, and a rename may not land on a
/// section that already exists.
pub fn apply(
    header: &bald_macho_core::HeaderOptions,
    out_secs: &mut [OutSec],
) -> Result<Vec<usize>> {
    let mut renamed = Vec::new();
    if header.section_renames.is_empty() && header.segment_renames.is_empty() {
        return Ok(renamed);
    }
    let fixed = |segment: &str| matches!(segment, "__TEXT" | "__LINKEDIT" | "__PAGEZERO");
    // Each map sees its phase's original names. Reverse lookup gives a
    // repeated source its last value without chaining a target into a source.
    let original: Vec<_> = out_secs
        .iter()
        .map(|s| (s.segname.clone(), s.sectname.clone()))
        .collect();
    for (index, (segment, section)) in original.iter().enumerate() {
        if let Some([from_seg, from_sect, to_seg, to_sect]) = header
            .section_renames
            .iter()
            .rev()
            .find(|[from_seg, from_sect, _, _]| from_seg == segment && from_sect == section)
        {
            if (from_seg != to_seg && (fixed(from_seg) || fixed(to_seg)))
                || (from_seg != to_seg || from_sect != to_sect)
                    && original.iter().enumerate().any(|(other, (seg, sect))| {
                        other != index && seg == to_seg && sect == to_sect
                    })
            {
                anyhow::bail!(
                    "-rename_section {from_seg} {from_sect} {to_seg} {to_sect} is not supported by bald"
                );
            }
            (out_secs[index].segname, out_secs[index].sectname) = (to_seg.clone(), to_sect.clone());
            renamed.push(index);
        }
    }
    let segments: Vec<_> = out_secs.iter().map(|s| s.segname.clone()).collect();
    for (index, segment) in segments.iter().enumerate() {
        let Some((from, to)) = header
            .segment_renames
            .iter()
            .rev()
            .find(|(from, _)| from == segment)
        else {
            continue;
        };
        if fixed(from)
            || fixed(to)
            || (from != to
                && out_secs[index].size != 0
                && !out_secs[index].parts.is_empty()
                && segments.iter().any(|name| name == to))
        {
            anyhow::bail!("-rename_segment {from} {to} is not supported by bald");
        }
        out_secs[index].segname = to.clone();
        renamed.push(index);
    }
    Ok(renamed)
}
