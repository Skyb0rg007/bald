//! Per-pass facts the script walker derives without per-section state.
use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::RelroBounds;
use bald_script_symbol_types::snapshots::Overlay;

/// DATA_SEGMENT_ALIGN (start, end) and DATA_SEGMENT_RELRO_END (end, padded
/// end, prefix end) as the walker recorded them.
pub type RelroMarks = (Option<(u64, u64)>, Option<(u64, u64, u64)>);

/// The RELRO bounds a pass's DATA_SEGMENT_ALIGN/RELRO_END assignments describe.
pub fn relro_bounds(
    outsecs: &[OutputSection],
    (data_segment, relro_end): RelroMarks,
    (adjusted, lld): (bool, bool),
) -> anyhow::Result<Option<RelroBounds>> {
    Ok(match (data_segment, relro_end) {
        (Some((start, _)), Some((end, pad_end, prefix))) if start <= end || adjusted => {
            let inside = (outsecs.iter())
                .filter(|o| o.flags & SHF_ALLOC != 0 && (start..end).contains(&o.addr));
            let live = inside.clone().any(|o| o.size > 0 && o.addr < prefix);
            (live || adjusted).then(|| RelroBounds {
                start,
                content_end: end,
                prefix_end: prefix,
                region_end: pad_end,
                align: inside.fold(1, |align, o| align.max(o.align)),
            })
        }
        (_, Some(_)) if !lld => {
            anyhow::bail!("linker script: invalid assignment to location counter")
        }
        _ => None,
    })
}

/// OVERLAY group effects for a member that has no output section.
///
/// LLD always keeps the lead's header and ends the group with
/// `. = base + max(size)` whatever members survive, so a dropped later
/// member there only leaves `.` at the group's end.
///
/// GNU keeps every member statement, emitted or not: the lead member's
/// address and load address fix the group base (`overlay_vma` is `ADDR` of
/// the lead), later members load after it, and the last member leaves `.` at
/// base plus the largest member. An empty member therefore still opens the
/// group and moves `.`, independently of how many members are emitted.
/// Returns the location counter after the member.
pub fn absent_overlay_member(
    overlay: &mut Overlay,
    last_load: &mut Option<(u64, u64)>,
    group: u32,
    (address, at): (u64, Option<u64>),
) -> u64 {
    if overlay.group != Some(group) {
        // Without AT, the lead keeps the previous section's VMA/LMA distance.
        let lma = at.unwrap_or_else(|| {
            last_load.map_or(address, |(vma, lma)| {
                address.wrapping_add(lma.wrapping_sub(vma))
            })
        });
        *overlay = Overlay {
            group: Some(group),
            vma: address,
            lma,
            end: address,
        };
        *last_load = Some((address, lma));
    }
    overlay.end
}

/// End of TLS storage, whose NOBITS contribution does not advance image dot.
pub fn tls_bss_end(section: &OutputSection) -> anyhow::Result<u64> {
    use anyhow::Context as _;
    section
        .addr
        .checked_add(section.size)
        .context("TLS bss extent overflows")
}
