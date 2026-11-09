//! Address-sensitive input positions for dynamic relocation accounting.
use anyhow::Result;
use bald_layout_bin_types::Bin;

/// Ordinary output bases need no replay. A rare misaligned output starts its
/// count pass at the same address residue as the settled image, so input
/// ALIGN directives and GNU per-input relocation claims see the same sites.
#[cold]
pub fn seed_bases(bin: &mut Bin<'_>, bases: &[u8]) -> Result<()> {
    if bases.is_empty() {
        return Ok(());
    }
    for (section, &residue) in bin.outsecs.secs.iter_mut().zip(bases) {
        section.addr = u64::from(residue);
    }
    let made = bald_layout_bin_script::linker_made(&bin.outsecs.secs);
    for plan in &bin.script_plans {
        let address = bin.outsecs.secs[plan.out_sec].addr;
        if address == 0 {
            continue;
        }
        let old = bald_layout_script_replay::replay_script_section(plan, 0, &made, &mut bin.placements, None)?;
        let new = bald_layout_script_replay::replay_script_section(plan, address, &made, &mut bin.placements, None)?;
        if let (Some(old), Some(new)) = (old.commons_base, new.commons_base) {
            for (_, offset) in &mut bin.common_offsets {
                *offset = *offset - old + new;
            }
        }
        bin.outsecs.secs[plan.out_sec].size = new.size;
    }
    Ok(())
}
