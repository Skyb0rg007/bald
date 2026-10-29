//! Finalize dynamic CFI record reservations after live CIE/FDE packing.
#![forbid(clippy::pub_use)]
use bald_input_types::{FileId, FileRef, InputSectionId};
use bald_layout_dyn::DynShape;
use bald_layout_placement::{EH_FRAME_SEC, Placement};
use bald_layout_script_types::{EhFrames, OutSecs};
pub fn trim(
    shape: &mut DynShape,
    output: &mut OutSecs,
    eh: &EhFrames,
    files: &[FileRef<'_>],
    placements: &[&mut [Placement]],
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> anyhow::Result<()> {
    let Some(info) = shape
        .dyn_info
        .as_ref()
        .filter(|d| d.layout.dt_flags & 4 != 0)
    else {
        return Ok(());
    };
    let Some(section) = info.layout.rela_dyn_sec else {
        return Ok(());
    };
    let mut unused = 0;
    let mut retained = false;
    for (file, sites) in shape.abs64_sites.iter().enumerate() {
        for site in sites {
            if placements[file][site.section().index()].out_sec != EH_FRAME_SEC {
                continue;
            }
            let relocation = files[file]
                .relas_for(site.section().index())?
                .at(site.relocation().index());
            if eh
                .relocation_offset(
                    InputSectionId::new(FileId::from_usize_unchecked(file), site.section()),
                    relocation.r_offset,
                )
                .is_none()
            {
                unused += 24;
            } else {
                retained = true;
            }
        }
    }
    output.secs[section].size = output.secs[section]
        .size
        .checked_sub(unused)
        .ok_or_else(|| anyhow::anyhow!("CFI dynamic relocation reservation underflows"))?;
    if retained {
        diagnostics.warn(format_args!("relocation in read-only section .eh_frame"));
        diagnostics.warn(format_args!(
            "creating DT_TEXTREL in a position-independent output"
        ));
    }
    Ok(())
}
