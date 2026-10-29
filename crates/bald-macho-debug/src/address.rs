//! Translate source debug coordinates through the current atom placements.
use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_macho_commands::out_sec_number;
use bald_macho_core::{MachoPlacements, OutSec};
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, OutputSectionId};
use bald_macho_input::MachoObject;

pub fn translate_input_address(
    object: &MachoObject<'_>,
    placements: &MachoPlacements,
    out_secs: &[OutSec],
    sec_order: &[OutputSectionId],
    object_id: ObjectId,
    value: u64,
) -> Result<Option<(u8, u64)>> {
    for (section_index, section) in object.sections.iter().enumerate() {
        let end = section
            .addr
            .checked_add(section.size)
            .context("Mach-O input section address range overflows u64")?;
        if value < section.addr || (value >= end && section.size != 0) {
            continue;
        }
        let Some(placement) = placements.get(AtomId::new(
            object_id,
            InputSectionId::from_usize_unchecked(section_index),
        )) else {
            return Ok(None);
        };
        let output = out_secs
            .get(placement.out_sec.index())
            .context("Mach-O placement references a missing output section")?;
        let address = output
            .addr
            .checked_add(placement.offset)
            .and_then(|address| address.checked_add(value - section.addr))
            .context("Mach-O translated symbol address overflows u64")?;
        return Ok(Some((
            u8::try_from(out_sec_number(sec_order, placement.out_sec))
                .map_err(|e| int_context(e, "Mach-O section number exceeds u8"))?,
            address,
        )));
    }
    Ok(None)
}
