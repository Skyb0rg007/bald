//! Zero only newly exposed COMMON bytes within their owned physical storage.
use crate::{Allocation, Span};
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::OutputState;
use bald_pe_incr_tables::headers::Headers;
use bald_relink_reason::{Decline, Kind};

pub fn clear(
    output: &OutputState,
    headers: &Headers,
    image: &mut Image<'_>,
    allocation: Allocation,
    before: Option<Span>,
) -> Result<(), Decline> {
    let header = headers
        .sections
        .iter()
        .find(|h| u64::from(h.rva) == output.rva)
        .ok_or("COMMON storage has no physical output header")?;
    let offset = allocation
        .rva
        .checked_sub(output.rva)
        .ok_or("COMMON storage precedes its output")?;
    let end = offset
        .checked_add(allocation.size)
        .filter(|&n| n <= output.size)
        .ok_or("COMMON storage exceeds its output")?;
    if header.raw_size == 0 {
        return Ok(());
    }
    if output.file_off != u64::from(header.raw_offset) {
        return Err("COMMON file backing differs from its output proof".into());
    }
    if end > u64::from(header.raw_size) {
        return Err(Decline::new(
            Kind::Capacity,
            "COMMON exceeds owned file backing",
        ));
    }
    // A retained part of the same allocation is already zero. Capacity can
    // contain executable padding, so growth must clear its newly active tail.
    let retained = before
        .filter(|s| s.rva == allocation.rva && s.output == allocation.arena.output)
        .map_or(0, |s| s.size.min(allocation.size));
    if retained == allocation.size {
        return Ok(());
    }
    let at = output
        .file_off
        .checked_add(offset)
        .and_then(|n| n.checked_add(retained))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("COMMON file coordinate overflows")?;
    let len = usize::try_from(allocation.size - retained).map_err(|_| "COMMON extent overflows")?;
    image.fill(at, len, 0)?;
    Ok(())
}
