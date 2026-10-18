//! Exact synthetic-word repairs for snapshots proving all placement and input
//! section characteristics unchanged. Keep the narrow writer's byte granularity.
use bald_pe_incr_image::image::Image;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::Headers;

pub fn repair(
    state: &mut State,
    headers: &Headers,
    image: &mut Image<'_>,
) -> Result<Vec<(usize, Vec<u8>)>, bald_relink_reason::Decline> {
    let pe32 = state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let mut ranges = vec![(headers.directory_at(9), 16)];
    let tls = super::definition(state, &[if pe32 { b"__tls_used" } else { b"_tls_used" }]);
    if let Some(rva) = tls {
        let len = if pe32 { 24 } else { 40 };
        let at = super::location(state, rva, len).ok_or("TLS directory exceeds the image")?;
        ranges.push((at + len as usize - 4, 4));
    }
    if let Some(rva) = super::definition(state, &[b"_load_config_used", b"__load_config_used"]) {
        let at = super::location(state, rva, 4).ok_or("load configuration exceeds the image")?;
        let size = u64::from(super::read32(image, at)?);
        // Fixed placement does not permit Size to read through the next input.
        let fits = state
            .objects
            .iter()
            .filter_map(|o| o.detail.as_ref())
            .any(|d| {
                d.sections.iter().any(|s| {
                    let start = state.outputs[s.out as usize].rva + s.off;
                    rva >= start && rva - start < s.len && size <= s.len - (rva - start)
                })
            });
        if !fits {
            return Err("load configuration exceeds its owning contribution".into());
        }
        let field = if pe32 { 0x36 } else { 0x4e };
        if state.dependent_load_flags.is_some() && size >= field as u64 + 2 {
            ranges.push((at + field, 2));
        }
    }
    let before: Vec<_> = ranges
        .iter()
        .map(|&(at, len)| image.read(at, len).map(|b| b.into_owned()))
        .collect::<Option<_>>()
        .ok_or("loader metadata exceeds the image")?;
    super::rewrite(state, headers, &[], &[], image, false)?;
    let mut writes = Vec::new();
    for ((at, len), before) in ranges.into_iter().zip(before) {
        let after = image
            .read(at, len)
            .ok_or("loader metadata exceeds the image")?;
        if after.as_ref() != before {
            writes.push((at, after.into_owned()));
        }
    }
    Ok(writes)
}
