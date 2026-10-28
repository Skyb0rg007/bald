//! Refresh content classifications only for the coordinated ordered outputs.
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
};
use bald_pe_incr_image::image::Image;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::Headers;

/// Input memory permissions and every unrelated output must retain their proof.
/// The ordered group supplies current initialized/zero-fill content semantics.
pub fn repair(
    state: &mut State,
    before: &[u64],
    after: &[u64],
    headers: &Headers,
    image: &mut Image<'_>,
) -> Result<bool, String> {
    let Some(groups) = state.ordered.as_ref().filter(|g| g.active != 0) else {
        return Ok(false);
    };
    let content = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    let mut changes = Vec::new();
    for &word in after {
        let out = (word >> 32) as u32;
        let at = before.binary_search_by_key(&out, |w| (w >> 32) as u32).ok();
        let old = at.map_or(0, |at| before[at] as u32);
        let now = word as u32;
        if old == now {
            continue;
        }
        if (old ^ now) & !content != 0 || !groups.projected.iter().any(|r| r.output == out) {
            return Ok(false);
        }
        let output = state
            .outputs
            .get(out as usize)
            .ok_or("ordered content has no output")?;
        // These are image-wide input summaries, including foreign contributions
        // merged into this output. Their current content classes are therefore
        // sufficient even when the ordered group's namespace is not the output
        // name. Permission changes remain excluded above.
        // /MERGE into executable output preserves the full writer's code class.
        let chars = if output.chars & IMAGE_SCN_CNT_CODE != 0 {
            output.chars
        } else {
            (output.chars & !content) | (now & content)
        };
        let header = headers
            .sections
            .iter()
            .find(|h| u64::from(h.rva) == output.rva)
            .ok_or("ordered content has no section header")?;
        changes.push((out as usize, header.at + 36, chars));
    }
    for (output, at, chars) in changes {
        state.outputs[output].chars = chars;
        image.write(
            at,
            &bald_pe_write_headers::section_characteristics(chars).to_le_bytes(),
        )?;
    }
    Ok(true)
}

/// Compute aggregate sizes from the current physical headers after reflow.
pub fn aggregate(state: &State, headers: &Headers, image: &mut Image<'_>) -> Result<(), String> {
    if state.ordered.as_ref().is_none_or(|g| g.active == 0) {
        return Ok(());
    }
    let mut sizes = [0u32; 3];
    for header in &headers.sections {
        let chars = state
            .outputs
            .iter()
            .find(|o| o.rva == u64::from(header.rva))
            .ok_or("ordered header has no output classification")?
            .chars;
        let index = if chars & IMAGE_SCN_CNT_CODE != 0 {
            0
        } else if chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            2
        } else {
            1
        };
        let size = if chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            u64::from(header.virtual_size)
                .next_multiple_of(u64::from(headers.file_alignment.max(1)))
        } else {
            u64::from(header.raw_size)
        };
        sizes[index] = sizes[index]
            .checked_add(
                u32::try_from(size).map_err(|_| "ordered aggregate size exceeds PE limits")?,
            )
            .ok_or("ordered aggregate size exceeds PE limits")?;
    }
    for (index, size) in sizes.into_iter().enumerate() {
        image.write(headers.optional + 4 + index * 4, &size.to_le_bytes())?;
    }
    Ok(())
}
