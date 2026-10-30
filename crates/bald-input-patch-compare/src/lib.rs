//! Compare input contributions against existing output outside relocation fields.
#![forbid(unsafe_code)]
use bald_input_fingerprint::SecFp;
use bald_input_patch_spans::{PatchWindow, gap_copies};
/// Whether a placed section's new bytes equal the output's outside its
/// relocation windows, whose input bytes the window hash covers. Anything
/// unprovable counts as a change, which a window patch then rewrites.
/// `windows` must be the sorted union retained by `fingerprint_for_patch`
/// for this section and these input bytes.
pub fn matches_output(
    windows: &[(usize, usize)],
    sec: &SecFp,
    data: &[u8],
    job: Option<&(u64, u64)>,
    deletions: Option<&Vec<(u32, u32)>>,
    output: &[u8],
) -> bool {
    let len = sec.body.len;
    if let Some(deletions) = deletions {
        return matches_relaxed_output(windows, sec, data, job, deletions, output).unwrap_or(false);
    }
    let Some(&(out_off, _)) = job.filter(|&&(_, size)| size == len as u64) else {
        return false;
    };
    let (Some(input), Some(out)) = (
        data.get(sec.body.offset..sec.body.offset + len),
        usize::try_from(out_off)
            .ok()
            .and_then(|at| output.get(at..at.checked_add(len)?)),
    ) else {
        return false;
    };
    let mut at = 0;
    for &(start, end) in windows {
        if start > at && input[at..start] != out[at..start] {
            return false;
        }
        at = at.max(end);
    }
    input[at..] == out[at..]
}

/// `matches_output` for a section relaxation shrank: each gap between
/// windows is compared where the deletions moved it.
fn matches_relaxed_output(
    windows: &[(usize, usize)],
    sec: &SecFp,
    data: &[u8],
    job: Option<&(u64, u64)>,
    deletions: &[(u32, u32)],
    output: &[u8],
) -> Option<bool> {
    let len = sec.body.len;
    let &(out_off, size) = job?;
    let input = data.get(sec.body.offset..sec.body.offset.checked_add(len)?)?;
    let out = output.get(usize::try_from(out_off).ok()?..)?;
    // A deletion proof belongs to a relocated section. Its retained windows
    // have already been decoded, bounded and merged during fingerprinting.
    sec.rela.as_ref()?;
    let windows: Vec<_> = windows
        .iter()
        .map(|&(start, end)| PatchWindow { start, end })
        .collect();
    let copies = gap_copies(&windows, deletions, len)?;
    let removed: u64 = deletions.iter().map(|&(_, count)| u64::from(count)).sum();
    if size != (len as u64).checked_sub(removed)? {
        return Some(false);
    }
    Some(copies.iter().all(|copy| {
        let span = copy.input_end - copy.input_start;
        out.get(copy.output_start..copy.output_start + span)
            == Some(&input[copy.input_start..copy.input_end])
    }))
}

#[cfg(test)]
mod tests;
