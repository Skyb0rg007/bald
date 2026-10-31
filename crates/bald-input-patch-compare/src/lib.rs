//! Compare input contributions against existing output outside relocation fields.
#![forbid(unsafe_code)]
use bald_input_fingerprint::SecFp;
use bald_input_patch_spans::union::WindowView;
use bald_input_patch_spans::{GapCopy, gap_copies};
/// The result of comparing a contribution against the authenticated output.
pub enum Comparison {
    Unchanged,
    Changed,
    /// Only these gaps differ; every omitted gap already equals its new input.
    Gaps(Vec<GapCopy>),
}

impl Comparison {
    pub fn is_unchanged(&self) -> bool {
        matches!(self, Self::Unchanged)
    }
}

/// Retain changed spans only when multiple windows leave redundant copies.
/// Code repairs and relaxation keep their existing whole-window patch path.
/// `windows` has the same sorted, bounded union contract as `matches_output`.
pub fn compare_output(
    windows: WindowView<'_>,
    sec: &SecFp,
    data: &[u8],
    job: Option<&(u64, u64)>,
    deletions: Option<&Vec<(u32, u32)>>,
    output: &[u8],
) -> Comparison {
    if !sec.executable
        && deletions.is_none()
        && windows.len() > 1
        && let Some(copies) = changed_gaps(windows, sec, data, job, output)
    {
        return if copies.is_empty() {
            Comparison::Unchanged
        } else {
            Comparison::Gaps(copies)
        };
    }
    if matches_output(windows, sec, data, job, deletions, output) {
        Comparison::Unchanged
    } else {
        Comparison::Changed
    }
}

/// Fixed-width array equality lets LLVM inline the common eight-byte gap
/// without a library call. Array references keep unaligned reads safe.
#[inline]
fn equal_gap(left: &[u8], right: &[u8]) -> bool {
    if let (Ok(left_array), Ok(right_array)) =
        (<&[u8; 8]>::try_from(left), <&[u8; 8]>::try_from(right))
    {
        left_array == right_array
    } else {
        left == right
    }
}

fn changed_gaps(
    windows: WindowView<'_>,
    sec: &SecFp,
    data: &[u8],
    job: Option<&(u64, u64)>,
    output: &[u8],
) -> Option<Vec<GapCopy>> {
    let len = sec.body.len;
    let &(out_off, _) = job.filter(|&&(_, size)| size == len as u64)?;
    let input = data.get(sec.body.offset..sec.body.offset.checked_add(len)?)?;
    let out_off = usize::try_from(out_off).ok()?;
    let out = output.get(out_off..out_off.checked_add(len)?)?;
    let mut copies = Vec::new();
    let mut at = 0;
    for window in windows.iter().chain([bald_input_patch_spans::PatchWindow {
        start: len,
        end: len,
    }]) {
        let (start, end) = (window.start, window.end);
        if start > at && !equal_gap(&input[at..start], &out[at..start]) {
            // Keep collection bounded when a body edit changes many gaps.
            // Falling back reuses the ordinary window plan, never a prefix.
            if copies.len() == 8 {
                return None;
            }
            copies.push(GapCopy {
                input_start: at,
                input_end: start,
                output_start: at,
            });
        }
        at = at.max(end);
    }
    Some(copies)
}

/// Whether a placed section's new bytes equal the output's outside its
/// relocation windows, whose input bytes the window hash covers. Anything
/// unprovable counts as a change, which a window patch then rewrites.
/// `windows` must be the sorted union retained by `fingerprint_for_patch`
/// for this section and these input bytes.
pub fn matches_output(
    windows: WindowView<'_>,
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
    for window in windows.iter() {
        let (start, end) = (window.start, window.end);
        if start > at && !equal_gap(&input[at..start], &out[at..start]) {
            return false;
        }
        at = at.max(end);
    }
    input[at..] == out[at..]
}

/// `matches_output` for a section relaxation shrank: each gap between
/// windows is compared where the deletions moved it.
fn matches_relaxed_output(
    windows: WindowView<'_>,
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
    let windows: Vec<_> = windows.iter().collect();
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
