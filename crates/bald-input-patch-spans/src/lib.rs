//! Relocation windows and verbatim copy spans for relaxed section patches.
pub mod relocations;
pub mod union;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PatchWindow {
    pub start: usize,
    pub end: usize,
}

impl PatchWindow {
    #[inline]
    fn from_pair((start, end): (usize, usize)) -> Self {
        Self { start, end }
    }
}

const _: [(); std::mem::size_of::<(usize, usize)>()] = [(); std::mem::size_of::<PatchWindow>()];

/// New input bytes `input_start..input_end` (section-relative) belong at
/// `output_start` in the section's relaxed output.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GapCopy {
    pub input_start: usize,
    pub input_end: usize,
    pub output_start: usize,
}

/// The spans outside merged `windows` of a `len`-byte section, placed past
/// the bytes `deletions` removed before them. `None` unless every deletion
/// lies inside one window, which is what keeps the gaps verbatim.
pub fn gap_copies(
    windows: &[PatchWindow],
    deletions: &[(u32, u32)],
    len: usize,
) -> Option<Vec<GapCopy>> {
    let mut copies = Vec::with_capacity(windows.len() + 1);
    let (mut at, mut removed, mut next) = (0usize, 0usize, 0usize);
    for window in windows.iter().chain([&PatchWindow {
        start: len,
        end: len,
    }]) {
        if window.start > at {
            copies.push(GapCopy {
                input_start: at,
                input_end: window.start,
                output_start: at.checked_sub(removed)?,
            });
        }
        while let Some(&(start, count)) = deletions.get(next) {
            let (start, end) = (start as usize, start as usize + count as usize);
            if start >= window.end && window.end < len {
                break;
            }
            if start < window.start || end > window.end {
                return None;
            }
            removed += count as usize;
            next += 1;
        }
        at = at.max(window.end);
    }
    Some(copies)
}

/// Convert an already merged union without walking it again to merge it.
/// Fingerprinting proves the sorted, disjoint interval boundaries; retaining
/// those boundaries also retains exactly the bytes covered by its window hash.
#[inline]
pub fn windows_from_union(sorted: Vec<(usize, usize)>) -> Vec<PatchWindow> {
    // Equal-sized records let Vec's in-place collector reuse the input buffer.
    sorted.into_iter().map(PatchWindow::from_pair).collect()
}

/// Merge sorted restore windows. Relocations closer than a window apart
/// share one: every window restores the old output's bytes, so restoring
/// their union is the same patch.
pub fn merged_windows(sorted: Vec<(usize, usize)>) -> Vec<PatchWindow> {
    let mut windows = windows_from_union(sorted);
    windows.dedup_by(|current, previous| {
        if current.start <= previous.end {
            previous.end = previous.end.max(current.end);
            true
        } else {
            false
        }
    });
    windows
}

/// A resize that still needs authenticated ownership of non-padding tail bytes.
pub struct ProtectedTail {
    pub section: bald_input_types::SectionId,
    pub offset: u64,
    pub size: u64,
    pub capacity: u64,
}

#[cfg(test)]
mod tests;
