//! Bounded reads of the native patch result before code transformations/digests.
//! Planners inspect an instruction window without cloning the output image.
use crate::patched_exec_ranges;
use bald_elf_types::Arch;
use bald_input_cache_patch::PatchPlan;
use bald_output_patch_validate::{ValidatedPatchOperation, validate_patch_plan};
use std::ops::Range;

pub struct Preview<'a> {
    length: usize,
    image: &'a [u8],
    operations: Vec<ValidatedPatchOperation<'a>>,
    index: Option<bald_range_index::Index>,
    arch: Arch,
    lld: bool,
    executable: Vec<(usize, usize)>,
}
impl<'a> Preview<'a> {
    pub fn new(image: &'a [u8], plan: &'a PatchPlan) -> anyhow::Result<Self> {
        Self::for_reads(image, plan, 1)
    }
    pub fn for_reads(image: &'a [u8], plan: &'a PatchPlan, reads: usize) -> anyhow::Result<Self> {
        let (arch, executable) = patched_exec_ranges(image)?;
        let validated = validate_patch_plan(image, plan)?;
        let length = image.len();
        let (operations, _) = validated.into_parts();
        let index = (reads > 8).then(|| {
            bald_range_index::Index::new(operations.iter().enumerate().filter_map(|(id, op)| {
                let range = match op {
                    ValidatedPatchOperation::FieldWrite(p) => p.output().as_range(),
                    ValidatedPatchOperation::Window(p) => p.slot().as_range(),
                    ValidatedPatchOperation::Gaps(p) => p.slot().as_range(),
                    ValidatedPatchOperation::Resize(p) => p.slot().as_range(),
                    ValidatedPatchOperation::CodeRewrites(_) => return None,
                };
                Some((range, id))
            }))
        });
        Ok(Self {
            index,
            length,
            image,
            operations,
            arch,
            lld: plan.lld,
            executable,
        })
    }

    /// Read after original-byte repairs, copies, fills and relocation writes,
    /// but before any conditional code rewrite or build-id update.
    pub fn read(&self, range: Range<usize>) -> Option<Vec<u8>> {
        if range.end > self.length {
            return None;
        }
        let mut bytes = vec![0; range.end.checked_sub(range.start)?];
        if let Some(part) = overlap(&range, &(0..self.image.len())) {
            bytes[..part.len()].copy_from_slice(&self.image[part]);
        }
        let ids = match &self.index {
            Some(index) => {
                bald_range_index::Matches::Selected(index.overlapping(range.clone()).into_iter())
            }
            None => bald_range_index::Matches::All(0..self.operations.len()),
        };
        for id in ids {
            match &self.operations[id] {
                ValidatedPatchOperation::CodeRewrites(_) => {}
                ValidatedPatchOperation::FieldWrite(write) => {
                    overlay(&range, &mut bytes, write.output().as_range(), write.bytes());
                }
                ValidatedPatchOperation::Window(patch) => {
                    // Limit gap planning to disjoint windows intersecting this read.
                    let base = patch.output().as_range().start;
                    let windows = patch.relative_windows();
                    let windows = if windows.len() > 16 && range.len() < patch.output().len() {
                        let first = windows.partition_point(|w| base + w.end <= range.start);
                        let windows = windows.slice(first..windows.len());
                        let last = windows.partition_point(|w| base + w.start < range.end);
                        windows.slice(0..last)
                    } else {
                        windows
                    };
                    if windows.is_empty() {
                        overlay(&range, &mut bytes, patch.output().as_range(), patch.input());
                    } else {
                        // Copy gaps, preserving window bytes from prior repairs and operations.
                        let output = patch.output().as_range();
                        let mut at = output.start;
                        for window in windows.iter() {
                            let end = base + window.start;
                            overlay(
                                &range,
                                &mut bytes,
                                at..end,
                                &patch.input()[at - output.start..end - output.start],
                            );
                            at = base + window.end;
                        }
                        overlay(
                            &range,
                            &mut bytes,
                            at..output.end,
                            &patch.input()[at - output.start..],
                        );
                    }
                    self.fill(&range, &mut bytes, patch.output().end()..patch.slot().end())?;
                }
                ValidatedPatchOperation::Gaps(patch) => {
                    for copy in patch.copies() {
                        overlay(&range, &mut bytes, copy.output().as_range(), copy.input());
                    }
                    self.fill(&range, &mut bytes, patch.output().end()..patch.slot().end())?;
                }
                ValidatedPatchOperation::Resize(patch) => {
                    overlay(&range, &mut bytes, patch.output().as_range(), patch.input());
                    self.fill(&range, &mut bytes, patch.output().end()..patch.slot().end())?;
                    for write in patch.writes() {
                        overlay(&range, &mut bytes, write.output().as_range(), write.bytes());
                    }
                }
            }
        }
        Some(bytes)
    }

    fn fill(&self, range: &Range<usize>, bytes: &mut [u8], whole: Range<usize>) -> Option<()> {
        let Some(part) = overlap(range, &whole) else {
            return Some(());
        };
        let destination = bytes.get_mut(part.start - range.start..part.end - range.start)?;
        if self
            .executable
            .iter()
            .any(|&(a, b)| a <= whole.start && whole.end <= b)
        {
            padding(self.arch, self.lld, destination, part.start, whole)?;
        } else {
            destination.fill(0);
        }
        Some(())
    }
}
fn overlap(a: &Range<usize>, b: &Range<usize>) -> Option<Range<usize>> {
    let (start, end) = (a.start.max(b.start), a.end.min(b.end));
    (start < end).then_some(start..end)
}
fn overlay(range: &Range<usize>, bytes: &mut [u8], output: Range<usize>, input: &[u8]) {
    if let Some(part) = overlap(range, &output) {
        bytes[part.start - range.start..part.end - range.start]
            .copy_from_slice(&input[part.start - output.start..part.end - output.start]);
    }
}

/// Reproduce the original fill's instruction boundaries, including x86's
/// ten-byte groups and fixed-width targets' partial leading/trailing words.
fn padding(arch: Arch, lld: bool, bytes: &mut [u8], at: usize, whole: Range<usize>) -> Option<()> {
    let end = at.checked_add(bytes.len())?;
    if at < whole.start || end > whole.end {
        return None;
    }
    if lld && matches!(arch, Arch::X86_64 | Arch::X86) {
        bytes.fill(0xcc);
        return Some(());
    }
    if matches!(arch, Arch::X86_64 | Arch::X86) {
        let mut cursor = at;
        while cursor < end {
            let start = whole.start + (cursor - whole.start) / 10 * 10;
            let count = (whole.end - start).min(10);
            let mut nop = [0; 10];
            bald_elf_code_fill::code_fill(arch, &mut nop[..count], start as u64);
            let to = end.min(start + count);
            bytes[cursor - at..to - at].copy_from_slice(&nop[cursor - start..to - start]);
            cursor = to;
        }
    } else {
        let start = whole.start.max(at & !3);
        let limit = whole.end.min(end.checked_add(3)? & !3);
        let mut fill = vec![0; limit - start];
        bald_elf_code_fill::code_fill(arch, &mut fill, start as u64);
        bytes.copy_from_slice(&fill[at - start..end - start]);
    }
    Some(())
}

#[cfg(test)]
mod tests;
