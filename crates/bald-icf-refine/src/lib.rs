use bald_elf::{Arch, SHF_EXECINSTR};
use bald_icf_relocations::{field, preserved};
use bald_icf_types::{Cand, FdeRef, Target, h, merge_fragment};
use bald_input_types::{FileRef, ObjectFile, SectionId};
pub fn refine_classes(files: &[FileRef], candidates: &[Option<Cand>], arch: Arch) -> Vec<u32> {
    // First compare actual bytes, relocation metadata and stable targets.
    // Candidate references start in one coarse class and are split below.
    let coarse = vec![0; candidates.len()];
    let (initial, _) = bald_icf_partition::partition(
        candidates.len(),
        |i| candidates[i].as_ref().map_or(0, |c| c.seed),
        |a, b| {
            a == b
                || match (&candidates[a], &candidates[b]) {
                    (Some(a), Some(b)) => candidates_equal(files, &coarse, arch, a, b),
                    _ => false,
                }
        },
    );
    bald_icf_partition::refine_classes(
        initial,
        |i| {
            candidates[i]
                .iter()
                .flat_map(|c| c.targets.iter())
                .filter_map(|t| {
                    if let Target::Cand(id, _) = t {
                        Some(id.index())
                    } else {
                        None
                    }
                })
        },
        |i, classes| {
            candidates[i].iter().flat_map(|c| c.targets.iter()).fold(
                classes[i] as u64,
                |hash, target| match target {
                    Target::Cand(id, _) => h(hash, classes[id.index()] as u64),
                    _ => hash,
                },
            )
        },
        |a, b, classes| match (&candidates[a], &candidates[b]) {
            (Some(a), Some(b)) => a.targets.iter().zip(&b.targets).all(|(a, b)| {
                match (a, b) {
                    (Target::Cand(a, _), Target::Cand(b, _)) => {
                        classes[a.index()] == classes[b.index()]
                    }
                    _ => true, // Exact static identity was established by the initial partition.
                }
            }),
            _ => a == b,
        },
    )
}

fn streams_equal(
    left: &ObjectFile,
    left_section: SectionId,
    right: &ObjectFile,
    right_section: SectionId,
    arch: Arch,
) -> bool {
    let (left_bytes, right_bytes) = match (
        left.section_bytes(left_section.index()),
        right.section_bytes(right_section.index()),
    ) {
        (Ok(left), Ok(right)) => (left, right),
        _ => return false,
    };
    let (left_relas, right_relas) = match (
        left.relas_for(left_section.index()),
        right.relas_for(right_section.index()),
    ) {
        (Ok(left), Ok(right)) => (left, right),
        _ => return false,
    };
    if left_bytes.len() != right_bytes.len() || left_relas.len() != right_relas.len() {
        return false;
    }
    let mut position = 0usize;
    for (left_rela, right_rela) in left_relas.iter().zip(right_relas) {
        if left_rela.r_offset != right_rela.r_offset || left_rela.rtype() != right_rela.rtype() {
            return false;
        }
        let offset = left_rela.r_offset as usize;
        if left_bytes.get(position..offset.min(left_bytes.len()))
            != right_bytes.get(position..offset.min(right_bytes.len()))
        {
            return false;
        }
        if preserved(arch, left_rela.rtype(), left_bytes, offset)
            != preserved(arch, right_rela.rtype(), right_bytes, offset)
        {
            return false;
        }
        position = position.max(offset + field(arch, left_rela.rtype()).0);
    }
    left_bytes.get(position.min(left_bytes.len())..)
        == right_bytes.get(position.min(right_bytes.len())..)
}

/// Append one CFI record to `masked`, with each relocated field replaced by
/// its offset, type and preserved bits, and an FDE's CIE pointer omitted.
/// Returns false when the record's section cannot be read.
fn masked_cfi_record(
    obj: &ObjectFile,
    fde: &FdeRef,
    offset: u32,
    len: u32,
    is_fde: bool,
    arch: Arch,
    masked: &mut Vec<u8>,
) -> bool {
    let Ok(bytes) = obj.section_bytes(fde.eh_shndx.index()) else {
        return false;
    };
    let Ok(relas) = obj.relas_for(fde.eh_shndx.index()) else {
        return false;
    };
    let relas = fde.relocations(relas, offset, len);
    let start = offset as usize;
    let end = (start + len as usize).min(bytes.len());
    let mut position = start;
    let push_bytes = |from: usize, to: usize, masked: &mut Vec<u8>| {
        let to = to.min(bytes.len());
        let from = from.min(to);
        if is_fde {
            // An FDE's CIE pointer (bytes 4..8) depends on section layout.
            let (hole_start, hole_end) = (start + 4, start + 8);
            masked.extend_from_slice(&bytes[from..to.min(hole_start).max(from)]);
            masked.extend_from_slice(&bytes[from.max(hole_end).min(to)..to]);
        } else {
            masked.extend_from_slice(&bytes[from..to]);
        }
    };
    for rela in relas {
        let relocation_offset = rela.r_offset as usize;
        if relocation_offset < start || relocation_offset >= end {
            continue;
        }
        push_bytes(position, relocation_offset, masked);
        masked.extend_from_slice(&(relocation_offset - start).to_le_bytes());
        masked.extend_from_slice(&rela.rtype().to_le_bytes());
        masked.extend_from_slice(
            &preserved(arch, rela.rtype(), bytes, relocation_offset).to_le_bytes(),
        );
        position = position.max(relocation_offset + field(arch, rela.rtype()).0);
    }
    push_bytes(position, end, masked);
    true
}

thread_local! {
    /// Reused record buffers: ICF compares hundreds of thousands of FDEs.
    static CFI_BUFFERS: std::cell::RefCell<(Vec<u8>, Vec<u8>)> =
        const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
}

/// Whether two CFI records are readable and equal once masked.
#[expect(
    clippy::too_many_arguments,
    reason = "both records keep their object, FDE and extent explicit"
)]
fn cfi_records_equal(
    left_object: &ObjectFile,
    left_fde: &FdeRef,
    left: (u32, u32),
    right_object: &ObjectFile,
    right_fde: &FdeRef,
    right: (u32, u32),
    is_fde: bool,
    arch: Arch,
) -> bool {
    CFI_BUFFERS.with(|buffers| {
        let (left_masked, right_masked) = &mut *buffers.borrow_mut();
        left_masked.clear();
        right_masked.clear();
        masked_cfi_record(
            left_object,
            left_fde,
            left.0,
            left.1,
            is_fde,
            arch,
            left_masked,
        ) && masked_cfi_record(
            right_object,
            right_fde,
            right.0,
            right.1,
            is_fde,
            arch,
            right_masked,
        ) && left_masked == right_masked
    })
}

fn targets_equal(files: &[FileRef], classes: &[u32], left: &Target, right: &Target) -> bool {
    match (left, right) {
        (Target::Absolute(a, x), Target::Absolute(b, y)) => a == b && x == y,
        (Target::Global(a, x), Target::Global(b, y)) => a == b && x == y,
        (Target::Section(a, x), Target::Section(b, y)) => a == b && x == y,
        (Target::Cand(left, left_offset), Target::Cand(right, right_offset)) => {
            classes[left.index()] == classes[right.index()] && left_offset == right_offset
        }
        (
            Target::Merge(left_section, left_offset, left_extra),
            Target::Merge(right_section, right_offset, right_extra),
        ) => {
            left_extra == right_extra
                && match (
                    merge_fragment(
                        files[left_section.file().index()],
                        left_section.section(),
                        *left_offset,
                    ),
                    merge_fragment(
                        files[right_section.file().index()],
                        right_section.section(),
                        *right_offset,
                    ),
                ) {
                    (Some((left, left_delta)), Some((right, right_delta))) => {
                        left == right && left_delta == right_delta
                    }
                    (None, None) => left_section == right_section && left_offset == right_offset,
                    _ => false,
                }
        }
        _ => false,
    }
}

fn candidates_equal(
    files: &[FileRef],
    classes: &[u32],
    arch: Arch,
    left: &Cand,
    right: &Cand,
) -> bool {
    let left_object = &files[left.section.file().index()];
    let right_object = &files[right.section.file().index()];
    let left_section = &left_object.sections[left.section.section().index()];
    let right_section = &right_object.sections[right.section.section().index()];
    if left_section.sh_size != right_section.sh_size
        || left_section.sh_addralign != right_section.sh_addralign
        || (left_section.sh_flags ^ right_section.sh_flags) & SHF_EXECINSTR != 0
        || left.targets.len() != right.targets.len()
        || left.lsda.is_some() != right.lsda.is_some()
    {
        return false;
    }
    if !streams_equal(
        left_object,
        left.section.section(),
        right_object,
        right.section.section(),
        arch,
    ) {
        return false;
    }
    if let (Some(left_lsda), Some(right_lsda)) = (left.lsda, right.lsda)
        && !streams_equal(left_object, left_lsda, right_object, right_lsda, arch)
    {
        return false;
    }
    if left.fdes.len() != right.fdes.len() {
        return false;
    }
    for (left_fde, right_fde) in left.fdes.iter().zip(&right.fdes) {
        if !cfi_records_equal(
            left_object,
            left_fde,
            (left_fde.off, left_fde.len),
            right_object,
            right_fde,
            (right_fde.off, right_fde.len),
            true,
            arch,
        ) || !cfi_records_equal(
            left_object,
            left_fde,
            (left_fde.cie_off, left_fde.cie_len),
            right_object,
            right_fde,
            (right_fde.cie_off, right_fde.cie_len),
            false,
            arch,
        ) {
            return false;
        }
    }
    left.targets
        .iter()
        .zip(&right.targets)
        .all(|(left, right)| targets_equal(files, classes, left, right))
}

#[cfg(test)]
mod tests {
    #[test]
    fn stable_target_hash_collisions_do_not_mean_equal_targets() {
        use super::{Target, h, targets_equal};
        let a = 17;
        let b = 29;
        let addend = h(2, a) ^ h(2, b);
        // These exact identities collided under the previous Stable(u64) encoding.
        assert_eq!(h(h(2, a), 0), h(h(2, b), addend));
        assert!(!targets_equal(
            &[],
            &[],
            &Target::Absolute(a, 0),
            &Target::Absolute(b, addend)
        ));
        assert!(targets_equal(
            &[],
            &[],
            &Target::Absolute(a, 0),
            &Target::Absolute(a, 0)
        ));
    }
}
