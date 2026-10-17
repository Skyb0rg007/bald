use bald_elf_types::{Arch, SHF_EXECINSTR, SHF_WRITE};
use bald_icf_relocations::{field, preserved};
use bald_icf_types::{Cand, FdeRef, Target, fde_identity_end, h, merge_fragment};
use bald_input_types::{FileRef, ObjectFile, SectionId};

pub fn refine_classes(files: &[FileRef], candidates: &[Option<Cand>], arch: Arch) -> Vec<u32> {
    refine_classes_reusing(files, candidates, arch, None)
}
pub fn refine_classes_reusing(
    files: &[FileRef],
    candidates: &[Option<Cand>],
    arch: Arch,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Vec<u32> {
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
    bald_icf_partition::retained::refine(
        initial,
        |i| {
            candidates[i]
                .iter()
                .flat_map(|c| c.targets.iter())
                .filter_map(|t| match t {
                    Target::Cand(id, _) => Some(id.index()),
                    _ => None,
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
        reuse,
        "elf-icf-components",
    )
}

fn streams_equal(
    left: &ObjectFile,
    left_section: SectionId,
    right: &ObjectFile,
    right_section: SectionId,
    arch: Arch,
) -> bool {
    let (Ok(left_bytes), Ok(right_bytes)) = (
        left.section_bytes(left_section.index()),
        right.section_bytes(right_section.index()),
    ) else {
        return false;
    };
    let (Ok(left_relas), Ok(right_relas)) = (
        left.relas_for(left_section.index()),
        right.relas_for(right_section.index()),
    ) else {
        return false;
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

/// The relocations of `relas` inside one record's bytes `start..end`.
fn within(
    relas: &[bald_elf_abi::Rela],
    start: usize,
    end: usize,
) -> impl Iterator<Item = &bald_elf_abi::Rela> {
    relas
        .iter()
        .filter(move |rela| (start..end).contains(&(rela.r_offset as usize)))
}

/// Whether two CFI records are readable and equal once each relocated field
/// is reduced to its offset, type and preserved bits (the candidates'
/// targets compare what the fields point at) and an FDE's pc_begin to its
/// offset into the function. An FDE's length (bytes
/// 0..4, which counts padding), its CIE pointer (4..8, which depends on
/// section layout) and its trailing `DW_CFA_nop` padding are not compared.
/// Compared in place: ICF compares hundreds of thousands of records.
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
    // Candidates of one file mostly share a CIE.
    if !is_fde
        && std::ptr::eq(left_object, right_object)
        && left_fde.eh_shndx == right_fde.eh_shndx
        && left == right
    {
        return true;
    }
    let (Ok(left_bytes), Ok(left_relas), Ok(right_bytes), Ok(right_relas)) = (
        left_object.section_bytes(left_fde.eh_shndx.index()),
        left_object.relas_for(left_fde.eh_shndx.index()),
        right_object.section_bytes(right_fde.eh_shndx.index()),
        right_object.relas_for(right_fde.eh_shndx.index()),
    ) else {
        return false;
    };
    let (left_start, right_start) = (left.0 as usize, right.0 as usize);
    let left_end = (left_start + left.1 as usize).min(left_bytes.len());
    let right_end = (right_start + right.1 as usize).min(right_bytes.len());
    let mut left_fields = within(
        left_fde.record_relocations(left_relas, !is_fde),
        left_start,
        left_end,
    );
    let mut right_fields = within(
        right_fde.record_relocations(right_relas, !is_fde),
        right_start,
        right_end,
    );
    // Offsets from each record's start; relocated fields sit at the same
    // offsets in equal records, so the bytes between them line up.
    let mut position = if is_fde { 8 } else { 0 };
    loop {
        let (left_rela, right_rela) = match (left_fields.next(), right_fields.next()) {
            (None, None) => break,
            (Some(left_rela), Some(right_rela)) => (left_rela, right_rela),
            _ => return false,
        };
        let offset = left_rela.r_offset as usize - left_start;
        // pc_begin: where in the function the record starts.
        let anchor = |object: &ObjectFile, rela: &bald_elf_abi::Rela| {
            let symbol = object.symbols.get(rela.sym() as usize)?;
            Some(symbol.st_value.wrapping_add(rela.r_addend as u64))
        };
        if is_fde
            && offset == 8
            && anchor(left_object, left_rela) != anchor(right_object, right_rela)
        {
            return false;
        }
        if offset != right_rela.r_offset as usize - right_start
            || left_rela.rtype() != right_rela.rtype()
            || left_bytes.get(left_start + position.min(offset)..left_start + offset)
                != right_bytes.get(right_start + position.min(offset)..right_start + offset)
            || preserved(arch, left_rela.rtype(), left_bytes, left_start + offset)
                != preserved(arch, right_rela.rtype(), right_bytes, right_start + offset)
        {
            return false;
        }
        position = position.max(offset + field(arch, left_rela.rtype()).0);
    }
    let (left_end, right_end) = if is_fde {
        (
            fde_identity_end(left_bytes, left_start + position, left_end),
            fde_identity_end(right_bytes, right_start + position, right_end),
        )
    } else {
        (left_end, right_end)
    };
    left_bytes.get((left_start + position).min(left_end)..left_end)
        == right_bytes.get((right_start + position).min(right_end)..right_end)
}

fn targets_equal(files: &[FileRef], classes: &[u32], left: &Target, right: &Target) -> bool {
    match (left, right) {
        (Target::Absolute(a, x), Target::Absolute(b, y)) => a == b && x == y,
        (Target::Global(a, x), Target::Global(b, y)) => a == b && x == y,
        (Target::Section(a, x), Target::Section(b, y)) => a == b && x == y,
        (Target::Lsda(a), Target::Lsda(b)) => a == b,
        (Target::Cand(left, left_offset), Target::Cand(right, right_offset)) => {
            classes[left.index()] == classes[right.index()] && left_offset == right_offset
        }
        (
            Target::Merge(left_section, left_offset, left_extra),
            Target::Merge(right_section, right_offset, right_extra),
        ) => {
            // Fragment tables are independent for each canonical output
            // section; references within one input share that identity already.
            if left_section != right_section {
                let left_object = files[left_section.file().index()];
                let right_object = files[right_section.file().index()];
                let left_name =
                    left_object.section_name(&left_object.sections[left_section.section().index()]);
                let right_name = right_object
                    .section_name(&right_object.sections[right_section.section().index()]);
                if left_name != right_name
                    && bald_layout_bin_names::output_name(left_name)
                        != bald_layout_bin_names::output_name(right_name)
                {
                    return false;
                }
            }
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
        || (left_section.sh_flags ^ right_section.sh_flags) & (SHF_EXECINSTR | SHF_WRITE) != 0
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
        // Distinct identities whose single-hash encodings collide.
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
