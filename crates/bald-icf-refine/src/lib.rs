use bald_elf_types::Arch;
use bald_icf_relocations::{field, preserved};
use bald_icf_types::target_record::{CompactTarget, TargetContext};
use bald_icf_types::{Cand, FdeRef, fde_identity_end, h};
use bald_icf_unwind::FdeIndex;
use bald_input_types::{FileRef, ObjectFile, SectionId};

pub fn refine_classes_reusing(
    files: &[FileRef],
    fde_indexes: &[Option<FdeIndex>],
    candidates: &[Option<Cand>],
    arch: Arch,
    reuse: Option<&bald_relink_reuse::Session>,
    target_context: &TargetContext,
) -> Vec<u32> {
    // First compare actual bytes, relocation metadata and stable targets.
    // Candidate references start in one coarse class and are split below.
    let coarse = vec![0; candidates.len()];
    let hash = |i: usize| candidates[i].as_ref().map_or(0, |c| c.seed);
    let equal = |a: usize, b: usize| {
        a == b
            || match (&candidates[a], &candidates[b]) {
                (Some(a), Some(b)) => {
                    candidates_equal(files, fde_indexes, &coarse, arch, a, b, target_context)
                }
                _ => false,
            }
    };
    let (initial, _) = if reuse.is_none() && candidates.len() >= 65_536 {
        bald_icf_initial::partition(candidates.len(), hash, equal)
    } else {
        bald_icf_partition::partition(candidates.len(), hash, equal)
    };
    bald_icf_partition::retained::refine(
        initial,
        |i| {
            candidates[i]
                .iter()
                .flat_map(|c| c.targets.iter())
                .filter_map(|t| t.candidate().map(|(id, _)| id.index()))
        },
        |i, classes| {
            candidates[i].iter().flat_map(|c| c.targets.iter()).fold(
                classes[i] as u64,
                |hash, target| {
                    target
                        .candidate()
                        .map_or(hash, |(id, _)| h(hash, classes[id.index()] as u64))
                },
            )
        },
        |a, b, classes| match (&candidates[a], &candidates[b]) {
            (Some(a), Some(b)) => a.targets.iter().zip(&b.targets).all(|(a, b)| {
                match (a.candidate(), b.candidate()) {
                    (Some((a, _)), Some((b, _))) => classes[a.index()] == classes[b.index()],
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
    relas: bald_reloc_records::Relocations<'_>,
    start: usize,
    end: usize,
) -> impl Iterator<Item = bald_elf_abi::Rela> {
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
    (left_object, left_index): (&ObjectFile, &FdeIndex),
    left_fde: &FdeRef,
    left: (u32, u32),
    (right_object, right_index): (&ObjectFile, &FdeIndex),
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
    let (Ok(left_bytes), Some(left_relas), Ok(right_bytes), Some(right_relas)) = (
        left_object.section_bytes(left_fde.eh_shndx.index()),
        left_index.relocations(left_object, left_fde.eh_shndx),
        right_object.section_bytes(right_fde.eh_shndx.index()),
        right_index.relocations(right_object, right_fde.eh_shndx),
    ) else {
        return false;
    };
    let (left_start, right_start) = (left.0 as usize, right.0 as usize);
    let left_end = (left_start + left.1 as usize).min(left_bytes.len());
    let right_end = (right_start + right.1 as usize).min(right_bytes.len());
    let mut left_fields = within(
        left_fde.record_relocations(&left_relas, !is_fde),
        left_start,
        left_end,
    );
    let mut right_fields = within(
        right_fde.record_relocations(&right_relas, !is_fde),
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
            && anchor(left_object, &left_rela) != anchor(right_object, &right_rela)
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

fn targets_equal(
    classes: &[u32],
    left: &CompactTarget,
    right: &CompactTarget,
    context: &TargetContext,
) -> bool {
    match (left.candidate(), right.candidate()) {
        (Some((left, left_offset)), Some((right, right_offset))) => {
            classes[left.index()] == classes[right.index()] && left_offset == right_offset
        }
        _ => left.same_static(*right, context),
    }
}

fn candidates_equal(
    files: &[FileRef],
    fde_indexes: &[Option<FdeIndex>],
    classes: &[u32],
    arch: Arch,
    left: &Cand,
    right: &Cand,
    target_context: &TargetContext,
) -> bool {
    let left_object = &files[left.section.file().index()];
    let right_object = &files[right.section.file().index()];
    let left_section = &left_object.sections[left.section.section().index()];
    let right_section = &right_object.sections[right.section.section().index()];
    if left_section.sh_size != right_section.sh_size
        || (left_section.sh_flags ^ right_section.sh_flags)
            & !(bald_elf_types::SHF_GROUP | bald_elf_types::SHF_INFO_LINK)
            != 0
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
    let (Some(left_index), Some(right_index)) = (
        &fde_indexes[left.section.file().index()],
        &fde_indexes[right.section.file().index()],
    ) else {
        return false;
    };
    let left_fdes = left_index.records(&left.fdes);
    let right_fdes = right_index.records(&right.fdes);
    if left_fdes.len() != right_fdes.len() {
        return false;
    }
    for (left_fde, right_fde) in left_fdes.iter().zip(right_fdes) {
        if !cfi_records_equal(
            (left_object, left_index),
            left_fde,
            (left_fde.off, left_fde.len),
            (right_object, right_index),
            right_fde,
            (right_fde.off, right_fde.len),
            true,
            arch,
        ) || !cfi_records_equal(
            (left_object, left_index),
            left_fde,
            (left_fde.cie_off, left_fde.cie_len),
            (right_object, right_index),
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
        .all(|(left, right)| targets_equal(classes, left, right, target_context))
}

#[cfg(test)]
mod tests {
    #[test]
    fn stable_target_hash_collisions_do_not_mean_equal_targets() {
        use super::targets_equal;
        use bald_icf_types::target_record::{CompactTarget, TargetContext};
        use bald_icf_types::{Target, h};
        let context = TargetContext::new([]).unwrap();
        let record =
            |value, extra| CompactTarget::from_view(Target::Absolute(value, extra), &context);
        let a = 17;
        let b = 29;
        let addend = h(2, a) ^ h(2, b);
        assert_eq!(h(h(2, a), 0), h(h(2, b), addend));
        assert!(!targets_equal(
            &[],
            &record(a, 0),
            &record(b, addend),
            &context
        ));
        assert!(targets_equal(&[], &record(a, 0), &record(a, 0), &context));
    }
}
