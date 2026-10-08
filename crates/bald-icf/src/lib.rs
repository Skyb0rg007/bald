//! Identical code folding (--icf): fold executable sections whose machine
//! code AND relocation structure are identical, so different-named clones
//! (C++ template instantiations across TUs, most famously) share one copy.
//!
//! Classic partition refinement: an initial class from the
//! relocation-masked content plus relocation structure, then iterate each
//! class through the CLASSES of its relocation targets until a fixpoint —
//! two sections are foldable iff their bytes match and their references
//! are pairwise equivalent, recursively. Initial classes compare bytes,
//! relocation metadata and static targets exactly. Refinement only splits
//! those classes using exact target partition IDs; hashes only route comparisons.
//!
//! `safe` folds only sections proven address-insignificant by the
//! compiler's SHT_LLVM_ADDRSIG table (clang -faddrsig, the default);
//! objects without the table contribute no folds in safe mode — matching
//! lld. `all` folds everything identical and may legally change the
//! observable result of function-pointer equality comparisons; that is
//! the documented contract of the flag everywhere it exists.

use anyhow::{Context, Result};
use bald_elf::Arch;
use bald_icf_candidates::{
    CandidateContext, GlobalTargets, RelocationContext, build_candidate, collect_candidates,
    fde_index, lsda_indexes,
};
use bald_icf_refine::refine_classes;
use bald_icf_types::{Cand, Folds, IcfMode};
use bald_input_types::{FileRef, InputSectionId, SectionFold};
use bald_resolve_types::Resolution;
use rayon::prelude::*;

pub fn compute(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    resolution: &Resolution,
    mode: IcfMode,
    arch: Arch,
    // --keep-unique: sections that must keep their own address, whatever
    // they are identical to.
    keep_unique: &rustc_hash::FxHashSet<InputSectionId>,
) -> Result<Folds> {
    if mode == IcfMode::None {
        return Ok(Vec::new());
    }
    let candidate_bound = files
        .iter()
        .try_fold(0usize, |total, file| total.checked_add(file.sections.len()));
    let candidate_bound = candidate_bound.context("ICF candidate bound overflows usize")?;
    validate_candidate_capacity(candidate_bound)?;
    let locations = collect_candidates(files, discarded, mode, keep_unique);
    if locations.order.len() < 2 {
        return Ok(Vec::new());
    }
    // ".gcc_except_table.<suffix>" per file, keyed by suffix; the bare
    // ".gcc_except_table" (no -ffunction-sections) is unattributable, so
    // its presence makes the file's monolithic ".text" ineligible.
    let fde_indexes: Vec<_> = files.par_iter().map(|obj| fde_index(obj)).collect();
    let lsda_indexes = lsda_indexes(files);
    let globals = GlobalTargets::new(resolution.globals.len());
    let context = CandidateContext {
        relocations: RelocationContext {
            files,
            resolution,
            candidate_ids: &locations.ids,
            globals: &globals,
            arch,
        },
        fde_indexes: &fde_indexes,
        lsda_indexes: &lsda_indexes,
    };
    let candidates: Vec<Option<Cand>> = locations
        .order
        .par_iter()
        .map(|&section| build_candidate(&context, section))
        .collect();
    let classes = refine_classes(files, &candidates, arch);
    // Millions of candidate records own small vectors; free them in parallel.
    rayon::spawn(move || candidates.into_par_iter().for_each(drop));
    Ok(classes
        .par_iter()
        .enumerate()
        .filter(|&(i, &representative)| i != representative as usize)
        .map(|(i, &representative)| {
            SectionFold::new(locations.order[i], locations.order[representative as usize])
        })
        .collect())
}

#[inline]
fn validate_candidate_capacity(count: usize) -> Result<()> {
    u32::try_from(count).context("ICF candidate count exceeds u32")?;
    Ok(())
}

#[cfg(test)]
mod capacity_tests {
    use super::validate_candidate_capacity;

    #[test]
    fn candidate_limit_is_fallible() {
        validate_candidate_capacity(u32::MAX as usize).unwrap();
        assert!(validate_candidate_capacity(u32::MAX as usize + 1).is_err());
    }
}
