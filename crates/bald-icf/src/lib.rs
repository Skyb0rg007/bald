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
//! `safe` folds only sections whose address no part of the program can
//! observe: none of the inputs' SHT_LLVM_ADDRSIG tables (clang -faddrsig,
//! the default) names a symbol in them, no input without such a table
//! names one, and none is exported — matching lld. `all` folds identical
//! code even so, and may legally change the observable result of
//! function-pointer equality comparisons; that is the documented contract of
//! the flag everywhere it exists. Read-only data with a significant address
//! stays unfolded under `all` too, unless `--ignore-data-address-equality`.

use anyhow::{Context, Result};
use bald_args_diagnostics::Diagnostics;
use bald_elf_types::Arch;
use bald_error::implementation::integer_context as int_context;
use bald_icf_candidates::{
    AddressSignificance, CandidateContext, GlobalTargets, RelocationContext, build_candidate, collect_candidates,
};
use bald_icf_refine::refine_classes_reusing;
use bald_icf_types::target_record::TargetContext;
use bald_icf_types::{Cand, Folds, IcfMode};
use bald_icf_unwind::fde_index;
use bald_input_types::{FileRef, InputSectionId, SectionFold};
use bald_resolve_types::Resolution;
use rayon::prelude::*;

/// What, beyond the inputs' own address-significance tables, decides which
/// sections must keep an address of their own.
pub struct AddressPolicy<'a> {
    pub binding: bald_layout_dyn_common::binding::BindingPolicy<'a>,
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub merge_prescan: Option<&'a bald_layout_bin_merge_dedup::Prescanned<'a>>,
    /// --keep-unique: sections that must keep their own address, whatever
    /// they are identical to.
    pub keep_unique: &'a rustc_hash::FxHashSet<InputSectionId>,
    /// Sections defining an exported symbol, whose address another module
    /// may compare.
    pub exported: &'a [InputSectionId],
    pub ignore_data_address_equality: bool,
    pub diagnostics: &'a Diagnostics,
    /// A script that may place identical sections in different outputs.
    pub script: Option<&'a bald_script_sections::Sections>,
    /// Built-in outputs must keep the selected hot/cold text groups apart too.
    pub keep_text_prefix: bool,
    /// Pre-ICF classification: each section's output name, already matched.
    pub prescan: Option<&'a bald_layout_bin_classify::PreClass<'a>>,
}

pub fn compute(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    resolution: &Resolution,
    mode: IcfMode,
    arch: Arch,
    policy: &AddressPolicy<'_>,
) -> Result<Folds> {
    if mode == IcfMode::None {
        return Ok(Vec::new());
    }
    let candidate_bound = files.iter().try_fold(0usize, |total, file| total.checked_add(file.sections.len()));
    let candidate_bound = candidate_bound.context("ICF candidate bound overflows usize")?;
    validate_candidate_capacity(candidate_bound)?;
    // `--icf=all --ignore-data-address-equality` lets every address be
    // shared, so the significance walk would decide nothing.
    let significant = (mode == IcfMode::Safe || !policy.ignore_data_address_equality)
        .then(|| AddressSignificance::new(files, resolution, policy.exported));
    if mode == IcfMode::Safe
        && let Some(significant) = &significant
    {
        for &(file, section, link) in significant.stale_tables() {
            policy.diagnostics.warn(format_args!(
                "{}: --icf=safe conservatively ignores SHT_LLVM_ADDRSIG [index {section}] with \
                 sh_link={link} (likely created using objcopy or ld -r)",
                files[file.index()].name
            ));
        }
    }
    let locations = collect_candidates(
        files,
        discarded,
        mode,
        (arch, policy.binding.lld),
        policy.keep_unique,
        significant.as_ref(),
    );
    if locations.order.len() < 2 {
        return Ok(Vec::new());
    }
    let fde_indexes: Vec<_> = files
        .par_iter()
        .zip(&locations.eh_frames)
        .enumerate()
        .map(|(file, (obj, eh_frames))| {
            let count = locations.counts[file];
            if count == 0 {
                return None;
            }
            fde_index(obj, eh_frames, count, |section| {
                locations.ids.contains(InputSectionId::from_usize_unchecked(file, section.index()))
            })
        })
        .collect();
    let globals = GlobalTargets::new(resolution.globals.len());
    let merges = bald_icf_merge_targets::MergeTargets::new(files.len(), policy.merge_prescan);
    let target_context = TargetContext::new(files.iter().map(|file| file.sections.len()))
        .context("ICF target section ordinals exceed u32")?;
    let context = CandidateContext {
        relocations: RelocationContext {
            files,
            resolution,
            candidate_ids: &locations.ids,
            globals: &globals,
            merges: &merges,
            arch,
            target_context: &target_context,
            binding: policy.binding,
        },
        fde_indexes: &fde_indexes,
        lsda_indexes: &locations.lsda_indexes,
    };
    let proof = policy
        .reuse
        .map(|_| bald_icf_reuse::Proof::new(&context, locations.order.len(), !locations.fingerprints.is_empty()));
    let builtin_prefixes = policy.script.is_none() && policy.binding.lld && policy.keep_text_prefix;
    let mut candidates: Vec<Option<Cand>> = locations
        .order
        .par_iter()
        .enumerate()
        .map(|(index, &section)| {
            if let Some((session, proof)) = policy.reuse.zip(proof.as_ref())
                && let Some(candidate) = proof.load(session, section, files)
            {
                return candidate.map(|mut candidate| {
                    if builtin_prefixes {
                        let file = &files[section.file().index()];
                        let name = file.section_name(&file.sections[section.section().index()]);
                        candidate.seed = bald_icf_types::h(candidate.seed, builtin_output_group(name));
                    }
                    candidate
                });
            }
            let fingerprint = locations.fingerprints.get(index).copied().unwrap_or(0);
            let candidate = build_candidate(&context, section, fingerprint, |candidate, name| {
                if let Some((session, proof)) = policy.reuse.zip(proof.as_ref()) {
                    proof.record(session, section, Some(candidate));
                }
                if builtin_prefixes {
                    candidate.seed = bald_icf_types::h(candidate.seed, builtin_output_group(name));
                }
            });
            if candidate.is_none()
                && let Some((session, proof)) = policy.reuse.zip(proof.as_ref())
            {
                proof.record(session, section, None);
            }
            candidate
        })
        .collect();
    let mut classes = refine_classes_reusing(files, &fde_indexes, &candidates, arch, policy.reuse, &target_context);
    if policy.script.is_some() {
        separate_outputs(
            files,
            policy.script,
            policy.keep_text_prefix,
            policy.prescan,
            (&locations.order, &locations.counts),
            (&mut candidates, &mut classes),
            |candidates| refine_classes_reusing(files, &fde_indexes, candidates, arch, policy.reuse, &target_context),
        );
    }
    // Millions of candidate records own small vectors; free them in parallel.
    rayon::spawn(move || candidates.into_par_iter().for_each(drop));
    // LLD retains the first member's identity, including ARM unwind ownership.
    // The finish phase raises that member's alignment to the class maximum.
    if policy.binding.lld {
        return Ok(classes
            .par_iter()
            .enumerate()
            .filter(|&(i, &class)| i != class as usize)
            .map(|(i, &class)| SectionFold::new(locations.order[i], locations.order[class as usize]))
            .collect());
    }
    // The representative must satisfy every member's alignment. Selecting
    // the most aligned input preserves that without changing input headers.
    let alignment = |i: usize| {
        let section = locations.order[i];
        files[section.file().index()].sections[section.section().index()].sh_addralign
    };
    let mut leaders = rustc_hash::FxHashMap::default();
    for (i, &class) in classes.iter().enumerate().filter(|&(i, &class)| i != class as usize) {
        if alignment(i) > alignment(class as usize) {
            let leader = leaders.entry(class).or_insert(class as usize);
            if alignment(i) > alignment(*leader) {
                *leader = i;
            }
        }
    }
    let leader = |class: u32| leaders.get(&class).copied().unwrap_or(class as usize);
    Ok(classes
        .par_iter()
        .enumerate()
        .filter(|&(i, &representative)| i != leader(representative))
        .map(|(i, &representative)| SectionFold::new(locations.order[i], locations.order[leader(representative)]))
        .collect())
}

/// Candidate eligibility limits names to these built-in output families.
/// Keep their identity in one small ordinal, without hashing section names.
#[inline(always)]
fn builtin_output_group(name: &[u8]) -> u64 {
    if let Some(suffix) = name.strip_prefix(b".text.") {
        u64::from(bald_layout_bin_names::kept_text_group(suffix))
    } else if name == b".text" {
        0
    } else if let Some(suffix) = name.strip_prefix(b".ltext.") {
        8 + u64::from(bald_layout_bin_names::kept_text_group(suffix))
    } else if name == b".ltext" {
        8
    } else if name.starts_with(b".rodata") {
        16
    } else if name.starts_with(b".lrodata") {
        17
    } else {
        18 // .data.rel.ro
    }
}

/// Folding substitutes one section's definitions for another's, so it
/// must not move code between output sections: LLD folds only within one.
/// Almost no class spans outputs, so check the partition and only then
/// repartition with each candidate's output mixed into its exact seed
/// (unequal seeds never share a class). Mixing after reuse records keeps
/// cached candidates script-neutral.
#[inline(never)]
fn separate_outputs(
    files: &[FileRef],
    script: Option<&bald_script_sections::Sections>,
    keep_text_prefix: bool,
    prescan: Option<&bald_layout_bin_classify::PreClass<'_>>,
    (order, counts): (&[InputSectionId], &[usize]),
    (candidates, classes): (&mut [Option<Cand>], &mut Vec<u32>),
    repartition: impl FnOnce(&[Option<Cand>]) -> Vec<u32>,
) {
    if let Some(prescan) = prescan {
        if single_output(prescan, order, counts) {
            return;
        }
        if spans_outputs(prescan, (order, counts), classes) == Some(false) {
            return;
        }
    }
    let owners = output_owners(files, script, keep_text_prefix, prescan, (order, counts));
    if !(classes.iter().enumerate()).any(|(i, &class)| owners[i] != owners[class as usize]) {
        return;
    }
    for (candidate, &owner) in candidates.iter_mut().zip(&owners) {
        if let Some(candidate) = candidate {
            candidate.seed = bald_icf_types::h(candidate.seed, owner);
        }
    }
    *classes = repartition(candidates);
}

/// Whether some class holds candidates of different outputs, read from the
/// prepass in one forward walk per file: each one-byte name slot maps to a
/// small output ordinal, a class representative records its ordinal and
/// every later member compares with it. None when the prepass cannot
/// answer (a wide stream, an unreadable record, more than 254 outputs, or
/// a representative after its member).
fn spans_outputs(
    prescan: &bald_layout_bin_classify::PreClass<'_>,
    (order, counts): (&[InputSectionId], &[usize]),
    classes: &[u32],
) -> Option<bool> {
    use bald_layout_bin_classify::ActiveSet;
    const UNKNOWN: u8 = u8::MAX;
    let mut outputs: Vec<&[u8]> = Vec::new();
    let mut owners = vec![UNKNOWN; order.len()];
    let mut base = 0;
    for (pre, &count) in prescan.per_file.iter().zip(counts) {
        let mine = order.get(base..base + count)?;
        if mine.is_empty() {
            continue;
        }
        let ActiveSet::Packed(words) = pre.active else {
            return None;
        };
        let mut table = [UNKNOWN; 256];
        for (slot, &(name, _)) in table.iter_mut().zip(pre.names) {
            let ordinal = match outputs.iter().position(|known| *known == name) {
                Some(ordinal) => ordinal,
                None => {
                    outputs.push(name);
                    outputs.len() - 1
                }
            };
            *slot = u8::try_from(ordinal).ok().filter(|&o| o != UNKNOWN)?;
        }
        let mut position = 0;
        for (offset, section) in mine.iter().enumerate() {
            let index = section.section().index() as u32;
            while position < words.len() && words[position] >> 8 < index {
                position += 1;
            }
            let word = *words.get(position).filter(|&&word| word >> 8 == index)?;
            position += 1;
            let owner = table[word as u8 as usize];
            if owner == UNKNOWN {
                return None;
            }
            let (i, class) = (base + offset, classes[base + offset] as usize);
            if class == i {
                owners[i] = owner;
            } else if class > i {
                return None;
            } else if owners[class] != owner {
                return Some(true);
            }
        }
        base += count;
    }
    Some(false)
}

/// Each candidate's output section, as a hash of its name (0 for discarded
/// unmatched script inputs). The pre-ICF classification has already
/// matched every section against the script for binning: a tight walk of
/// each file's packed stream reads its one-byte name slot, hashed once per
/// file and slot. Records it cannot read, and links too small for the
/// prepass, use the script or the built-in output naming rule directly.
fn output_owners(
    files: &[FileRef],
    script: Option<&bald_script_sections::Sections>,
    keep_text_prefix: bool,
    prescan: Option<&bald_layout_bin_classify::PreClass<'_>>,
    (order, counts): (&[InputSectionId], &[usize]),
) -> Vec<u64> {
    use bald_layout_bin_classify::ActiveSet;
    use bald_script_sections::Place;
    let key = |name: &[u8]| name.iter().fold(name.len() as u64, |key, &byte| bald_icf_types::h(key, byte as u64));
    let place = |section: InputSectionId| {
        let file = &files[section.file().index()];
        let header = &file.sections[section.section().index()];
        let name = file.section_name(header);
        let Some(script) = script else {
            return key(bald_layout_bin_names::orphan_output_name(file.name, name, keep_text_prefix, true));
        };
        match script.place(file.origin.source(file.name), name, header.sh_flags) {
            Some(Place::Into { name, .. }) => key(name),
            _ => 0,
        }
    };
    let Some(prescan) = prescan else {
        return order.iter().map(|&section| place(section)).collect();
    };
    let mut owners = vec![0; order.len()];
    let (mut rest, mut out) = (order, owners.as_mut_slice());
    for (pre, &count) in prescan.per_file.iter().zip(counts) {
        let count = count.min(rest.len());
        let (mine, tail) = rest.split_at(count);
        let (slots_out, out_tail) = std::mem::take(&mut out).split_at_mut(count);
        (rest, out) = (tail, out_tail);
        if mine.is_empty() {
            continue;
        }
        let slots: Vec<u64> = pre.names.iter().map(|&(name, _)| key(name)).collect();
        let ActiveSet::Packed(words) = pre.active else {
            for (owner, &section) in slots_out.iter_mut().zip(mine) {
                *owner = place(section);
            }
            continue;
        };
        // Candidates follow section order, so one forward pass serves the
        // file; a record it cannot find falls back to the script.
        let mut words = words.iter().copied();
        let mut word = words.next();
        for (owner, &section) in slots_out.iter_mut().zip(mine) {
            let index = section.section().index() as u32;
            while let Some(found) = word
                && found >> 8 < index
            {
                word = words.next();
            }
            *owner = match word {
                Some(found) if found >> 8 == index => {
                    word = words.next();
                    match slots.get(found as u8 as usize) {
                        Some(&slot) => slot,
                        None => place(section),
                    }
                }
                _ => place(section),
            };
        }
    }
    for (owner, &section) in out.iter_mut().zip(rest) {
        *owner = place(section);
    }
    owners
}

/// Whether the prepass sends every candidate to one output, the common
/// case, decided by a tight walk of each file's packed classification
/// stream that compares one-byte name slots (names only when slots
/// differ). Any doubt (a wide stream, an overflowed slot, a missing record,
/// candidates out of section order) answers false.
fn single_output(prescan: &bald_layout_bin_classify::PreClass<'_>, order: &[InputSectionId], counts: &[usize]) -> bool {
    use bald_layout_bin_classify::ActiveSet;
    let mut output: Option<&[u8]> = None;
    let mut rest = order;
    for (pre, &count) in prescan.per_file.iter().zip(counts) {
        if count == 0 {
            continue;
        }
        let Some((mine, tail)) = rest.split_at_checked(count) else {
            return false;
        };
        rest = tail;
        let ActiveSet::Packed(words) = pre.active else {
            return false;
        };
        let mut words = words.iter();
        let mut slot = None;
        for section in mine {
            let index = section.section().index() as u32;
            let word = loop {
                match words.next() {
                    Some(&word) if word >> 8 < index => {}
                    Some(&word) => break word,
                    None => return false,
                }
            };
            let code = word as u8;
            if word >> 8 != index {
                return false;
            }
            match slot {
                Some(first) if first == code => {}
                None => slot = Some(code),
                // Distinct specs of one output have distinct slots.
                Some(first) => {
                    let name = |slot: u8| pre.names.get(slot as usize).map(|entry| entry.0);
                    if name(first).is_none() || name(first) != name(code) {
                        return false;
                    }
                }
            }
        }
        let Some(&(name, _)) = slot.and_then(|slot| pre.names.get(slot as usize)) else {
            return false;
        };
        if *output.get_or_insert(name) != name {
            return false;
        }
    }
    rest.is_empty()
}

#[inline]
fn validate_candidate_capacity(count: usize) -> Result<()> {
    u32::try_from(count).map_err(|e| int_context(e, "ICF candidate count exceeds u32"))?;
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
