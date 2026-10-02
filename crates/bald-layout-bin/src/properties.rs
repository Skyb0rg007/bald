//! `.note.gnu.property` merging and the CET requests that adjust it.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_args_elf::{CetOptions, CetReport};
use bald_elf::{
    GNU_PROPERTY_X86_FEATURE_1_AND, GNU_PROPERTY_X86_FEATURE_1_IBT,
    GNU_PROPERTY_X86_FEATURE_1_SHSTK, GNU_PROPERTY_X86_ISA_1_NEEDED,
};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::{is_and_property, is_or_property, parse_gnu_properties};
use bald_layout_types::GnuProperty;

/// Merge every input's program properties. Feature bits like CET's IBT/SHSTK
/// are guarantees about every byte of code in the image, so AND-class
/// properties survive only when *every* input object supplies them; OR-class
/// (ISA needed/used) accumulate. `-z ibt`/`-z shstk` and the ISA-level
/// options then add their bits, as in ld and mold.
pub(crate) fn merge(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef<'_>],
    property_inputs: &[InputSectionId],
    cet: CetOptions,
    x86: bool,
) -> Result<Vec<GnuProperty>> {
    // (value, distinct-file count, last file counted) per AND property.
    let mut and_props: FxHashMap<u32, (u32, usize, Option<std::num::NonZeroU32>)> =
        FxHashMap::default();
    let mut or_props: FxHashMap<u32, u32> = FxHashMap::default();
    // Per-file CET bits, only when -z cet-report asks who lacks them.
    let report = x86 && cet.report != CetReport::None;
    let mut cet_bits = if report {
        vec![0u32; files.len()]
    } else {
        Vec::new()
    };
    // Every object's note is cold: read and parse them in parallel (Chrome
    // arm64: 10 ms on one thread), then merge in input order.
    let parsed = property_inputs
        .par_iter()
        .map(|&section| -> Result<Vec<(u32, u32)>> {
            let file = &files[section.file().index()];
            let data = file.section_bytes(section.section().index())?;
            Ok(parse_gnu_properties(data, file.big_endian))
        })
        .collect::<Vec<_>>();
    for (&section, properties) in property_inputs.iter().zip(parsed) {
        debug_assert!(section.file().get() < u32::MAX);
        // SAFETY: finish_link_expanded bounds the finalized file count to
        // u32::MAX, so every zero-based FileId is at most u32::MAX - 1.
        let fi = unsafe { std::num::NonZeroU32::new_unchecked(section.file().get() + 1) };
        for (kind, value) in properties? {
            if is_and_property(kind) {
                let e = and_props.entry(kind).or_insert((u32::MAX, 0, None));
                e.0 &= value;
                if e.2 != Some(fi) {
                    e.1 += 1;
                    e.2 = Some(fi);
                }
                if report && kind == GNU_PROPERTY_X86_FEATURE_1_AND {
                    cet_bits[section.file().index()] |= value;
                }
            } else if is_or_property(kind) {
                *or_props.entry(kind).or_insert(0) |= value;
            }
        }
    }
    let mut props: FxHashMap<u32, u32> = and_props
        .into_iter()
        // An object without the property contributes all-zeroes; only
        // properties present in every input object survive the AND.
        .filter(|&(_, (v, n, _))| n == files.len() && v != 0)
        .map(|(kind, (value, ..))| (kind, value))
        .chain(or_props)
        .collect();
    if x86 {
        let forced = (u32::from(cet.ibt) * GNU_PROPERTY_X86_FEATURE_1_IBT)
            | (u32::from(cet.shstk) * GNU_PROPERTY_X86_FEATURE_1_SHSTK);
        if forced != 0 {
            *props.entry(GNU_PROPERTY_X86_FEATURE_1_AND).or_default() |= forced;
        }
        if cet.isa_level != 0 {
            *props.entry(GNU_PROPERTY_X86_ISA_1_NEEDED).or_default() |= cet.isa_level;
        }
    }
    if report {
        report_missing_cet(diagnostics, files, &cet_bits, cet.report)?;
    }
    let mut props: Vec<GnuProperty> = props
        .into_iter()
        .filter(|&(_, value)| value != 0)
        .map(|(kind, value)| GnuProperty::new(kind, value))
        .collect();
    props.sort_unstable(); // the gABI requires ascending pr_type order
    Ok(props)
}

/// `-z cet-report=warning|error`: name each input object that lacks the IBT
/// or SHSTK marking, in input order.
fn report_missing_cet(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef<'_>],
    cet_bits: &[u32],
    report: CetReport,
) -> Result<()> {
    let mut errors = Vec::new();
    for (file, &bits) in files.iter().zip(cet_bits) {
        for (bit, name) in [
            (GNU_PROPERTY_X86_FEATURE_1_IBT, "IBT"),
            (GNU_PROPERTY_X86_FEATURE_1_SHSTK, "SHSTK"),
        ] {
            if bits & bit != 0 {
                continue;
            }
            let message = format!(
                "{}: -z cet-report: missing GNU_PROPERTY_X86_FEATURE_1_{name}",
                file.name
            );
            match report {
                CetReport::Warning => diagnostics.warn(format_args!("{message}")),
                CetReport::Error => errors.push(message),
                CetReport::None => {}
            }
        }
    }
    if !errors.is_empty() {
        bail!("{}", diagnostics.apply_error_limit(errors).join("\n"));
    }
    Ok(())
}
