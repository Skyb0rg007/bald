//! `.note.gnu.property` merging and the CET and AArch64 branch-protection
//! requests that adjust it.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_aarch64_encoding::{
    GNU_PROPERTY_AARCH64_FEATURE_1_AND, GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
    GNU_PROPERTY_AARCH64_FEATURE_1_GCS, GNU_PROPERTY_AARCH64_FEATURE_1_PAC,
};
use bald_args_elf::{CetOptions, CetReport};
use bald_elf::{
    GNU_PROPERTY_X86_FEATURE_1_AND, GNU_PROPERTY_X86_FEATURE_1_IBT,
    GNU_PROPERTY_X86_FEATURE_1_SHSTK, GNU_PROPERTY_X86_ISA_1_NEEDED,
};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::{is_and_property, is_or_property, parse_gnu_properties};
use bald_layout_records::GnuProperty;

/// Merge every input's program properties. Feature bits like CET's IBT/SHSTK
/// are guarantees about every byte of code in the image, so AND-class
/// properties survive only when *every* input object supplies them; OR-class
/// (ISA needed/used) accumulate. `-z ibt`/`-z shstk` and the ISA-level
/// options then add their bits, as in ld and mold; on AArch64 `-z force-bti`,
/// `-z pac-plt` and `-z gcs=always|never` set or clear theirs, as in ld and
/// lld.
pub(crate) fn merge(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef<'_>],
    property_inputs: &[InputSectionId],
    cet: CetOptions,
    x86: bool,
    aarch64: bool,
) -> Result<Vec<GnuProperty>> {
    // (value, distinct-file count, last file counted) per AND property.
    let mut and_props: FxHashMap<u32, (u32, usize, Option<std::num::NonZeroU32>)> =
        FxHashMap::default();
    let mut or_props: FxHashMap<u32, u32> = FxHashMap::default();
    // Per-file feature bits, only when a report asks who lacks them.
    let (feature, reports) = feature_reports(cet, x86, aarch64);
    let report = !reports.is_empty();
    let mut feature_bits = if report {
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
                if report && kind == feature {
                    feature_bits[section.file().index()] |= value;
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
    if aarch64 {
        let value = props.entry(GNU_PROPERTY_AARCH64_FEATURE_1_AND).or_default();
        *value |= (u32::from(cet.force_bti) * GNU_PROPERTY_AARCH64_FEATURE_1_BTI)
            | (u32::from(cet.pac_plt) * GNU_PROPERTY_AARCH64_FEATURE_1_PAC)
            | (u32::from(cet.gcs == Some(true)) * GNU_PROPERTY_AARCH64_FEATURE_1_GCS);
        if cet.gcs == Some(false) {
            *value &= !GNU_PROPERTY_AARCH64_FEATURE_1_GCS;
        }
    }
    if report {
        report_missing(diagnostics, files, &feature_bits, &reports)?;
    }
    let mut props: Vec<GnuProperty> = props
        .into_iter()
        .filter(|&(_, value)| value != 0)
        .map(|(kind, value)| GnuProperty::new(kind, value))
        .collect();
    props.sort_unstable(); // the gABI requires ascending pr_type order
    Ok(props)
}

/// One requested report of inputs lacking a feature bit: the bit, its
/// property name, the option asking, and how to report.
type FeatureReport = (u32, &'static str, &'static str, CetReport);

/// The feature word reports read (x86's or AArch64's `FEATURE_1_AND`) and
/// the reports asked for: `-z cet-report` on x86; `-z bti-report` (or a
/// warning under `-z force-bti`, as ld and lld give) and `-z gcs-report` on
/// AArch64.
fn feature_reports(cet: CetOptions, x86: bool, aarch64: bool) -> (u32, Vec<FeatureReport>) {
    let mut reports = Vec::new();
    if x86 {
        if cet.report != CetReport::None {
            reports.push((
                GNU_PROPERTY_X86_FEATURE_1_IBT,
                "GNU_PROPERTY_X86_FEATURE_1_IBT",
                "cet-report",
                cet.report,
            ));
            reports.push((
                GNU_PROPERTY_X86_FEATURE_1_SHSTK,
                "GNU_PROPERTY_X86_FEATURE_1_SHSTK",
                "cet-report",
                cet.report,
            ));
        }
        return (GNU_PROPERTY_X86_FEATURE_1_AND, reports);
    }
    if aarch64 {
        let bti = match cet.bti_report {
            Some(report) => Some((report, "bti-report")),
            None => cet.force_bti.then_some((CetReport::Warning, "force-bti")),
        };
        if let Some((report, option)) = bti.filter(|&(report, _)| report != CetReport::None) {
            let name = "GNU_PROPERTY_AARCH64_FEATURE_1_BTI";
            reports.push((GNU_PROPERTY_AARCH64_FEATURE_1_BTI, name, option, report));
        }
        if let Some(report) = cet.gcs_report.filter(|&report| report != CetReport::None) {
            let name = "GNU_PROPERTY_AARCH64_FEATURE_1_GCS";
            reports.push((
                GNU_PROPERTY_AARCH64_FEATURE_1_GCS,
                name,
                "gcs-report",
                report,
            ));
        }
    }
    (GNU_PROPERTY_AARCH64_FEATURE_1_AND, reports)
}

/// Name each input object that lacks a reported feature bit, in input order.
fn report_missing(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef<'_>],
    feature_bits: &[u32],
    reports: &[FeatureReport],
) -> Result<()> {
    let mut errors = Vec::new();
    for (file, &bits) in files.iter().zip(feature_bits) {
        for &(bit, name, option, report) in reports {
            if bits & bit != 0 {
                continue;
            }
            let message = format!("{}: -z {option}: missing {name}", file.name);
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
