//! Merge 32-bit ARM build attributes (`.ARM.attributes`, the "aeabi"
//! vendor's file-scope tags) into the one section an output carries.
//!
//! The section is a nested, length-delimited format, so inputs cannot be
//! concatenated. The merge follows GNU ld's rules for the tags that matter
//! to a reader — the architecture is the highest any input needs, 8-byte
//! alignment is preserved only if every input preserves it — and refuses
//! the one conflict that makes a broken program: objects that pass
//! floating-point arguments in VFP registers linked with ones that pass
//! them in core registers.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use bald_elf_arm::{EF_ARM_ABI_FLOAT_HARD, EF_ARM_ABI_FLOAT_SOFT};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::object_attributes::{self, Value, int};

const TAG_CPU_RAW_NAME: u64 = 4;
const TAG_CPU_NAME: u64 = 5;
const TAG_CPU_ARCH: u64 = 6;
const TAG_CPU_ARCH_PROFILE: u64 = 7;
const TAG_FP_ARCH: u64 = 10;
const TAG_ABI_PCS_R9_USE: u64 = 14;
const TAG_ABI_PCS_RW_DATA: u64 = 15;
const TAG_ABI_PCS_RO_DATA: u64 = 16;
const ORDER_021: [u64; 3] = [17, 20, 24];
const TAG_ABI_PCS_WCHAR_T: u64 = 18;
const TAG_PCS_CONFIG: u64 = 13;
const TAG_ABI_WMMX_ARGS: u64 = 29;
const TAG_ABI_FP_16BIT_FORMAT: u64 = 38;
const TAG_VIRTUALIZATION_USE: u64 = 68;
const TAG_MPEXTENSION_USE: u64 = 42;
const TAG_DIV_USE: u64 = 44;
const TAG_DSP_EXTENSION: u64 = 46;
const TAG_MPEXTENSION_USE_LEGACY: u64 = 70;
const TAG_ABI_FP_NUMBER_MODEL: u64 = 23;
const TAG_ABI_ALIGN_PRESERVED: u64 = 25;
const TAG_ABI_ENUM_SIZE: u64 = 26;
const TAG_ABI_HARDFP_USE: u64 = 27;
const TAG_ABI_VFP_ARGS: u64 = 28;
const TAG_ABI_OPTIMIZATION_GOALS: u64 = 30;
const TAG_ABI_FP_OPTIMIZATION_GOALS: u64 = 31;
const TAG_NODEFAULTS: u64 = 64;
const TAG_ALSO_COMPATIBLE_WITH: u64 = 65;
const TAG_CONFORMANCE: u64 = 67;
/// The tags GNU ld merges to their smallest value.
const SMALLEST: [u64; 3] = [TAG_ABI_PCS_RW_DATA, TAG_ABI_PCS_RO_DATA, TAG_ABI_ALIGN_PRESERVED];
/// Tag_ABI_VFP_args: arguments in VFP registers, and "uses no FP args".
const VFP_ARGS_VFP: u64 = 1;
const VFP_ARGS_COMPATIBLE: u64 = 3;

const X: u8 = u8::MAX;
/// GNU ld's Tag_CPU_arch merge (binutils 2.42): row `a` gives the merge of
/// `a` with each `b <= a`, `X` where ld refuses the pair. ld refuses v8.1-A
/// to v8.3-A (18 to 20) with anything; they and later architectures merge
/// to the higher here.
const ARCH_MERGE: [&[u8]; 18] = [
    &[0],
    &[1, 1],
    &[2, 2, 2],
    &[3, 3, 3, 3],
    &[4, 4, 4, 4, 4],
    &[5, 5, 5, 5, 5, 5],
    &[6, 6, 6, 6, 6, 6, 6],
    &[7, 7, 7, 7, 7, 7, 7, 7],
    &[8, 8, 8, 8, 8, 8, 8, 10, 8],
    &[9, 9, 9, 9, 9, 9, 9, 7, 10, 9],
    &[10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10],
    &[X, X, 9, 9, 9, 9, 9, 7, 10, 9, 10, 11],
    &[X, X, 9, 9, 9, 9, 9, 7, 10, 9, 10, 12, 12],
    &[X, X, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13],
    &[14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14],
    &[15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 14, 15],
    &[X, X, X, X, X, X, X, X, X, X, X, 16, 16, X, X, X, 16],
    &[X, X, X, X, X, X, X, X, X, X, 17, 17, 17, 17, X, X, 17, 17],
];
/// The architectures before v8.1-M mainline (21) that it merges with, to
/// itself; v9 (22) merges with every one.
const V8_1M_WITH: [u64; 6] = [10, 11, 12, 13, 16, 17];
const ARCH_NAMES: &str = "Pre v4,ARM v4,ARM v4T,ARM v5T,ARM v5TE,ARM v5TEJ,ARM v6,ARM v6KZ,\
    ARM v6T2,ARM v6K,ARM v7,ARM v6-M,ARM v6S-M,ARM v7E-M,ARM v8,ARM v8-R,ARM v8-M.baseline,\
    ARM v8-M.mainline,ARM v8.1-A,ARM v8.2-A,ARM v8.3-A,ARM v8.1-M.mainline,ARM v9";

/// Tag_CPU_arch of objects for `a` and `b` linked together, as GNU ld
/// merges them; `None` where it refuses them.
fn merge_arch(a: u64, b: u64) -> Option<u64> {
    let (high, low) = (a.max(b), a.min(b));
    match high {
        0..18 => Some(ARCH_MERGE[high as usize][low as usize]).filter(|&v| v != X).map(u64::from),
        21 if low < 18 => V8_1M_WITH.contains(&low).then_some(21),
        23 => (low >= 2 && !matches!(low, 15 | 18..=20)).then_some(low),
        _ => Some(high),
    }
}

/// Tag_FP_arch of objects for `a` and `b` linked together, as GNU ld
/// merges them: the later VFP version and the larger register file, so
/// VFPv3 (32 D registers) with VFPv3-D16 is VFPv3, not the higher-numbered
/// VFPv3-D16. Values past the known ones merge to the higher.
fn merge_fp_arch(a: u64, b: u64) -> u64 {
    // (version, D registers) per Tag_FP_arch value.
    const VFP: [(u8, u8); 9] = [(0, 0), (1, 16), (2, 16), (3, 32), (3, 16), (4, 32), (4, 16), (8, 32), (8, 16)];
    if a == 0 || b == 0 || a.max(b) >= VFP.len() as u64 {
        return a.max(b);
    }
    let ((va, ra), (vb, rb)) = (VFP[a as usize], VFP[b as usize]);
    let wanted = (va.max(vb), ra.max(rb));
    (1..VFP.len()).rev().find(|&value| VFP[value] == wanted).map_or(a.max(b), |value| value as u64)
}

fn arch_name(arch: u64) -> String {
    (ARCH_NAMES.split(',').nth(arch as usize)).map_or_else(|| format!("architecture {arch}"), str::to_string)
}

/// Tag_CPU_arch_profile of objects for `out` and `input`, as GNU ld merges
/// them: none goes with anything, 'S' with 'A' or 'R' gives that, and any
/// other pair of different profiles is refused.
fn merge_profile(out: u64, input: u64, name: &str) -> Result<u64> {
    let system = |a: u64, b: u64| a == u64::from(b'S') && matches!(b, 0x41 | 0x52);
    if out == input || input == 0 || system(input, out) {
        Ok(out)
    } else if out == 0 || system(out, input) {
        Ok(input)
    } else {
        let letter = |profile: u64| char::from_u32(profile as u32).unwrap_or('?');
        Err(bald_error::implementation::message(format!(
            "{name}: conflicting architecture profiles {}/{}",
            letter(input),
            letter(out)
        )))
    }
}

fn is_string(tag: u64) -> bool {
    matches!(tag, TAG_CPU_RAW_NAME | TAG_CPU_NAME | TAG_ALSO_COMPATIBLE_WITH | TAG_CONFORMANCE)
        || object_attributes::is_string(tag)
}

/// One input's file-scope "aeabi" tags. Other vendors' subsections are kept
/// whole, first seen wins.
fn parse(data: &[u8], big: bool, vendors: &mut object_attributes::Vendors) -> Result<BTreeMap<u64, Value>> {
    object_attributes::parse(data, b"aeabi", big, is_string, vendors)
}

/// Merge one input's file attributes into `out`, GNU ld's way.
/// `first_input` tracks minimum-valued promises independently of CPU/FP
/// declarations: default-only attributes can leave `out` empty.
fn merge_for(
    out: &mut BTreeMap<u64, Value>,
    input: &BTreeMap<u64, Value>,
    name: &str,
    first_input: bool,
    no_warn_mismatch: bool,
) -> Result<()> {
    // GNU ld never writes Tag_MPextension_use_legacy: its value moves to
    // Tag_MPextension_use, which must not say otherwise.
    let mut input = std::borrow::Cow::Borrowed(input);
    let legacy = input.get(&TAG_MPEXTENSION_USE_LEGACY).cloned();
    if legacy.is_some() {
        input.to_mut().remove(&TAG_MPEXTENSION_USE_LEGACY);
    }
    if let Some(legacy) = legacy.filter(|value| *value != Value::Int(0)) {
        if !matches!(input.get(&TAG_MPEXTENSION_USE), None | Some(Value::Int(0)))
            && input.get(&TAG_MPEXTENSION_USE) != Some(&legacy)
        {
            return Err(bald_error::implementation::message(format!(
                "{name} has both the current and legacy Tag_MPextension_use attributes"
            )));
        }
        input.to_mut().insert(TAG_MPEXTENSION_USE, legacy);
    }
    let first = out.is_empty();
    let had_name = out.contains_key(&TAG_CPU_NAME);
    let declared_arch = |attrs: &BTreeMap<u64, Value>| {
        let arch = int(attrs, TAG_CPU_ARCH);
        match attrs.get(&TAG_ALSO_COMPATIBLE_WITH) {
            Some(Value::Str(pair)) if (arch == 2 && pair == &[6, 11]) || (arch == 11 && pair == &[6, 2]) => 23,
            _ => arch,
        }
    };
    let (was, theirs) = (declared_arch(out), declared_arch(&input));
    let arch = if first {
        theirs
    } else {
        merge_arch(was, theirs).ok_or_else(|| {
            bald_error::implementation::message(format!(
                "conflicting CPU architectures {} vs {} in {name}",
                arch_name(was),
                arch_name(theirs)
            ))
        })?
    };
    let (r9_out, r9_in) = (int(out, TAG_ABI_PCS_R9_USE), int(&input, TAG_ABI_PCS_R9_USE));
    if !first_input && r9_out != r9_in && r9_out != 3 && r9_in != 3 {
        return Err(bald_error::implementation::message(format!("{name}: conflicting use of R9")));
    }
    let r9 = if first_input || r9_out == 3 { r9_in } else { r9_out };
    if !first_input {
        if int(&input, TAG_ABI_PCS_RW_DATA) == 2 && !matches!(r9, 1 | 3) {
            return Err(bald_error::implementation::message(format!(
                "{name}: SB relative addressing conflicts with use of R9"
            )));
        }
        if int(out, TAG_ABI_WMMX_ARGS) != int(&input, TAG_ABI_WMMX_ARGS) {
            return Err(bald_error::implementation::message(format!(
                "{name}: iWMMXt register argument conventions differ from earlier inputs"
            )));
        }
        let (a, b) = (int(out, TAG_ABI_FP_16BIT_FORMAT), int(&input, TAG_ABI_FP_16BIT_FORMAT));
        if a != 0 && b != 0 && a != b {
            return Err(bald_error::implementation::message(format!("fp16 format mismatch between {name} and output")));
        }
    }
    let profile = int(&input, TAG_CPU_ARCH_PROFILE);
    let profile = if first { profile } else { merge_profile(int(out, TAG_CPU_ARCH_PROFILE), profile, name)? };
    // Tag_ABI_VFP_args: a mismatch matters only when both sides pass
    // floating-point values at all. As in GNU ld, an input that uses no
    // floating point leaves a "compatible" output alone.
    let (a, b) = (int(out, TAG_ABI_VFP_ARGS), int(&input, TAG_ABI_VFP_ARGS));
    let input_fp = int(&input, TAG_ABI_FP_NUMBER_MODEL) != 0;
    let vfp_args = if no_warn_mismatch
        && !first
        && (out.contains_key(&TAG_ABI_VFP_ARGS) || int(out, TAG_ABI_FP_NUMBER_MODEL) != 0)
        && a != VFP_ARGS_COMPATIBLE
    {
        a
    } else if first || a == b || int(out, TAG_ABI_FP_NUMBER_MODEL) == 0 || (a == VFP_ARGS_COMPATIBLE && input_fp) {
        b
    } else if !input_fp || b == VFP_ARGS_COMPATIBLE {
        a
    } else {
        let (uses, other) = if b == VFP_ARGS_VFP { ("uses", "does not") } else { ("does not use", "does") };
        return Err(bald_error::implementation::message(format!(
            "{name} {uses} VFP register arguments and earlier inputs {other}; \
             hard-float and soft-float code cannot be linked together"
        )));
    };
    // GNU handles HardFP_use together with FP_arch: zero means the full
    // architecture when FP hardware is declared, but no FP requirement otherwise.
    let (out_fp, in_fp) = (int(out, TAG_FP_ARCH), int(&input, TAG_FP_ARCH));
    let (out_use, in_use) = (int(out, TAG_ABI_HARDFP_USE), int(&input, TAG_ABI_HARDFP_USE));
    let hardfp = if first_input {
        if in_fp == 0 && in_use == 3 { 0 } else { in_use }
    } else if out_fp == 0 {
        in_use
    } else if in_fp == 0 || out_use == in_use {
        out_use
    } else {
        0
    };
    let div_accept = |arch, profile, value| match value {
        0 => arch == 10 && matches!(profile, 0x52 | 0x4d) || arch >= 13,
        1 => false,
        _ => true,
    };
    let (old_div, new_div) = (int(out, TAG_DIV_USE), int(&input, TAG_DIV_USE));
    let div = if first_input {
        new_div
    } else if new_div == old_div {
        old_div
    } else if new_div == 1 && !div_accept(arch, profile, old_div) {
        1
    } else if old_div == 1 && div_accept(theirs, int(&input, TAG_CPU_ARCH_PROFILE), new_div) || new_div == 2 {
        new_div
    } else {
        old_div
    };
    let input_profile = int(&input, TAG_CPU_ARCH_PROFILE);
    let dsp = if first_input {
        int(&input, TAG_DSP_EXTENSION)
    } else if theirs <= 3 || input_profile == 0x4d && theirs != 13 && int(&input, TAG_DSP_EXTENSION) == 0 {
        int(out, TAG_DSP_EXTENSION)
    } else if arch >= 4 && (matches!(profile, 0x41 | 0x52 | 0x53) || arch == 13) {
        0
    } else {
        1
    };
    // The CPU names follow the architecture: the input's (or none) when the
    // merge took its architecture, none when it took a third.
    if !first && arch != was {
        for tag in [TAG_CPU_NAME, TAG_CPU_RAW_NAME] {
            match input.get(&tag).filter(|_| arch == theirs) {
                Some(value) => out.insert(tag, value.clone()),
                None => out.remove(&tag),
            };
        }
    }
    // What every input must promise (8-byte alignment) or the weakest
    // addressing any uses: the smallest value, as in GNU ld. The first
    // input's value stands alone: an empty `out` reads as 0, which would
    // drop it. (Tag_CPU_unaligned_access says the code may make unaligned
    // accesses, so it takes the largest value, as other integer tags do.)
    let smallest = SMALLEST.map(|tag| {
        let theirs = int(&input, tag);
        (tag, if first_input { theirs } else { int(out, tag).min(theirs) })
    });
    for (&tag, value) in input.as_ref() {
        match (tag, value.clone()) {
            (TAG_NODEFAULTS, _) => {}
            (TAG_CPU_NAME | TAG_CPU_RAW_NAME | TAG_CONFORMANCE, value) => {
                if first {
                    out.insert(tag, value);
                }
            }
            (
                TAG_CPU_ARCH | TAG_CPU_ARCH_PROFILE | TAG_ABI_PCS_R9_USE | TAG_ABI_HARDFP_USE | TAG_DIV_USE
                | TAG_DSP_EXTENSION,
                _,
            ) => {}
            (TAG_ABI_OPTIMIZATION_GOALS | TAG_ABI_FP_OPTIMIZATION_GOALS, _) if !first_input => {}
            (TAG_ALSO_COMPATIBLE_WITH, _) if !first => {}
            (TAG_FP_ARCH, Value::Int(v)) => {
                out.insert(tag, Value::Int(merge_fp_arch(int(out, tag), v)));
            }
            (TAG_ABI_PCS_WCHAR_T | TAG_PCS_CONFIG, value) => {
                if int(out, tag) == 0 {
                    out.insert(tag, value);
                }
            }
            // Unused (0) and forced-wide (3) enums go with anything.
            (TAG_ABI_ENUM_SIZE, Value::Int(v)) => {
                if v != 0 && matches!(int(out, tag), 0 | 3) {
                    out.insert(tag, Value::Int(v));
                }
            }
            // Two bits: TrustZone and the virtualization extensions.
            (TAG_VIRTUALIZATION_USE, Value::Int(v)) => {
                let was = int(out, tag);
                let merged = if was == 0 || v == 0 || was == v || v > 3 || was > 3 { was.max(v) } else { 3 };
                out.insert(tag, Value::Int(merged));
            }
            (tag, Value::Int(v)) if ORDER_021.contains(&tag) => {
                let rank = |v| {
                    if v == 1 {
                        2
                    } else if v == 2 {
                        1
                    } else {
                        v
                    }
                };
                if rank(v) > rank(int(out, tag)) {
                    out.insert(tag, Value::Int(v));
                }
            }
            (_, Value::Int(v)) => {
                if v > int(out, tag) {
                    out.insert(tag, Value::Int(v));
                }
            }
            (_, value) => {
                out.entry(tag).or_insert(value);
            }
        }
    }
    if !first {
        // GNU keeps Tag_conformance only while every input claims the same
        // version: no attribute means no claim to conform.
        if input.get(&TAG_CONFORMANCE).is_none() || out.get(&TAG_CONFORMANCE) != input.get(&TAG_CONFORMANCE) {
            out.remove(&TAG_CONFORMANCE);
        }
        // With no CPU name left, GNU makes one up from the architecture,
        // and writes it once some input has named a CPU.
        if !out.contains_key(&TAG_CPU_NAME)
            && (had_name || input.contains_key(&TAG_CPU_NAME))
            && let Some(name) = ARCH_NAMES.split(',').nth(arch as usize).filter(|_| arch != 23)
        {
            out.insert(TAG_CPU_NAME, Value::Str(name.as_bytes().to_vec()));
        }
    }
    if arch == 23 {
        out.insert(TAG_ALSO_COMPATIBLE_WITH, Value::Str(vec![6, 11]));
    } else if !first {
        out.remove(&TAG_ALSO_COMPATIBLE_WITH);
    }
    for (tag, v) in [
        (TAG_CPU_ARCH, if arch == 23 { 2 } else { arch }),
        (TAG_CPU_ARCH_PROFILE, profile),
        (TAG_ABI_PCS_R9_USE, r9),
        (TAG_DIV_USE, div),
        (TAG_DSP_EXTENSION, dsp),
    ] {
        if v == 0 {
            out.remove(&tag);
        } else {
            out.insert(tag, Value::Int(v));
        }
    }
    if hardfp == 0 {
        out.remove(&TAG_ABI_HARDFP_USE);
    } else {
        out.insert(TAG_ABI_HARDFP_USE, Value::Int(hardfp));
    }
    let known = !first_input;
    for (tag, v) in [(TAG_ABI_VFP_ARGS, vfp_args)].into_iter().chain(smallest) {
        if known || out.contains_key(&tag) {
            if v == 0 {
                out.remove(&tag);
            } else {
                out.insert(tag, Value::Int(v));
            }
        }
    }
    Ok(())
}

/// The merged `.ARM.attributes` of `inputs`.
pub fn merge_attributes_for(
    files: &[FileRef],
    inputs: &[InputSectionId],
    (lld, no_warn_mismatch): (bool, bool),
    warn: impl Fn(&str, &anyhow::Error),
) -> Result<Vec<u8>> {
    let mut file = BTreeMap::new();
    let mut vendors = BTreeMap::new();
    let big = inputs.first().is_some_and(|section| files[section.file().index()].big_endian);
    // Reuse decoded attributes for adjacent identical inputs, but still merge:
    // GNU's first-input normalization makes the merge non-idempotent.
    let mut previous: Option<&[u8]> = None;
    let mut cached = BTreeMap::new();
    for &section in inputs {
        let obj = files[section.file().index()];
        let bytes = obj.section_bytes(section.section().index())?;
        let first = previous.is_none();
        let mut extra = BTreeMap::new();
        let repeated = previous == Some(bytes);
        if repeated && lld {
            continue;
        }
        if !repeated {
            cached = match parse(bytes, big, &mut extra) {
                Ok(parsed) => parsed,
                Err(error) => {
                    warn(obj.name, &error);
                    continue;
                }
            };
        }
        previous = Some(bytes);
        vendors.extend(extra);
        if lld {
            merge_lld(&mut file, std::mem::take(&mut cached), obj.name)?;
        } else {
            // GNU lang_check ignores failed ABI merges under --no-warn-mismatch.
            // Merge validates before mutating, preserving the earlier contract.
            let result = merge_for(&mut file, &cached, obj.name, first, no_warn_mismatch);
            if !no_warn_mismatch {
                result?;
            }
        }
    }
    // Tag_conformance leads, as the ABI asks.
    let conformance = file.remove(&TAG_CONFORMANCE);
    let file = conformance.map(|value| (TAG_CONFORMANCE, value)).into_iter().chain(file);
    Ok(object_attributes::write(b"aeabi", big, file, vendors))
}

/// The merged attributes' Tag_CPU_arch: the oldest architecture the image
/// must run on (0 when no input said).
pub fn cpu_arch(merged: &[u8], big: bool) -> u64 {
    parse(merged, big, &mut BTreeMap::new()).map_or(0, |parsed| int(&parsed, TAG_CPU_ARCH))
}

/// An explicit VFP calling convention; absence must not override an earlier one.
pub fn vfp_args(data: &[u8], big: bool) -> Result<Option<u64>> {
    let parsed = parse(data, big, &mut BTreeMap::new())?;
    Ok(parsed.contains_key(&TAG_ABI_VFP_ARGS).then(|| int(&parsed, TAG_ABI_VFP_ARGS)))
}

/// LLD's float ABI is the first explicitly declared VFP argument convention.
pub fn lld_float_flags(files: &[FileRef], big: bool) -> Result<u32> {
    for file in files {
        if let Some(index) = file.attributes_section
            && let Some(value) = vfp_args(file.section_bytes(index.get() as usize)?, big).ok().flatten()
        {
            return Ok(match value {
                0 => EF_ARM_ABI_FLOAT_SOFT,
                1 => EF_ARM_ABI_FLOAT_HARD,
                _ => 0,
            });
        }
    }
    Ok(EF_ARM_ABI_FLOAT_SOFT)
}

/// Whether the merged attributes describe ARMv7-A (Tag_CPU_arch v7 with the
/// A profile or none), for which GNU ld fixes the Cortex-A8 erratum unasked.
pub fn is_v7a(merged: &[u8], big: bool) -> bool {
    parse(merged, big, &mut BTreeMap::new())
        .is_ok_and(|parsed| int(&parsed, TAG_CPU_ARCH) == 10 && matches!(int(&parsed, TAG_CPU_ARCH_PROFILE), 0 | 0x41))
}

/// Whether the merged attributes describe a microcontroller (M) profile
/// core, which has no ARM state: Tag_CPU_arch_profile 'M', or an
/// architecture that exists only in that profile.
pub fn is_m_profile(merged: &[u8], big: bool) -> bool {
    parse(merged, big, &mut BTreeMap::new()).is_ok_and(|parsed| {
        // v6-M, v6S-M, v7E-M, v8-M baseline and mainline, v8.1-M mainline.
        int(&parsed, TAG_CPU_ARCH_PROFILE) == 0x4d || matches!(int(&parsed, TAG_CPU_ARCH), 11 | 12 | 13 | 16 | 17 | 21)
    })
}

/// Whether the input contract excludes ARM-state instructions.
pub fn thumb_only(merged: &[u8], big: bool) -> bool {
    thumb_and_float_flags(merged, big).0
}

fn thumb_and_float_flags(merged: &[u8], big: bool) -> (bool, u32) {
    parse(merged, big, &mut BTreeMap::new()).map_or((false, EF_ARM_ABI_FLOAT_SOFT), |parsed| {
        (
            int(&parsed, 8) == 0 && (int(&parsed, 9) != 0 || int(&parsed, TAG_CPU_ARCH_PROFILE) == 0x4d),
            if int(&parsed, TAG_ABI_VFP_ARGS) == VFP_ARGS_VFP { EF_ARM_ABI_FLOAT_HARD } else { EF_ARM_ABI_FLOAT_SOFT },
        )
    })
}

/// The output's header flags: the inputs' merged `e_flags` with the float
/// ABI GNU ld derives from the merged attributes — hard when arguments
/// travel in VFP registers, soft otherwise. A shared library whose header
/// claims the other convention cannot be called by these objects.
pub fn output_eflags(e_flags: u32, merged: &[u8], big: bool) -> Result<u32> {
    let parsed = parse(merged, big, &mut BTreeMap::new()).context("merged .ARM.attributes")?;
    let args = int(&parsed, TAG_ABI_VFP_ARGS);
    let float = if args == VFP_ARGS_VFP { EF_ARM_ABI_FLOAT_HARD } else { EF_ARM_ABI_FLOAT_SOFT };
    let claimed = e_flags & (EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT);
    let fp_args = int(&parsed, TAG_ABI_FP_NUMBER_MODEL) != 0 && args != VFP_ARGS_COMPATIBLE;
    if claimed != 0 && claimed != float && fp_args {
        return Err(bald_error::implementation::message(format!(
            "the objects pass floating-point arguments in {} registers, but a shared \
             library on the link line is built for the other convention",
            if float == EF_ARM_ABI_FLOAT_HARD { "VFP" } else { "core" }
        )));
    }
    Ok((e_flags & !(EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT)) | float)
}

fn merge_lld(out: &mut BTreeMap<u64, Value>, input: BTreeMap<u64, Value>, name: &str) -> Result<()> {
    if let (Some(a), Some(b)) = (out.get(&TAG_ABI_VFP_ARGS), input.get(&TAG_ABI_VFP_ARGS))
        && a != b
        && *a != Value::Int(VFP_ARGS_COMPATIBLE)
        && *b != Value::Int(VFP_ARGS_COMPATIBLE)
    {
        return Err(bald_error::implementation::message(format!("{name} has incompatible VFP register arguments")));
    }
    let was = int(out, TAG_CPU_ARCH);
    let theirs = int(&input, TAG_CPU_ARCH);
    let mut arch = merge_arch(was, theirs).unwrap_or(was.max(theirs));
    let (a, b) = (int(out, TAG_CPU_ARCH_PROFILE), int(&input, TAG_CPU_ARCH_PROFILE));
    let profile = if a == 0 {
        b
    } else if b == 0 || a == b {
        a
    } else if a == 0x4d {
        b
    } else {
        a
    };
    if a != 0 && b != 0 && a != b && (a == 0x4d || b == 0x4d) {
        // ARM-state inputs need dual-state thunks even alongside M-profile code.
        arch = 14;
    }
    out.insert(TAG_CPU_ARCH, Value::Int(arch));
    if profile != 0 {
        out.insert(TAG_CPU_ARCH_PROFILE, Value::Int(profile));
    }
    for (tag, value) in input {
        out.entry(tag).or_insert(value);
    }
    Ok(())
}

/// Merged ARM requirements used by code generation independently of output bytes.
#[derive(Clone, Copy, Default)]
pub struct Summary {
    pub cpu_arch: u64,
    pub float_abi: u32,
    pub v7a: bool,
    pub m_profile: bool,
    pub thumb_only: bool,
}

impl Summary {
    /// Only GNU's inferred interpreter follows merged attributes; explicit and absent paths stay fixed.
    pub fn interpreter<'a>(&self, path: &'a str, given: bool, lld: bool) -> &'a str {
        if !lld && !given && !path.is_empty() { bald_elf_arm::default_interpreter(self.float_abi) } else { path }
    }
}

/// Emit the merged requirements in both dialects. Copying LLD's first-input
/// bytes can advertise an older architecture than the retained code requires.
pub fn merge_output(
    files: &[FileRef],
    inputs: &[InputSectionId],
    policy: (bool, bool),
    warn: impl Fn(&str, &anyhow::Error),
) -> Result<(Vec<u8>, Summary)> {
    let merged = merge_attributes_for(files, inputs, policy, warn)?;
    let big = inputs.first().is_some_and(|s| files[s.file().index()].big_endian);
    let (thumb, float_abi) = thumb_and_float_flags(&merged, big);
    let m_profile = is_m_profile(&merged, big);
    let mut arch = cpu_arch(&merged, big);
    if m_profile && !thumb {
        // M-profile requirements must not upgrade the ARM callers' thunk ISA.
        let mut arm_arch = None;
        for section in inputs {
            let file = files[section.file().index()];
            let parsed = parse(file.section_bytes(section.section().index())?, file.big_endian, &mut BTreeMap::new())?;
            if int(&parsed, 8) != 0 {
                let value = int(&parsed, TAG_CPU_ARCH);
                arm_arch = Some(arm_arch.map_or(value, |old: u64| old.min(value)));
            }
        }
        arch = arm_arch.unwrap_or(arch);
    }
    let summary = Summary {
        cpu_arch: arch,
        float_abi,
        v7a: is_v7a(&merged, big),
        m_profile: m_profile && thumb,
        thumb_only: thumb,
    };
    Ok((merged, summary))
}

#[cfg(test)]
fn merge(out: &mut BTreeMap<u64, Value>, input: BTreeMap<u64, Value>, name: &str, first: bool) -> Result<()> {
    merge_for(out, &input, name, first, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_binary_write::write_uleb128;

    const TAG_CPU_UNALIGNED_ACCESS: u64 = 34;

    #[test]
    fn merged_float_fact_selects_only_automatic_gnu_interpreters() {
        assert_eq!(std::mem::size_of::<Summary>(), 16);
        assert_eq!(std::mem::size_of::<Option<Summary>>(), 16);
        for (vfp, flags, expected) in
            [(0, EF_ARM_ABI_FLOAT_SOFT, "/lib/ld-linux.so.3"), (1, EF_ARM_ABI_FLOAT_HARD, "/lib/ld-linux-armhf.so.3")]
        {
            let (thumb, float_abi) = thumb_and_float_flags(&section(&[(8, 0), (9, 2), (28, vfp)]), false);
            assert!(thumb);
            assert_eq!(float_abi, flags);
            let summary = Summary { float_abi, ..Summary::default() };
            assert_eq!(summary.interpreter("/old/default", false, false), expected);
            assert_eq!(summary.interpreter("/custom/loader", true, false), "/custom/loader");
            assert_eq!(summary.interpreter("", false, false), "");
            assert_eq!(summary.interpreter("/lld/loader", false, true), "/lld/loader");
        }
    }

    #[test]
    fn waived_float_mismatch_keeps_the_first_explicit_contract() {
        for (first, fp_model) in [(0, 3), (1, 0)] {
            let mut out = BTreeMap::new();
            let initial = BTreeMap::from([(6, Value::Int(10)), (23, Value::Int(fp_model)), (28, Value::Int(first))]);
            merge_for(&mut out, &initial, "first.o", true, false).unwrap();
            let input = BTreeMap::from([(6, Value::Int(10)), (23, Value::Int(3)), (28, Value::Int(1 - first))]);
            merge_for(&mut out, &input, "later.o", false, true).unwrap();
            assert_eq!(int(&out, TAG_ABI_VFP_ARGS), first);
        }
    }

    fn section(attrs: &[(u64, u64)]) -> Vec<u8> {
        let mut body = Vec::new();
        for &(tag, v) in attrs {
            write_uleb128(&mut body, tag);
            write_uleb128(&mut body, v);
        }
        let mut out = vec![b'A'];
        out.extend_from_slice(&((4 + 6 + 5 + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(b"aeabi\0\x01");
        out.extend_from_slice(&((5 + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn merged(inputs: &[&[(u64, u64)]]) -> Result<BTreeMap<u64, Value>> {
        let mut out = BTreeMap::new();
        for (index, attrs) in inputs.iter().enumerate() {
            let parsed = parse(&section(attrs), false, &mut BTreeMap::new()).unwrap();
            merge(&mut out, parsed, &format!("in{index}"), index == 0)?;
        }
        Ok(out)
    }

    #[test]
    fn fp_use_and_optimization_follow_gnu_attribute_history() {
        let fp = TAG_FP_ARCH;
        let hard = TAG_ABI_HARDFP_USE;
        for (left, right, expected) in [
            (vec![(fp, 4), (hard, 1)], vec![(fp, 4), (hard, 1)], 1),
            (vec![(fp, 4), (hard, 1)], vec![(fp, 4), (hard, 3)], 0),
            (vec![(fp, 4), (hard, 1)], vec![(hard, 3)], 1),
            (vec![], vec![(fp, 4), (hard, 1)], 1),
            (vec![(hard, 3)], vec![(fp, 4)], 0),
        ] {
            let out = merged(&[&left, &right]).unwrap();
            assert_eq!(int(&out, hard), expected, "{left:?} + {right:?}");
        }
        for tag in [TAG_ABI_OPTIMIZATION_GOALS, TAG_ABI_FP_OPTIMIZATION_GOALS] {
            for (first, second, expected) in
                [(vec![], vec![(tag, 2)], 0), (vec![(tag, 1)], vec![(tag, 2)], 1), (vec![(tag, 2)], vec![], 2)]
            {
                assert_eq!(int(&merged(&[&first, &second]).unwrap(), tag), expected);
            }
        }
    }

    #[test]
    fn default_only_inputs_do_not_reset_merge_history() {
        // None of these inputs promises aligned accesses. A later promise
        // cannot strengthen the weakest-input contract, even if the merged
        // map happens to have become empty.
        for tag in SMALLEST {
            for inputs in [vec![vec![], vec![(tag, 1)]], vec![vec![(tag, 1)], vec![], vec![(tag, 1)]]] {
                let refs: Vec<&[(u64, u64)]> = inputs.iter().map(Vec::as_slice).collect();
                let out = merged(&refs).unwrap();
                assert_eq!(int(&out, tag), 0, "tag {tag}, inputs {inputs:?}");
            }
        }
    }

    #[test]
    fn default_only_inputs_do_not_declare_a_cpu_architecture() {
        for arch in [16, 17, 21] {
            let out = merged(&[&[], &[(TAG_CPU_ARCH, arch)]]).unwrap();
            assert_eq!(int(&out, TAG_CPU_ARCH), arch);
        }
    }

    /// As GNU ld: v7-M with v6S-M is v7, not the later-numbered v6S-M, and
    /// A- and M-profile code do not mix, whichever comes first.
    #[test]
    fn architectures_and_profiles_merge_as_gnu_ld_merges_them() {
        let (v7m, v6sm, v7a) = (&[(6, 10), (7, 0x4d)], &[(6, 12), (7, 0x4d)], &[(6, 10), (7, 0x41)]);
        for order in [[v7m, v6sm], [v6sm, v7m]] {
            let out = merged(&[order[0], order[1]]).unwrap();
            assert_eq!(int(&out, TAG_CPU_ARCH), 10);
            assert_eq!(int(&out, TAG_CPU_ARCH_PROFILE), 0x4d);
        }
        assert_eq!(merge_arch(7, 8), Some(10));
        assert_eq!(merge_arch(1, 11), None);
        let error = merged(&[v7a, v7m]).unwrap_err().to_string();
        assert_eq!(error, "in1: conflicting architecture profiles M/A");
        assert!(merged(&[v7m, v7a]).is_err());
        let error = merged(&[&[(6, 1)], &[(6, 11)]]).unwrap_err().to_string();
        assert_eq!(error, "conflicting CPU architectures ARM v4 vs ARM v6-M in in1");
        // 'S' goes with 'A' and gives it; no profile goes with any.
        let out = merged(&[&[(7, 0x53)], &[(7, 0x41)], &[(6, 10)]]).unwrap();
        assert_eq!(int(&out, TAG_CPU_ARCH_PROFILE), 0x41);
    }

    #[test]
    fn alignment_and_unaligned_access_survive_when_every_input_has_them() {
        let both: &[(u64, u64)] = &[(TAG_ABI_ALIGN_PRESERVED, 1), (TAG_CPU_UNALIGNED_ACCESS, 1)];
        let out = merged(&[both]).unwrap();
        assert_eq!(int(&out, TAG_ABI_ALIGN_PRESERVED), 1);
        let out = merged(&[both, both]).unwrap();
        assert_eq!(int(&out, TAG_ABI_ALIGN_PRESERVED), 1);
        assert_eq!(int(&out, TAG_CPU_UNALIGNED_ACCESS), 1);
        let out = merged(&[both, &[(TAG_CPU_UNALIGNED_ACCESS, 1)]]).unwrap();
        assert_eq!(int(&out, TAG_ABI_ALIGN_PRESERVED), 0);
        // NEON's VFPv3 (32 D registers) with VFPv3-D16 needs VFPv3.
        assert_eq!(merge_fp_arch(3, 4), 3);
        assert_eq!(merge_fp_arch(4, 5), 5);
        assert_eq!(merge_fp_arch(2, 4), 4);
        assert_eq!(merge_fp_arch(0, 6), 6);
        // PC-relative read-only data with absolute: absolute.
        let out = merged(&[&[(TAG_ABI_PCS_RO_DATA, 1)], &[(6, 10)]]).unwrap();
        assert_eq!(int(&out, TAG_ABI_PCS_RO_DATA), 0);
        // Code that may access unaligned data keeps the output's claim.
        let out = merged(&[&[(TAG_ABI_ALIGN_PRESERVED, 1)], both]).unwrap();
        assert_eq!(int(&out, TAG_CPU_UNALIGNED_ACCESS), 1);
    }

    #[test]
    fn vfp_argument_conflict_is_refused_only_for_fp_users() {
        let mut out = BTreeMap::new();
        merge(&mut out, parse(&section(&[(6, 10), (23, 3), (28, 1)]), false, &mut BTreeMap::new()).unwrap(), "a", true)
            .unwrap();
        // No floating-point use at all: compatible with anything.
        merge(&mut out, parse(&section(&[(6, 14), (28, 0)]), false, &mut BTreeMap::new()).unwrap(), "b", false)
            .unwrap();
        assert_eq!(int(&out, TAG_CPU_ARCH), 14);
        assert_eq!(int(&out, TAG_ABI_VFP_ARGS), 1);
        let soft = parse(&section(&[(23, 3), (28, 0)]), false, &mut BTreeMap::new()).unwrap();
        assert!(merge(&mut out, soft, "c", false).is_err());
    }

    /// GNU ld: an input without floating point does not turn a "compatible"
    /// output into a soft-float one that a later hard-float input conflicts
    /// with.
    #[test]
    fn non_fp_input_keeps_compatible_vfp_args() {
        let out = merged(&[&[(23, 3), (28, 3)], &[(6, 10)], &[(23, 3), (28, 1)]]).unwrap();
        assert_eq!(int(&out, TAG_ABI_VFP_ARGS), VFP_ARGS_VFP);
    }
}

#[cfg(test)]
mod merge_regressions {
    use super::*;

    fn attrs(pairs: &[(u64, u64)]) -> BTreeMap<u64, Value> {
        pairs.iter().map(|&(k, v)| (k, Value::Int(v))).collect()
    }

    #[test]
    fn addressing_tags_use_abi_numbers_and_strength_order() {
        for (a, b) in [(1, 2), (2, 1), (0, 1), (1, 0)] {
            let mut out = attrs(&[(14, 3), (15, a), (16, a), (17, a), (20, a), (24, a)]);
            merge(&mut out, attrs(&[(14, 3), (15, b), (16, b), (17, b), (20, b), (24, b)]), "second", false).unwrap();
            for tag in [15, 16] {
                assert_eq!(int(&out, tag), a.min(b));
            }
            for tag in [17, 20, 24] {
                assert_eq!(int(&out, tag), 1);
            }
        }
        let mut out = attrs(&[(14, 1)]);
        assert!(
            merge(&mut out, attrs(&[(14, 2)]), "second", false)
                .unwrap_err()
                .to_string()
                .contains("conflicting use of R9")
        );
        let mut out = attrs(&[(14, 3)]);
        merge(&mut out, attrs(&[(14, 2)]), "second", false).unwrap();
        assert_eq!(int(&out, 14), 2);
    }

    #[test]
    fn shared_v4t_v6m_compatibility_survives_in_both_orders() {
        let mut a = attrs(&[(6, 2)]);
        a.insert(65, Value::Str(vec![6, 11]));
        let mut b = attrs(&[(6, 11)]);
        b.insert(65, Value::Str(vec![6, 2]));
        for (mut out, input) in [(a.clone(), b.clone()), (b.clone(), a.clone())] {
            merge(&mut out, input, "second", false).unwrap();
            assert_eq!(int(&out, 6), 2);
            assert_eq!(out.get(&65), Some(&Value::Str(vec![6, 11])));
            merge(&mut out, attrs(&[(6, 11)]), "third", false).unwrap();
            assert_eq!(int(&out, 6), 11);
            assert!(!out.contains_key(&65));
        }
    }
}
