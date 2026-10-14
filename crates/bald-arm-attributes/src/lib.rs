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

use anyhow::{Context, Result, bail};
use bald_elf_arm::{EF_ARM_ABI_FLOAT_HARD, EF_ARM_ABI_FLOAT_SOFT};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::object_attributes::{self, Value, int};

const TAG_CPU_RAW_NAME: u64 = 4;
const TAG_CPU_NAME: u64 = 5;
const TAG_CPU_ARCH: u64 = 6;
const TAG_CPU_ARCH_PROFILE: u64 = 7;
const TAG_ABI_PCS_WCHAR_T: u64 = 18;
const TAG_ABI_FP_NUMBER_MODEL: u64 = 23;
const TAG_ABI_ALIGN_PRESERVED: u64 = 25;
const TAG_ABI_ENUM_SIZE: u64 = 26;
const TAG_ABI_VFP_ARGS: u64 = 28;
const TAG_CPU_UNALIGNED_ACCESS: u64 = 34;
const TAG_NODEFAULTS: u64 = 64;
const TAG_ALSO_COMPATIBLE_WITH: u64 = 65;
const TAG_CONFORMANCE: u64 = 67;
/// Tag_ABI_VFP_args: arguments in VFP registers, and "uses no FP args".
const VFP_ARGS_VFP: u64 = 1;
const VFP_ARGS_COMPATIBLE: u64 = 3;

fn is_string(tag: u64) -> bool {
    matches!(
        tag,
        TAG_CPU_RAW_NAME | TAG_CPU_NAME | TAG_ALSO_COMPATIBLE_WITH | TAG_CONFORMANCE
    ) || object_attributes::is_string(tag)
}

/// One input's file-scope "aeabi" tags. Other vendors' subsections are kept
/// whole, first seen wins.
fn parse(
    data: &[u8],
    big: bool,
    vendors: &mut object_attributes::Vendors,
) -> Result<BTreeMap<u64, Value>> {
    object_attributes::parse(data, b"aeabi", big, is_string, vendors)
}

/// Merge one input's file attributes into `out`, GNU ld's way.
fn merge(out: &mut BTreeMap<u64, Value>, input: BTreeMap<u64, Value>, name: &str) -> Result<()> {
    let first = out.is_empty();
    let arch_raised = int(&input, TAG_CPU_ARCH) > int(out, TAG_CPU_ARCH);
    // Tag_ABI_VFP_args: a mismatch matters only when both sides pass
    // floating-point values at all.
    let (a, b) = (int(out, TAG_ABI_VFP_ARGS), int(&input, TAG_ABI_VFP_ARGS));
    let vfp_args =
        if first || a == b || int(out, TAG_ABI_FP_NUMBER_MODEL) == 0 || a == VFP_ARGS_COMPATIBLE {
            b
        } else if int(&input, TAG_ABI_FP_NUMBER_MODEL) == 0 || b == VFP_ARGS_COMPATIBLE {
            a
        } else {
            let (uses, other) = if b == VFP_ARGS_VFP {
                ("uses", "does not")
            } else {
                ("does not use", "does")
            };
            bail!(
                "{name} {uses} VFP register arguments and earlier inputs {other}; \
             hard-float and soft-float code cannot be linked together"
            );
        };
    let preserved = int(out, TAG_ABI_ALIGN_PRESERVED).min(int(&input, TAG_ABI_ALIGN_PRESERVED));
    let unaligned = int(out, TAG_CPU_UNALIGNED_ACCESS).min(int(&input, TAG_CPU_UNALIGNED_ACCESS));
    for (tag, value) in input {
        match (tag, value) {
            (TAG_NODEFAULTS, _) => {}
            // The CPU names follow the highest architecture.
            (TAG_CPU_NAME | TAG_CPU_RAW_NAME, value) => {
                if first || arch_raised || !out.contains_key(&tag) {
                    out.insert(tag, value);
                }
            }
            (TAG_CPU_ARCH_PROFILE | TAG_ABI_PCS_WCHAR_T | TAG_ABI_ENUM_SIZE, value) => {
                if int(out, tag) == 0 {
                    out.insert(tag, value);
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
    let known = !first;
    for (tag, v) in [
        (TAG_ABI_VFP_ARGS, vfp_args),
        (TAG_ABI_ALIGN_PRESERVED, preserved),
        (TAG_CPU_UNALIGNED_ACCESS, unaligned),
    ] {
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
pub fn merge_attributes(files: &[FileRef], inputs: &[InputSectionId]) -> Result<Vec<u8>> {
    let mut file = BTreeMap::new();
    let mut vendors = BTreeMap::new();
    let big = inputs
        .first()
        .is_some_and(|section| files[section.file().index()].big_endian);
    // Objects built with the same flags carry the same bytes, and merging an
    // input again right after itself changes nothing: skip the parse.
    let mut previous: Option<&[u8]> = None;
    for &section in inputs {
        let obj = files[section.file().index()];
        let bytes = obj.section_bytes(section.section().index())?;
        if previous == Some(bytes) {
            continue;
        }
        previous = Some(bytes);
        let parsed = parse(bytes, big, &mut vendors)
            .with_context(|| format!("{}: invalid .ARM.attributes", obj.name))?;
        merge(&mut file, parsed, obj.name)?;
    }
    // Tag_conformance leads, as the ABI asks.
    let conformance = file.remove(&TAG_CONFORMANCE);
    let file = conformance
        .map(|value| (TAG_CONFORMANCE, value))
        .into_iter()
        .chain(file);
    Ok(object_attributes::write(b"aeabi", big, file, vendors))
}

/// The merged attributes' Tag_CPU_arch: the oldest architecture the image
/// must run on (0 when no input said).
pub fn cpu_arch(merged: &[u8], big: bool) -> u64 {
    parse(merged, big, &mut BTreeMap::new()).map_or(0, |parsed| int(&parsed, TAG_CPU_ARCH))
}

/// Whether the merged attributes describe ARMv7-A (Tag_CPU_arch v7 with the
/// A profile or none), for which GNU ld fixes the Cortex-A8 erratum unasked.
pub fn is_v7a(merged: &[u8], big: bool) -> bool {
    parse(merged, big, &mut BTreeMap::new()).is_ok_and(|parsed| {
        int(&parsed, TAG_CPU_ARCH) == 10 && matches!(int(&parsed, TAG_CPU_ARCH_PROFILE), 0 | 0x41)
    })
}

/// Whether the merged attributes describe a microcontroller (M) profile
/// core, which has no ARM state: Tag_CPU_arch_profile 'M', or an
/// architecture that exists only in that profile.
pub fn is_m_profile(merged: &[u8], big: bool) -> bool {
    parse(merged, big, &mut BTreeMap::new()).is_ok_and(|parsed| {
        // v6-M, v6S-M, v7E-M, v8-M baseline and mainline, v8.1-M mainline.
        int(&parsed, TAG_CPU_ARCH_PROFILE) == 0x4d
            || matches!(int(&parsed, TAG_CPU_ARCH), 11 | 12 | 13 | 16 | 17 | 21)
    })
}

/// The output's header flags: the inputs' merged `e_flags` with the float
/// ABI GNU ld derives from the merged attributes — hard when arguments
/// travel in VFP registers, soft otherwise. A shared library whose header
/// claims the other convention cannot be called by these objects.
pub fn output_eflags(e_flags: u32, merged: &[u8], big: bool) -> Result<u32> {
    let parsed = parse(merged, big, &mut BTreeMap::new()).context("merged .ARM.attributes")?;
    let args = int(&parsed, TAG_ABI_VFP_ARGS);
    let float = if args == VFP_ARGS_VFP {
        EF_ARM_ABI_FLOAT_HARD
    } else {
        EF_ARM_ABI_FLOAT_SOFT
    };
    let claimed = e_flags & (EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT);
    let fp_args = int(&parsed, TAG_ABI_FP_NUMBER_MODEL) != 0 && args != VFP_ARGS_COMPATIBLE;
    if claimed != 0 && claimed != float && fp_args {
        bail!(
            "the objects pass floating-point arguments in {} registers, but a shared \
             library on the link line is built for the other convention",
            if float == EF_ARM_ABI_FLOAT_HARD {
                "VFP"
            } else {
                "core"
            }
        );
    }
    Ok((e_flags & !(EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT)) | float)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_binary_write::write_uleb128;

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

    #[test]
    fn vfp_argument_conflict_is_refused_only_for_fp_users() {
        let mut out = BTreeMap::new();
        merge(
            &mut out,
            parse(
                &section(&[(6, 10), (23, 3), (28, 1)]),
                false,
                &mut BTreeMap::new(),
            )
            .unwrap(),
            "a",
        )
        .unwrap();
        // No floating-point use at all: compatible with anything.
        merge(
            &mut out,
            parse(&section(&[(6, 14), (28, 0)]), false, &mut BTreeMap::new()).unwrap(),
            "b",
        )
        .unwrap();
        assert_eq!(int(&out, TAG_CPU_ARCH), 14);
        assert_eq!(int(&out, TAG_ABI_VFP_ARGS), 1);
        let soft = parse(&section(&[(23, 3), (28, 0)]), false, &mut BTreeMap::new()).unwrap();
        assert!(merge(&mut out, soft, "c").is_err());
    }
}
