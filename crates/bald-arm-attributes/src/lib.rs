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
use bald_binary_read::leb128::read_uleb128;
use bald_binary_write::write_uleb128;
use bald_elf_arm::{EF_ARM_ABI_FLOAT_HARD, EF_ARM_ABI_FLOAT_SOFT};
use bald_input_types::{FileRef, InputSectionId};

const TAG_FILE: u64 = 1;
const TAG_CPU_RAW_NAME: u64 = 4;
const TAG_CPU_NAME: u64 = 5;
const TAG_CPU_ARCH: u64 = 6;
const TAG_CPU_ARCH_PROFILE: u64 = 7;
const TAG_ABI_PCS_WCHAR_T: u64 = 18;
const TAG_ABI_FP_NUMBER_MODEL: u64 = 23;
const TAG_ABI_ALIGN_PRESERVED: u64 = 25;
const TAG_ABI_ENUM_SIZE: u64 = 26;
const TAG_ABI_VFP_ARGS: u64 = 28;
const TAG_COMPATIBILITY: u64 = 32;
const TAG_CPU_UNALIGNED_ACCESS: u64 = 34;
const TAG_NODEFAULTS: u64 = 64;
const TAG_ALSO_COMPATIBLE_WITH: u64 = 65;
const TAG_CONFORMANCE: u64 = 67;
/// Tag_ABI_VFP_args: arguments in VFP registers, and "uses no FP args".
const VFP_ARGS_VFP: u64 = 1;
const VFP_ARGS_COMPATIBLE: u64 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Int(u64),
    Str(Vec<u8>),
    /// Tag_compatibility: a flag and a vendor name.
    IntStr(u64, Vec<u8>),
}

#[derive(Default)]
struct Parsed {
    file: BTreeMap<u64, Value>,
    vendors: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// A length word, in the object's byte order (big-endian for armeb).
fn u32_at(data: &[u8], at: usize, big: bool) -> Result<u32> {
    bald_binary_read::read_u32_le(data, at)
        .map(|v| if big { v.swap_bytes() } else { v })
        .context("truncated attribute length")
}

fn uleb(data: &[u8], pos: &mut usize) -> Result<u64> {
    read_uleb128(data, pos).map_err(|_| anyhow::anyhow!("invalid ULEB128 attribute value"))
}

fn ntbs(data: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let len = data[*pos..]
        .iter()
        .position(|&b| b == 0)
        .context("unterminated attribute string")?;
    let s = data[*pos..*pos + len].to_vec();
    *pos += len + 1;
    Ok(s)
}

fn is_string(tag: u64) -> bool {
    match tag {
        TAG_CPU_RAW_NAME | TAG_CPU_NAME | TAG_ALSO_COMPATIBLE_WITH | TAG_CONFORMANCE => true,
        // Below 32 every other tag is an integer; above it, the parity says.
        t if t < 32 => false,
        t => t % 2 == 1,
    }
}

fn parse(data: &[u8], big: bool) -> Result<Parsed> {
    if data.first() != Some(&b'A') {
        bail!("unsupported attribute format version");
    }
    let mut parsed = Parsed::default();
    let mut pos = 1;
    while pos < data.len() {
        let len = u32_at(data, pos, big)? as usize;
        let end = pos
            .checked_add(len)
            .filter(|&end| len >= 5 && end <= data.len())
            .context("attribute subsection overruns the section")?;
        let block = &data[pos..end];
        let mut at = 4;
        let vendor = ntbs(block, &mut at)?;
        if vendor != b"aeabi" {
            parsed
                .vendors
                .entry(vendor)
                .or_insert_with(|| block.to_vec());
            pos = end;
            continue;
        }
        while at < block.len() {
            let start = at;
            let tag = uleb(block, &mut at)?;
            let size = u32_at(block, at, big)? as usize;
            let sub_end = start
                .checked_add(size)
                .filter(|&e| size >= 5 && e <= block.len())
                .context("attribute subsubsection overruns its subsection")?;
            // Section- and symbol-scope attributes describe parts of one
            // input; the output keeps only the file scope.
            if tag == TAG_FILE {
                let sub = &block[..sub_end];
                let mut p = at + 4;
                while p < sub.len() {
                    let tag = uleb(sub, &mut p)?;
                    let value = if tag == TAG_COMPATIBILITY {
                        Value::IntStr(uleb(sub, &mut p)?, ntbs(sub, &mut p)?)
                    } else if is_string(tag) {
                        Value::Str(ntbs(sub, &mut p)?)
                    } else {
                        Value::Int(uleb(sub, &mut p)?)
                    };
                    parsed.file.insert(tag, value);
                }
            }
            at = sub_end;
        }
        pos = end;
    }
    Ok(parsed)
}

fn int(map: &BTreeMap<u64, Value>, tag: u64) -> u64 {
    match map.get(&tag) {
        Some(Value::Int(v)) => *v,
        _ => 0,
    }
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
    let mut vendors: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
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
        let parsed =
            parse(bytes, big).with_context(|| format!("{}: invalid .ARM.attributes", obj.name))?;
        merge(&mut file, parsed.file, obj.name)?;
        for (vendor, raw) in parsed.vendors {
            vendors.entry(vendor).or_insert(raw);
        }
    }
    let mut attrs = Vec::new();
    // Tag_conformance leads, as the ABI asks.
    let conformance = file.remove(&TAG_CONFORMANCE);
    for (tag, value) in conformance
        .map(|value| (TAG_CONFORMANCE, value))
        .into_iter()
        .chain(file)
    {
        write_uleb128(&mut attrs, tag);
        match value {
            Value::Int(v) => write_uleb128(&mut attrs, v),
            Value::Str(s) => {
                attrs.extend_from_slice(&s);
                attrs.push(0);
            }
            Value::IntStr(v, s) => {
                write_uleb128(&mut attrs, v);
                attrs.extend_from_slice(&s);
                attrs.push(0);
            }
        }
    }
    let mut out = vec![b'A'];
    if !attrs.is_empty() {
        let sub_len = 1 + 4 + attrs.len();
        let len = 4 + b"aeabi\0".len() + sub_len;
        let word = |v: usize| {
            let v = v as u32;
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        out.extend_from_slice(&word(len));
        out.extend_from_slice(b"aeabi\0");
        out.push(TAG_FILE as u8);
        out.extend_from_slice(&word(sub_len));
        out.extend_from_slice(&attrs);
    }
    for raw in vendors.into_values() {
        out.extend_from_slice(&raw);
    }
    Ok(out)
}

/// The output's header flags: the inputs' merged `e_flags` with the float
/// ABI GNU ld derives from the merged attributes — hard when arguments
/// travel in VFP registers, soft otherwise. A shared library whose header
/// claims the other convention cannot be called by these objects.
pub fn output_eflags(e_flags: u32, merged: &[u8], big: bool) -> Result<u32> {
    let parsed = parse(merged, big).context("merged .ARM.attributes")?;
    let args = int(&parsed.file, TAG_ABI_VFP_ARGS);
    let float = if args == VFP_ARGS_VFP {
        EF_ARM_ABI_FLOAT_HARD
    } else {
        EF_ARM_ABI_FLOAT_SOFT
    };
    let claimed = e_flags & (EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT);
    let fp_args = int(&parsed.file, TAG_ABI_FP_NUMBER_MODEL) != 0 && args != VFP_ARGS_COMPATIBLE;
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
            parse(&section(&[(6, 10), (23, 3), (28, 1)]), false)
                .unwrap()
                .file,
            "a",
        )
        .unwrap();
        // No floating-point use at all: compatible with anything.
        merge(
            &mut out,
            parse(&section(&[(6, 14), (28, 0)]), false).unwrap().file,
            "b",
        )
        .unwrap();
        assert_eq!(int(&out, TAG_CPU_ARCH), 14);
        assert_eq!(int(&out, TAG_ABI_VFP_ARGS), 1);
        let soft = parse(&section(&[(23, 3), (28, 0)]), false).unwrap().file;
        assert!(merge(&mut out, soft, "c").is_err());
    }
}
