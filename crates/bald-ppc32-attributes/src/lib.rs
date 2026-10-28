//! Merge PowerPC object attributes (`.gnu.attributes`, the "gnu"
//! vendor's file-scope tags) into the one section an output carries.
//!
//! GCC stamps PowerPC objects with the floating-point, vector and
//! small-struct-return ABIs it was compiled for. The section is a nested,
//! length-delimited format in the target's byte order, so inputs
//! cannot be concatenated. The merge follows GNU ld: an input that says
//! nothing about an ABI agrees with any other, and two inputs that name
//! different ones cannot be linked — their calls would pass values in
//! different registers.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::object_attributes::{self, Value, int};

/// Tag_GNU_Power_ABI_FP: bits 0-1 the scalar float ABI (hard double, soft,
/// hard single), bits 2-3 the long double (IBM 128-bit, 64-bit, IEEE 128).
const TAG_FP: u64 = 4;
/// Tag_GNU_Power_ABI_Vector: generic, AltiVec or SPE.
const TAG_VECTOR: u64 = 8;
/// Tag_GNU_Power_ABI_Struct_Return: in r3/r4 or in memory.
const TAG_STRUCT_RETURN: u64 = 12;

/// Merge one field (`mask` of `tag`'s value): unset agrees with anything.
fn field(out: u64, input: u64, mask: u64, what: &str, name: &str) -> Result<u64> {
    let (a, b) = (out & mask, input & mask);
    if a == 0 || b == 0 || a == b {
        return Ok((out & !mask) | a.max(b));
    }
    bail!(
        "{name} uses a different {what} ABI (attribute value {b:#x}) than earlier inputs ({a:#x})"
    )
}

/// Merge Tag_GNU_Power_ABI_Vector as GNU ld does: generic (1) code only
/// passes vectors in memory, so it agrees with AltiVec (2) or SPE (3) code,
/// which then names the output's ABI.
fn vector(out: u64, input: u64, name: &str) -> Result<u64> {
    let (a, b) = (out & 3, input & 3);
    if b == 0 || b == a || (b == 1 && a != 0) {
        Ok(a)
    } else if a <= 1 {
        Ok(b)
    } else {
        bail!(
            "{name} uses a different vector ABI (attribute value {b:#x}) than earlier inputs ({a:#x})"
        )
    }
}

fn merge(out: &mut BTreeMap<u64, Value>, input: BTreeMap<u64, Value>, name: &str) -> Result<()> {
    let fp = field(
        int(out, TAG_FP),
        int(&input, TAG_FP),
        3,
        "floating-point",
        name,
    )?;
    let fp = field(fp, int(&input, TAG_FP), 0xc, "long double", name)?;
    let vector = vector(int(out, TAG_VECTOR), int(&input, TAG_VECTOR), name)?;
    let struct_return = field(
        int(out, TAG_STRUCT_RETURN),
        int(&input, TAG_STRUCT_RETURN),
        u64::MAX,
        "small-struct return",
        name,
    )?;
    for (tag, value) in input {
        out.entry(tag).or_insert(value);
    }
    for (tag, value) in [
        (TAG_FP, fp),
        (TAG_VECTOR, vector),
        (TAG_STRUCT_RETURN, struct_return),
    ] {
        if value != 0 {
            out.insert(tag, Value::Int(value));
        }
    }
    Ok(())
}

/// The merged `.gnu.attributes` of `inputs`, in the input byte order.
pub fn merge_attributes(
    files: &[FileRef],
    inputs: &[InputSectionId],
    warn: impl Fn(&str, &anyhow::Error),
) -> Result<Vec<u8>> {
    let big = inputs
        .first()
        .is_none_or(|section| files[section.file().index()].big_endian);
    let mut file = BTreeMap::new();
    let mut vendors = BTreeMap::new();
    for &section in inputs {
        let obj = files[section.file().index()];
        let mut extra = BTreeMap::new();
        let mut parsed = match parse(
            obj.section_bytes(section.section().index())?,
            big,
            &mut extra,
        ) {
            Ok(parsed) => parsed,
            Err(error) => {
                warn(obj.name, &error);
                continue;
            }
        };
        vendors.extend(extra);
        if !obj.elf32 {
            parsed.remove(&TAG_VECTOR);
            parsed.remove(&TAG_STRUCT_RETURN);
        }
        merge(&mut file, parsed, obj.name)?;
    }
    Ok(write(file, big, vendors))
}

/// One input's file-scope "gnu" tags. Other vendors' subsections are kept
/// whole, first seen wins.
fn parse(
    data: &[u8],
    big: bool,
    vendors: &mut object_attributes::Vendors,
) -> Result<BTreeMap<u64, Value>> {
    object_attributes::parse(data, b"gnu", big, object_attributes::is_string, vendors)
}

fn write(file: BTreeMap<u64, Value>, big: bool, vendors: object_attributes::Vendors) -> Vec<u8> {
    object_attributes::write(b"gnu", big, file, vendors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(attrs: &[(u64, u64)]) -> Vec<u8> {
        let file = attrs.iter().map(|&(t, v)| (t, Value::Int(v))).collect();
        write(file, true, BTreeMap::new())
    }

    fn merged(inputs: &[&[(u64, u64)]]) -> Result<BTreeMap<u64, Value>> {
        let mut out = BTreeMap::new();
        for (i, attrs) in inputs.iter().enumerate() {
            let parsed = parse(&section(attrs), true, &mut BTreeMap::new())?;
            merge(&mut out, parsed, &format!("input{i}"))?;
        }
        Ok(out)
    }

    #[test]
    fn partial_roundtrips_preserve_first_seen_opaque_vendor() {
        for big in [false, true] {
            let vendor = |payload: u8| {
                let length = 10u32;
                let mut block = if big {
                    length.to_be_bytes()
                } else {
                    length.to_le_bytes()
                }
                .to_vec();
                block.extend_from_slice(b"test\0");
                block.push(payload);
                BTreeMap::from([(b"test".to_vec(), block)])
            };
            let first = vendor(0x81);
            let mut kept = BTreeMap::new();
            let attrs = parse(&write(BTreeMap::new(), big, first.clone()), big, &mut kept).unwrap();
            let intermediate = write(attrs, big, kept);
            let mut kept = BTreeMap::new();
            parse(&intermediate, big, &mut kept).unwrap();
            parse(&write(BTreeMap::new(), big, vendor(0xfe)), big, &mut kept).unwrap();
            assert_eq!(kept, first);
        }
    }

    #[test]
    fn serialized_partial_merges_preserve_abi_decisions() {
        // Exhaust every supported field value independently. Reparse both
        // possible partial intermediates, then compare acceptance and tags.
        for (tag, end) in [(TAG_FP, 16), (TAG_VECTOR, 4), (TAG_STRUCT_RETURN, 3)] {
            for big in [false, true] {
                let roundtrip = |map| {
                    parse(&write(map, big, BTreeMap::new()), big, &mut BTreeMap::new()).unwrap()
                };
                for a in 0..end {
                    for b in 0..end {
                        for c in 0..end {
                            let input = |v| BTreeMap::from([(tag, Value::Int(v))]);
                            let combine = |a: BTreeMap<u64, Value>, b| {
                                let mut out = a;
                                merge(&mut out, b, "input").map(|()| out)
                            };
                            let direct =
                                combine(input(a), input(b)).and_then(|ab| combine(ab, input(c)));
                            let left = combine(input(a), input(b))
                                .and_then(|ab| combine(roundtrip(ab), input(c)));
                            let right = combine(input(b), input(c))
                                .and_then(|bc| combine(input(a), roundtrip(bc)));
                            let expected = direct.ok();
                            assert_eq!(left.ok(), expected, "{big} {tag}: {a}/{b}/{c}");
                            assert_eq!(right.ok(), expected, "{big} {tag}: {a}/{b}/{c}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn unset_fields_agree_and_set_ones_must_match() {
        // Hard double with unspecified long double, then IBM long double.
        let out = merged(&[&[(4, 1)], &[(4, 5), (12, 1)], &[]]).unwrap();
        assert_eq!(int(&out, TAG_FP), 5);
        assert_eq!(int(&out, TAG_STRUCT_RETURN), 1);
        // Round trip through the writer.
        let again = parse(
            &write(out, true, BTreeMap::new()),
            true,
            &mut BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(int(&again, TAG_FP), 5);
        // Soft float against hard float, and 64-bit against IBM long double.
        assert!(merged(&[&[(4, 1)], &[(4, 2)]]).is_err());
        assert!(merged(&[&[(4, 5)], &[(4, 9)]]).is_err());
        assert!(merged(&[&[(8, 2)], &[(8, 3)]]).is_err());
        // Generic vector code agrees with AltiVec or SPE code, either order.
        assert_eq!(
            int(&merged(&[&[(8, 1)], &[(8, 2)]]).unwrap(), TAG_VECTOR),
            2
        );
        assert_eq!(
            int(&merged(&[&[(8, 3)], &[(8, 1)]]).unwrap(), TAG_VECTOR),
            3
        );
    }
}
