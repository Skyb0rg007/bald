//! Merge 32-bit PowerPC object attributes (`.gnu.attributes`, the "gnu"
//! vendor's file-scope tags) into the one section an output carries.
//!
//! GCC stamps every ppc32 object with the floating-point, vector and
//! small-struct-return ABIs it was compiled for. The section is a nested,
//! length-delimited format in the target's (big-endian) order, so inputs
//! cannot be concatenated. The merge follows GNU ld: an input that says
//! nothing about an ABI agrees with any other, and two inputs that name
//! different ones cannot be linked — their calls would pass values in
//! different registers.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use bald_binary_read::leb128::read_uleb128;
use bald_binary_write::write_uleb128;
use bald_input_types::{FileRef, InputSectionId};

const TAG_FILE: u64 = 1;
/// Tag_GNU_Power_ABI_FP: bits 0-1 the scalar float ABI (hard double, soft,
/// hard single), bits 2-3 the long double (IBM 128-bit, 64-bit, IEEE 128).
const TAG_FP: u64 = 4;
/// Tag_GNU_Power_ABI_Vector: generic, AltiVec or SPE.
const TAG_VECTOR: u64 = 8;
/// Tag_GNU_Power_ABI_Struct_Return: in r3/r4 or in memory.
const TAG_STRUCT_RETURN: u64 = 12;
const TAG_COMPATIBILITY: u64 = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Int(u64),
    Str(Vec<u8>),
    /// Tag_compatibility: a flag and a vendor name.
    IntStr(u64, Vec<u8>),
}

fn u32_at(data: &[u8], at: usize) -> Result<u32> {
    data.get(at..at + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .context("truncated attribute length")
}

fn uleb(data: &[u8], pos: &mut usize) -> Result<u64> {
    read_uleb128(data, pos).map_err(|_| anyhow::anyhow!("invalid ULEB128 attribute value"))
}

fn ntbs(data: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let len = data
        .get(*pos..)
        .and_then(|rest| rest.iter().position(|&b| b == 0))
        .context("unterminated attribute string")?;
    let s = data[*pos..*pos + len].to_vec();
    *pos += len + 1;
    Ok(s)
}

/// One input's file-scope "gnu" tags. Other vendors' subsections are kept
/// whole, first seen wins.
fn parse(data: &[u8], vendors: &mut BTreeMap<Vec<u8>, Vec<u8>>) -> Result<BTreeMap<u64, Value>> {
    if data.first() != Some(&b'A') {
        bail!("unsupported attribute format version");
    }
    let mut file = BTreeMap::new();
    let mut pos = 1;
    while pos < data.len() {
        let len = u32_at(data, pos)? as usize;
        let end = pos
            .checked_add(len)
            .filter(|&end| len >= 5 && end <= data.len())
            .context("attribute subsection overruns the section")?;
        let block = &data[pos..end];
        let mut at = 4;
        let vendor = ntbs(block, &mut at)?;
        if vendor != b"gnu" {
            vendors.entry(vendor).or_insert_with(|| block.to_vec());
            pos = end;
            continue;
        }
        while at < block.len() {
            let start = at;
            let tag = uleb(block, &mut at)?;
            let size = u32_at(block, at)? as usize;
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
                    // Below 32 every tag is an integer; above it, the parity
                    // says (odd tags are strings).
                    let value = if tag == TAG_COMPATIBILITY {
                        Value::IntStr(uleb(sub, &mut p)?, ntbs(sub, &mut p)?)
                    } else if tag > 32 && tag % 2 == 1 {
                        Value::Str(ntbs(sub, &mut p)?)
                    } else {
                        Value::Int(uleb(sub, &mut p)?)
                    };
                    file.insert(tag, value);
                }
            }
            at = sub_end;
        }
        pos = end;
    }
    Ok(file)
}

fn int(map: &BTreeMap<u64, Value>, tag: u64) -> u64 {
    match map.get(&tag) {
        Some(Value::Int(v)) => *v,
        _ => 0,
    }
}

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

fn merge(out: &mut BTreeMap<u64, Value>, input: BTreeMap<u64, Value>, name: &str) -> Result<()> {
    let fp = field(
        int(out, TAG_FP),
        int(&input, TAG_FP),
        3,
        "floating-point",
        name,
    )?;
    let fp = field(fp, int(&input, TAG_FP), 0xc, "long double", name)?;
    let vector = field(
        int(out, TAG_VECTOR),
        int(&input, TAG_VECTOR),
        u64::MAX,
        "vector",
        name,
    )?;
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

/// The merged `.gnu.attributes` of `inputs`, big-endian.
pub fn merge_attributes(files: &[FileRef], inputs: &[InputSectionId]) -> Result<Vec<u8>> {
    let mut file = BTreeMap::new();
    let mut vendors = BTreeMap::new();
    for &section in inputs {
        let obj = files[section.file().index()];
        let parsed = parse(obj.section_bytes(section.section().index())?, &mut vendors)
            .with_context(|| format!("{}: invalid .gnu.attributes", obj.name))?;
        merge(&mut file, parsed, obj.name)?;
    }
    Ok(write(file, vendors))
}

fn write(file: BTreeMap<u64, Value>, vendors: BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    let mut attrs = Vec::new();
    for (tag, value) in file {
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
        let len = 4 + b"gnu\0".len() + sub_len;
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend_from_slice(b"gnu\0");
        out.push(TAG_FILE as u8);
        out.extend_from_slice(&(sub_len as u32).to_be_bytes());
        out.extend_from_slice(&attrs);
    }
    for raw in vendors.into_values() {
        out.extend_from_slice(&raw);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(attrs: &[(u64, u64)]) -> Vec<u8> {
        let file = attrs.iter().map(|&(t, v)| (t, Value::Int(v))).collect();
        write(file, BTreeMap::new())
    }

    fn merged(inputs: &[&[(u64, u64)]]) -> Result<BTreeMap<u64, Value>> {
        let mut out = BTreeMap::new();
        for (i, attrs) in inputs.iter().enumerate() {
            let parsed = parse(&section(attrs), &mut BTreeMap::new())?;
            merge(&mut out, parsed, &format!("input{i}"))?;
        }
        Ok(out)
    }

    #[test]
    fn unset_fields_agree_and_set_ones_must_match() {
        // Hard double with unspecified long double, then IBM long double.
        let out = merged(&[&[(4, 1)], &[(4, 5), (12, 1)], &[]]).unwrap();
        assert_eq!(int(&out, TAG_FP), 5);
        assert_eq!(int(&out, TAG_STRUCT_RETURN), 1);
        // Round trip through the writer.
        let again = parse(&write(out, BTreeMap::new()), &mut BTreeMap::new()).unwrap();
        assert_eq!(int(&again, TAG_FP), 5);
        // Soft float against hard float, and 64-bit against IBM long double.
        assert!(merged(&[&[(4, 1)], &[(4, 2)]]).is_err());
        assert!(merged(&[&[(4, 5)], &[(4, 9)]]).is_err());
        assert!(merged(&[&[(8, 1)], &[(8, 2)]]).is_err());
    }
}
