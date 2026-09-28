//! The object-attribute container ARM's `.ARM.attributes` and PowerPC's
//! `.gnu.attributes` share: a format version byte `A`, then length-prefixed
//! vendor subsections, each holding length-prefixed subsubsections of
//! ULEB128-tagged values. Only the file-scope subsubsection of the target's
//! own vendor is decoded; other vendors' subsections stay opaque bytes.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use bald_binary_read::leb128::read_uleb128;
use bald_binary_write::write_uleb128;

pub const TAG_FILE: u64 = 1;
/// Tag_compatibility: a flag and a vendor name.
pub const TAG_COMPATIBILITY: u64 = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Int(u64),
    Str(Vec<u8>),
    /// Tag_compatibility: a flag and a vendor name.
    IntStr(u64, Vec<u8>),
}

/// File-scope attributes by tag.
pub type Attributes = BTreeMap<u64, Value>;
/// Other vendors' subsections, whole, by vendor name.
pub type Vendors = BTreeMap<Vec<u8>, Vec<u8>>;

/// The generic rule for a tag's value type: below 32 every tag is an
/// integer; above it, the parity says (odd tags are strings).
pub fn is_string(tag: u64) -> bool {
    tag > 32 && tag % 2 == 1
}

/// A length word, in the object's byte order.
fn u32_at(data: &[u8], at: usize, big: bool) -> Result<u32> {
    bald_binary_read::read_u32_le(data, at)
        .map(|v| if big { v.swap_bytes() } else { v })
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

/// One input's file-scope tags from `vendor`'s subsection. Other vendors'
/// subsections are kept whole in `vendors`, first seen wins. `is_string`
/// says which tags carry a NUL-terminated string rather than an integer.
pub fn parse(
    data: &[u8],
    vendor: &[u8],
    big: bool,
    is_string: impl Fn(u64) -> bool,
    vendors: &mut Vendors,
) -> Result<Attributes> {
    if data.first() != Some(&b'A') {
        bail!("unsupported attribute format version");
    }
    let mut file = BTreeMap::new();
    let mut pos = 1;
    while pos < data.len() {
        let len = u32_at(data, pos, big)? as usize;
        let end = pos
            .checked_add(len)
            .filter(|&end| len >= 5 && end <= data.len())
            .context("attribute subsection overruns the section")?;
        let block = &data[pos..end];
        let mut at = 4;
        let name = ntbs(block, &mut at)?;
        if name != vendor {
            vendors.entry(name).or_insert_with(|| block.to_vec());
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
                    file.insert(tag, value);
                }
            }
            at = sub_end;
        }
        pos = end;
    }
    Ok(file)
}

/// An integer tag's value; 0 when absent or not an integer.
pub fn int(map: &Attributes, tag: u64) -> u64 {
    match map.get(&tag) {
        Some(Value::Int(v)) => *v,
        _ => 0,
    }
}

/// Encode `file` (in the order given) as `vendor`'s file-scope
/// subsubsection, followed by the other vendors' subsections verbatim.
pub fn write(
    vendor: &[u8],
    big: bool,
    file: impl IntoIterator<Item = (u64, Value)>,
    vendors: Vendors,
) -> Vec<u8> {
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
    let word = |v: usize| {
        let v = v as u32;
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut out = vec![b'A'];
    if !attrs.is_empty() {
        let sub_len = 1 + 4 + attrs.len();
        let len = 4 + vendor.len() + 1 + sub_len;
        out.extend_from_slice(&word(len));
        out.extend_from_slice(vendor);
        out.push(0);
        out.push(TAG_FILE as u8);
        out.extend_from_slice(&word(sub_len));
        out.extend_from_slice(&attrs);
    }
    for raw in vendors.into_values() {
        out.extend_from_slice(&raw);
    }
    out
}
