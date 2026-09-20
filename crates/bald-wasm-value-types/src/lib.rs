//! Bald's scalar/reference/global type codec, without intermediate type objects.
//! Low byte: canonical value opcode; bit 8: global mutability; bits 9 and up:
//! signed heap type + 64 for explicit ref/ref-null encodings. Only the linker’s
//! supported types are accepted. Recursive groups and subtyping belong elsewhere.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail, ensure};
use bald_wasm_binary::binary::Reader;

pub const MAX_TYPES: u32 = 1_000_000;

pub fn read_value(reader: &mut Reader<'_>) -> Result<u32> {
    let opcode = reader.byte()?;
    match opcode {
        // Scalars and nullable abstract reference abbreviations are canonical.
        0x7b..=0x7f | 0x69..=0x74 => Ok(u32::from(opcode)),
        0x63 | 0x64 => read_reference(reader, opcode),
        0x62 | 0x65 | 0x68 | 0x75 => unsupported(),
        _ => bail!("invalid value type {opcode:#x}"),
    }
}

/// Read a supported heap operand without constructing a temporary reference type.
pub fn read_heap(reader: &mut Reader<'_>) -> Result<i64> {
    Ok(i64::from(read_reference(reader, 0x64)? >> 9) - 64)
}

#[inline]
fn read_reference(reader: &mut Reader<'_>, opcode: u8) -> Result<u32> {
    let first = *reader.bytes.get(reader.pos).context("missing heap type")?;
    if matches!(first, 0x69..=0x74) {
        reader.pos += 1;
        if opcode == 0x63 {
            // ref null <abstract> canonicalizes to the one-byte form.
            Ok(u32::from(first))
        } else {
            Ok(u32::from(opcode) | (u32::from(first - 64) << 9))
        }
    } else if first < 0x40 {
        reader.pos += 1;
        Ok(u32::from(opcode) | ((u32::from(first) + 64) << 9))
    } else {
        read_long_heap(reader, opcode, first)
    }
}

fn unsupported<T>() -> Result<T> {
    bail!("shared, exact and continuation reference types are unsupported")
}

fn read_long_heap(reader: &mut Reader<'_>, opcode: u8, first: u8) -> Result<u32> {
    if matches!(first, 0x62 | 0x65 | 0x68 | 0x75) {
        return unsupported();
    }
    // A heap index is s33, not u32: 0x40..0x7f are negative in one byte.
    // Limit to five bytes; the supported positive index range is narrower than
    // s33, so checking it also rejects unused high/sign bits and overflow.
    // Abstract heap types must be single-byte opcodes, not padded signed LEBs.
    let end = reader.bytes.len().min(reader.pos.saturating_add(5));
    let mut heap = Reader::new(&reader.bytes[reader.pos..end]);
    let index = heap.i64()?;
    ensure!(
        (0..i64::from(MAX_TYPES)).contains(&index),
        "invalid heap type index"
    );
    reader.pos += heap.pos;
    Ok(u32::from(opcode) | (((index as u32) + 64) << 9))
}

pub fn read_global(reader: &mut Reader<'_>) -> Result<u32> {
    let value = read_value(reader)?;
    let mutable = reader.byte()?;
    ensure!(mutable <= 1, "invalid global mutability");
    Ok(value | (u32::from(mutable) << 8))
}

pub fn write_value(out: &mut Vec<u8>, ty: u32) {
    out.push(ty as u8);
    if matches!(ty as u8, 0x63 | 0x64) {
        bald_binary_write::write_sleb128(out, i64::from(ty >> 9) - 64);
    }
}

pub fn write_global(out: &mut Vec<u8>, ty: u32) {
    write_value(out, ty);
    out.push(((ty >> 8) & 1) as u8);
}

/// Concrete module type index, if this packed value has one.
pub fn concrete(ty: u32) -> Option<u32> {
    (matches!(ty as u8, 0x63 | 0x64) && ty >> 9 >= 64).then(|| (ty >> 9) - 64)
}

pub fn remap_value(ty: u32, map: &[u32]) -> Result<u32> {
    if let Some(index) = concrete(ty) {
        let mapped = *map.get(index as usize).context("invalid heap type index")?;
        ensure!(mapped < MAX_TYPES, "invalid remapped heap type index");
        Ok((ty & 0x1ff) | ((mapped + 64) << 9))
    } else {
        Ok(ty)
    }
}

pub fn validate_value(ty: u32, count: usize) -> Result<()> {
    ensure!(
        concrete(ty).is_none_or(|index| (index as usize) < count),
        "invalid heap type index"
    );
    Ok(())
}
