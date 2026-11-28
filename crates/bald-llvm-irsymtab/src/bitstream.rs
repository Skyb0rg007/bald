//! Extract only top-level LLVM bitcode tables; module bodies remain opaque.

use anyhow::Result;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_error::implementation::{integer_context, literal, missing};
use std::collections::BTreeMap;
type Abbreviations = Vec<Vec<Op>>;
type BlockInfo = BTreeMap<u64, Abbreviations>;
pub struct Tables<'a> {
    pub symbols: &'a [u8],
    pub strings: &'a [u8],
    pub modules: usize,
}
struct Cursor<'a> {
    bytes: &'a [u8],
    bit: usize,
}
impl<'a> Cursor<'a> {
    fn bits(&mut self, width: usize) -> Result<u64> {
        if !(width <= 64) {
            return Err(literal("invalid bitstream field width"));
        };
        let end = self.bit.checked_add(width).ok_or_else(|| missing("bitstream offset overflow"))?;
        if !(end <= self.bytes.len() * 8) {
            return Err(literal("truncated bitstream"));
        };
        if width == 0 {
            return Ok(0);
        }
        // Load a bounded little-endian word when available. An unaligned
        // 64-bit field may need a ninth byte; short tails use byte assembly.
        let first = self.bit / 8;
        let offset = self.bit % 8;
        let mut value = if let Some(word) = self.bytes.get(first..first + 8) {
            let mut value = u64::from_le_bytes(word.try_into().unwrap()) >> offset;
            if width + offset > 64 {
                value |= u64::from(self.bytes[first + 8]) << (64 - offset);
            }
            value
        } else {
            let mut value = u64::from(self.bytes[first] >> offset);
            let mut shift = 8 - offset;
            for &byte in &self.bytes[first + 1..end.div_ceil(8)] {
                value |= u64::from(byte) << shift;
                shift += 8;
            }
            value
        };
        self.bit = end;
        if width < 64 {
            value &= (1u64 << width) - 1;
        }
        Ok(value)
    }
    fn vbr(&mut self, width: usize) -> Result<u64> {
        if !((2..=32).contains(&width)) {
            return Err(literal("invalid VBR width"));
        };
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let chunk = self.bits(width)?;
            let payload = chunk & ((1 << (width - 1)) - 1);
            if !(shift < 64 && payload <= (u64::MAX >> shift)) {
                return Err(literal("VBR overflow"));
            };
            value |= payload << shift;
            if chunk >> (width - 1) == 0 {
                return Ok(value);
            }
            shift += width - 1;
        }
    }
    fn align(&mut self) -> Result<()> {
        self.bit = self.bit.checked_add(31).ok_or_else(|| missing("bitstream offset overflow"))? & !31;
        if !(self.bit <= self.bytes.len() * 8) {
            return Err(literal("truncated bitstream padding"));
        };
        Ok(())
    }
    fn block(&mut self) -> Result<(usize, &'a [u8])> {
        let width = self.vbr(4)? as usize;
        if !((2..=32).contains(&width)) {
            return Err(literal("invalid block abbreviation width"));
        };
        self.align()?;
        let words = self.bits(32)? as usize;
        let start = self.bit / 8;
        let end = start
            .checked_add(words.checked_mul(4).ok_or_else(|| missing("block size overflow"))?)
            .ok_or_else(|| missing("block offset overflow"))?;
        let bytes = self.bytes.get(start..end).ok_or_else(|| missing("truncated bitcode block"))?;
        self.bit = end * 8;
        Ok((width, bytes))
    }
}
#[derive(Clone, Copy)]
enum Op {
    Literal(u64),
    Fixed(usize),
    Vbr(usize),
    Array,
    Char6,
    Blob,
}
fn scalar(cursor: &mut Cursor<'_>, op: Op) -> Result<u64> {
    match op {
        Op::Literal(value) => Ok(value),
        Op::Fixed(width) => cursor.bits(width),
        Op::Vbr(width) => cursor.vbr(width),
        Op::Char6 => {
            let value = cursor.bits(6)?;
            Ok(match value {
                0..=25 => u64::from(b'a') + value,
                26..=51 => u64::from(b'A') + value - 26,
                52..=61 => u64::from(b'0') + value - 52,
                62 => u64::from(b'.'),
                _ => u64::from(b'_'),
            })
        }
        Op::Array | Op::Blob => Err(literal("invalid aggregate abbreviation operand")),
    }
}
fn abbreviation(cursor: &mut Cursor<'_>) -> Result<Vec<Op>> {
    let count = cursor.vbr(5)?;
    if !(count > 0 && count <= (cursor.bytes.len() * 8 - cursor.bit) as u64) {
        return Err(literal("invalid abbreviation length"));
    };
    let mut ops = Vec::new();
    for _ in 0..count {
        let op = if cursor.bits(1)? != 0 {
            Op::Literal(cursor.vbr(8)?)
        } else {
            match cursor.bits(3)? {
                1 => {
                    let width = cursor.vbr(5)?;
                    if !(width <= 64) {
                        return Err(literal("invalid fixed width"));
                    };
                    Op::Fixed(width as usize)
                }
                2 => {
                    let width = cursor.vbr(5)?;
                    if !(width == 0 || (2..=32).contains(&width)) {
                        return Err(literal("invalid VBR width"));
                    };
                    if width == 0 { Op::Literal(0) } else { Op::Vbr(width as usize) }
                }
                3 => Op::Array,
                4 => Op::Char6,
                5 => Op::Blob,
                _ => return Err(literal("invalid abbreviation encoding")),
            }
        };
        ops.push(op);
    }
    Ok(ops)
}
/// Reads one abbreviated record: its code, blob and first operand, and with
/// `text`, the low byte of every scalar operand for an identification string.
#[expect(clippy::wildcard_enum_match_arm)]
fn record<'a>(
    cursor: &mut Cursor<'a>,
    ops: &[Op],
    mut text: Option<&mut Vec<u8>>,
) -> Result<(u64, &'a [u8], Option<u64>)> {
    let code = scalar(cursor, *ops.first().ok_or_else(|| missing("empty abbreviation"))?)?;
    let mut blob = &[][..];
    let mut first = None;
    let mut keep = |value: u64, first: &mut Option<u64>| {
        first.get_or_insert(value);
        if let Some(text) = text.as_deref_mut() {
            text.push(value as u8);
        }
    };
    let mut i = 1;
    while i < ops.len() {
        match ops[i] {
            Op::Array => {
                if !(i + 2 == ops.len()) {
                    return Err(literal("invalid array abbreviation"));
                };
                let count = cursor.vbr(6)?;
                // Bound work even for zero-width or literal array encodings.
                if !(count <= cursor.bytes.len() as u64 * 8) {
                    return Err(literal("oversized bitstream array"));
                };
                for _ in 0..count {
                    keep(scalar(cursor, ops[i + 1])?, &mut first);
                }
                i += 1;
            }
            Op::Blob => {
                if !(i + 1 == ops.len()) {
                    return Err(literal("invalid blob abbreviation"));
                };
                let len =
                    usize::try_from(cursor.vbr(6)?).map_err(|error| integer_context(error, "blob size overflow"))?;
                cursor.align()?;
                let start = cursor.bit / 8;
                let end = start.checked_add(len).ok_or_else(|| missing("blob offset overflow"))?;
                blob = cursor.bytes.get(start..end).ok_or_else(|| missing("truncated bitstream blob"))?;
                cursor.bit = end * 8;
                cursor.align()?;
            }
            op => keep(scalar(cursor, op)?, &mut first),
        }
        i += 1;
    }
    Ok((code, blob, first))
}
fn unabridged(cursor: &mut Cursor<'_>, mut text: Option<&mut Vec<u8>>) -> Result<(u64, Option<u64>)> {
    let code = cursor.vbr(6)?;
    let count = cursor.vbr(6)?;
    if !(count <= (cursor.bytes.len() * 8 - cursor.bit) as u64 / 6) {
        return Err(literal("truncated record"));
    };
    let mut first = None;
    for _ in 0..count {
        let value = cursor.vbr(6)?;
        first.get_or_insert(value);
        if let Some(text) = text.as_deref_mut() {
            text.push(value as u8);
        }
    }
    Ok((code, first))
}
fn blob_block<'a>(width: usize, bytes: &'a [u8], inherited: &[Vec<Op>]) -> Result<&'a [u8]> {
    let mut cursor = Cursor { bytes, bit: 0 };
    // Block-local definitions follow the inherited BLOCKINFO ones; keep them
    // apart so entering a block does not copy the inherited list.
    let mut local = Abbreviations::new();
    let mut blob = &[][..];
    loop {
        match cursor.bits(width)? {
            0 => {
                cursor.align()?;
                if !(cursor.bit == bytes.len() * 8) {
                    return Err(literal("invalid block end"));
                };
                return Ok(blob);
            }
            1 => {
                cursor.vbr(8)?;
                cursor.block()?;
            }
            2 => local.push(abbreviation(&mut cursor)?),
            3 => {
                if unabridged(&mut cursor, None)?.0 == 1 {
                    blob = &[];
                }
            }
            id => {
                let index = (id - 4) as usize;
                let ops = match index.checked_sub(inherited.len()) {
                    None => &inherited[index],
                    Some(index) => local.get(index).ok_or_else(|| missing("unknown abbreviation"))?,
                };
                let (code, data, _) = record(&mut cursor, ops, None)?;
                if code == 1 {
                    blob = data;
                }
            }
        }
    }
}
// BLOCKINFO definitions belong to the selected block ID, not to this block's
// local abbreviation list. Each subsequent block starts with that ID's entries.
fn block_info(width: usize, bytes: &[u8], inherited: &[Vec<Op>]) -> Result<BlockInfo> {
    let mut cursor = Cursor { bytes, bit: 0 };
    let mut info = BlockInfo::new();
    let mut selected = None;
    loop {
        let id = cursor.bits(width)?;
        let (code, first) = match id {
            0 => {
                cursor.align()?;
                if !(cursor.bit == bytes.len() * 8) {
                    return Err(literal("invalid BLOCKINFO end"));
                };
                return Ok(info);
            }
            1 => {
                cursor.vbr(8)?;
                cursor.block()?;
                continue;
            }
            2 => {
                let block = selected.ok_or_else(|| missing("BLOCKINFO abbreviation without SETBID"))?;
                info.entry(block).or_default().push(abbreviation(&mut cursor)?);
                continue;
            }
            3 => unabridged(&mut cursor, None)?,
            _ => {
                let ops = inherited.get((id - 4) as usize).ok_or_else(|| missing("unknown BLOCKINFO abbreviation"))?;
                let (code, _, first) = record(&mut cursor, ops, None)?;
                (code, first)
            }
        };
        match code {
            1 => selected = Some(first.ok_or_else(|| missing("BLOCKINFO SETBID without block ID"))?),
            2 | 3 if !(selected.is_some()) => {
                return Err(literal("BLOCKINFO name without SETBID"));
            }
            _ => {}
        }
    }
}
/// The bitstream inside an optional Darwin wrapper.
fn unwrap(mut bytes: &[u8]) -> Result<&[u8]> {
    // Darwin bitcode wrapper: magic, version, payload offset, payload size, CPU.
    if bytes.starts_with(&[0xde, 0xc0, 0x17, 0x0b]) {
        if !(bytes.len() >= 16) {
            return Err(literal("truncated bitcode wrapper"));
        };
        let word = |at| Le::get_at::<u32>(bytes, at) as usize;
        // Like LLVM, use the offset/size fields regardless of wrapper version.
        let start = word(8);
        if !(start >= 16) {
            return Err(literal("invalid bitcode wrapper offset"));
        };
        bytes = bytes
            .get(start..start.checked_add(word(12)).ok_or_else(|| missing("wrapper overflow"))?)
            .ok_or_else(|| missing("truncated wrapped bitcode"))?;
    }
    if !(bytes.starts_with(b"BC\xc0\xde")) {
        return Err(literal("invalid bitcode signature"));
    };
    if !(bytes.len() <= usize::MAX / 8) {
        return Err(literal("bitcode too large"));
    };
    Ok(bytes)
}
/// The producer string of the IDENTIFICATION block that leads bitcode
/// written since LLVM 3.8 (`LLVM23.1.4`): one block at the start of the
/// file, so reading it costs nothing like a walk of the file.
pub(crate) fn identification(bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    let bytes = unwrap(bytes)?;
    let mut cursor = Cursor { bytes, bit: 32 };
    if cursor.bits(2)? != 1 || cursor.vbr(8)? != 13 {
        return Ok(None);
    }
    let (width, block) = cursor.block()?;
    block_text(width, block, &[], Probe::Record(1))
}
#[derive(Clone, Copy)]
enum Probe {
    Record(u64),
    Block(u64),
    ObjcCategory,
    ObjcOrSwift,
    CIdentifierSection,
}
fn block_text(width: usize, block: &[u8], inherited: &[Vec<Op>], wanted: Probe) -> Result<Option<Vec<u8>>> {
    let mut cursor = Cursor { bytes: block, bit: 0 };
    let mut local = inherited.to_vec();
    loop {
        let mut values = Vec::new();
        let mut blob = &[][..];
        let code = match cursor.bits(width)? {
            0 => return Ok(None),
            1 => {
                let id = cursor.vbr(8)?;
                cursor.block()?;
                if matches!(wanted, Probe::Block(wanted) if id == wanted) {
                    return Ok(Some(Vec::new()));
                }
                continue;
            }
            2 => {
                local.push(abbreviation(&mut cursor)?);
                continue;
            }
            3 => unabridged(&mut cursor, Some(&mut values))?.0,
            id => {
                let ops = local.get((id - 4) as usize).ok_or_else(|| missing("unknown abbreviation"))?;
                let parsed = record(&mut cursor, ops, Some(&mut values))?;
                blob = parsed.1;
                parsed.0
            }
        };
        if matches!(wanted, Probe::ObjcCategory | Probe::ObjcOrSwift | Probe::CIdentifierSection) && code == 5 {
            let section = if values.is_empty() { blob } else { &values };
            if matches!(wanted, Probe::CIdentifierSection) && crate::sections::identifier(section)
                || matches!(wanted, Probe::ObjcCategory | Probe::ObjcOrSwift)
                    && (section.starts_with(b"__DATA,__objc_catlist") || section.starts_with(b"__OBJC,__category"))
                || matches!(wanted, Probe::ObjcOrSwift) && section.starts_with(b"__TEXT,__swift")
            {
                return Ok(Some(Vec::new()));
            }
        }
        if matches!(wanted, Probe::Record(wanted) if code == wanted) {
            return Ok(Some(if values.is_empty() { blob.to_vec() } else { values }));
        }
    }
}
pub fn extract(bytes: &[u8]) -> Result<Tables<'_>> {
    let bytes = unwrap(bytes)?;
    let mut cursor = Cursor { bytes, bit: 32 };
    let mut tables = Tables { symbols: &[], strings: &[], modules: 0 };
    let mut identification = false;
    let mut info = BlockInfo::new();
    let mut top_abbreviations = Vec::new();
    // Match LLVM's tolerance for short archive padding at the end.
    while cursor.bit / 8 + 8 < bytes.len() {
        let code = cursor.bits(2)?;
        if !(!identification || code == 1) {
            return Err(literal("missing module after identification"));
        };
        match code {
            1 => {
                let id = cursor.vbr(8)?;
                if !(!identification || id == 8) {
                    return Err(literal("missing module after identification"));
                };
                identification = id == 13;
                let (width, block) = cursor.block()?;
                match id {
                    0 => info = block_info(width, block, info.get(&0).map_or(&[], Vec::as_slice))?,
                    8 => tables.modules += 1,
                    23 => {
                        let blob = blob_block(width, block, info.get(&id).map_or(&[], Vec::as_slice))?;
                        if !tables.symbols.is_empty() && tables.strings.is_empty() {
                            tables.strings = blob;
                        }
                    }
                    25 => {
                        let blob = blob_block(width, block, info.get(&id).map_or(&[], Vec::as_slice))?;
                        if tables.symbols.is_empty() {
                            tables.symbols = blob;
                        }
                    }
                    _ => {}
                }
            }
            2 => top_abbreviations.push(abbreviation(&mut cursor)?),
            3 => {
                unabridged(&mut cursor, None)?;
            }
            _ => return Err(literal("invalid top-level bitcode entry")),
        }
    }
    if !(!identification) {
        return Err(literal("missing module after identification"));
    };
    Ok(tables)
}
#[cfg(test)]
pub(crate) mod tests;
/// Hide serialized symbol tables before asking LLVM to reconstruct an opaque
/// input. LLVM trusts some table fields that the bounded reader has refused.
/// Preserve module/string blocks and wrapper coordinates; only change the
/// table's block ID to a same-width unknown ID that LLVM skips.
pub fn without_symbol_tables(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let bytes = unwrap(data)?;
    let base = bytes.as_ptr() as usize - data.as_ptr() as usize;
    let mut cursor = Cursor { bytes, bit: 32 };
    let mut output: Option<Vec<u8>> = None;
    while cursor.bit / 8 + 8 < bytes.len() {
        match cursor.bits(2)? {
            1 => {
                let id_bit = cursor.bit;
                let id = cursor.vbr(8)?;
                let id_width = cursor.bit - id_bit;
                cursor.block()?;
                if id == 25 {
                    let output = output.get_or_insert_with(|| data.to_vec());
                    for bit in 0..id_width {
                        let at = base * 8 + id_bit + bit;
                        let mask = 1 << (at % 8);
                        if bit < 7 || bit % 8 == 7 && bit + 1 < id_width {
                            output[at / 8] |= mask;
                        } else {
                            output[at / 8] &= !mask;
                        }
                    }
                }
            }
            2 => {
                abbreviation(&mut cursor)?;
            }
            3 => {
                unabridged(&mut cursor, None)?;
            }
            _ => return Err(literal("invalid top-level bitcode entry")),
        }
    }
    Ok(output)
}
/// A module header's target triple when no serialized symbol table is present.
/// Nested type/function bodies are skipped as opaque length-bounded blocks.
pub fn module_triple(bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    module_probe(bytes, Probe::Record(2))
}

/// Match libLTO's Objective-C category section prefixes, including unused names.
pub fn has_objc_category(bytes: &[u8]) -> Result<bool> {
    Ok(module_probe(bytes, Probe::ObjcCategory)?.is_some())
}

/// Mach-O `-ObjC` also retains Swift type/conformance metadata. Older libLTO
/// category queries omit these section names, so a negative answer needs this
/// header-only probe. It skips function bodies and accepts wrapped bitcode.
pub fn has_objc_or_swift(bytes: &[u8]) -> Result<bool> {
    Ok(module_probe(bytes, Probe::ObjcOrSwift)?.is_some())
}

/// Explicit C-identifier section names in module headers; function bodies stay opaque.
pub fn has_c_identifier_section(bytes: &[u8]) -> Result<bool> {
    Ok(module_probe(bytes, Probe::CIdentifierSection)?.is_some())
}

/// A ThinLTO summary block, without reading function bodies or IR values.
pub fn is_thin(bytes: &[u8]) -> Result<bool> {
    Ok(module_probe(bytes, Probe::Block(20))?.is_some())
}

fn module_probe(bytes: &[u8], wanted: Probe) -> Result<Option<Vec<u8>>> {
    let bytes = unwrap(bytes)?;
    let mut cursor = Cursor { bytes, bit: 32 };
    let mut info = BlockInfo::new();
    while cursor.bit / 8 + 8 < bytes.len() {
        match cursor.bits(2)? {
            1 => {
                let id = cursor.vbr(8)?;
                let (width, block) = cursor.block()?;
                if id == 0 {
                    info = block_info(width, block, &[])?;
                }
                if id == 8 {
                    let found = block_text(width, block, info.get(&8).map_or(&[], Vec::as_slice), wanted)?;
                    if matches!(wanted, Probe::Record(_)) || found.is_some() {
                        return Ok(found);
                    }
                }
            }
            2 => {
                abbreviation(&mut cursor)?;
            }
            3 => {
                unabridged(&mut cursor, None)?;
            }
            _ => return Err(literal("invalid top-level bitcode entry")),
        }
    }
    Ok(None)
}

/// Replace serialized linker tables, retaining the original module and its strings.
pub fn with_symbol_tables(data: &[u8], symbols: &[u8], strings: &[u8]) -> Result<Vec<u8>> {
    let hidden = without_symbol_tables(data)?;
    bald_bitcode_blob::append(unwrap(hidden.as_deref().unwrap_or(data))?, symbols, strings)
}
