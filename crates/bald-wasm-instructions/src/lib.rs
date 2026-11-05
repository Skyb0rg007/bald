//! Function-body encoding scanner for linker relocation operands.
//! No operand-stack or function-signature validation is performed.
#![forbid(unsafe_code)]
mod prefixes;
mod types;
use anyhow::{Result, bail, ensure};
use bald_wasm_binary::binary::Reader;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Type,
    Function,
    Data,
    Element,
    Table,
    /// A table operand whose encoding may be the legacy unrelocated index 0.
    TableUse,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operand {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
    pub index: u32,
}

struct Scan<'a, F, const INTERFACE: bool = false, const TABLES: bool = false> {
    reader: Reader<'a>,
    emit: F,
}
impl<F: FnMut(Operand) -> Result<()>, const INTERFACE: bool, const TABLES: bool> Scan<'_, F, INTERFACE, TABLES> {
    fn index(&mut self, kind: Kind) -> Result<()> {
        let start = self.reader.pos;
        let index = self.reader.u32()?;
        (self.emit)(Operand { kind, start, end: self.reader.pos, index })
    }
    fn table_use(&mut self) -> Result<()> {
        if TABLES { self.index(Kind::TableUse) } else { self.reader.u32().map(|_| ()) }
    }
    fn skip_indices(&mut self, count: u32) -> Result<()> {
        for _ in 0..count {
            self.reader.u32()?;
        }
        Ok(())
    }
    fn memarg(&mut self) -> Result<()> {
        let mut flags = self.reader.u32()?;
        if flags & 64 != 0 {
            flags ^= 64;
            self.reader.u32()?;
        }
        ensure!(flags < 64, "malformed memop alignment");
        self.reader.u64()?;
        Ok(())
    }
    fn block(&mut self) -> Result<()> {
        let first = *self.reader.bytes.get(self.reader.pos).ok_or_else(|| anyhow::anyhow!("missing block type"))?;
        if first == 0x40 {
            self.reader.pos += 1;
            return Ok(());
        }
        if first & 0xc0 == 0x40 {
            self.value(false)?;
        } else {
            let start = self.reader.pos;
            let value = self.reader.i33()?;
            ensure!(value >= 0, "invalid function type");
            (self.emit)(Operand { kind: Kind::Type, start, end: self.reader.pos, index: value as u32 })?;
        }
        Ok(())
    }
}

/// Scan locals and operators, reporting only operands the linker transforms.
/// Callback offsets refer to `bytes`, including the local declaration prefix.
/// A final end instruction is not required.
pub fn scan(bytes: &[u8], emit: impl FnMut(Operand) -> Result<()>) -> Result<()> {
    scan_with::<false>(bytes, emit)
}
/// Also report table operands, including old unrelocated call_indirect indices.
pub fn scan_table_uses(bytes: &[u8], emit: impl FnMut(Operand) -> Result<()>) -> Result<()> {
    scan_with::<true>(bytes, emit)
}
fn scan_with<const TABLES: bool>(bytes: &[u8], emit: impl FnMut(Operand) -> Result<()>) -> Result<()> {
    let mut s = Scan::<_, false, TABLES> { reader: Reader::new(bytes), emit };
    for _ in 0..s.reader.u32()? {
        s.reader.u32()?;
        s.value(true)?;
    }
    operators(&mut s)
}

/// Skip one DSO initializer using the same instruction grammar as the body
/// scanner, without relocation policy or operand-stack validation.
pub fn skip_expression(reader: &mut Reader<'_>) -> Result<()> {
    let mut s = Scan::<_, true> { reader: Reader { bytes: reader.bytes, pos: reader.pos }, emit: |_| Ok(()) };
    operators(&mut s)?;
    reader.pos = s.reader.pos;
    Ok(())
}

/// Skip the broader value-type grammar used by opaque DSO table/import types.
pub fn skip_value(reader: &mut Reader<'_>) -> Result<()> {
    let mut s = Scan::<_, true> { reader: Reader { bytes: reader.bytes, pos: reader.pos }, emit: |_| Ok(()) };
    s.value(true)?;
    reader.pos = s.reader.pos;
    Ok(())
}

/// The control construct an instruction sits in, as far as which of
/// `else`, `catch`, `catch_all` and `delegate` may follow.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Frame {
    /// The function body or initializer expression itself.
    Body,
    /// `block`, `loop`, `try_table` or an `if` past its `else`.
    Plain,
    If,
    Try,
    /// After a `catch` clause: more `catch`es or a `catch_all` may follow.
    Catch,
    /// After `catch_all`, which must be the last clause.
    CatchAll,
}

fn operators<F: FnMut(Operand) -> Result<()>, const INTERFACE: bool, const TABLES: bool>(
    s: &mut Scan<'_, F, INTERFACE, TABLES>,
) -> Result<()> {
    let mut parents = Vec::new();
    let mut frame = Some(Frame::Body);
    while !s.reader.done() {
        ensure!(frame.is_some(), "operators remaining after end of function body");
        let opcode = s.reader.byte()?;
        match opcode {
            0x00 | 0x01 | 0x0a | 0x0f | 0x1a | 0x1b | 0x45..=0xc4 | 0xd1 | 0xd3 | 0xd4 => {}
            op @ (0x02..=0x04 | 0x06) => {
                s.block()?;
                parents.push(frame.unwrap());
                frame = Some(match op {
                    0x04 => Frame::If,
                    0x06 => Frame::Try,
                    _ => Frame::Plain,
                });
            }
            0x05 => {
                ensure!(frame == Some(Frame::If), "else outside if");
                frame = Some(Frame::Plain);
            }
            op @ (0x07 | 0x19) => {
                ensure!(matches!(frame, Some(Frame::Try | Frame::Catch)), "catch outside try");
                frame = Some(if op == 0x07 {
                    s.reader.u32()?;
                    Frame::Catch
                } else {
                    Frame::CatchAll
                });
            }
            0x18 => {
                ensure!(frame == Some(Frame::Try), "delegate outside try");
                s.reader.u32()?;
                frame = parents.pop();
            }
            0x0b => {
                frame = parents.pop();
                if INTERFACE {
                    ensure!(frame.is_none(), "control frames remain at end of expression");
                    return Ok(());
                }
            }
            0x08 | 0x09 | 0x0c | 0x0d | 0x10 | 0x12 | 0x20..=0x24 | 0x3f | 0x40 | 0xd5 | 0xd6 | 0xe2 => {
                s.reader.u32()?;
            }
            0x25 | 0x26 => s.table_use()?,
            0x0e => {
                let n = s.reader.u32()?;
                ensure!(n <= 7_654_321, "br_table too large");
                s.skip_indices(n)?;
                s.reader.u32()?;
            }
            0x11 | 0x13 => {
                s.index(Kind::Type)?;
                s.table_use()?;
            }
            0x14 | 0x15 => s.index(Kind::Type)?,
            0x1c => {
                let n = s.reader.u32()?;
                ensure!(n <= 10, "too many select types");
                for _ in 0..n {
                    s.value(false)?;
                }
            }
            0x1f => {
                s.block()?;
                let n = s.reader.u32()?;
                ensure!(n <= 10_000, "too many catches");
                for _ in 0..n {
                    let kind = s.reader.byte()?;
                    ensure!(kind <= 3, "invalid catch");
                    s.skip_indices(if kind < 2 { 2 } else { 1 })?;
                }
                parents.push(frame.unwrap());
                frame = Some(Frame::Plain);
            }
            0x28..=0x3e => s.memarg()?,
            0x41 => {
                s.reader.i32()?;
            }
            0x42 => {
                s.reader.i64()?;
            }
            0x43 => {
                s.reader.take(4)?;
            }
            0x44 => {
                s.reader.take(8)?;
            }
            0xd0 => s.heap(false, false)?,
            0xd2 => s.index(Kind::Function)?,
            0xfb => s.gc()?,
            0xfc => s.bulk()?,
            0xfd => s.simd()?,
            0xfe => s.atomic()?,
            0xe0 | 0xe1 | 0xe6 if INTERFACE => s.skip_indices(if opcode == 0xe0 { 1 } else { 2 })?,
            0xe3..=0xe5 if INTERFACE => {
                s.skip_indices(if opcode == 0xe4 { 2 } else { 1 })?;
                let n = s.reader.u32()?;
                ensure!(n <= 10_000, "too many resume handlers");
                for _ in 0..n {
                    let kind = s.reader.byte()?;
                    ensure!(kind <= 1, "invalid resume handler");
                    s.skip_indices(if kind == 0 { 2 } else { 1 })?;
                }
            }
            0xe0 | 0xe1 | 0xe3..=0xe6 => bail!("unsupported type-bearing instruction in GC object"),
            _ => bail!("unsupported or malformed instruction"),
        }
    }
    ensure!(!INTERFACE, "unterminated initializer");
    Ok(())
}
