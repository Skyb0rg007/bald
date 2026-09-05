//! `--gdb-index`: build the `.gdb_index` section gdb reads instead of
//! scanning every compilation unit's DWARF at startup.
//!
//! The index is built from the FINISHED image rather than from the input
//! sections. That is the whole trick: in the written file every DWARF
//! relocation has already been applied, so a compilation unit's `DW_AT_low_pc`
//! is the address it will have at run time and a pubnames unit's
//! `debug_info_offset` already points at that unit's place in the merged
//! `.debug_info`. lld and gold resolve those relocations themselves while
//! reading the inputs; reading the output instead means the reader is a
//! plain DWARF reader with no relocation machinery in it at all.
//!
//! The symbol table comes from `.debug_gnu_pubnames`/`.debug_gnu_pubtypes`,
//! which is what `-ggnu-pubnames` emits and what every linker that builds
//! this section uses. Without them there are no symbols to index, and a link
//! that asked for an index gets told so rather than a file with an empty
//! table in it.

use anyhow::{Context, Result, bail};
use rayon::prelude::*;

/// Everything the builder reads out of the image.
#[derive(Default)]
pub struct DebugSections<'a> {
    pub info: &'a [u8],
    pub abbrev: &'a [u8],
    pub ranges: &'a [u8],
    pub rnglists: &'a [u8],
    pub addr: &'a [u8],
    pub types: &'a [u8],
    pub pubnames: &'a [u8],
    pub pubtypes: &'a [u8],
}

struct Reader<'a> {
    bytes: bald_binary_read::Cursor<'a>,
}

impl<'a> Reader<'a> {
    #[cfg(test)]
    fn new(d: &'a [u8]) -> Self {
        Reader {
            bytes: bald_binary_read::Cursor::new(d),
        }
    }

    fn at(d: &'a [u8], p: usize) -> Result<Self> {
        Ok(Reader {
            bytes: bald_binary_read::Cursor::at(d, p).ok_or_else(short)?,
        })
    }
    fn done(&self) -> bool {
        self.bytes.is_done()
    }
    fn left(&self) -> usize {
        self.bytes.remaining_len()
    }
    fn u8(&mut self) -> Result<u8> {
        self.bytes.read_u8().ok_or_else(short)
    }
    fn u16(&mut self) -> Result<u16> {
        self.bytes.read_u16_le().ok_or_else(short)
    }
    fn u32(&mut self) -> Result<u32> {
        self.bytes.read_u32_le().ok_or_else(short)
    }
    fn u64(&mut self) -> Result<u64> {
        self.bytes.read_u64_le().ok_or_else(short)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.bytes.take(n).ok_or_else(short)
    }
    fn uleb(&mut self) -> Result<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            let payload = u64::from(b & 0x7f);
            if shift == 63 && payload > 1 {
                bail!("malformed DWARF: unsigned LEB128 exceeds u64");
            }
            value |= payload << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            if shift == 63 {
                bail!("malformed DWARF: unsigned LEB128 too long");
            }
            shift += 7;
        }
    }
    fn sleb(&mut self) -> Result<i64> {
        let mut value = 0i64;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            let payload = i64::from(b & 0x7f);
            if shift == 63 && payload != 0 && payload != 0x7f {
                bail!("malformed DWARF: signed LEB128 exceeds i64");
            }
            value |= payload << shift;
            if b & 0x80 == 0 {
                let consumed = shift + 7;
                if consumed < 64 && b & 0x40 != 0 {
                    value |= -1i64 << consumed;
                }
                return Ok(value);
            }
            if shift == 63 {
                bail!("malformed DWARF: signed LEB128 too long");
            }
            shift += 7;
        }
    }
    fn cstr(&mut self) -> Result<&'a [u8]> {
        let remaining = self.bytes.remaining();
        let end = remaining.iter().position(|&b| b == 0).ok_or_else(short)?;
        let s = &remaining[..end];
        self.bytes.skip(end + 1).ok_or_else(short)?;
        Ok(s)
    }
}

fn short() -> anyhow::Error {
    anyhow::anyhow!("malformed DWARF: section ends inside a record")
}

/// One entry of an abbreviation declaration.
#[derive(Clone, Copy)]
struct AttrSpec {
    attr: u64,
    form: u64,
    implicit_const: i64,
}

/// The abbreviations of one `.debug_abbrev` table, keyed by declaration code.
struct Abbrevs {
    decls: rustc_hash::FxHashMap<u64, Vec<AttrSpec>>,
}

fn parse_abbrevs(section: &[u8], offset: u64) -> Result<Abbrevs> {
    let offset = usize::try_from(offset).context("DWARF abbreviation offset exceeds usize")?;
    let mut r = Reader::at(section, offset)?;
    let mut decls = rustc_hash::FxHashMap::default();
    loop {
        if r.done() {
            break;
        }
        let code = r.uleb()?;
        if code == 0 {
            break;
        }
        let _tag = r.uleb()?;
        let _has_children = r.u8()?;
        let mut attrs = Vec::new();
        loop {
            let attr = r.uleb()?;
            let form = r.uleb()?;
            let implicit_const = if form == DW_FORM_IMPLICIT_CONST {
                r.sleb()?
            } else {
                0
            };
            if attr == 0 && form == 0 {
                break;
            }
            attrs.push(AttrSpec {
                attr,
                form,
                implicit_const,
            });
        }
        decls.insert(code, attrs);
    }
    Ok(Abbrevs { decls })
}

const DW_FORM_ADDR: u64 = 0x01;
const DW_FORM_BLOCK2: u64 = 0x03;
const DW_FORM_BLOCK4: u64 = 0x04;
const DW_FORM_DATA2: u64 = 0x05;
const DW_FORM_DATA4: u64 = 0x06;
const DW_FORM_DATA8: u64 = 0x07;
const DW_FORM_STRING: u64 = 0x08;
const DW_FORM_BLOCK: u64 = 0x09;
const DW_FORM_BLOCK1: u64 = 0x0a;
const DW_FORM_DATA1: u64 = 0x0b;
const DW_FORM_FLAG: u64 = 0x0c;
const DW_FORM_SDATA: u64 = 0x0d;
const DW_FORM_STRP: u64 = 0x0e;
const DW_FORM_UDATA: u64 = 0x0f;
const DW_FORM_REF_ADDR: u64 = 0x10;
const DW_FORM_REF1: u64 = 0x11;
const DW_FORM_REF2: u64 = 0x12;
const DW_FORM_REF4: u64 = 0x13;
const DW_FORM_REF8: u64 = 0x14;
const DW_FORM_REF_UDATA: u64 = 0x15;
const DW_FORM_INDIRECT: u64 = 0x16;
const DW_FORM_SEC_OFFSET: u64 = 0x17;
const DW_FORM_EXPRLOC: u64 = 0x18;
const DW_FORM_FLAG_PRESENT: u64 = 0x19;
const DW_FORM_STRX: u64 = 0x1a;
const DW_FORM_ADDRX: u64 = 0x1b;
const DW_FORM_REF_SUP4: u64 = 0x1c;
const DW_FORM_STRP_SUP: u64 = 0x1d;
const DW_FORM_DATA16: u64 = 0x1e;
const DW_FORM_LINE_STRP: u64 = 0x1f;
const DW_FORM_REF_SIG8: u64 = 0x20;
const DW_FORM_IMPLICIT_CONST: u64 = 0x21;
const DW_FORM_LOCLISTX: u64 = 0x22;
const DW_FORM_RNGLISTX: u64 = 0x23;
const DW_FORM_REF_SUP8: u64 = 0x24;
const DW_FORM_STRX1: u64 = 0x25;
const DW_FORM_STRX2: u64 = 0x26;
const DW_FORM_STRX3: u64 = 0x27;
const DW_FORM_STRX4: u64 = 0x28;
const DW_FORM_ADDRX1: u64 = 0x29;
const DW_FORM_ADDRX2: u64 = 0x2a;
const DW_FORM_ADDRX3: u64 = 0x2b;
const DW_FORM_ADDRX4: u64 = 0x2c;

const DW_AT_LOW_PC: u64 = 0x11;
const DW_AT_HIGH_PC: u64 = 0x12;
const DW_AT_RANGES: u64 = 0x55;
const DW_AT_ADDR_BASE: u64 = 0x73;
const DW_AT_RNGLISTS_BASE: u64 = 0x74;

/// A form's value, in the only three shapes this reader needs to tell apart:
/// an address, a plain number, or something skipped.
#[derive(Clone, Copy, PartialEq)]
enum Value {
    /// A real address (DW_FORM_addr, or a resolved DW_FORM_addrx).
    Addr(u64),
    /// A constant, an offset, or an index — whose meaning is the attribute's.
    Num(u64),
    Other,
}

/// Read one attribute value, returning what it is and leaving the cursor
/// after it. Forms whose value cannot matter here are skipped.
fn read_form(
    r: &mut Reader<'_>,
    form: u64,
    implicit_const: i64,
    addr_size: u8,
    offset_size: u8,
) -> Result<Value> {
    let offset = |r: &mut Reader<'_>| -> Result<u64> {
        Ok(if offset_size == 8 {
            r.u64()?
        } else {
            u64::from(r.u32()?)
        })
    };
    Ok(match form {
        DW_FORM_ADDR => Value::Addr(match addr_size {
            8 => r.u64()?,
            4 => u64::from(r.u32()?),
            2 => u64::from(r.u16()?),
            n => {
                return Err(bald_error::unsupported(format!(
                    "unsupported DWARF address size {n}"
                )));
            }
        }),
        DW_FORM_BLOCK1 => {
            let n = usize::from(r.u8()?);
            r.bytes(n)?;
            Value::Other
        }
        DW_FORM_BLOCK2 => {
            let n = usize::from(r.u16()?);
            r.bytes(n)?;
            Value::Other
        }
        DW_FORM_BLOCK4 => {
            let n = usize::try_from(r.u32()?).context("DWARF block length exceeds usize")?;
            r.bytes(n)?;
            Value::Other
        }
        DW_FORM_BLOCK | DW_FORM_EXPRLOC => {
            let n = usize::try_from(r.uleb()?).context("DWARF block length exceeds usize")?;
            r.bytes(n)?;
            Value::Other
        }
        DW_FORM_DATA1 | DW_FORM_REF1 | DW_FORM_FLAG | DW_FORM_STRX1 => {
            Value::Num(u64::from(r.u8()?))
        }
        DW_FORM_DATA2 | DW_FORM_REF2 | DW_FORM_STRX2 => Value::Num(u64::from(r.u16()?)),
        DW_FORM_STRX3 => {
            let b = r.bytes(3)?;
            Value::Num(u64::from(u32::from_le_bytes([b[0], b[1], b[2], 0])))
        }
        DW_FORM_DATA4 | DW_FORM_REF4 | DW_FORM_REF_SUP4 | DW_FORM_STRX4 => {
            Value::Num(u64::from(r.u32()?))
        }
        DW_FORM_DATA8 | DW_FORM_REF8 | DW_FORM_REF_SIG8 | DW_FORM_REF_SUP8 => Value::Num(r.u64()?),
        DW_FORM_DATA16 => {
            r.bytes(16)?;
            Value::Other
        }
        DW_FORM_SDATA => Value::Num(u64::from_ne_bytes(r.sleb()?.to_ne_bytes())),
        DW_FORM_UDATA | DW_FORM_REF_UDATA | DW_FORM_STRX | DW_FORM_LOCLISTX => {
            Value::Num(r.uleb()?)
        }
        // An index into .debug_addr: the value is only an address once the
        // unit's addr_base is known, which may come later in this same DIE,
        // so it travels as a number and is resolved by the caller.
        DW_FORM_ADDRX => Value::Num(r.uleb()?),
        DW_FORM_ADDRX1 => Value::Num(u64::from(r.u8()?)),
        DW_FORM_ADDRX2 => Value::Num(u64::from(r.u16()?)),
        DW_FORM_ADDRX3 => {
            let b = r.bytes(3)?;
            Value::Num(u64::from(u32::from_le_bytes([b[0], b[1], b[2], 0])))
        }
        DW_FORM_ADDRX4 => Value::Num(u64::from(r.u32()?)),
        DW_FORM_RNGLISTX => Value::Num(r.uleb()?),
        DW_FORM_STRING => {
            r.cstr()?;
            Value::Other
        }
        DW_FORM_STRP | DW_FORM_LINE_STRP | DW_FORM_SEC_OFFSET | DW_FORM_REF_ADDR
        | DW_FORM_STRP_SUP => Value::Num(offset(r)?),
        DW_FORM_FLAG_PRESENT => Value::Num(1),
        DW_FORM_IMPLICIT_CONST => Value::Num(u64::from_ne_bytes(implicit_const.to_ne_bytes())),
        DW_FORM_INDIRECT => {
            let inner = r.uleb()?;
            read_form(r, inner, 0, addr_size, offset_size)?
        }
        other => {
            return Err(bald_error::unsupported(format!(
                "unsupported DWARF form {other:#x}"
            )));
        }
    })
}

/// A unit header, as far as the index cares about it.
struct Unit {
    offset: u64,
    /// Whole unit length including the length field.
    length: u64,
    version: u16,
    addr_size: u8,
    offset_size: u8,
    abbrev_offset: u64,
    /// DWARF 5 type units and `.debug_types` units.
    type_signature: Option<u64>,
    type_offset: u64,
    /// Where the root DIE starts.
    die_offset: usize,
    /// Exclusive end of this unit in its containing section.
    end_offset: usize,
}

const DW_UT_TYPE: u8 = 0x02;
const DW_UT_SPLIT_TYPE: u8 = 0x06;

/// Walk the unit headers of `.debug_info` (or `.debug_types`).
fn units(section: &[u8], dwarf4_types: bool) -> Result<Vec<Unit>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while section.len().saturating_sub(p) >= 4 {
        let start = p;
        let mut r = Reader::at(section, p)?;
        let mut offset_size = 4u8;
        let mut unit_length = u64::from(r.u32()?);
        if unit_length == 0xffff_ffff {
            offset_size = 8;
            unit_length = r.u64()?;
        } else if unit_length >= 0xffff_fff0 {
            bail!("malformed DWARF: reserved unit length");
        }
        if unit_length == 0 {
            break;
        }
        let length_field_size = if offset_size == 8 { 12usize } else { 4 };
        let unit_length_usize =
            usize::try_from(unit_length).context("DWARF unit length exceeds usize")?;
        let total_length = length_field_size
            .checked_add(unit_length_usize)
            .context("DWARF unit length overflows usize")?;
        let end = start
            .checked_add(total_length)
            .context("DWARF unit range overflows usize")?;
        let bounded = section
            .get(..end)
            .context("malformed DWARF: unit extends past the end of its section")?;
        r = Reader::at(bounded, r.bytes.position())?;
        let version = r.u16()?;
        let mut type_signature = None;
        let mut type_offset = 0;
        let (abbrev_offset, addr_size);
        if version >= 5 {
            let unit_type = r.u8()?;
            addr_size = r.u8()?;
            abbrev_offset = if offset_size == 8 {
                r.u64()?
            } else {
                u64::from(r.u32()?)
            };
            if unit_type == DW_UT_TYPE || unit_type == DW_UT_SPLIT_TYPE {
                type_signature = Some(r.u64()?);
                type_offset = if offset_size == 8 {
                    r.u64()?
                } else {
                    u64::from(r.u32()?)
                };
            }
        } else {
            abbrev_offset = if offset_size == 8 {
                r.u64()?
            } else {
                u64::from(r.u32()?)
            };
            addr_size = r.u8()?;
            if dwarf4_types {
                type_signature = Some(r.u64()?);
                type_offset = if offset_size == 8 {
                    r.u64()?
                } else {
                    u64::from(r.u32()?)
                };
            }
        }
        if r.bytes.position() > end {
            bail!("malformed DWARF: unit header exceeds its declared length");
        }
        out.push(Unit {
            offset: u64::try_from(start).context("DWARF unit offset exceeds u64")?,
            length: u64::try_from(total_length).context("DWARF unit length exceeds u64")?,
            version,
            addr_size,
            offset_size,
            abbrev_offset,
            type_signature,
            type_offset,
            die_offset: r.bytes.position(),
            end_offset: end,
        });
        p = end;
    }
    Ok(out)
}

/// The address ranges one unit's code occupies.
fn unit_ranges(
    sections: &DebugSections<'_>,
    section: &[u8],
    unit: &Unit,
) -> Result<Vec<(u64, u64)>> {
    let abbrevs = parse_abbrevs(sections.abbrev, unit.abbrev_offset)?;
    let unit_section = section
        .get(..unit.end_offset)
        .context("malformed DWARF: unit end is outside its section")?;
    let mut r = Reader::at(unit_section, unit.die_offset)?;
    let code = r.uleb()?;
    if code == 0 {
        return Ok(Vec::new());
    }
    let Some(attrs) = abbrevs.decls.get(&code) else {
        bail!(
            "malformed DWARF: unit at {:#x} has no abbreviation {code}",
            unit.offset
        );
    };
    let mut low_pc: Option<Value> = None;
    let mut high_pc: Option<Value> = None;
    // (is the value an index into the rnglists offset table, the value)
    let mut ranges: Option<(bool, u64)> = None;
    let mut addr_base = 8u64;
    let mut rnglists_base = 12u64;
    for spec in attrs {
        let value = read_form(
            &mut r,
            spec.form,
            spec.implicit_const,
            unit.addr_size,
            unit.offset_size,
        )?;
        match spec.attr {
            DW_AT_LOW_PC => low_pc = Some(value),
            DW_AT_HIGH_PC => high_pc = Some(value),
            DW_AT_RANGES => {
                if let Value::Num(v) = value {
                    // DW_FORM_rnglistx is an index into the unit's offset
                    // table; every other form is a section offset.
                    ranges = Some((spec.form == DW_FORM_RNGLISTX, v));
                }
            }
            DW_AT_ADDR_BASE => {
                if let Value::Num(v) = value {
                    addr_base = v;
                }
            }
            DW_AT_RNGLISTS_BASE => {
                if let Value::Num(v) = value {
                    rnglists_base = v;
                }
            }
            _ => {}
        }
    }
    // .debug_addr lookups, now that addr_base is known.
    let addrx = |index: u64| -> Option<u64> {
        let width = usize::from(unit.addr_size);
        let at = usize::try_from(addr_base)
            .ok()?
            .checked_add(usize::try_from(index).ok()?.checked_mul(width)?)?;
        Some(match width {
            8 => bald_binary_read::read_u64_le(sections.addr, at)?,
            4 => u64::from(bald_binary_read::read_u32_le(sections.addr, at)?),
            _ => return None,
        })
    };
    let resolve = |v: Value| -> Option<u64> {
        match v {
            Value::Addr(a) => Some(a),
            Value::Num(n) => addrx(n),
            Value::Other => None,
        }
    };

    if let Some((index_form, value)) = ranges {
        let offset = if index_form {
            // DW_FORM_rnglistx: the offset table sits right after the header
            // that rnglists_base points past.
            let width = usize::from(unit.offset_size);
            let at = usize::try_from(rnglists_base)
                .ok()
                .and_then(|base| {
                    usize::try_from(value)
                        .ok()?
                        .checked_mul(width)
                        .and_then(|delta| base.checked_add(delta))
                })
                .ok_or_else(short)?;
            let relative = if width == 8 {
                bald_binary_read::read_u64_le(sections.rnglists, at).ok_or_else(short)?
            } else {
                u64::from(bald_binary_read::read_u32_le(sections.rnglists, at).ok_or_else(short)?)
            };
            rnglists_base.checked_add(relative).ok_or_else(short)?
        } else {
            value
        };
        let base = low_pc.and_then(resolve).unwrap_or(0);
        return if unit.version >= 5 {
            read_rnglists(sections, offset, base, unit.addr_size, addrx)
        } else {
            read_ranges(sections.ranges, offset, base, unit.addr_size)
        };
    }
    let (Some(low), Some(high)) = (low_pc, high_pc) else {
        return Ok(Vec::new());
    };
    let Some(low) = resolve(low) else {
        return Ok(Vec::new());
    };
    // DW_AT_high_pc is an address when its form is an address form and a
    // LENGTH when it is a constant — the DWARF 4 change that every reader
    // has to know about.
    let high = match high {
        Value::Addr(a) => a,
        Value::Num(n) => low
            .checked_add(n)
            .context("DWARF high_pc overflows the address space")?,
        Value::Other => return Ok(Vec::new()),
    };
    if high <= low {
        return Ok(Vec::new());
    }
    Ok(vec![(low, high)])
}

/// DWARF 4 `.debug_ranges`: pairs of addresses relative to a base, ended by a
/// pair of zeros, with an all-ones first word selecting a new base.
fn read_ranges(
    section: &[u8],
    offset: u64,
    mut base: u64,
    addr_size: u8,
) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let offset = usize::try_from(offset).context("DWARF ranges offset exceeds usize")?;
    let mut r = Reader::at(section, offset)?;
    let all_ones = if addr_size == 8 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    };
    while r.left() >= usize::from(addr_size) * 2 {
        let (start, end) = if addr_size == 8 {
            (r.u64()?, r.u64()?)
        } else {
            (u64::from(r.u32()?), u64::from(r.u32()?))
        };
        if start == 0 && end == 0 {
            break;
        }
        if start == all_ones {
            base = end;
            continue;
        }
        if end > start {
            let low = base
                .checked_add(start)
                .context("DWARF range start overflows u64")?;
            let high = base
                .checked_add(end)
                .context("DWARF range end overflows u64")?;
            out.push((low, high));
        }
    }
    Ok(out)
}

const DW_RLE_END_OF_LIST: u8 = 0x00;
const DW_RLE_BASE_ADDRESSX: u8 = 0x01;
const DW_RLE_STARTX_ENDX: u8 = 0x02;
const DW_RLE_STARTX_LENGTH: u8 = 0x03;
const DW_RLE_OFFSET_PAIR: u8 = 0x04;
const DW_RLE_BASE_ADDRESS: u8 = 0x05;
const DW_RLE_START_END: u8 = 0x06;
const DW_RLE_START_LENGTH: u8 = 0x07;

/// DWARF 5 `.debug_rnglists`.
fn read_rnglists(
    sections: &DebugSections<'_>,
    offset: u64,
    mut base: u64,
    addr_size: u8,
    addrx: impl Fn(u64) -> Option<u64>,
) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let offset = usize::try_from(offset).context("DWARF rnglists offset exceeds usize")?;
    let mut r = Reader::at(sections.rnglists, offset)?;
    let addr = |r: &mut Reader<'_>| -> Result<u64> {
        Ok(match addr_size {
            8 => r.u64()?,
            4 => u64::from(r.u32()?),
            n => {
                return Err(bald_error::unsupported(format!(
                    "unsupported DWARF address size {n}"
                )));
            }
        })
    };
    loop {
        match r.u8()? {
            DW_RLE_END_OF_LIST => break,
            DW_RLE_BASE_ADDRESSX => {
                let i = r.uleb()?;
                base = addrx(i).unwrap_or(base);
            }
            DW_RLE_STARTX_ENDX => {
                let (s, e) = (r.uleb()?, r.uleb()?);
                if let (Some(s), Some(e)) = (addrx(s), addrx(e))
                    && e > s
                {
                    out.push((s, e));
                }
            }
            DW_RLE_STARTX_LENGTH => {
                let (s, len) = (r.uleb()?, r.uleb()?);
                if let Some(s) = addrx(s)
                    && len > 0
                {
                    out.push((
                        s,
                        s.checked_add(len)
                            .context("DWARF indexed range end overflows u64")?,
                    ));
                }
            }
            DW_RLE_OFFSET_PAIR => {
                let (s, e) = (r.uleb()?, r.uleb()?);
                if e > s {
                    out.push((
                        base.checked_add(s)
                            .context("DWARF range-list start overflows u64")?,
                        base.checked_add(e)
                            .context("DWARF range-list end overflows u64")?,
                    ));
                }
            }
            DW_RLE_BASE_ADDRESS => base = addr(&mut r)?,
            DW_RLE_START_END => {
                let (s, e) = (addr(&mut r)?, addr(&mut r)?);
                if e > s {
                    out.push((s, e));
                }
            }
            DW_RLE_START_LENGTH => {
                let s = addr(&mut r)?;
                let len = r.uleb()?;
                if len > 0 {
                    out.push((
                        s,
                        s.checked_add(len)
                            .context("DWARF range-list end overflows u64")?,
                    ));
                }
            }
            other => {
                return Err(bald_error::unsupported(format!(
                    "unsupported .debug_rnglists entry {other:#x}"
                )));
            }
        }
    }
    Ok(out)
}

/// One `.debug_gnu_pubnames`/`pubtypes` entry.
struct Pub<'a> {
    name: &'a [u8],
    /// gcc's attribute byte: symbol kind in bits 4-6, "static" in bit 7 —
    /// which is exactly the layout the index's CU vector wants once it is
    /// shifted into the top byte.
    flags: u8,
    unit_offset: u64,
}

fn read_pubs<'a>(section: &'a [u8]) -> Result<Vec<Pub<'a>>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while section.len().saturating_sub(p) >= 14 {
        let start = p;
        let mut r = Reader::at(section, p)?;
        let mut offset_size = 4usize;
        let mut unit_length = u64::from(r.u32()?);
        if unit_length == 0xffff_ffff {
            offset_size = 8;
            unit_length = r.u64()?;
        } else if unit_length >= 0xffff_fff0 {
            bail!("malformed DWARF: reserved pubnames unit length");
        }
        if unit_length == 0 {
            break;
        }
        let unit_length =
            usize::try_from(unit_length).context("DWARF pubnames unit length exceeds usize")?;
        let end = r
            .bytes
            .position()
            .checked_add(unit_length)
            .ok_or_else(short)?;
        if end > section.len() {
            bail!("malformed DWARF: pubnames unit extends past the end of its section");
        }
        let bounded = section
            .get(..end)
            .context("malformed DWARF: pubnames unit extends past the end of its section")?;
        r = Reader::at(bounded, r.bytes.position())?;
        let _version = r.u16()?;
        let unit_offset = if offset_size == 8 {
            r.u64()?
        } else {
            u64::from(r.u32()?)
        };
        let _unit_size = if offset_size == 8 {
            r.u64()?
        } else {
            u64::from(r.u32()?)
        };
        if r.bytes.position() > end {
            bail!("malformed DWARF: pubnames header exceeds its declared length");
        }
        let mut terminated = false;
        while r.bytes.position() < end {
            let die = if offset_size == 8 {
                r.u64()?
            } else {
                u64::from(r.u32()?)
            };
            if die == 0 {
                terminated = true;
                break;
            }
            let flags = r.u8()?;
            let name = r.cstr()?;
            if !name.is_empty() {
                out.push(Pub {
                    name,
                    flags,
                    unit_offset,
                });
            }
        }
        if !terminated {
            bail!("malformed DWARF: pubnames unit has no terminator");
        }
        p = end;
        if p <= start {
            break;
        }
    }
    Ok(out)
}

/// gdb's index hash: `r = r * 67 + tolower(c) - 113`, over the whole name.
fn symbol_hash(name: &[u8]) -> u32 {
    let mut r = 0u32;
    for &c in name {
        r = r
            .wrapping_mul(67)
            .wrapping_add(u32::from(c.to_ascii_lowercase()))
            .wrapping_sub(113);
    }
    r
}

/// Keep CU vectors in first-occurrence order, including distinct flag bytes
/// for the same CU. Shared types can occur in thousands of units, so scanning
/// the growing vector for every occurrence would make index building quadratic.
/// Reuse one set across large vectors; small vectors need no hash allocation.
fn dedup_cu_vector(vector: &mut Vec<u32>, seen: &mut rustc_hash::FxHashSet<u32>) {
    if vector.len() <= 16 {
        let mut unique = 0;
        for i in 0..vector.len() {
            let value = vector[i];
            if !vector[..unique].contains(&value) {
                vector[unique] = value;
                unique += 1;
            }
        }
        vector.truncate(unique);
    } else {
        seen.clear();
        vector.retain(|value| seen.insert(*value));
    }
}

/// Build the `.gdb_index` payload, or `None` when there is no DWARF to index.
pub fn build(sections: &DebugSections<'_>) -> Result<Option<Vec<u8>>> {
    if sections.info.is_empty() {
        return Ok(None);
    }
    let (info_units, type_units) = rayon::join(
        || units(sections.info, false),
        || units(sections.types, true),
    );
    let info_units = info_units?;
    let type_units = type_units?;

    // Compilation units first, then type units: a CU vector's index counts
    // them in that order.
    let mut cus: Vec<&Unit> = Vec::new();
    let mut tus: Vec<(&Unit, bool)> = Vec::new();
    for unit in &info_units {
        if unit.type_signature.is_some() {
            tus.push((unit, false));
        } else {
            cus.push(unit);
        }
    }
    for unit in &type_units {
        tus.push((unit, true));
    }

    // Unit range decoding and pubname decoding are independent. Range work is
    // parallel per compilation unit; indexed collect and the final flatten
    // preserve the exact CU order used by the serialized table.
    let (address_batches, pubs) = rayon::join(
        || {
            cus.par_iter()
                .enumerate()
                .map(|(i, unit)| -> Result<Vec<(u64, u64, u32)>> {
                    let mut ranges = unit_ranges(sections, sections.info, unit)?;
                    // Drop tombstones. A range naming a discarded section is
                    // relocated to zero (GNU) or all ones (LLVM).
                    ranges.retain(|&(low, high)| {
                        low != 0 && low != u64::MAX && low != u64::MAX - 1 && high > low
                    });
                    // Coalesce ranges which layout made contiguous. A -O0 C++
                    // unit can otherwise contribute hundreds of entries.
                    ranges.sort_unstable();
                    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
                    for (low, high) in ranges {
                        match merged.last_mut() {
                            Some(last) if low <= last.1 => last.1 = last.1.max(high),
                            _ => merged.push((low, high)),
                        }
                    }
                    let cu = u32::try_from(i)
                        .context(".gdb_index compilation-unit index exceeds u32")?;
                    Ok(merged
                        .into_iter()
                        .map(|(low, high)| (low, high, cu))
                        .collect())
                })
                .collect::<Result<Vec<_>>>()
        },
        || -> Result<Vec<Pub<'_>>> {
            let (pubnames, pubtypes) = rayon::join(
                || read_pubs(sections.pubnames),
                || read_pubs(sections.pubtypes),
            );
            let mut pubs = pubnames?;
            pubs.extend(pubtypes?);
            Ok(pubs)
        },
    );
    let addresses: Vec<(u64, u64, u32)> = address_batches?.into_iter().flatten().collect();
    let pubs = pubs?;

    // The symbol table. A name can come from several units, and each
    // occurrence contributes one CU vector entry.
    let unit_index: rustc_hash::FxHashMap<u64, u32> = cus
        .iter()
        .enumerate()
        .map(|(i, u)| {
            Ok((
                u.offset,
                u32::try_from(i).context(".gdb_index compilation-unit index exceeds u32")?,
            ))
        })
        .collect::<Result<_>>()?;
    let type_index: rustc_hash::FxHashMap<u64, u32> = tus
        .iter()
        .enumerate()
        .filter(|(_, (_, from_types))| !from_types)
        .map(|(i, (u, _))| {
            let index = cus
                .len()
                .checked_add(i)
                .context(".gdb_index type-unit index overflows usize")?;
            Ok((
                u.offset,
                u32::try_from(index).context(".gdb_index type-unit index exceeds u32")?,
            ))
        })
        .collect::<Result<_>>()?;
    let mut symbols: Vec<(&[u8], Vec<u32>)> = Vec::new();
    let mut by_name: rustc_hash::FxHashMap<&[u8], usize> = Default::default();
    for entry in &pubs {
        let Some(&cu) = unit_index
            .get(&entry.unit_offset)
            .or_else(|| type_index.get(&entry.unit_offset))
        else {
            // A pubnames unit naming a compilation unit that is not in this
            // image: a stale section, or one whose unit was discarded.
            continue;
        };
        if cu > 0x00ff_ffff {
            bail!(".gdb_index unit index exceeds its 24-bit symbol-table field");
        }
        let value = (u32::from(entry.flags) << 24) | cu;
        let slot = *by_name.entry(entry.name).or_insert_with(|| {
            symbols.push((entry.name, Vec::new()));
            symbols.len() - 1
        });
        symbols[slot].1.push(value);
    }
    let mut seen_cus = rustc_hash::FxHashSet::default();
    for (_, vector) in &mut symbols {
        dedup_cu_vector(vector, &mut seen_cus);
    }

    // gdb's open-addressed table, sized as lld sizes it so the two produce
    // the same slots for the same symbols.
    let mut table_size = 1024usize;
    let required_load = symbols
        .len()
        .checked_mul(4)
        .context(".gdb_index symbol-table load factor overflows usize")?;
    while table_size
        .checked_mul(3)
        .context(".gdb_index hash-table size overflows usize")?
        < required_load
    {
        table_size = table_size
            .checked_mul(2)
            .context(".gdb_index hash-table size overflows usize")?;
    }
    let table_size_u32 =
        u32::try_from(table_size).context(".gdb_index hash table exceeds u32 slots")?;
    let mut slots: Vec<Option<usize>> = vec![None; table_size];
    for (i, (name, _)) in symbols.iter().enumerate() {
        let hash = symbol_hash(name);
        let mask = table_size_u32 - 1;
        let mut index = hash & mask;
        let step = ((hash.wrapping_mul(17)) & mask) | 1;
        while slots[usize::try_from(index).context(".gdb_index slot exceeds usize")?].is_some() {
            index = index.wrapping_add(step) & mask;
        }
        slots[usize::try_from(index).context(".gdb_index slot exceeds usize")?] = Some(i);
    }

    // The constant pool holds the CU vectors first and then the names, which
    // is the order gdb's own writer uses.
    let mut pool: Vec<u8> = Vec::new();
    let mut vector_offset = vec![0u32; symbols.len()];
    let mut seen_vectors: rustc_hash::FxHashMap<&[u32], u32> = Default::default();
    for (i, (_, vector)) in symbols.iter().enumerate() {
        if let Some(&at) = seen_vectors.get(vector.as_slice()) {
            vector_offset[i] = at;
            continue;
        }
        let at = u32::try_from(pool.len()).context(".gdb_index constant pool exceeds u32")?;
        vector_offset[i] = at;
        seen_vectors.insert(vector.as_slice(), at);
        pool.extend_from_slice(
            &u32::try_from(vector.len())
                .context(".gdb_index CU vector exceeds u32 entries")?
                .to_le_bytes(),
        );
        for value in vector {
            pool.extend_from_slice(&value.to_le_bytes());
        }
    }
    let mut name_offset = vec![0u32; symbols.len()];
    // `by_name` already made every symbol name unique.
    for (i, (name, _)) in symbols.iter().enumerate() {
        let at = u32::try_from(pool.len()).context(".gdb_index constant pool exceeds u32")?;
        name_offset[i] = at;
        pool.extend_from_slice(name);
        pool.push(0);
    }
    u32::try_from(pool.len()).context(".gdb_index constant pool exceeds u32")?;

    const HEADER: usize = 6 * 4;
    let cu_offset = HEADER;
    let table_end = |start: usize, count: usize, stride: usize, what: &str| -> Result<usize> {
        count
            .checked_mul(stride)
            .and_then(|size| start.checked_add(size))
            .with_context(|| format!(".gdb_index {what} range overflows usize"))
    };
    let tu_offset = table_end(cu_offset, cus.len(), 16, "compilation-unit table")?;
    let addr_offset = table_end(tu_offset, tus.len(), 24, "type-unit table")?;
    let sym_offset = table_end(addr_offset, addresses.len(), 20, "address table")?;
    let pool_offset = table_end(sym_offset, table_size, 8, "symbol table")?;
    let total_size = pool_offset
        .checked_add(pool.len())
        .context(".gdb_index size overflows usize")?;
    let offset_u32 = |offset, what| {
        u32::try_from(offset).with_context(|| format!(".gdb_index {what} offset exceeds u32"))
    };

    let mut out = Vec::with_capacity(total_size);
    for value in [
        7u32,
        offset_u32(cu_offset, "compilation-unit table")?,
        offset_u32(tu_offset, "type-unit table")?,
        offset_u32(addr_offset, "address table")?,
        offset_u32(sym_offset, "symbol table")?,
        offset_u32(pool_offset, "constant pool")?,
    ] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    for unit in &cus {
        out.extend_from_slice(&unit.offset.to_le_bytes());
        out.extend_from_slice(&unit.length.to_le_bytes());
    }
    for (unit, _) in &tus {
        out.extend_from_slice(&unit.offset.to_le_bytes());
        out.extend_from_slice(&unit.type_offset.to_le_bytes());
        out.extend_from_slice(&unit.type_signature.unwrap_or(0).to_le_bytes());
    }
    for (low, high, cu) in &addresses {
        out.extend_from_slice(&low.to_le_bytes());
        out.extend_from_slice(&high.to_le_bytes());
        out.extend_from_slice(&cu.to_le_bytes());
    }
    for slot in &slots {
        match slot {
            Some(i) => {
                out.extend_from_slice(&name_offset[*i].to_le_bytes());
                out.extend_from_slice(&vector_offset[*i].to_le_bytes());
            }
            None => out.extend_from_slice(&[0u8; 8]),
        }
    }
    out.extend_from_slice(&pool);
    if out.len() != total_size {
        bail!(
            ".gdb_index plan reserved {total_size} bytes, but serialization produced {}",
            out.len()
        );
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cu_vectors_keep_first_occurrences_and_distinct_flags() {
        let mut seen = rustc_hash::FxHashSet::default();
        // Cross the small-vector boundary and reuse the scratch set between
        // vectors with overlapping entries, as build does for shared types.
        for count in [0, 1, 16, 17, 128, 16, 128] {
            let mut vector: Vec<u32> = (0..count)
                .map(|i| ((i % 3) << 24) | ((count - i) % 7))
                .collect();
            let mut expected = Vec::new();
            for &value in &vector {
                if !expected.contains(&value) {
                    expected.push(value);
                }
            }
            dedup_cu_vector(&mut vector, &mut seen);
            assert_eq!(vector, expected);
        }
    }

    #[test]
    fn shared_symbol_index_preserves_cu_order_across_pub_sections() {
        let mut info = Vec::new();
        for _ in 0..40 {
            info.extend_from_slice(&8u32.to_le_bytes());
            info.extend_from_slice(&4u16.to_le_bytes());
            info.extend_from_slice(&0u32.to_le_bytes());
            info.extend_from_slice(&[8, 0]); // Address size and empty root DIE.
        }
        let pub_unit = |cu: u32, flags: u8| {
            let mut body = Vec::new();
            body.extend_from_slice(&2u16.to_le_bytes());
            body.extend_from_slice(&(cu * 12).to_le_bytes());
            body.extend_from_slice(&12u32.to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());
            body.push(flags);
            body.extend_from_slice(b"shared\0");
            body.extend_from_slice(&0u32.to_le_bytes());
            let mut unit = (body.len() as u32).to_le_bytes().to_vec();
            unit.extend(body);
            unit
        };
        let mut pubnames = Vec::new();
        let mut expected = Vec::new();
        for cu in (0..40).rev() {
            pubnames.extend(pub_unit(cu, 0x10));
            pubnames.extend(pub_unit(cu, 0x10));
            expected.push(0x1000_0000 | cu);
        }
        let mut pubtypes = pub_unit(39, 0x10); // Duplicate across sections.
        pubtypes.extend(pub_unit(39, 0x90)); // Same CU, different flags.
        pubtypes.extend(pub_unit(40, 0x10)); // Stale unit, omitted.
        expected.push(0x9000_0000 | 39);
        let index = build(&DebugSections {
            info: &info,
            pubnames: &pubnames,
            pubtypes: &pubtypes,
            ..DebugSections::default()
        })
        .unwrap()
        .unwrap();
        let word = |at| u32::from_le_bytes(index[at..at + 4].try_into().unwrap()) as usize;
        let pool = word(20);
        let slot = word(16) + (symbol_hash(b"shared") as usize & 1023) * 8;
        let name = pool + word(slot);
        assert_eq!(&index[name..name + 7], b"shared\0");
        let vector = pool + word(slot + 4);
        assert_eq!(word(vector), expected.len());
        let values: Vec<_> = (0..expected.len())
            .map(|i| word(vector + 4 + i * 4) as u32)
            .collect();
        assert_eq!(values, expected);
    }

    /// The four hashes gdb computes for the symbols in a three-file program,
    /// checked against the slots lld's index puts them in.
    #[test]
    fn symbol_hash_matches_gdb() {
        for (name, slot) in [
            (&b"bar"[..], 202),
            (&b"baz"[..], 210),
            (&b"main"[..], 489),
            (&b"int"[..], 754),
        ] {
            assert_eq!(
                symbol_hash(name) & 1023,
                slot,
                "{}",
                String::from_utf8_lossy(name)
            );
        }
    }

    #[test]
    fn leb128_round_trips_the_awkward_values() {
        let bytes = [0xe5u8, 0x8e, 0x26, 0x7f, 0x80, 0x01];
        let mut r = Reader::new(&bytes);
        assert_eq!(r.uleb().unwrap(), 624485);
        assert_eq!(r.sleb().unwrap(), -1);
        assert_eq!(r.uleb().unwrap(), 128);
    }

    #[test]
    fn rejects_leb128_values_wider_than_the_destination() {
        let mut unsigned = [0x80; 10];
        unsigned[9] = 0x02;
        let error = Reader::new(&unsigned).uleb().unwrap_err();
        assert!(error.to_string().contains("exceeds u64"), "{error}");

        let mut signed = [0x80; 10];
        signed[9] = 0x01;
        let error = Reader::new(&signed).sleb().unwrap_err();
        assert!(error.to_string().contains("exceeds i64"), "{error}");
    }

    #[test]
    fn rejects_unit_ranges_outside_the_section() {
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&20u32.to_le_bytes());
        truncated.extend_from_slice(&[0; 8]);
        assert!(
            units(&truncated, false)
                .err()
                .unwrap()
                .to_string()
                .contains("extends past")
        );

        // A declared length that is smaller than the DWARF 4 unit header must
        // not let header reads bleed into the following unit.
        let mut short_header = Vec::new();
        short_header.extend_from_slice(&2u32.to_le_bytes());
        short_header.extend_from_slice(&4u16.to_le_bytes());
        short_header.extend_from_slice(&0u32.to_le_bytes());
        short_header.push(8);
        assert!(
            units(&short_header, false)
                .err()
                .unwrap()
                .to_string()
                .contains("section ends")
        );
    }

    #[test]
    fn rejects_overflowing_range_addresses() {
        let mut ranges = Vec::new();
        ranges.extend_from_slice(&1u64.to_le_bytes());
        ranges.extend_from_slice(&2u64.to_le_bytes());
        assert!(read_ranges(&ranges, 0, u64::MAX, 8).is_err());
    }

    #[test]
    fn root_die_cannot_read_past_its_declared_unit() {
        let abbrev = [1, 0x11, 0, DW_AT_LOW_PC as u8, DW_FORM_ADDR as u8, 0, 0, 0];
        let mut info = Vec::new();
        info.extend_from_slice(&8u32.to_le_bytes());
        info.extend_from_slice(&4u16.to_le_bytes());
        info.extend_from_slice(&0u32.to_le_bytes());
        info.push(8);
        info.push(1);
        let units = units(&info, false).unwrap();
        info.extend_from_slice(&0x1234u64.to_le_bytes());
        let sections = DebugSections {
            info: &info,
            abbrev: &abbrev,
            ..DebugSections::default()
        };

        let error = unit_ranges(&sections, sections.info, &units[0]).unwrap_err();
        assert!(error.to_string().contains("section ends"), "{error}");
    }

    #[test]
    fn pubnames_strings_cannot_read_past_their_declared_unit() {
        let mut pubs = Vec::new();
        pubs.extend_from_slice(&16u32.to_le_bytes());
        pubs.extend_from_slice(&2u16.to_le_bytes());
        pubs.extend_from_slice(&0u32.to_le_bytes());
        pubs.extend_from_slice(&8u32.to_le_bytes());
        pubs.extend_from_slice(&1u32.to_le_bytes());
        pubs.push(0);
        pubs.push(b'x');
        pubs.push(0);

        let error = read_pubs(&pubs).err().expect("pubnames must be rejected");
        assert!(error.to_string().contains("section ends"), "{error}");
    }
}
