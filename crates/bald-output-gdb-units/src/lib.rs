//! DWARF units and the exact external tables their address ranges consume.
use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
use bald_dwarf_read::{
    DW_AT_ADDR_BASE, DW_AT_HIGH_PC, DW_AT_LOW_PC, DW_AT_RANGES, DW_AT_RNGLISTS_BASE, Reader, Value,
    parse_abbrevs_traced, read_form, short,
};
use bald_error::implementation::integer_context as int_context;
pub mod reuse;
/// Everything the builder reads out of the image.
#[derive(Default)]
pub struct DebugSections<'a> {
    pub endian: Endian,
    pub info: &'a [u8],
    pub abbrev: &'a [u8],
    pub ranges: &'a [u8],
    pub rnglists: &'a [u8],
    pub addr: &'a [u8],
    pub types: &'a [u8],
    pub pubnames: &'a [u8],
    pub pubtypes: &'a [u8],
    /// Code can sit at address 0, so a range starting there is real rather
    /// than a discarded function's tombstone.
    pub zero_is_mapped: bool,
    /// Configured discarded-address marker in legacy range lists.
    pub range_tombstone: Option<u64>,
}

/// A unit header, as far as the index cares about it.
pub struct Unit {
    pub offset: u64,
    /// Whole unit length including the length field.
    pub length: u64,
    pub version: u16,
    pub addr_size: u8,
    pub offset_size: u8,
    pub abbrev_offset: u64,
    /// DWARF 5 type units and `.debug_types` units.
    pub type_signature: Option<u64>,
    pub type_offset: u64,
    /// Where the root DIE starts.
    pub die_offset: usize,
    /// Exclusive end of this unit in its containing section.
    pub end_offset: usize,
}

const DW_UT_TYPE: u8 = 0x02;
const DW_UT_SKELETON: u8 = 0x04;
const DW_UT_SPLIT_COMPILE: u8 = 0x05;
const DW_UT_SPLIT_TYPE: u8 = 0x06;

/// Walk the unit headers of `.debug_info` (or `.debug_types`).
pub fn units(section: &[u8], dwarf4_types: bool, endian: Endian) -> Result<Vec<Unit>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while section.len().saturating_sub(p) >= 4 {
        let start = p;
        let mut r = Reader::at(section, p)?.with_endian(endian);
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
        let unit_length_usize = usize::try_from(unit_length)
            .map_err(|e| int_context(e, "DWARF unit length exceeds usize"))?;
        let total_length = length_field_size
            .checked_add(unit_length_usize)
            .context("DWARF unit length overflows usize")?;
        let end = start
            .checked_add(total_length)
            .context("DWARF unit range overflows usize")?;
        let bounded = section
            .get(..end)
            .context("malformed DWARF: unit extends past the end of its section")?;
        r = Reader::at(bounded, r.bytes.position())?.with_endian(endian);
        let version = r.u16()?;
        let (abbrev_offset, addr_size, type_unit);
        if version >= 5 {
            let unit_type = r.u8()?;
            addr_size = r.u8()?;
            abbrev_offset = r.offset(offset_size)?;
            type_unit = unit_type == DW_UT_TYPE || unit_type == DW_UT_SPLIT_TYPE;
            // A -gsplit-dwarf unit names its .dwo by an 8-byte id here.
            if unit_type == DW_UT_SKELETON || unit_type == DW_UT_SPLIT_COMPILE {
                r.u64()?;
            }
        } else {
            abbrev_offset = r.offset(offset_size)?;
            addr_size = r.u8()?;
            type_unit = dwarf4_types;
        }
        let (type_signature, type_offset) = if type_unit {
            (Some(r.u64()?), r.offset(offset_size)?)
        } else {
            (None, 0)
        };
        if r.bytes.position() > end {
            bail!("malformed DWARF: unit header exceeds its declared length");
        }
        out.push(Unit {
            offset: u64::try_from(start)
                .map_err(|e| int_context(e, "DWARF unit offset exceeds u64"))?,
            length: u64::try_from(total_length)
                .map_err(|e| int_context(e, "DWARF unit length exceeds u64"))?,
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
pub fn unit_ranges(sections: &DebugSections<'_>, unit: &Unit) -> Result<Vec<(u64, u64)>> {
    decoded_ranges(sections, unit, &mut |_, _, _, _| {})
}
fn decoded_ranges(
    sections: &DebugSections<'_>,
    unit: &Unit,
    trace: &mut impl FnMut(u8, usize, usize, bool),
) -> Result<Vec<(u64, u64)>> {
    let abbrevs = parse_abbrevs_traced(sections.abbrev, unit.abbrev_offset, |end, terminated| {
        let start = unit.abbrev_offset as usize;
        trace(0, start, end - start, true);
        if !terminated {
            trace(0, end, 1, false);
        }
    })?;
    let unit_section = sections
        .info
        .get(..unit.end_offset)
        .context("malformed DWARF: unit end is outside its section")?;
    let mut r = Reader::at(unit_section, unit.die_offset)?.with_endian(sections.endian);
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
    // Without DW_AT_addr_base/DW_AT_rnglists_base, the tables start after
    // the first contribution's header, which a 64-bit unit's makes longer.
    let dwarf64 = unit.offset_size == 8;
    let mut addr_base = if dwarf64 { 16 } else { 8 };
    let mut rnglists_base = if dwarf64 { 20 } else { 12 };
    for spec in attrs {
        let value = read_form(
            &mut r,
            spec.form,
            spec.implicit_const,
            unit.addr_size,
            unit.offset_size,
            unit.version,
        )?;
        match spec.attr {
            DW_AT_LOW_PC => low_pc = Some(value),
            DW_AT_HIGH_PC => high_pc = Some(value),
            DW_AT_RANGES => match value {
                Value::Num(v) => ranges = Some((false, v)),
                Value::RangeIndex(v) => ranges = Some((true, v)),
                Value::Addr(_) | Value::AddrIndex(_) | Value::Other => {}
            },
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
    // gold's `--strip-debug-gdb` drops `.debug_rnglists`, which gdb 7.4
    // never read: a DWARF 5 unit's ranges are then unknown, not malformed.
    let ranges = ranges.filter(|_| unit.version < 5 || !sections.rnglists.is_empty());
    let range_offset = if let Some((index_form, value)) = ranges {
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
                sections
                    .endian
                    .read64(sections.rnglists, at)
                    .ok_or_else(short)?
            } else {
                u64::from(
                    sections
                        .endian
                        .read32(sections.rnglists, at)
                        .ok_or_else(short)?,
                )
            };
            trace(2, at, width, true);
            rnglists_base.checked_add(relative).ok_or_else(short)?
        } else {
            value
        };
        Some(offset)
    } else {
        None
    };
    // .debug_addr lookups, now that addr_base is known.
    let mut addrx = |index: u64| -> Option<u64> {
        let width = usize::from(unit.addr_size);
        let at = usize::try_from(addr_base)
            .ok()?
            .checked_add(usize::try_from(index).ok()?.checked_mul(width)?)?;
        let value = match width {
            8 => sections.endian.read64(sections.addr, at),
            4 => sections.endian.read32(sections.addr, at).map(u64::from),
            _ => return None,
        };
        trace(3, at, width, value.is_some());
        value
    };
    let mut resolve = |v: Value| -> Option<u64> {
        match v {
            Value::Addr(a) => Some(a),
            Value::Num(n) | Value::AddrIndex(n) => addrx(n),
            Value::Other | Value::RangeIndex(_) => None,
        }
    };

    if let Some(offset) = range_offset {
        let base = low_pc.and_then(resolve).unwrap_or(0);
        return if unit.version >= 5 {
            let (ranges, end) = read_rnglists(sections, offset, base, unit.addr_size, addrx)?;
            let start = usize::try_from(offset).map_err(|_| short())?;
            trace(2, start, end - start, true);
            Ok(ranges)
        } else {
            traced_ranges(
                sections.ranges,
                offset,
                base,
                unit.addr_size,
                sections.endian,
                sections.range_tombstone,
                trace,
            )
        };
    }
    let (Some(low), Some(high)) = (low_pc, high_pc) else {
        return Ok(Vec::new());
    };
    let Some(low) = resolve(low) else {
        return Ok(Vec::new());
    };
    if dead_address(low, unit.addr_size) {
        return Ok(Vec::new());
    }
    // DW_AT_high_pc is an address when its form is an address form and a
    // LENGTH when it is a constant — the DWARF 4 change that every reader
    // has to know about. An indexed address (DW_FORM_addrx*) is an address.
    let high = match high {
        Value::Addr(a) => a,
        Value::AddrIndex(n) => match addrx(n) {
            Some(a) => a,
            None => return Ok(Vec::new()),
        },
        Value::Num(n) => low
            .checked_add(n)
            .context("DWARF high_pc overflows the address space")?,
        Value::Other | Value::RangeIndex(_) => return Ok(Vec::new()),
    };
    if high <= low {
        return Ok(Vec::new());
    }
    Ok(vec![(low, high)])
}

/// DWARF 4 `.debug_ranges`: pairs of addresses relative to a base, ended by a
/// pair of zeros, with an all-ones first word selecting a new base.
pub fn read_ranges(
    section: &[u8],
    offset: u64,
    base: u64,
    addr_size: u8,
    endian: Endian,
) -> Result<Vec<(u64, u64)>> {
    traced_ranges(
        section,
        offset,
        base,
        addr_size,
        endian,
        None,
        &mut |_, _, _, _| {},
    )
}
fn traced_ranges(
    section: &[u8],
    offset: u64,
    mut base: u64,
    addr_size: u8,
    endian: Endian,
    tombstone: Option<u64>,
    trace: &mut impl FnMut(u8, usize, usize, bool),
) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let offset =
        usize::try_from(offset).map_err(|e| int_context(e, "DWARF ranges offset exceeds usize"))?;
    let mut r = Reader::at(section, offset)?.with_endian(endian);
    let all_ones = if addr_size == 8 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    };
    if tombstone.is_some_and(|v| base == (v & all_ones)) {
        base = all_ones;
    }
    let mut terminated = false;
    while r.left() >= usize::from(addr_size) * 2 {
        let (start, end) = if addr_size == 8 {
            (r.u64()?, r.u64()?)
        } else {
            (u64::from(r.u32()?), u64::from(r.u32()?))
        };
        if start == 0 && end == 0 {
            terminated = true;
            break;
        }
        // A linker-written -1 is a dead range, not a base selection.
        if tombstone.is_some_and(|v| {
            let marker = v & all_ones;
            start == marker && (start != all_ones || end == marker)
        }) {
            continue;
        }
        if start == all_ones {
            base = if tombstone.is_some_and(|v| end == (v & all_ones)) {
                all_ones
            } else {
                end
            };
            continue;
        }
        if end > start && !dead_address(base, addr_size) && !dead_address(start, addr_size) {
            let low = base
                .checked_add(start)
                .context("DWARF range start overflows u64")?;
            let high = base
                .checked_add(end)
                .context("DWARF range end overflows u64")?;
            out.push((low, high));
        }
    }
    trace(1, offset, r.bytes.position() - offset, true);
    if !terminated {
        trace(1, r.bytes.position(), usize::from(addr_size) * 2, false);
    }
    Ok(out)
}

// Linkers use -1/-2 at the unit's address width for discarded code.
// Recognize them before arithmetic; real malformed ranges must still error.
fn dead_address(address: u64, width: u8) -> bool {
    let max = if width == 8 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    };
    address == max || address == max - 1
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
    mut addrx: impl FnMut(u64) -> Option<u64>,
) -> Result<(Vec<(u64, u64)>, usize)> {
    let mut out = Vec::new();
    let offset = usize::try_from(offset)
        .map_err(|e| int_context(e, "DWARF rnglists offset exceeds usize"))?;
    let mut r = Reader::at(sections.rnglists, offset)?.with_endian(sections.endian);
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
                    && !dead_address(s, addr_size)
                {
                    out.push((s, e));
                }
            }
            DW_RLE_STARTX_LENGTH => {
                let (s, len) = (r.uleb()?, r.uleb()?);
                if let Some(s) = addrx(s)
                    && len > 0
                    && !dead_address(s, addr_size)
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
                if e > s && !dead_address(base, addr_size) {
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
                if e > s && !dead_address(s, addr_size) {
                    out.push((s, e));
                }
            }
            DW_RLE_START_LENGTH => {
                let s = addr(&mut r)?;
                let len = r.uleb()?;
                if len > 0 && !dead_address(s, addr_size) {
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
    Ok((out, r.bytes.position()))
}
