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
use bald_binary_read::endian::Endian;
use bald_dwarf_read::{
    DW_AT_ADDR_BASE, DW_AT_HIGH_PC, DW_AT_LOW_PC, DW_AT_RANGES, DW_AT_RNGLISTS_BASE,
    DW_FORM_RNGLISTX, Reader, Value, parse_abbrevs, read_form, short,
};
use bald_output_gdb_inputs::InputPubs;
use bald_output_gdb_symbols::table;
use rayon::prelude::*;

/// An encoded pubnames unit and, for an input unit, its relocated unit offset.
type PubUnit<'a> = (&'a [u8], Option<u64>);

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
const DW_UT_SKELETON: u8 = 0x04;
const DW_UT_SPLIT_COMPILE: u8 = 0x05;
const DW_UT_SPLIT_TYPE: u8 = 0x06;

/// Walk the unit headers of `.debug_info` (or `.debug_types`).
fn units(section: &[u8], dwarf4_types: bool, endian: Endian) -> Result<Vec<Unit>> {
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
fn unit_ranges(sections: &DebugSections<'_>, unit: &Unit) -> Result<Vec<(u64, u64)>> {
    let abbrevs = parse_abbrevs(sections.abbrev, unit.abbrev_offset)?;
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
            8 => sections.endian.read64(sections.addr, at)?,
            4 => u64::from(sections.endian.read32(sections.addr, at)?),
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
            rnglists_base.checked_add(relative).ok_or_else(short)?
        } else {
            value
        };
        let base = low_pc.and_then(resolve).unwrap_or(0);
        return if unit.version >= 5 {
            read_rnglists(sections, offset, base, unit.addr_size, addrx)
        } else {
            read_ranges(
                sections.ranges,
                offset,
                base,
                unit.addr_size,
                sections.endian,
            )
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
    endian: Endian,
) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let offset = usize::try_from(offset).context("DWARF ranges offset exceeds usize")?;
    let mut r = Reader::at(section, offset)?.with_endian(endian);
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

// Unit lengths let workers decode names independently without splitting a
// string or changing the encounter order used by the symbol table.
fn read_pubs(section: &[u8], endian: Endian) -> Result<Vec<PubUnit<'_>>> {
    let mut chunks = Vec::new();
    let mut start = 0;
    while section.len().saturating_sub(start) >= 14 {
        let mut reader = Reader::at(section, start)?.with_endian(endian);
        let length = reader.u32()?;
        let length = if length == u32::MAX {
            reader.u64()?
        } else if length >= 0xffff_fff0 {
            bail!("malformed DWARF: reserved pubnames unit length");
        } else {
            u64::from(length)
        };
        if length == 0 {
            break;
        }
        let end = reader
            .bytes
            .position()
            .checked_add(
                usize::try_from(length).context("DWARF pubnames unit length exceeds usize")?,
            )
            .ok_or_else(short)?;
        chunks.push((
            section
                .get(start..end)
                .context("malformed DWARF: pubnames unit extends past the end of its section")?,
            None,
        ));
        start = end;
    }
    Ok(chunks)
}

/// Build the `.gdb_index` payload, or `None` when there is no DWARF to index.
pub fn build(
    sections: &DebugSections<'_>,
    input_pubs: Option<&InputPubs<'_>>,
) -> Result<Option<Vec<u8>>> {
    Ok(prepare(sections, input_pubs, &|_| {})?.map(Index::into_vec))
}

/// A planned `.gdb_index`: its exact size is known, and [`Index::write`]
/// serializes it into any buffer of that size.
pub struct Index<'a> {
    /// The header and the unit tables, already serialized.
    units: Vec<u8>,
    address_batches: Vec<Vec<(u64, u64, u32)>>,
    symbols: Vec<(&'a [u8], bald_output_gdb_symbols::cu_vector::CuVector)>,
    plan: table::Plan,
    sym_offset: usize,
    pool_offset: usize,
    size: usize,
}

impl Index<'_> {
    pub fn len(&self) -> usize {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    pub fn into_vec(self) -> Vec<u8> {
        let mut out = vec![0u8; self.size];
        self.write(&mut out);
        out
    }

    /// Serialize into `out`, exactly [`Self::len`] bytes, whatever it held.
    pub fn write(self, out: &mut [u8]) {
        let Index {
            units,
            address_batches,
            symbols,
            plan,
            sym_offset,
            pool_offset,
            size,
        } = self;
        assert_eq!(out.len(), size, ".gdb_index buffer has the wrong size");
        let (units_out, rest) = out.split_at_mut(units.len());
        units_out.copy_from_slice(&units);
        let (addresses_out, rest) = rest.split_at_mut(sym_offset - units.len());
        let (table_out, pool_out) = rest.split_at_mut(pool_offset - sym_offset);
        let mut address_parts = Vec::with_capacity(address_batches.len());
        let mut remaining = addresses_out;
        for batch in &address_batches {
            let (part, rest) = std::mem::take(&mut remaining).split_at_mut(batch.len() * 20);
            address_parts.push((part, batch));
            remaining = rest;
        }
        rayon::join(
            || {
                address_parts.into_par_iter().for_each(|(part, batch)| {
                    for (entry, (low, high, cu)) in
                        part.as_chunks_mut::<20>().0.iter_mut().zip(batch)
                    {
                        entry[..8].copy_from_slice(&low.to_le_bytes());
                        entry[8..16].copy_from_slice(&high.to_le_bytes());
                        entry[16..].copy_from_slice(&cu.to_le_bytes());
                    }
                })
            },
            || table::write(&plan, &symbols, table_out, pool_out),
        );
        // Long CU vectors live on the heap; freeing a few million of them on
        // the returning thread took 5 ms of libmergedlo debug's serial tail.
        symbols.into_par_iter().with_min_len(4096).for_each(drop);
    }
}

/// Plan the `.gdb_index`, or `None` when there is no DWARF to index.
/// `size_hint` learns lower bounds of the index size as they become known,
/// ending with the exact size, so the caller can prepare the output pages
/// the index will be written to.
pub fn prepare<'a>(
    sections: &DebugSections<'a>,
    input_pubs: Option<&InputPubs<'a>>,
    size_hint: &(dyn Fn(usize) + Sync),
) -> Result<Option<Index<'a>>> {
    if sections.info.is_empty() {
        return Ok(None);
    }
    let (info_units, type_units) = rayon::join(
        || units(sections.info, false, sections.endian),
        || units(sections.types, true, sections.endian),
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
    // Unit range decoding and the symbol table are independent. Range work is
    // parallel per compilation unit; indexed collect and the final flatten
    // preserve the exact CU order used by the serialized table.
    let (address_batches, symbols) = rayon::join(
        || {
            cus.par_iter()
                .enumerate()
                .map(|(i, unit)| -> Result<Vec<(u64, u64, u32)>> {
                    let mut ranges = unit_ranges(sections, unit)?;
                    // Drop tombstones. A range naming a discarded section is
                    // relocated to zero (GNU) or all ones (LLVM); zero is a
                    // real address when the image maps it.
                    ranges.retain(|&(low, high)| {
                        (low != 0 || sections.zero_is_mapped)
                            && low != u64::MAX
                            && low != u64::MAX - 1
                            && high > low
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
        || {
            let pubs: Vec<PubUnit<'_>> = if let Some(input) = input_pubs {
                input
                    .names
                    .iter()
                    .chain(&input.types)
                    .map(|unit| (unit.bytes, Some(unit.unit_offset)))
                    .collect()
            } else {
                let mut pubs = read_pubs(sections.pubnames, sections.endian)?;
                pubs.extend(read_pubs(sections.pubtypes, sections.endian)?);
                pubs
            };
            let mut symbols = bald_output_gdb_symbols::collect(
                &bald_output_gdb_symbols::units::EncodedUnits {
                    units: &pubs,
                    endian: sections.endian,
                },
                &unit_index,
                &type_index,
            )?;
            // Names and slots are now fixed; the CU vectors still shrink.
            let names: usize = symbols.par_iter().map(|(name, _)| name.len() + 1).sum();
            size_hint(names + table::table_size(symbols.len())? * 8);
            let plan = table::plan(&mut symbols)?;
            anyhow::Ok((symbols, plan))
        },
    );
    let address_batches = address_batches?;
    let (symbols, plan) = symbols?;

    const HEADER: usize = 6 * 4;
    let cu_offset = HEADER;
    let table_end = |start: usize, count: usize, stride: usize, what: &str| -> Result<usize> {
        count
            .checked_mul(stride)
            .and_then(|size| start.checked_add(size))
            .with_context(|| format!(".gdb_index {what} range overflows usize"))
    };
    let address_count = address_batches.iter().map(Vec::len).sum();
    let tu_offset = table_end(cu_offset, cus.len(), 16, "compilation-unit table")?;
    let addr_offset = table_end(tu_offset, tus.len(), 24, "type-unit table")?;
    let sym_offset = table_end(addr_offset, address_count, 20, "address table")?;
    let pool_offset = table_end(sym_offset, plan.table_size(), 8, "symbol table")?;
    let total_size = pool_offset
        .checked_add(plan.pool_size())
        .context(".gdb_index size overflows usize")?;
    size_hint(total_size);
    let offset_u32 = |offset, what| {
        u32::try_from(offset).with_context(|| format!(".gdb_index {what} offset exceeds u32"))
    };

    let mut units = Vec::with_capacity(addr_offset);
    let mut put = |bytes: &[u8]| units.extend_from_slice(bytes);
    for value in [
        7u32,
        offset_u32(cu_offset, "compilation-unit table")?,
        offset_u32(tu_offset, "type-unit table")?,
        offset_u32(addr_offset, "address table")?,
        offset_u32(sym_offset, "symbol table")?,
        offset_u32(pool_offset, "constant pool")?,
    ] {
        put(&value.to_le_bytes());
    }
    for unit in &cus {
        put(&unit.offset.to_le_bytes());
        put(&unit.length.to_le_bytes());
    }
    for (unit, _) in &tus {
        put(&unit.offset.to_le_bytes());
        put(&unit.type_offset.to_le_bytes());
        put(&unit.type_signature.unwrap_or(0).to_le_bytes());
    }
    debug_assert_eq!(units.len(), addr_offset);
    Ok(Some(Index {
        units,
        address_batches,
        symbols,
        plan,
        sym_offset,
        pool_offset,
        size: total_size,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_dwarf_read::DW_FORM_ADDR;
    use bald_output_gdb_hash::symbol_hash;
    use bald_output_gdb_inputs::PubUnit;
    use bald_output_gdb_symbols::cu_vector::dedup_cu_vector;

    fn decode_pubs(section: &[u8]) -> Result<()> {
        let units = read_pubs(section, Endian::Little)?;
        let none = rustc_hash::FxHashMap::default();
        bald_output_gdb_symbols::collect(
            &bald_output_gdb_symbols::units::EncodedUnits {
                units: &units,
                endian: Endian::Little,
            },
            &none,
            &none,
        )
        .map(drop)
    }

    #[test]
    fn pubnames_rejects_short_declared_unit() {
        let mut section = vec![0; 18];
        section[..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(decode_pubs(&section).is_err());
    }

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
        let sections = DebugSections {
            info: &info,
            pubnames: &pubnames,
            pubtypes: &pubtypes,
            ..DebugSections::default()
        };
        let index = build(&sections, None).unwrap().unwrap();
        // Input units carry their relocated offset beside unrelocated bytes.
        let unrelocated = |section: &[u8]| {
            let mut units = Vec::new();
            let mut at = 0;
            while at < section.len() {
                let len = u32::from_le_bytes(section[at..at + 4].try_into().unwrap()) as usize;
                let offset = u32::from_le_bytes(section[at + 6..at + 10].try_into().unwrap());
                let mut bytes = section[at..at + 4 + len].to_vec();
                bytes[6..10].fill(0);
                units.push((bytes, u64::from(offset)));
                at += 4 + len;
            }
            units
        };
        let (names, types) = (unrelocated(&pubnames), unrelocated(&pubtypes));
        fn units(units: &[(Vec<u8>, u64)]) -> Vec<PubUnit<'_>> {
            units
                .iter()
                .map(|(bytes, unit_offset)| PubUnit {
                    bytes,
                    unit_offset: *unit_offset,
                })
                .collect()
        }
        let input = InputPubs {
            names: units(&names),
            types: units(&types),
        };
        let without_sections = DebugSections {
            info: &info,
            ..DebugSections::default()
        };
        assert_eq!(
            build(&without_sections, Some(&input)).unwrap().unwrap(),
            index
        );
        // A reused output's pages hold old bytes: every byte must be written.
        let planned = prepare(&sections, None, &|_| {}).unwrap().unwrap();
        let mut stale = vec![0xff; planned.len()];
        planned.write(&mut stale);
        assert_eq!(stale, index);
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
            units(&truncated, false, Endian::Little)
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
            units(&short_header, false, Endian::Little)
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
        assert!(read_ranges(&ranges, 0, u64::MAX, 8, Endian::Little).is_err());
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
        let units = units(&info, false, Endian::Little).unwrap();
        info.extend_from_slice(&0x1234u64.to_le_bytes());
        let sections = DebugSections {
            info: &info,
            abbrev: &abbrev,
            ..DebugSections::default()
        };

        let error = unit_ranges(&sections, &units[0]).unwrap_err();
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

        let error = decode_pubs(&pubs).expect_err("pubnames must be rejected");
        assert!(error.to_string().contains("section ends"), "{error}");
    }
}
