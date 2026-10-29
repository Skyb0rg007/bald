//! Pubnames units as the symbol grouper reads them.

use crate::Pub;
use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
use bald_dwarf_read::{Reader, short};
use bald_error::implementation::integer_context as int_context;

/// Pubnames units in table order, decoded on demand so that no occurrence
/// list has to be materialized for the whole link.
pub trait Units<'a>: Sync {
    fn count(&self) -> usize;
    /// Roughly the unit's occurrence count; used only to balance batches.
    fn weight(&self, unit: usize) -> usize;
    fn read(&self, unit: usize, emit: impl FnMut(Pub<'a>)) -> Result<()>;
}

impl<'a> Units<'a> for [Vec<Pub<'a>>] {
    fn count(&self) -> usize {
        self.len()
    }
    fn weight(&self, unit: usize) -> usize {
        self[unit].len()
    }
    fn read(&self, unit: usize, mut emit: impl FnMut(Pub<'a>)) -> Result<()> {
        for entry in &self[unit] {
            emit(*entry);
        }
        Ok(())
    }
}

/// Decode one unit. Input units carry the relocated `.debug_info` offset
/// separately; output units already contain it.
fn read_unit<'a>(
    section: &'a [u8],
    relocated: Option<u64>,
    endian: Endian,
    mut emit: impl FnMut(Pub<'a>),
) -> Result<()> {
    let mut r = Reader::at(section, 0)?.with_endian(endian);
    let mut offset_size = 4u8;
    let mut unit_length = u64::from(r.u32()?);
    if unit_length == 0xffff_ffff {
        offset_size = 8;
        unit_length = r.u64()?;
    } else if unit_length >= 0xffff_fff0 {
        bail!("malformed DWARF: reserved pubnames unit length");
    }
    if unit_length == 0 {
        return Ok(());
    }
    let unit_length = usize::try_from(unit_length)
        .map_err(|e| int_context(e, "DWARF pubnames unit length exceeds usize"))?;
    let end = r
        .bytes
        .position()
        .checked_add(unit_length)
        .ok_or_else(short)?;
    let bounded = section
        .get(..end)
        .context("malformed DWARF: pubnames unit extends past the end of its section")?;
    r = Reader::at(bounded, r.bytes.position())?.with_endian(endian);
    let _version = r.u16()?;
    let unit_offset = relocated.unwrap_or(r.offset(offset_size)?);
    let _unit_size = r.offset(offset_size)?;
    if r.bytes.position() > end {
        bail!("malformed DWARF: pubnames header exceeds its declared length");
    }
    let mut terminated = false;
    while r.bytes.position() < end {
        let die = r.offset(offset_size)?;
        if die == 0 {
            terminated = true;
            break;
        }
        let flags = r.u8()?;
        let name = r.cstr()?;
        if !name.is_empty() {
            emit(Pub {
                name,
                flags,
                unit_offset,
            });
        }
    }
    if !terminated {
        bail!("malformed DWARF: pubnames unit has no terminator");
    }
    Ok(())
}

/// Encoded pubnames with the target's byte order.
pub struct EncodedUnits<'units, 'data> {
    pub units: &'units [(&'data [u8], Option<u64>)],
    pub endian: Endian,
}

impl<'a> Units<'a> for EncodedUnits<'_, 'a> {
    fn count(&self) -> usize {
        self.units.len()
    }
    fn weight(&self, unit: usize) -> usize {
        self.units[unit].0.len() / 48
    }
    fn read(&self, unit: usize, emit: impl FnMut(Pub<'a>)) -> Result<()> {
        read_unit(self.units[unit].0, self.units[unit].1, self.endian, emit)
    }
}
