//! Pubnames units as the symbol grouper reads them.

use crate::Pub;
use anyhow::{Context, Result, bail};
use bald_dwarf_read::{Reader, short};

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

/// Complete encoded units, each with the relocated offset of its unit when
/// it was taken from an input rather than from the finished image.
impl<'a> Units<'a> for [(&'a [u8], Option<u64>)] {
    fn count(&self) -> usize {
        self.len()
    }
    fn weight(&self, unit: usize) -> usize {
        // A C++ occurrence averages about 45 bytes.
        self[unit].0.len() / 48
    }
    fn read(&self, unit: usize, emit: impl FnMut(Pub<'a>)) -> Result<()> {
        read_unit_with(self[unit].0, self[unit].1, emit)
    }
}

/// Decode one unit. Input units carry the relocated `.debug_info` offset
/// separately; output units already contain it.
pub fn read_unit_with<'a>(
    section: &'a [u8],
    relocated: Option<u64>,
    mut emit: impl FnMut(Pub<'a>),
) -> Result<()> {
    let mut r = Reader::at(section, 0)?;
    let mut offset_size = 4usize;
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
    let unit_offset = relocated.unwrap_or(unit_offset);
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

