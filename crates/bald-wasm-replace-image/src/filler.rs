//! Filler compile units: what a re-placing patch leaves where a replaced
//! input's `.debug_info` unit was.

/// An abbreviation for a compile unit with no children and one attribute,
/// DW_AT_lo_user as a DW_FORM_block4: a unit that holds nothing a debugger
/// reads, as long as its block makes it.
pub const ABBREV: [u8; 9] = [1, 0x11, 0, 0x80, 0x40, 0x04, 0, 0, 0];

/// A compile unit `len` bytes long, of DWARF `version`, holding nothing.
pub fn unit(version: u16, address_size: u8, abbrev: u32, len: usize) -> Option<Vec<u8>> {
    let header = if version >= 5 { 12 } else { 11 };
    let block = len.checked_sub(header + 1 + 4)?;
    let mut unit = Vec::with_capacity(len);
    unit.extend(u32::try_from(len - 4).ok()?.to_le_bytes());
    unit.extend(version.to_le_bytes());
    if version >= 5 {
        unit.extend([1, address_size]);
        unit.extend(abbrev.to_le_bytes());
    } else {
        unit.extend(abbrev.to_le_bytes());
        unit.push(address_size);
    }
    unit.push(1);
    unit.extend(u32::try_from(block).ok()?.to_le_bytes());
    unit.resize(len, 0);
    Some(unit)
}

/// The `.debug_info` units a patch replaces, as holes its new units may
/// take: at, length, DWARF version and address size. What no new unit
/// takes is left as filler.
#[derive(Default)]
pub struct Holes(Vec<(usize, usize, u16, u8)>);

impl Holes {
    /// The unit `len` bytes at `at` in `bytes`, a hole once replaced.
    pub fn add(&mut self, bytes: &[u8], at: usize, len: usize) -> Option<()> {
        let unit = bytes.get(at..at.checked_add(len)?)?;
        let version = u16::from_le_bytes([*unit.get(4)?, *unit.get(5)?]);
        let address_size = *unit.get(if version >= 5 { 7 } else { 10 })?;
        self.0.push((at, len, version, address_size));
        Some(())
    }

    /// Where a new unit of `len` bytes goes: the smallest hole it fits that
    /// leaves nothing or room for a filler after it.
    pub fn take(&mut self, len: usize) -> Option<usize> {
        let fits = |&(_, hole, ..): &(usize, usize, u16, u8)| hole == len || hole >= len + 17;
        let (i, _) = self.0.iter().enumerate().filter(|(_, h)| fits(h)).min_by_key(|(_, h)| h.1)?;
        let (at, hole, version, address_size) = self.0.swap_remove(i);
        if hole > len {
            self.0.push((at + len, hole - len, version, address_size));
        }
        Some(at)
    }

    /// The filler for every hole left, with the filler abbreviation at `abbrev`.
    pub fn blanks(&self, abbrev: u32) -> Option<Vec<(u64, Vec<u8>)>> {
        (self.0.iter()).map(|&(at, len, version, size)| Some((at as u64, unit(version, size, abbrev, len)?))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::Holes;

    #[test]
    fn new_units_take_the_smallest_hole_that_leaves_a_filler_or_nothing() {
        let mut bytes = Vec::new();
        for len in [40usize, 100, 30] {
            let mut unit = unit_of(len);
            bytes.append(&mut unit);
        }
        let mut holes = Holes::default();
        for (at, len) in [(0, 40), (40, 100), (140, 30)] {
            holes.add(&bytes, at, len).unwrap();
        }
        assert_eq!(holes.take(30), Some(140));
        // 35 would leave 5 bytes of the 40, too few for a filler.
        assert_eq!(holes.take(35), Some(40));
        assert_eq!(holes.take(40), Some(0));
        assert_eq!(holes.take(60), None);
        let blanks = holes.blanks(9).unwrap();
        assert_eq!(blanks.len(), 1);
        assert_eq!((blanks[0].0, blanks[0].1.len()), (75, 65));
    }

    fn unit_of(len: usize) -> Vec<u8> {
        super::unit(4, 4, 0, len).unwrap()
    }
}
