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
