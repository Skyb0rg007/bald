pub mod locations;
use anyhow::Result;
use bald_binary_read::endian::Endian;
use bald_binary_read::leb128::Leb128Error;
use bald_error::implementation::integer_context as int_context;

pub struct Reader<'a> {
    pub endian: Endian,
    pub bytes: bald_binary_read::Cursor<'a>,
}

impl<'a> Reader<'a> {
    pub fn new(d: &'a [u8]) -> Self {
        Reader { endian: Endian::Little, bytes: bald_binary_read::Cursor::new(d) }
    }

    pub fn at(d: &'a [u8], p: usize) -> Result<Self> {
        Ok(Reader { endian: Endian::Little, bytes: bald_binary_read::Cursor::at(d, p).ok_or_else(short)? })
    }
    pub fn with_endian(mut self, endian: Endian) -> Self {
        self.endian = endian;
        self
    }
    fn done(&self) -> bool {
        self.bytes.is_done()
    }
    pub fn left(&self) -> usize {
        self.bytes.remaining_len()
    }
    pub fn u8(&mut self) -> Result<u8> {
        self.bytes.read_u8().ok_or_else(short)
    }
    pub fn u16(&mut self) -> Result<u16> {
        match self.endian {
            Endian::Little => self.bytes.read_u16_le(),
            Endian::Big => self.bytes.read_u16_be(),
        }
        .ok_or_else(short)
    }
    pub fn u32(&mut self) -> Result<u32> {
        match self.endian {
            Endian::Little => self.bytes.read_u32_le(),
            Endian::Big => self.bytes.read_u32_be(),
        }
        .ok_or_else(short)
    }
    pub fn u64(&mut self) -> Result<u64> {
        match self.endian {
            Endian::Little => self.bytes.read_u64_le(),
            Endian::Big => self.bytes.read_u64_be(),
        }
        .ok_or_else(short)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.bytes.take(n).ok_or_else(short)
    }
    /// A section offset: 8 bytes in 64-bit DWARF, 4 in 32-bit.
    #[inline]
    pub fn offset(&mut self, offset_size: u8) -> Result<u64> {
        if offset_size == 8 { self.u64() } else { Ok(u64::from(self.u32()?)) }
    }
    pub fn uleb(&mut self) -> Result<u64> {
        self.bytes.read_uleb128().map_err(|error| leb_error(error, "unsigned", "u64"))
    }
    pub fn sleb(&mut self) -> Result<i64> {
        self.bytes.read_sleb128().map_err(|error| leb_error(error, "signed", "i64"))
    }
    pub fn cstr(&mut self) -> Result<&'a [u8]> {
        let remaining = self.bytes.remaining();
        let end = memchr::memchr(0, remaining).ok_or_else(short)?;
        let s = &remaining[..end];
        self.bytes.skip(end + 1).ok_or_else(short)?;
        Ok(s)
    }
}

pub fn short() -> anyhow::Error {
    anyhow::anyhow!("malformed DWARF: section ends inside a record")
}

fn leb_error(error: Leb128Error, kind: &str, max: &str) -> anyhow::Error {
    match error {
        Leb128Error::Truncated => short(),
        Leb128Error::Overflow => anyhow::anyhow!("malformed DWARF: {kind} LEB128 exceeds {max}"),
        Leb128Error::TooLong => anyhow::anyhow!("malformed DWARF: {kind} LEB128 too long"),
    }
}

/// One entry of an abbreviation declaration.
#[derive(Clone, Copy)]
pub struct AttrSpec {
    pub attr: u64,
    pub form: u64,
    pub implicit_const: i64,
}

/// The abbreviations of one `.debug_abbrev` table, keyed by declaration code.
pub struct Abbrevs {
    pub decls: rustc_hash::FxHashMap<u64, Vec<AttrSpec>>,
}

/// Decode a table and report its consumed end and explicit terminator.
/// The callback permits dependency proofs without rescanning the table.
pub fn parse_abbrevs_traced(section: &[u8], offset: u64, trace: impl FnOnce(usize, bool)) -> Result<Abbrevs> {
    let offset = usize::try_from(offset).map_err(|e| int_context(e, "DWARF abbreviation offset exceeds usize"))?;
    let mut r = Reader::at(section, offset)?;
    let mut decls = rustc_hash::FxHashMap::default();
    let mut terminated = false;
    while !r.done() {
        let code = r.uleb()?;
        if code == 0 {
            terminated = true;
            break;
        }
        let _tag = r.uleb()?;
        let _has_children = r.u8()?;
        let mut attrs = Vec::new();
        loop {
            let attr = r.uleb()?;
            let form = r.uleb()?;
            let implicit_const = if form == DW_FORM_IMPLICIT_CONST { r.sleb()? } else { 0 };
            if attr == 0 && form == 0 {
                break;
            }
            attrs.push(AttrSpec { attr, form, implicit_const });
        }
        decls.insert(code, attrs);
    }
    trace(r.bytes.position(), terminated);
    Ok(Abbrevs { decls })
}

pub const DW_FORM_ADDR: u64 = 0x01;
pub(crate) const DW_FORM_BLOCK2: u64 = 0x03;
pub(crate) const DW_FORM_BLOCK4: u64 = 0x04;
pub const DW_FORM_DATA2: u64 = 0x05;
pub const DW_FORM_DATA4: u64 = 0x06;
pub const DW_FORM_DATA8: u64 = 0x07;
pub const DW_FORM_STRING: u64 = 0x08;
pub(crate) const DW_FORM_BLOCK: u64 = 0x09;
pub(crate) const DW_FORM_BLOCK1: u64 = 0x0a;
pub const DW_FORM_DATA1: u64 = 0x0b;
pub const DW_FORM_FLAG: u64 = 0x0c;
pub const DW_FORM_SDATA: u64 = 0x0d;
pub const DW_FORM_STRP: u64 = 0x0e;
pub const DW_FORM_UDATA: u64 = 0x0f;
pub(crate) const DW_FORM_REF_ADDR: u64 = 0x10;
pub(crate) const DW_FORM_REF1: u64 = 0x11;
pub(crate) const DW_FORM_REF2: u64 = 0x12;
pub(crate) const DW_FORM_REF4: u64 = 0x13;
pub(crate) const DW_FORM_REF8: u64 = 0x14;
pub(crate) const DW_FORM_REF_UDATA: u64 = 0x15;
pub(crate) const DW_FORM_INDIRECT: u64 = 0x16;
pub const DW_FORM_SEC_OFFSET: u64 = 0x17;
pub(crate) const DW_FORM_EXPRLOC: u64 = 0x18;
pub const DW_FORM_FLAG_PRESENT: u64 = 0x19;
pub(crate) const DW_FORM_STRX: u64 = 0x1a;
pub(crate) const DW_FORM_ADDRX: u64 = 0x1b;
pub(crate) const DW_FORM_REF_SUP4: u64 = 0x1c;
pub(crate) const DW_FORM_STRP_SUP: u64 = 0x1d;
pub(crate) const DW_FORM_DATA16: u64 = 0x1e;
pub const DW_FORM_LINE_STRP: u64 = 0x1f;
pub(crate) const DW_FORM_REF_SIG8: u64 = 0x20;
pub const DW_FORM_IMPLICIT_CONST: u64 = 0x21;
pub(crate) const DW_FORM_LOCLISTX: u64 = 0x22;
pub const DW_FORM_RNGLISTX: u64 = 0x23;
pub(crate) const DW_FORM_REF_SUP8: u64 = 0x24;
pub(crate) const DW_FORM_STRX1: u64 = 0x25;
pub(crate) const DW_FORM_STRX2: u64 = 0x26;
pub(crate) const DW_FORM_STRX3: u64 = 0x27;
pub(crate) const DW_FORM_STRX4: u64 = 0x28;
pub(crate) const DW_FORM_ADDRX1: u64 = 0x29;
pub(crate) const DW_FORM_ADDRX2: u64 = 0x2a;
pub(crate) const DW_FORM_ADDRX3: u64 = 0x2b;
pub(crate) const DW_FORM_ADDRX4: u64 = 0x2c;

pub const DW_AT_LOW_PC: u64 = 0x11;
pub const DW_AT_HIGH_PC: u64 = 0x12;
pub const DW_AT_RANGES: u64 = 0x55;
pub const DW_AT_ADDR_BASE: u64 = 0x73;
pub const DW_AT_RNGLISTS_BASE: u64 = 0x74;

/// A decoded value retains its address/constant/index class even when its
/// form was selected indirectly inside the DIE.
#[derive(Clone, Copy, PartialEq)]
pub enum Value {
    /// A real address (DW_FORM_addr, or a resolved DW_FORM_addrx).
    Addr(u64),
    /// A constant, section offset or non-address index.
    Num(u64),
    /// An index into the unit's .debug_addr contribution.
    AddrIndex(u64),
    /// An index into the unit's .debug_rnglists offset table.
    RangeIndex(u64),
    Other,
}

/// Read one attribute value, returning what it is and leaving the cursor
/// after it. Forms whose value cannot matter here are skipped. `version` is
/// the unit's: DWARF 2's DW_FORM_ref_addr is address-sized, not offset-sized.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn read_form(
    r: &mut Reader<'_>,
    form: u64,
    implicit_const: i64,
    addr_size: u8,
    offset_size: u8,
    version: u16,
) -> Result<Value> {
    Ok(match form {
        DW_FORM_ADDR => Value::Addr(match addr_size {
            8 => r.u64()?,
            4 => u64::from(r.u32()?),
            2 => u64::from(r.u16()?),
            n => {
                return Err(bald_error::unsupported(format!("unsupported DWARF address size {n}")));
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
            let n = usize::try_from(r.u32()?).map_err(|e| int_context(e, "DWARF block length exceeds usize"))?;
            r.bytes(n)?;
            Value::Other
        }
        DW_FORM_BLOCK | DW_FORM_EXPRLOC => {
            let n = usize::try_from(r.uleb()?).map_err(|e| int_context(e, "DWARF block length exceeds usize"))?;
            r.bytes(n)?;
            Value::Other
        }
        DW_FORM_DATA1 | DW_FORM_REF1 | DW_FORM_FLAG | DW_FORM_STRX1 => Value::Num(u64::from(r.u8()?)),
        DW_FORM_DATA2 | DW_FORM_REF2 | DW_FORM_STRX2 => Value::Num(u64::from(r.u16()?)),
        DW_FORM_STRX3 | DW_FORM_ADDRX3 => {
            let b = r.bytes(3)?;
            let index = u64::from(match r.endian {
                Endian::Little => u32::from_le_bytes([b[0], b[1], b[2], 0]),
                Endian::Big => u32::from_be_bytes([0, b[0], b[1], b[2]]),
            });
            if form == DW_FORM_ADDRX3 { Value::AddrIndex(index) } else { Value::Num(index) }
        }
        DW_FORM_DATA4 | DW_FORM_REF4 | DW_FORM_REF_SUP4 | DW_FORM_STRX4 => Value::Num(u64::from(r.u32()?)),
        DW_FORM_DATA8 | DW_FORM_REF8 | DW_FORM_REF_SIG8 | DW_FORM_REF_SUP8 => Value::Num(r.u64()?),
        DW_FORM_DATA16 => {
            r.bytes(16)?;
            Value::Other
        }
        DW_FORM_SDATA => Value::Num(u64::from_ne_bytes(r.sleb()?.to_ne_bytes())),
        DW_FORM_UDATA | DW_FORM_REF_UDATA | DW_FORM_STRX | DW_FORM_LOCLISTX => Value::Num(r.uleb()?),
        // An index into .debug_addr: the value is only an address once the
        // unit's addr_base is known, which may come later in this same DIE,
        // so it retains its index class and is resolved by the caller.
        DW_FORM_RNGLISTX => Value::RangeIndex(r.uleb()?),
        DW_FORM_ADDRX => Value::AddrIndex(r.uleb()?),
        DW_FORM_ADDRX1 => Value::AddrIndex(u64::from(r.u8()?)),
        DW_FORM_ADDRX2 => Value::AddrIndex(u64::from(r.u16()?)),
        DW_FORM_ADDRX4 => Value::AddrIndex(u64::from(r.u32()?)),
        DW_FORM_STRING => {
            r.cstr()?;
            Value::Other
        }
        DW_FORM_REF_ADDR if version <= 2 => match read_form(r, DW_FORM_ADDR, 0, addr_size, 4, 2)? {
            Value::Addr(offset) => Value::Num(offset),
            other => other,
        },
        DW_FORM_STRP | DW_FORM_LINE_STRP | DW_FORM_SEC_OFFSET | DW_FORM_REF_ADDR | DW_FORM_STRP_SUP => {
            Value::Num(r.offset(offset_size)?)
        }
        DW_FORM_FLAG_PRESENT => Value::Num(1),
        DW_FORM_IMPLICIT_CONST => Value::Num(u64::from_ne_bytes(implicit_const.to_ne_bytes())),
        DW_FORM_INDIRECT => {
            // A chain of indirections is read in a loop: recursing once per
            // byte would let a hostile unit exhaust the stack.
            let mut inner = r.uleb()?;
            while inner == DW_FORM_INDIRECT {
                inner = r.uleb()?;
            }
            read_form(r, inner, 0, addr_size, offset_size, version)?
        }
        other => {
            return Err(bald_error::unsupported(format!("unsupported DWARF form {other:#x}")));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        DW_FORM_ADDRX3, DW_FORM_DATA1, DW_FORM_INDIRECT, DW_FORM_REF_ADDR, DW_FORM_STRX3, Reader, Value, read_form,
    };
    use bald_binary_read::endian::Endian;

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
    fn long_indirect_form_chains_do_not_recurse() {
        let mut bytes = vec![DW_FORM_INDIRECT as u8; 1 << 20];
        bytes.extend_from_slice(&[DW_FORM_DATA1 as u8, 0x2a]);
        let mut reader = Reader::new(&bytes);
        assert!(matches!(read_form(&mut reader, DW_FORM_INDIRECT, 0, 8, 4, 4).unwrap(), Value::Num(0x2a)));
        assert_eq!(reader.left(), 0);
    }

    #[test]
    fn three_byte_indexes_follow_the_target_byte_order() {
        for (endian, bytes) in [(Endian::Little, [0x56, 0x34, 0x12]), (Endian::Big, [0x12, 0x34, 0x56])] {
            for form in [DW_FORM_ADDRX3, DW_FORM_STRX3] {
                let mut reader = Reader::new(&bytes).with_endian(endian);
                let expected = if form == DW_FORM_ADDRX3 { Value::AddrIndex(0x123456) } else { Value::Num(0x123456) };
                assert!(read_form(&mut reader, form, 0, 8, 4, 4).unwrap() == expected);
                assert_eq!(reader.left(), 0);
            }
        }
    }

    #[test]
    fn dwarf2_ref_addr_is_address_sized() {
        let bytes = [1, 0, 0, 0, 0, 0, 0, 0];
        let mut reader = Reader::new(&bytes);
        assert!(matches!(read_form(&mut reader, DW_FORM_REF_ADDR, 0, 8, 4, 2).unwrap(), Value::Num(1)));
        assert_eq!(reader.left(), 0);
        let mut reader = Reader::new(&bytes);
        read_form(&mut reader, DW_FORM_REF_ADDR, 0, 8, 4, 3).unwrap();
        assert_eq!(reader.left(), 4);
    }
}
