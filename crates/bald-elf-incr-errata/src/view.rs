//! Bounded endian-aware metadata reads; instruction words are always little endian.
struct Elf<'a> {
    bytes: &'a [u8],
    be: bool,
    headers: &'a [u8],
}
impl<'a> Elf<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(..5)? != b"\x7fELF\x02" {
            return None;
        }
        let be = match bytes[5] {
            1 => false,
            2 => true,
            _ => return None,
        };
        let mut elf = Self {
            bytes,
            be,
            headers: &[],
        };
        if elf.u16(bytes, 58)? != 64 {
            return None;
        }
        let at = usize::try_from(elf.u64(bytes, 40)?).ok()?;
        let first = bytes.get(at..at.checked_add(64)?)?;
        let count = match elf.u16(bytes, 60)? {
            0 => elf.u64(first, 32)?,
            n => u64::from(n),
        };
        elf.headers =
            bytes.get(at..at.checked_add(usize::try_from(count).ok()?.checked_mul(64)?)?)?;
        Some(elf)
    }
    fn u16(&self, b: &[u8], at: usize) -> Option<u16> {
        let a = b.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if self.be {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        })
    }
    fn u32(&self, b: &[u8], at: usize) -> Option<u32> {
        let a = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    }
    fn u64(&self, b: &[u8], at: usize) -> Option<u64> {
        let a = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(if self.be {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        })
    }
    fn header(&self, index: usize) -> Option<&'a [u8]> {
        let at = index.checked_mul(64)?;
        self.headers.get(at..at.checked_add(64)?)
    }
    fn data(&self, header: &[u8]) -> Option<&'a [u8]> {
        let at = usize::try_from(self.u64(header, 24)?).ok()?;
        let len = usize::try_from(self.u64(header, 32)?).ok()?;
        self.bytes.get(at..at.checked_add(len)?)
    }
}
/// Read mapping symbols once per changed object. Unrelated code is not scanned.
pub fn mappings(bytes: &[u8]) -> Option<std::collections::BTreeMap<u32, Vec<(u64, bool)>>> {
    let elf = Elf::new(bytes)?;
    let mut out = std::collections::BTreeMap::<u32, Vec<(u64, bool)>>::new();
    for (index, h) in elf.headers.as_chunks::<64>().0.iter().enumerate() {
        if elf.u32(h, 4)? != 2 {
            continue;
        }
        if elf.u64(h, 56)? != 24 {
            return None;
        }
        let symbols = elf.data(h)?;
        let strings = elf.data(elf.header(elf.u32(h, 40)? as usize)?)?;
        let locals = usize::try_from(elf.u32(h, 44)?).ok()?;
        if locals.checked_mul(24)? > symbols.len() {
            return None;
        }
        let extended = elf
            .headers
            .as_chunks::<64>()
            .0
            .iter()
            .find(|s| elf.u32(*s, 4) == Some(18) && elf.u32(*s, 40) == Some(index as u32));
        for (symbol, s) in symbols.as_chunks::<24>().0.iter().take(locals).enumerate() {
            let name = strings.get(elf.u32(s, 0)? as usize..)?;
            let name = name.get(..name.iter().position(|&b| b == 0)?)?;
            let Some(code) = bald_aarch64_errata::mapping_symbol(name) else {
                continue;
            };
            let section = match elf.u16(s, 6)? {
                0xffff => elf.u32(elf.data(extended?)?, symbol.checked_mul(4)?)?,
                n => u32::from(n),
            };
            if section == 0 {
                continue;
            }
            elf.header(section as usize)?;
            out.entry(section).or_default().push((elf.u64(s, 8)?, code));
        }
    }
    for rows in out.values_mut() {
        rows.sort_by_key(|row| row.0);
    }
    Some(out)
}
pub fn executable(bytes: &[u8], section: u32) -> Option<bool> {
    let elf = Elf::new(bytes)?;
    Some(elf.u64(elf.header(section as usize)?, 8)? & 4 != 0)
}
pub fn address(image: &[u8], offset: u64) -> Option<u64> {
    let elf = Elf::new(image)?;
    for h in elf.headers.as_chunks::<64>().0.iter() {
        let base = elf.u64(h, 24)?;
        let len = elf.u64(h, 32)?;
        if elf.u64(h, 8)? & 4 != 0 && offset >= base && offset - base < len {
            return elf.u64(h, 16)?.checked_add(offset - base);
        }
    }
    None
}
