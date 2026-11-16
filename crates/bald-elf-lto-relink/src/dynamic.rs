//! The `DT_NEEDED` names and `DT_RUNPATH` (else `DT_RPATH`) of a plugin.

pub struct Dynamic<'a> {
    pub needed: Vec<&'a [u8]>,
    pub runpath: Vec<&'a [u8]>,
    /// `runpath` is `DT_RPATH`, which the loader searches before `LD_LIBRARY_PATH`.
    pub rpath: bool,
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;

struct Reader<'a> {
    data: &'a [u8],
    wide: bool,
    big: bool,
}
impl Reader<'_> {
    fn bytes<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        self.data.get(at..at.checked_add(N)?)?.try_into().ok()
    }
    fn u16(&self, at: usize) -> Option<u16> {
        let b = self.bytes(at)?;
        Some(if self.big { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) })
    }
    fn u32(&self, at: usize) -> Option<u32> {
        let b = self.bytes(at)?;
        Some(if self.big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }
    fn u64(&self, at: usize) -> Option<u64> {
        let b = self.bytes(at)?;
        Some(if self.big { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) })
    }
    /// A class-sized field: an address, offset or dynamic value.
    fn word(&self, at: usize) -> Option<u64> {
        if self.wide { self.u64(at) } else { self.u32(at).map(u64::from) }
    }
}

/// `None` unless `data` is a well-formed ELF shared object.
pub fn read(data: &[u8]) -> Option<Dynamic<'_>> {
    if data.get(..4)? != b"\x7fELF" {
        return None;
    }
    let wide = match data.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let big = match data.get(5)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let r = Reader { data, wide, big };
    let (phoff, phentsize, phnum) =
        if wide { (r.u64(32)?, r.u16(54)?, r.u16(56)?) } else { (u64::from(r.u32(28)?), r.u16(42)?, r.u16(44)?) };
    let phoff = usize::try_from(phoff).ok()?;
    // (type, offset, vaddr, filesz)
    let header = |index: usize| -> Option<(u32, u64, u64, u64)> {
        let at = phoff.checked_add(index.checked_mul(usize::from(phentsize))?)?;
        if wide {
            Some((r.u32(at)?, r.u64(at + 8)?, r.u64(at + 16)?, r.u64(at + 32)?))
        } else {
            Some((r.u32(at)?, u64::from(r.u32(at + 4)?), u64::from(r.u32(at + 8)?), u64::from(r.u32(at + 16)?)))
        }
    };
    let headers = (0..usize::from(phnum)).map(header).collect::<Option<Vec<_>>>()?;
    let (_, offset, _, size) = *headers.iter().find(|h| h.0 == PT_DYNAMIC)?;
    let entry = if wide { 16 } else { 8 };
    let (mut strtab, mut needed, mut runpath, mut rpath) = (None, Vec::new(), None, None);
    for index in 0..size / entry {
        let at = usize::try_from(offset.checked_add(index * entry)?).ok()?;
        let tag = r.word(at)?;
        let value = r.word(at + usize::try_from(entry / 2).ok()?)?;
        match tag {
            0 => break,
            DT_NEEDED => needed.push(value),
            DT_STRTAB => strtab = Some(value),
            DT_RUNPATH => runpath = Some(value),
            DT_RPATH => rpath = Some(value),
            _ => {}
        }
    }
    // The string table's address, as a file offset through its segment.
    let strtab = strtab?;
    let (_, load_offset, vaddr, filesz) =
        *headers.iter().find(|h| h.0 == PT_LOAD && strtab >= h.2 && strtab - h.2 < h.3)?;
    let table = data.get(usize::try_from(load_offset + (strtab - vaddr)).ok()?..)?;
    let table = &table[..table.len().min(usize::try_from(filesz - (strtab - vaddr)).ok()?)];
    let string = |at: u64| -> Option<&[u8]> {
        let rest = table.get(usize::try_from(at).ok()?..)?;
        Some(&rest[..rest.iter().position(|&b| b == 0)?])
    };
    Some(Dynamic {
        needed: needed.into_iter().map(string).collect::<Option<_>>()?,
        runpath: match runpath.or(rpath) {
            Some(at) => string(at)?.split(|&b| b == b':').collect(),
            None => Vec::new(),
        },
        rpath: runpath.is_none() && rpath.is_some(),
    })
}
