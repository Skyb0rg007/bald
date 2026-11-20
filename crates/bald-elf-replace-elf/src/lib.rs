//! The little-endian ELF64 records a re-placing patch reads and writes, in
//! both the relocatable objects it lays out and the image it patches.

use bald_elf_types::{SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_NOBITS, SHT_SYMTAB, SHT_SYMTAB_SHNDX};

/// An ELF64 little-endian file's header fields a patch uses.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub kind: u16,
    pub machine: u16,
    pub entry: u64,
    pub phoff: u64,
    pub shoff: u64,
    pub phnum: usize,
    pub shnum: usize,
    pub shstrndx: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub name: u32,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub align: u64,
    pub entsize: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Symbol {
    pub name: u32,
    pub info: u8,
    pub other: u8,
    /// The section index, `SHN_XINDEX` entries resolved.
    pub shndx: u32,
    pub value: u64,
    pub size: u64,
}

impl Symbol {
    pub fn binding(self) -> u8 {
        self.info >> 4
    }
    pub fn kind(self) -> u8 {
        self.info & 0xf
    }
    pub fn visibility(self) -> u8 {
        self.other & 3
    }
    /// Defined in a section of the file (not undefined, absolute or common).
    pub fn in_section(self) -> bool {
        self.shndx != u32::from(SHN_UNDEF) && self.shndx < u32::from(SHN_LORESERVE)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rela {
    pub offset: u64,
    pub sym: u32,
    pub kind: u32,
    pub addend: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dyn {
    pub tag: u64,
    pub value: u64,
}

/// Where a symbol table (`symbols`, named in `names`) has the definition
/// called `name`, by the table's `.gnu.hash` (`hash`): what the loader
/// reads, and no pass over a shared library's hundred thousand exports.
/// None for a table that does not read, or that has the name twice (as
/// two versions of it): the caller reads the symbols in turn.
pub fn hashed(hash: &[u8], symbols: &[u8], names: &[u8], name: &[u8]) -> Option<Option<usize>> {
    let word = |at: usize| u32_at(hash, at);
    let (buckets, first, filter) = (word(0)? as usize, word(4)? as usize, word(8)? as usize * 8);
    let wanted = name.iter().fold(5381, |hash: u32, &byte| hash.wrapping_mul(33).wrapping_add(u32::from(byte)));
    let mut at = word(16 + filter + (wanted as usize).checked_rem(buckets)? * 4)? as usize;
    let mut found = None;
    while at >= first && at != 0 {
        let chain = word(16 + filter + buckets * 4 + (at - first) * 4)?;
        let symbol = Symbol::read(symbols, at * SYMBOL_SIZE)?;
        if chain | 1 == wanted | 1 && string(names, symbol.name) == Some(name) && found.replace(at).is_some() {
            return None;
        }
        at = if chain & 1 == 0 { at + 1 } else { 0 };
    }
    Some(found)
}

/// Set for the patch of a shared library, whose x86-64 thread-local
/// accesses keep their `__tls_get_addr` calls: an executable's become
/// local-exec and call nothing, so a patch of one does not apply the
/// calls' relocations. One link is all a process makes.
pub static KEEPS_CALLS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the patch is a shared library's.
pub fn shared() -> bool {
    KEEPS_CALLS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
pub fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
pub fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// `data[at..at + len]`, with offsets from file fields.
pub fn span(data: &[u8], at: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(at).ok()?;
    data.get(start..start.checked_add(usize::try_from(len).ok()?)?)
}

/// What a patch does to a file: copies within it (from, to, length), made
/// first from the file as it was, then writes. Later writes win where they
/// overlap.
#[derive(Default)]
pub struct Writes {
    pub copies: Vec<(u64, u64, u64)>,
    pub bytes: Vec<(u64, Vec<u8>)>,
}

impl Writes {
    pub fn put(&mut self, offset: u64, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            self.bytes.push((offset, bytes));
        }
    }

    pub fn copy(&mut self, from: u64, to: u64, length: u64) {
        if length != 0 && from != to {
            self.copies.push((from, to, length));
        }
    }

    /// Store every write in `file`, the whole output mapped (`store`): the
    /// pieces no other write touches are copied on every core, which
    /// writes through a descriptor are not (the file's lock takes them one
    /// at a time).
    pub fn store_in(&self, file: &mut [u8]) -> std::io::Result<()> {
        let (base, length) = (file.as_mut_ptr() as usize, file.len());
        self.store(&|bytes, at| {
            let end = usize::try_from(at).ok().and_then(|at| at.checked_add(bytes.len()));
            if end.is_none_or(|end| end > length) {
                return Err(std::io::Error::other("a write is past the end of the output"));
            }
            // SAFETY: the range is inside `file`, which this call borrows
            // alone; `store` hands ranges that overlap to one thread, in
            // their order, and the others to one thread each.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), (base + at as usize) as *mut u8, bytes.len()) };
            Ok(())
        })
    }

    /// Store every write with `put` (bytes, offset). A patch of a large
    /// image writes a hundred megabytes, most of it in a few pieces no
    /// other write touches: those go on every core, some megabytes each,
    /// and the ones that overlap after them, in their order.
    pub fn store(&self, put: &(dyn Fn(&[u8], u64) -> std::io::Result<()> + Sync)) -> std::io::Result<()> {
        use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
        const PIECE: usize = 2 << 20;
        let mut by_place: Vec<usize> = (0..self.bytes.len()).collect();
        by_place.sort_unstable_by_key(|&i| self.bytes[i].0);
        // One that starts before the furthest end so far meets the write
        // that reached it; any other it meets met one such itself.
        let mut alone = vec![true; self.bytes.len()];
        let (mut reach, mut furthest) = (0u64, None);
        for &i in &by_place {
            let (at, bytes) = &self.bytes[i];
            if *at < reach {
                alone[i] = false;
                furthest.into_iter().for_each(|other: usize| alone[other] = false);
            }
            if at + bytes.len() as u64 > reach {
                (reach, furthest) = (at + bytes.len() as u64, Some(i));
            }
        }
        let apart = self.bytes.iter().zip(&alone).filter(|(_, alone)| **alone).map(|(write, _)| write);
        let pieces: Vec<(u64, &[u8])> = apart
            .flat_map(|(at, bytes)| {
                bytes.chunks(PIECE).enumerate().map(move |(n, piece)| (at + (n * PIECE) as u64, piece))
            })
            .collect();
        if pieces.iter().map(|(_, piece)| piece.len()).sum::<usize>() < 2 * PIECE {
            pieces.iter().try_for_each(|(at, piece)| put(piece, *at))?;
        } else {
            pieces.par_iter().try_for_each(|(at, piece)| put(piece, *at))?;
        }
        let met = self.bytes.iter().zip(&alone).filter(|(_, alone)| !**alone);
        met.into_iter().try_for_each(|((at, bytes), _)| put(bytes, *at))
    }
}

#[test]
fn writes_that_meet_are_stored_in_their_order() {
    let mut writes = Writes::default();
    let big = vec![7u8; 5 << 20];
    writes.put(0, big.clone());
    writes.put(6 << 20, vec![1; 64]);
    writes.put((6 << 20) + 32, vec![2; 64]);
    writes.put(100, vec![3; 8]);
    writes.put((6 << 20) + 40, vec![4; 4]);
    writes.put(8 << 20, big);
    let file = std::sync::Mutex::new(vec![0u8; 14 << 20]);
    let put = |bytes: &[u8], at: u64| {
        file.lock().unwrap()[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
        Ok(())
    };
    writes.store(&put).unwrap();
    let mut expected = vec![0u8; 14 << 20];
    for (at, bytes) in &writes.bytes {
        expected[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
    }
    assert!(*file.lock().unwrap() == expected);
}

/// `cell`'s value, which `make` makes if it has none yet. The value is made
/// before the cell is entered, not inside it: a maker that works on every
/// core, asked for by several of them at once, would have the first wait
/// for work that the others hold while they wait for the cell. Two may
/// then make it, and one is kept.
pub fn made<T>(cell: &std::sync::OnceLock<T>, make: impl FnOnce() -> T) -> &T {
    match cell.get() {
        Some(value) => value,
        None => {
            let value = make();
            cell.get_or_init(|| value)
        }
    }
}

/// The NUL-terminated string at `at` of `table`.
pub fn string(table: &[u8], at: u32) -> Option<&[u8]> {
    let tail = table.get(usize::try_from(at).ok()?..)?;
    Some(&tail[..memchr::memchr(0, tail)?])
}

/// The default symbol visibility (`st_other & 3`).
pub const STV_DEFAULT: u8 = 0;
pub const STV_HIDDEN: u8 = 2;

pub const SEGMENT_SIZE: usize = 56;
pub const SECTION_SIZE: usize = 64;
pub const SYMBOL_SIZE: usize = 24;
pub const RELA_SIZE: usize = 24;
pub const DYN_SIZE: usize = 16;

impl Segment {
    pub fn read(data: &[u8], at: usize) -> Option<Self> {
        Some(Self {
            kind: u32_at(data, at)?,
            flags: u32_at(data, at + 4)?,
            offset: u64_at(data, at + 8)?,
            vaddr: u64_at(data, at + 16)?,
            filesz: u64_at(data, at + 32)?,
            memsz: u64_at(data, at + 40)?,
            align: u64_at(data, at + 48)?,
        })
    }
    pub fn encode(self) -> [u8; SEGMENT_SIZE] {
        let mut out = [0; SEGMENT_SIZE];
        out[..4].copy_from_slice(&self.kind.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.vaddr.to_le_bytes());
        out[24..32].copy_from_slice(&self.vaddr.to_le_bytes());
        out[32..40].copy_from_slice(&self.filesz.to_le_bytes());
        out[40..48].copy_from_slice(&self.memsz.to_le_bytes());
        out[48..56].copy_from_slice(&self.align.to_le_bytes());
        out
    }
}

impl Section {
    pub fn read(data: &[u8], at: usize) -> Option<Self> {
        Some(Self {
            name: u32_at(data, at)?,
            kind: u32_at(data, at + 4)?,
            flags: u64_at(data, at + 8)?,
            addr: u64_at(data, at + 16)?,
            offset: u64_at(data, at + 24)?,
            size: u64_at(data, at + 32)?,
            link: u32_at(data, at + 40)?,
            info: u32_at(data, at + 44)?,
            align: u64_at(data, at + 48)?,
            entsize: u64_at(data, at + 56)?,
        })
    }
    pub fn encode(self) -> [u8; SECTION_SIZE] {
        let mut out = [0; SECTION_SIZE];
        out[..4].copy_from_slice(&self.name.to_le_bytes());
        out[4..8].copy_from_slice(&self.kind.to_le_bytes());
        out[8..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.addr.to_le_bytes());
        out[24..32].copy_from_slice(&self.offset.to_le_bytes());
        out[32..40].copy_from_slice(&self.size.to_le_bytes());
        out[40..44].copy_from_slice(&self.link.to_le_bytes());
        out[44..48].copy_from_slice(&self.info.to_le_bytes());
        out[48..56].copy_from_slice(&self.align.to_le_bytes());
        out[56..64].copy_from_slice(&self.entsize.to_le_bytes());
        out
    }
    /// The section's bytes in the file; none for `SHT_NOBITS`.
    pub fn bytes(self, data: &[u8]) -> Option<&[u8]> {
        if self.kind == SHT_NOBITS {
            return Some(&[]);
        }
        span(data, self.offset, self.size)
    }
}

impl Symbol {
    /// The symbol at `at`, its raw 16-bit section index unresolved.
    pub fn read(data: &[u8], at: usize) -> Option<Self> {
        Some(Self {
            name: u32_at(data, at)?,
            info: *data.get(at + 4)?,
            other: *data.get(at + 5)?,
            shndx: u32::from(u16_at(data, at + 6)?),
            value: u64_at(data, at + 8)?,
            size: u64_at(data, at + 16)?,
        })
    }
    /// The entry, with `shndx` written as `SHN_XINDEX` when it does not fit.
    pub fn encode(self) -> [u8; SYMBOL_SIZE] {
        let mut out = [0; SYMBOL_SIZE];
        out[..4].copy_from_slice(&self.name.to_le_bytes());
        out[4] = self.info;
        out[5] = self.other;
        let shndx = u16::try_from(self.shndx).unwrap_or(SHN_XINDEX);
        out[6..8].copy_from_slice(&shndx.to_le_bytes());
        out[8..16].copy_from_slice(&self.value.to_le_bytes());
        out[16..24].copy_from_slice(&self.size.to_le_bytes());
        out
    }
}

impl Rela {
    pub fn read(data: &[u8], at: usize) -> Option<Self> {
        let info = u64_at(data, at + 8)?;
        Some(Self {
            offset: u64_at(data, at)?,
            sym: (info >> 32) as u32,
            kind: info as u32,
            addend: u64_at(data, at + 16)? as i64,
        })
    }
    pub fn encode(self) -> [u8; RELA_SIZE] {
        let mut out = [0; RELA_SIZE];
        out[..8].copy_from_slice(&self.offset.to_le_bytes());
        let info = (u64::from(self.sym) << 32) | u64::from(self.kind);
        out[8..16].copy_from_slice(&info.to_le_bytes());
        out[16..24].copy_from_slice(&self.addend.to_le_bytes());
        out
    }
}

impl Dyn {
    pub fn encode(self) -> [u8; DYN_SIZE] {
        let mut out = [0; DYN_SIZE];
        out[..8].copy_from_slice(&self.tag.to_le_bytes());
        out[8..].copy_from_slice(&self.value.to_le_bytes());
        out
    }
}

/// An ELF64 little-endian object's symbol table, its string table and the
/// index of its first global, read without the rest of its section headers.
pub fn symbol_tables(data: &[u8]) -> Option<(&[u8], &[u8], usize)> {
    if data.get(..4)? != b"\x7fELF" || data.get(4..6)? != [2, 1] {
        return None;
    }
    let shoff = usize::try_from(u64_at(data, 40)?).ok()?;
    let mut count = usize::from(u16_at(data, 60)?);
    if count == 0 && shoff != 0 {
        count = usize::try_from(Section::read(data, shoff)?.size).ok()?;
    }
    let header = |i: usize| shoff.checked_add(i.checked_mul(SECTION_SIZE)?);
    let symtab = (0..count).find_map(|i| {
        let at = header(i)?;
        (u32_at(data, at + 4)? == SHT_SYMTAB).then(|| Section::read(data, at)).flatten()
    })?;
    let strtab = Section::read(data, header(usize::try_from(symtab.link).ok()?)?)?;
    Some((
        span(data, symtab.offset, symtab.size)?,
        span(data, strtab.offset, strtab.size)?,
        usize::try_from(symtab.info).ok()?,
    ))
}

/// An ELF64 little-endian file: its header, program headers and sections.
pub struct Elf<'a> {
    pub data: &'a [u8],
    pub header: Header,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    /// `SHT_SYMTAB_SHNDX` contents, for symbols whose index is `SHN_XINDEX`.
    extended: Option<&'a [u8]>,
}

impl<'a> Elf<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.get(..4)? != b"\x7fELF" || data.get(4..6)? != [2, 1] {
            return None;
        }
        let phoff = u64_at(data, 32)?;
        let shoff = u64_at(data, 40)?;
        let mut header = Header {
            kind: u16_at(data, 16)?,
            machine: u16_at(data, 18)?,
            entry: u64_at(data, 24)?,
            phoff,
            shoff,
            phnum: usize::from(u16_at(data, 56)?),
            shnum: usize::from(u16_at(data, 60)?),
            shstrndx: usize::from(u16_at(data, 62)?),
        };
        let shoff = usize::try_from(shoff).ok()?;
        if shoff != 0 {
            let first = Section::read(data, shoff)?;
            if header.shnum == 0 {
                header.shnum = usize::try_from(first.size).ok()?;
            }
            if header.shstrndx == usize::from(SHN_XINDEX) {
                header.shstrndx = usize::try_from(first.link).ok()?;
            }
        }
        let phoff = usize::try_from(phoff).ok()?;
        let segments = (0..header.phnum)
            .map(|i| Segment::read(data, phoff.checked_add(i.checked_mul(SEGMENT_SIZE)?)?))
            .collect::<Option<Vec<_>>>()?;
        let sections = if shoff == 0 {
            Vec::new()
        } else {
            (0..header.shnum)
                .map(|i| Section::read(data, shoff.checked_add(i.checked_mul(SECTION_SIZE)?)?))
                .collect::<Option<Vec<_>>>()?
        };
        let extended = sections.iter().find(|s| s.kind == SHT_SYMTAB_SHNDX).and_then(|s| s.bytes(data));
        Some(Self { data, header, segments, sections, extended })
    }

    /// A shared library's `DT_SONAME`, the name what links against it needs.
    pub fn soname(&self) -> Option<&'a [u8]> {
        let table = self.sections.iter().position(|s| s.kind == bald_elf_types::SHT_DYNAMIC)?;
        let (entries, names) = (self.bytes(table)?, self.bytes(self.sections[table].link as usize)?);
        (0..entries.len() / DYN_SIZE)
            .map(|i| i * DYN_SIZE)
            .find(|&at| u64_at(entries, at) == Some(bald_elf_types::DT_SONAME as u64))
            .and_then(|at| string(names, u32::try_from(u64_at(entries, at + 8)?).ok()?))
    }

    pub fn section_name(&self, index: usize) -> Option<&'a [u8]> {
        let names = self.sections.get(self.header.shstrndx)?.bytes(self.data)?;
        string(names, self.sections.get(index)?.name)
    }

    /// The first section named `name`.
    pub fn find(&self, name: &[u8]) -> Option<usize> {
        (0..self.sections.len()).find(|&i| self.section_name(i) == Some(name))
    }

    pub fn bytes(&self, index: usize) -> Option<&'a [u8]> {
        self.sections.get(index)?.bytes(self.data)
    }

    /// The symbols of table `index`, extended section indices resolved.
    pub fn symbols(&self, index: usize) -> Option<Vec<Symbol>> {
        use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};
        let table = self.bytes(index)?;
        let count = table.len() / SYMBOL_SIZE;
        let read = |i: usize| {
            let mut symbol = Symbol::read(table, i * SYMBOL_SIZE)?;
            if symbol.shndx == u32::from(SHN_XINDEX) {
                symbol.shndx = u32_at(self.extended?, i * 4)?;
            }
            Some(symbol)
        };
        // A debug image has most of a million symbols.
        if count < 1 << 16 {
            return (0..count).map(read).collect();
        }
        // Each in its place, with no list of parts to join: a failure is
        // noted aside.
        let failed = std::sync::atomic::AtomicBool::new(false);
        let or_note = |i: usize| {
            read(i).unwrap_or_else(|| {
                failed.store(true, std::sync::atomic::Ordering::Relaxed);
                Symbol::default()
            })
        };
        let symbols: Vec<Symbol> = (0..count).into_par_iter().map(or_note).collect();
        (!failed.into_inner()).then_some(symbols)
    }

    /// The name of `symbol` in table `index`.
    pub fn symbol_name(&self, index: usize, symbol: Symbol) -> Option<&'a [u8]> {
        let strings = self.bytes(usize::try_from(self.sections.get(index)?.link).ok()?)?;
        string(strings, symbol.name)
    }

    /// The records of `SHT_RELA` or `SHT_CREL` section `index`.
    pub fn relas(&self, index: usize) -> Option<Vec<Rela>> {
        let table = self.bytes(index)?;
        if self.sections.get(index)?.kind == bald_elf_types::SHT_CREL {
            let record = |r: bald_elf_abi::Rela| {
                let (offset, info, addend) = (r.r_offset, r.r_info, r.r_addend);
                Rela { offset, sym: (info >> 32) as u32, kind: info as u32, addend }
            };
            return Some(bald_elf_crel::decode(table).ok()?.into_iter().map(record).collect());
        }
        use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};
        let count = table.len() / RELA_SIZE;
        let read = |i: usize| Rela::read(table, i * RELA_SIZE);
        // A position-independent image has millions of dynamic relocations.
        if count < 1 << 16 {
            return (0..count).map(read).collect();
        }
        // Every record is within the table.
        Some((0..count).into_par_iter().map(|i| read(i).unwrap_or_default()).collect())
    }

    /// The records of `SHT_RELA` section `index` whose type is `kind`, in
    /// their order, with no other decoded.
    pub fn relas_of(&self, index: usize, kind: u32) -> Vec<Rela> {
        use rayon::iter::ParallelIterator as _;
        use rayon::slice::ParallelSlice as _;
        let of_kind = |record: &&[u8]| record.get(8..12) == Some(&kind.to_le_bytes()[..]);
        let read = |record: &[u8]| Rela::read(record, 0);
        let table = self.bytes(index).unwrap_or_default();
        if table.len() < RELA_SIZE << 16 {
            return table
                .as_chunks::<RELA_SIZE>()
                .0
                .iter()
                .filter(|r| of_kind(&&r[..]))
                .filter_map(|r| read(r))
                .collect();
        }
        table.par_chunks_exact(RELA_SIZE).filter(of_kind).filter_map(read).collect()
    }

    /// The file offset of loaded address `vaddr`, if a `PT_LOAD` maps it
    /// from the file.
    pub fn offset_of(&self, vaddr: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|s| s.kind == bald_elf_types::PT_LOAD && s.vaddr <= vaddr && vaddr < s.vaddr.saturating_add(s.filesz))
            .map(|s| s.offset + (vaddr - s.vaddr))
    }
}

#[cfg(test)]
mod made_tests {
    use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};

    /// Every core asks at once for a value whose maker works on every core.
    /// Made inside the cell, that waits for ever now and then.
    #[test]
    fn a_value_made_on_every_core_is_asked_for_by_every_core() {
        for _ in 0..200 {
            let cell = std::sync::OnceLock::new();
            let sums: Vec<u64> = (0..64u64)
                .into_par_iter()
                .map(|_| *super::made(&cell, || (0..50_000u64).into_par_iter().map(|n| n % 7).sum()))
                .collect();
            assert!(sums.iter().all(|&sum| sum == sums[0]));
        }
    }
}
