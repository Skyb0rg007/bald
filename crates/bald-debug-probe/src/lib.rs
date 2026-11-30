//! Whether a link's own objects carry debug information, read from the
//! section headers of a few of them before the link opens its inputs.
//!
//! A build compiles its objects with one set of flags, so a few answer for
//! all of them: debug information suggests an edit-and-relink build, its
//! absence a release build. The compiler's startup objects (`crt1.o` and
//! the like) are skipped, since their flags are the toolchain's, and so are
//! archives, which mostly hold other projects' code.

use bald_elf_abi::layout::Layout;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// How many of the link's own objects to read.
pub const SAMPLE: usize = 8;

/// Section tables larger than this are not read: no object needs one, and
/// a corrupt header must not make the probe read a whole file.
const MAX_TABLE: u64 = 4 << 20;

/// An ELF section-name table up to this size is searched whole: 99% of
/// LLVM's own objects fit. Larger ones, and COFF section tables, are read
/// only for their last [`TAIL_SECTIONS`] sections, so that a few objects
/// with many sections cannot make the probe a measurable part of a small
/// link.
const WHOLE_NAMES: u64 = 64 << 10;

/// How many of an object's last sections hold its debug sections when it
/// has many: GCC and clang put them 20 to 25 from the end.
const TAIL_SECTIONS: u64 = 128;

/// Whether the first [`SAMPLE`] readable objects among `paths` (in order,
/// startup objects skipped) carry DWARF or CodeView debug information
/// (ELF, Mach-O, COFF and WebAssembly objects):
/// `Some(true)` if one does, `Some(false)` if some were read and none does,
/// `None` if none could be read. Unreadable files and other formats are
/// passed over; the link reports them itself.
pub fn sample<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Option<bool> {
    let mut read = 0;
    for path in paths {
        if read == SAMPLE {
            break;
        }
        if startup_object(path) {
            continue;
        }
        let Some(debug) = File::open(path).ok().and_then(|mut file| object_debug_info(&mut file)) else {
            continue;
        };
        if debug {
            return Some(true);
        }
        read += 1;
    }
    (read > 0).then_some(false)
}

/// The C runtime's and compiler's startup and teardown objects, which a
/// compiler driver adds to every link: glibc's, musl's, MinGW's and GCC's,
/// and compiler-rt's `clang_rt.crtbegin` and `clang_rt.crtend` (with or
/// without an architecture suffix).
pub fn startup_object(path: &Path) -> bool {
    const NAMES: [&str; 20] = [
        "crt0",
        "crt1",
        "crt2",
        "Scrt1",
        "rcrt1",
        "gcrt1",
        "Mcrt1",
        "crti",
        "crtn",
        "crtbegin",
        "crtbeginS",
        "crtbeginT",
        "crtend",
        "crtendS",
        "crtfastmath",
        "crtprec32",
        "crtprec64",
        "crtprec80",
        "dllcrt1",
        "dllcrt2",
    ];
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(stem) = name.strip_suffix(".o").or_else(|| name.strip_suffix(".obj")) else {
        return false;
    };
    if let Some(runtime) = stem.strip_prefix("clang_rt.") {
        let base = runtime.split_once('-').map_or(runtime, |(base, _)| base);
        return matches!(base, "crtbegin" | "crtend");
    }
    NAMES.contains(&stem)
}

/// Whether one object's sections include debug information: `None` when it
/// is not an ELF, Mach-O or COFF object, or its headers cannot be read.
pub fn object_debug_info(file: &mut (impl Read + Seek)) -> Option<bool> {
    let mut head = [0u8; 64];
    let len = read_up_to(file, &mut head)?;
    let head = &head[..len];
    if head.starts_with(b"\x7fELF") {
        elf(file, head)
    } else if head.starts_with(b"\0asm\x01\0\0\0") {
        wasm(file)
    } else if let Some(magic) = head.get(..4) {
        match u32::from_le_bytes(magic.try_into().ok()?) {
            0xfeed_facf => macho(file, head, true),
            0xfeed_face => macho(file, head, false),
            _ => coff(file, head),
        }
    } else {
        None
    }
}

fn elf(file: &mut (impl Read + Seek), head: &[u8]) -> Option<bool> {
    let wide = match head.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let big = match head.get(5)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let field = Fields { big };
    // e_type must be ET_REL: executables and shared objects are not the
    // project's code as compiled.
    if field.u16(head, 16)? != 1 {
        return None;
    }
    let layout = Layout::of(wide);
    let shoff = if wide { field.u64(head, layout.e_shoff)? } else { u64::from(field.u32(head, layout.e_shoff)?) };
    let (entsize, shnum, shstrndx) =
        (field.u16(head, layout.e_shentsize)?, field.u16(head, layout.e_shnum)?, field.u16(head, layout.e_shstrndx)?);
    let entsize = u64::from(entsize);
    if entsize < layout.shdr_size as u64 {
        return None;
    }
    // The section count and the section-name table's index, from section 0
    // when they do not fit the header (`SHN_XINDEX`).
    let first = (shnum == 0 || shstrndx == 0xffff).then(|| read_at(file, shoff, entsize)).flatten();
    let count = match (shnum, &first) {
        (0, Some(first)) if wide => field.u64(first, 0x20)?,
        (0, Some(first)) => u64::from(field.u32(first, 0x14)?),
        (0, None) => return None,
        (count, _) => u64::from(count),
    };
    let strings = match (shstrndx, &first) {
        (0xffff, Some(first)) => u64::from(field.u32(first, if wide { 0x28 } else { 0x18 })?),
        (0xffff, None) => return None,
        (index, _) => u64::from(index),
    };
    if strings >= count {
        return None;
    }
    let header = |table: &[u8], at: usize| {
        let (name, kind, flags) = if wide {
            (field.u32(table, at)?, field.u32(table, at + 4)?, field.u64(table, at + 8)?)
        } else {
            (field.u32(table, at)?, field.u32(table, at + 4)?, u64::from(field.u32(table, at + 8)?))
        };
        let (offset, size) = if wide {
            (field.u64(table, at + 0x18)?, field.u64(table, at + 0x20)?)
        } else {
            (u64::from(field.u32(table, at + 0x10)?), u64::from(field.u32(table, at + 0x14)?))
        };
        Some(Header { name: u64::from(name), kind, flags, offset, size })
    };
    let names = header(&read_at(file, shoff.checked_add(strings.checked_mul(entsize)?)?, entsize)?, 0)?;
    if names.size <= WHOLE_NAMES {
        // A name in the table is a section's, or the tail of one's
        // (assemblers share suffixes, so `.debug_info` may live in
        // `.rela.debug_info`): either way the object has debug information.
        // One pass finds both `.debug_info` and `.zdebug_info`.
        let names = read_at(file, names.offset, names.size)?;
        return Some(
            memchr::memmem::find_iter(&names, b"debug_info\0")
                .any(|at| matches!(names[..at], [.., b'.'] | [.., b'.', b'z'])),
        );
    }
    // Many sections: GCC and clang put the debug sections last but for
    // their relocations, `.symtab` and a few more, so the last headers
    // hold them. Only data sections outside the image can be debug ones.
    let tail = count.min(TAIL_SECTIONS);
    let table = read_at(file, shoff.checked_add((count - tail).checked_mul(entsize)?)?, tail * entsize)?;
    for index in 0..tail as usize {
        let section = header(&table, index * entsize as usize)?;
        if section.kind == 1 && section.flags & 2 == 0 {
            let name = read_at(
                file,
                names.offset.checked_add(section.name)?,
                13.min(names.size - section.name.min(names.size)),
            )?;
            if name.starts_with(b".debug_info\0") || name.starts_with(b".zdebug_info\0") {
                return Some(true);
            }
        }
    }
    Some(false)
}

/// The parts of an ELF section header the probe reads.
struct Header {
    name: u64,
    kind: u32,
    flags: u64,
    offset: u64,
    size: u64,
}

fn macho(file: &mut (impl Read + Seek), head: &[u8], wide: bool) -> Option<bool> {
    let field = Fields { big: false };
    // MH_OBJECT only, as for ELF.
    if field.u32(head, 12)? != 1 {
        return None;
    }
    let (ncmds, sizeofcmds) = (field.u32(head, 16)?, field.u32(head, 20)?);
    let commands = read_at(file, if wide { 32 } else { 28 }, u64::from(sizeofcmds).min(MAX_TABLE))?;
    let (segment, header, section) = if wide { (0x19, 72, 80) } else { (0x1, 56, 68) };
    let mut at = 0usize;
    for _ in 0..ncmds {
        let (command, size) = (field.u32(&commands, at)?, field.u32(&commands, at + 4)? as usize);
        if command == segment {
            let count = field.u32(&commands, at + header - 8)? as usize;
            for index in 0..count {
                let start = at + header + index * section;
                let name = commands.get(start..start + 16)?;
                if name.starts_with(b"__debug_info") {
                    return Some(true);
                }
            }
        }
        at = at.checked_add(size).filter(|_| size >= 8)?;
    }
    Some(false)
}

fn coff(file: &mut (impl Read + Seek), head: &[u8]) -> Option<bool> {
    let field = Fields { big: false };
    // Object files of the machines bald links, with no optional header.
    if !matches!(field.u16(head, 0)?, 0x8664 | 0x14c | 0xaa64 | 0x1c4) || field.u16(head, 16)? != 0 {
        return None;
    }
    let count = u64::from(field.u16(head, 2)?);
    let (symbols, nsyms) = (u64::from(field.u32(head, 8)?), u64::from(field.u32(head, 12)?));
    // Many sections: as for ELF, the last headers hold the debug ones
    // (CodeView's `.debug$S` also follows each function).
    let first = count.saturating_sub(if count * 40 > WHOLE_NAMES { TAIL_SECTIONS } else { count });
    let table = read_at(file, 20 + first * 40, (count - first) * 40)?;
    let strings = symbols.checked_add(nsyms.checked_mul(18)?)?;
    for header in table.as_chunks::<40>().0 {
        let name = &header[..8];
        let name = &name[..name.iter().position(|&byte| byte == 0).unwrap_or(8)];
        if (name == b".debug$T" && field.u32(header, 16)? > 4)
            || (name == b".debug$S" && codeview_debug(file, field, header))
        {
            return Some(true);
        }
        // A long name is `/offset` into the string table after the symbols.
        let Some(offset) =
            name.strip_prefix(b"/").and_then(|digits| std::str::from_utf8(digits).ok()?.parse::<u64>().ok())
        else {
            continue;
        };
        if read_at(file, strings.checked_add(offset)?, 12).is_some_and(|name| name == b".debug_info\0") {
            return Some(true);
        }
    }
    Some(false)
}

fn codeview_debug(file: &mut (impl Read + Seek), field: Fields, header: &[u8]) -> bool {
    let size = u64::from(field.u32(header, 16).unwrap_or(0));
    // Clang can emit compiler identification alone at -g0. Inspect a
    // bounded prefix for line tables or symbols beyond that identification.
    let offset = u64::from(field.u32(header, 20).unwrap_or(0));
    let Some(bytes) = read_at(file, offset, size.min(4096)) else { return false };
    if field.u32(&bytes, 0) != Some(4) {
        return false;
    }
    let mut subsection = 4;
    while let (Some(kind), Some(len)) = (field.u32(&bytes, subsection), field.u32(&bytes, subsection + 4)) {
        let start = subsection + 8;
        let Some(end) = start.checked_add(len as usize) else { break };
        if end as u64 > size {
            break;
        }
        if matches!(kind, 0xf2 | 0xf6) && len != 0 {
            return true;
        }
        if kind == 0xf1 {
            let mut symbol = start;
            while symbol + 4 <= end.min(bytes.len()) {
                let len = usize::from(field.u16(&bytes, symbol).unwrap_or(0));
                if len < 2 || symbol + 2 + len > end {
                    break;
                }
                if !matches!(field.u16(&bytes, symbol + 2), Some(0x1101 | 0x1116 | 0x113c)) {
                    return true;
                }
                symbol += 2 + len;
            }
        }
        subsection = end.next_multiple_of(4);
    }
    false
}

/// A WebAssembly object keeps DWARF in custom sections; its few dozen
/// section headers are read in turn, skipping their contents.
fn wasm(file: &mut (impl Read + Seek)) -> Option<bool> {
    let end = file.seek(SeekFrom::End(0)).ok()?;
    let mut at = 8u64;
    // Room for a section's id, its size and a custom section's name.
    let mut header = [0u8; 1 + 5 + 5 + 12];
    while at < end {
        file.seek(SeekFrom::Start(at)).ok()?;
        let len = read_up_to(file, &mut header)?;
        let header = &header[..len];
        let (&id, rest) = header.split_first()?;
        let (size, used) = leb128(rest)?;
        if id == 0 {
            let (name_len, name_used) = leb128(&rest[used..])?;
            let name = rest.get(used + name_used..)?;
            if name_len == 11 && name.starts_with(b".debug_info") {
                return Some(true);
            }
        }
        at = at.checked_add(1 + used as u64)?.checked_add(size)?;
    }
    (at == end).then_some(false)
}

/// An unsigned LEB128 of up to five bytes, as wasm section sizes are, and
/// how many bytes it took.
fn leb128(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().take(5).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

#[derive(Clone, Copy)]
struct Fields {
    big: bool,
}

impl Fields {
    fn bytes<const N: usize>(self, data: &[u8], at: usize) -> Option<[u8; N]> {
        let mut bytes: [u8; N] = data.get(at..at.checked_add(N)?)?.try_into().ok()?;
        if self.big {
            bytes.reverse();
        }
        Some(bytes)
    }
    fn u16(self, data: &[u8], at: usize) -> Option<u16> {
        self.bytes(data, at).map(u16::from_le_bytes)
    }
    fn u32(self, data: &[u8], at: usize) -> Option<u32> {
        self.bytes(data, at).map(u32::from_le_bytes)
    }
    fn u64(self, data: &[u8], at: usize) -> Option<u64> {
        self.bytes(data, at).map(u64::from_le_bytes)
    }
}

fn read_up_to(file: &mut impl Read, buffer: &mut [u8]) -> Option<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(filled)
}

fn read_at(file: &mut (impl Read + Seek), offset: u64, len: u64) -> Option<Vec<u8>> {
    let len = usize::try_from(len).ok().filter(|&len| len as u64 <= MAX_TABLE)?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buffer = Vec::with_capacity(len);
    file.take(len as u64).read_to_end(&mut buffer).ok()?;
    (buffer.len() == len).then_some(buffer)
}

#[cfg(test)]
mod tests;
