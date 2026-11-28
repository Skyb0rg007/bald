//! Reading 64-bit little-endian Mach-O images straight from their bytes.

use bald_binary_read::endian::{ByteOrder, Le};
use std::path::Path;

pub const LC_SYMTAB: u32 = 0x2;
pub const LC_LOAD_DYLIB: u32 = 0xc;
pub const LC_ID_DYLIB: u32 = 0xd;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_BUILD_VERSION: u32 = 0x32;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
pub const LC_RPATH: u32 = 0x8000_001c;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

/// The NUL-terminated string starting at `off`.
pub fn c_str(d: &[u8], off: usize) -> String {
    let end = off + d[off..].iter().position(|&b| b == 0).unwrap_or(d.len() - off);
    String::from_utf8_lossy(&d[off..end]).into_owned()
}

fn name16(b: &[u8]) -> String {
    c_str(&b[..16], 0)
}

/// A load command: its type, and where it sits in the file.
#[derive(Debug, Clone, Copy)]
pub struct LoadCommand {
    pub cmd: u32,
    pub offset: usize,
    pub(crate) size: usize,
}

pub fn load_commands(d: &[u8]) -> Vec<LoadCommand> {
    let mut offset = 32usize;
    (0..Le::get_at::<u32>(d, 16))
        .map(|_| {
            let command = LoadCommand {
                cmd: Le::get_at::<u32>(d, offset),
                offset,
                size: Le::get_at::<u32>(d, offset + 4) as usize,
            };
            offset += command.size;
            command
        })
        .collect()
}

/// Each `DYLD_CHAINED_IMPORT` record of the image: its name and the raw
/// record (ordinal in the low byte, weak-import in bit 8). Read from the
/// bytes because objdump versions disagree on whether they list imports.
pub fn chained_imports(d: &[u8]) -> Vec<(String, u32)> {
    let Some(command) = load_commands(d).into_iter().find(|c| c.cmd == LC_DYLD_CHAINED_FIXUPS) else {
        return Vec::new();
    };
    let blob = Le::get_at::<u32>(d, command.offset + 8) as usize;
    assert_eq!(Le::get_at::<u32>(d, blob + 20), 1, "only DYLD_CHAINED_IMPORT is decoded");
    let imports = blob + Le::get_at::<u32>(d, blob + 8) as usize;
    let symbols = blob + Le::get_at::<u32>(d, blob + 12) as usize;
    (0..Le::get_at::<u32>(d, blob + 16) as usize)
        .map(|index| {
            let record = Le::get_at::<u32>(d, imports + index * 4);
            (c_str(d, symbols + (record >> 9) as usize), record)
        })
        .collect()
}

#[derive(Debug)]
pub struct MachoSection {
    /// The segment name the section header itself records.
    pub segment: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub file_offset: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
}

#[derive(Debug)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub flags: u32,
    pub sections: Vec<MachoSection>,
}

/// Every LC_SEGMENT_64, in load-command order.
pub fn segments(d: &[u8]) -> Vec<Segment> {
    load_commands(d)
        .into_iter()
        .filter(|c| c.cmd == LC_SEGMENT_64)
        .map(|c| {
            let off = c.offset;
            let sections = (0..Le::get_at::<u32>(d, off + 64) as usize)
                .map(|i| {
                    let s = off + 72 + i * 80;
                    MachoSection {
                        segment: name16(&d[s + 16..s + 32]),
                        name: name16(&d[s..s + 16]),
                        address: Le::get_at::<u64>(d, s + 32),
                        size: Le::get_at::<u64>(d, s + 40),
                        file_offset: Le::get_at::<u32>(d, s + 48),
                        reloff: Le::get_at::<u32>(d, s + 56),
                        nreloc: Le::get_at::<u32>(d, s + 60),
                        flags: Le::get_at::<u32>(d, s + 64),
                    }
                })
                .collect();
            Segment {
                name: name16(&d[off + 8..off + 24]),
                vmaddr: Le::get_at::<u64>(d, off + 24),
                vmsize: Le::get_at::<u64>(d, off + 32),
                fileoff: Le::get_at::<u64>(d, off + 40),
                filesize: Le::get_at::<u64>(d, off + 48),
                maxprot: Le::get_at::<u32>(d, off + 56),
                initprot: Le::get_at::<u32>(d, off + 60),
                flags: Le::get_at::<u32>(d, off + 68),
                sections,
            }
        })
        .collect()
}

/// The file type and every section, in the order the segments emit them.
pub fn macho_sections(data: &[u8]) -> (u32, Vec<MachoSection>) {
    let sections = segments(data).into_iter().flat_map(|s| s.sections).collect();
    (Le::get_at::<u32>(data, 12), sections)
}

/// The first section named `name`, in any segment.
pub fn section(d: &[u8], name: &str) -> Option<MachoSection> {
    macho_sections(d).1.into_iter().find(|s| s.name == name)
}

/// The size of the image's first `name` section, or 0 when it has none.
pub fn section_size(image: &Path, name: &str) -> u64 {
    section(&std::fs::read(image).unwrap(), name).map_or(0, |s| s.size)
}

/// End of the highest-addressed segment: where a well-formed image stops.
pub fn last_segment_end(data: &[u8]) -> u64 {
    segments(data).iter().map(|s| s.fileoff + s.filesize).max().unwrap_or(0)
}

/// Read `len` bytes at a virtual address, following the section table.
pub fn read_at_vmaddr(d: &[u8], addr: u64, len: usize) -> Option<Vec<u8>> {
    // fileoff 0 marks a zerofill section, which has no bytes.
    let s = macho_sections(d)
        .1
        .into_iter()
        .find(|s| s.file_offset != 0 && s.address <= addr && addr + len as u64 <= s.address + s.size)?;
    let start = s.file_offset as usize + (addr - s.address) as usize;
    Some(d[start..start + len].to_vec())
}

/// A dylib_command (LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB, ...).
#[derive(Debug)]
pub struct DylibCommand {
    pub cmd: u32,
    pub name: String,
    pub current: u32,
    pub compat: u32,
}

pub fn dylib_commands(d: &[u8]) -> Vec<DylibCommand> {
    load_commands(d)
        .into_iter()
        .filter(|c| [LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB].contains(&c.cmd))
        .map(|c| {
            let off = c.offset;
            let name = &d[off + Le::get_at::<u32>(d, off + 8) as usize..off + c.size];
            DylibCommand {
                cmd: c.cmd,
                name: c_str(name, 0),
                current: Le::get_at::<u32>(d, off + 16),
                compat: Le::get_at::<u32>(d, off + 20),
            }
        })
        .collect()
}

/// An nlist_64 entry with its name resolved.
#[derive(Debug)]
pub struct Symbol {
    pub name: String,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_value: u64,
}

/// The LC_SYMTAB symbols, in table order.
pub fn symbol_table(d: &[u8]) -> Vec<Symbol> {
    let Some(symtab) = load_commands(d).into_iter().find(|c| c.cmd == LC_SYMTAB) else {
        return Vec::new();
    };
    let symoff = Le::get_at::<u32>(d, symtab.offset + 8) as usize;
    let nsyms = Le::get_at::<u32>(d, symtab.offset + 12) as usize;
    let stroff = Le::get_at::<u32>(d, symtab.offset + 16) as usize;
    (0..nsyms)
        .map(|i| {
            let e = symoff + i * 16;
            Symbol {
                name: c_str(d, stroff + Le::get_at::<u32>(d, e) as usize),
                n_type: d[e + 4],
                n_sect: d[e + 5],
                n_value: Le::get_at::<u64>(d, e + 8),
            }
        })
        .collect()
}
