//! The existing output's load commands: where its segments, sections and
//! link-edit tables are, and where each command's fields live, so a patch
//! can rewrite them.

use bald_binary_read::{read_u32_le, read_u64_le};
use std::fs::File;

const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_UUID: u32 = 0x1b;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
/// The commands that load a dylib, each taking the next ordinal.
const DYLIB_LOADS: [u32; 4] = [0xc, 0x8000_0018, 0x8000_001f, 0x8000_0023];

/// `LC_DYLD_INFO_ONLY`: the classic opcode streams and the export trie.
#[derive(Clone, Copy, Default)]
pub struct DyldInfo {
    pub command: usize,
    pub rebase: (u32, u32),
    pub bind: (u32, u32),
    pub weak_bind: (u32, u32),
    pub lazy_bind: (u32, u32),
    pub export: (u32, u32),
}

pub struct Segment {
    pub name: String,
    /// File offset of its `segment_command_64`.
    pub command: usize,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
}

pub struct Section {
    pub segname: String,
    pub sectname: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub(crate) reserved2: u32,
    /// Its 1-based number, as symbols' `n_sect` names it.
    pub number: u8,
}

/// A `linkedit_data_command`: the file offset of the command, and its
/// payload's offset and size.
#[derive(Clone, Copy, Default)]
pub struct LinkeditData {
    pub command: usize,
    pub offset: u32,
    pub size: u32,
}

#[derive(Clone, Copy)]
pub struct Symtab {
    pub command: usize,
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

#[derive(Clone, Copy)]
pub struct Dysymtab {
    pub command: usize,
    pub nlocal: u32,
    pub ndef: u32,
    pub nundef: u32,
    pub indirect_offset: u32,
    pub indirect_count: u32,
}

pub struct OutputImage {
    /// The header and load commands.
    pub head: Vec<u8>,
    pub arch: bald_macho_core::Arch,
    pub uuid_field: usize,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub symtab: Symtab,
    pub dysymtab: Dysymtab,
    /// Chained fixups, or else the classic streams in `dyld_info`.
    pub chained: LinkeditData,
    pub dyld_info: Option<DyldInfo>,
    pub exports: LinkeditData,
    pub function_starts: LinkeditData,
    pub data_in_code: LinkeditData,
    pub signature: LinkeditData,
    pub file_len: u64,
    /// The install name of each dylib the image loads, by ordinal less one.
    pub dylibs: Vec<String>,
}

fn name16(bytes: &[u8], at: usize) -> Option<String> {
    let field = bytes.get(at..at + 16)?;
    let len = field.iter().position(|&byte| byte == 0).unwrap_or(16);
    Some(String::from_utf8_lossy(&field[..len]).into_owned())
}

impl OutputImage {
    /// Each validated dylib load's ordinal, command offset, and command kind.
    pub fn dylib_commands(&self) -> impl Iterator<Item = (i64, usize, u32)> + '_ {
        bald_binary_read::pod::<bald_macho_types::MachHeader64>(&self.head, 0)
            .and_then(|header| bald_macho_read::command_iter(&self.head, &header).ok())
            .into_iter()
            .flatten()
            .filter(|(_, command, _)| DYLIB_LOADS.contains(&command.cmd))
            .zip(1..)
            .map(|((at, command, _), ordinal)| (ordinal, at, command.cmd))
    }

    /// Recover existing weak-definition call stubs from their indirect symbols.
    /// These slots are dyld metadata, independent of changed input atom bytes.
    pub fn weak_stubs(&self, file: &File) -> Option<Vec<(Vec<u8>, u64)>> {
        let mut stubs = Vec::new();
        if !self.sections.iter().any(|s| s.flags & 0xff == bald_macho_types::S_SYMBOL_STUBS) {
            return Some(stubs);
        }
        let symbols =
            Self::read_at(file, u64::from(self.symtab.symoff), (self.symtab.nsyms as usize).checked_mul(16)?)?;
        let strings = Self::read_at(file, u64::from(self.symtab.stroff), self.symtab.strsize as usize)?;
        let indirect = Self::read_at(
            file,
            u64::from(self.dysymtab.indirect_offset),
            (self.dysymtab.indirect_count as usize).checked_mul(4)?,
        )?;
        for section in self.sections.iter().filter(|s| s.flags & 0xff == bald_macho_types::S_SYMBOL_STUBS) {
            let width = u64::from(section.reserved2);
            if width == 0 || !section.size.is_multiple_of(width) {
                return None;
            }
            for index in 0..section.size / width {
                let entry = u64::from(section.reserved1).checked_add(index)?;
                let symbol = read_u32_le(&indirect, usize::try_from(entry.checked_mul(4)?).ok()?)?;
                if symbol & 0xc0000000 != 0 {
                    continue;
                }
                let at = (symbol as usize).checked_mul(16)?;
                let row = symbols.get(at..at.checked_add(16)?)?;
                if row[4] & 0xf != 0xf || u16::from_le_bytes(row[6..8].try_into().ok()?) & 0x80 == 0 {
                    continue;
                }
                let name = strings.get(read_u32_le(row, 0)? as usize..)?;
                let end = name.iter().position(|&byte| byte == 0)?;
                stubs.push((name[..end].to_vec(), section.addr.checked_add(index.checked_mul(width)?)?));
            }
        }
        Some(stubs)
    }

    /// The image's commands, if it is a 64-bit, chained-fixup image
    /// with a symbol table: what an incremental bald link writes.
    pub fn read(file: &File) -> Option<Self> {
        let mut head = vec![0; 32];
        read_exact_at(file, &mut head, 0).ok()?;
        if read_u32_le(&head, 0)? != bald_macho_types::MH_MAGIC_64 {
            return None;
        }
        let arch = bald_macho_core::Arch::from_cputype(read_u32_le(&head, 4)? as i32)?;
        head.resize(32 + read_u32_le(&head, 20)? as usize, 0);
        read_exact_at(file, &mut head[32..], 32).ok()?;
        let (mut uuid_field, mut symtab, mut dysymtab, mut dyld_info) = (None, None, None, None);
        let mut segments = Vec::new();
        let mut sections = Vec::new();
        let mut linkedit = [LinkeditData::default(); 5];
        let mut dylibs = Vec::new();
        let header: bald_macho_types::MachHeader64 = bald_binary_read::pod(&head, 0)?;
        for (at, command, bytes) in bald_macho_read::command_iter(&head, &header).ok()? {
            let (command, size) = (command.cmd, bytes.len());
            let data = |offset| -> Option<LinkeditData> {
                Some(LinkeditData {
                    command: offset,
                    offset: read_u32_le(&head, offset + 8)?,
                    size: read_u32_le(&head, offset + 12)?,
                })
            };
            match command {
                LC_SEGMENT_64 => {
                    segments.push(Segment {
                        name: name16(&head, at + 8)?,
                        command: at,
                        vmaddr: read_u64_le(&head, at + 24)?,
                        vmsize: read_u64_le(&head, at + 32)?,
                        fileoff: read_u64_le(&head, at + 40)?,
                        filesize: read_u64_le(&head, at + 48)?,
                    });
                    for index in 0..read_u32_le(&head, at + 64)? as usize {
                        let section = at + 72 + index * 80;
                        sections.push(Section {
                            sectname: name16(&head, section)?,
                            segname: name16(&head, section + 16)?,
                            addr: read_u64_le(&head, section + 32)?,
                            size: read_u64_le(&head, section + 40)?,
                            offset: read_u32_le(&head, section + 48)?,
                            flags: read_u32_le(&head, section + 64)?,
                            reserved1: read_u32_le(&head, section + 68)?,
                            reserved2: read_u32_le(&head, section + 72)?,
                            number: u8::try_from(sections.len() + 1).ok()?,
                        });
                    }
                }
                command if DYLIB_LOADS.contains(&command) => {
                    let name = at + read_u32_le(&head, at + 8)? as usize;
                    let bytes = head.get(name..at + size)?;
                    let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(bytes.len());
                    dylibs.push(String::from_utf8_lossy(&bytes[..end]).into_owned());
                }
                LC_UUID => uuid_field = Some(at + 8),
                LC_SYMTAB => {
                    symtab = Some(Symtab {
                        command: at,
                        symoff: read_u32_le(&head, at + 8)?,
                        nsyms: read_u32_le(&head, at + 12)?,
                        stroff: read_u32_le(&head, at + 16)?,
                        strsize: read_u32_le(&head, at + 20)?,
                    });
                }
                LC_DYSYMTAB => {
                    dysymtab = Some(Dysymtab {
                        command: at,
                        nlocal: read_u32_le(&head, at + 12)?,
                        ndef: read_u32_le(&head, at + 20)?,
                        nundef: read_u32_le(&head, at + 28)?,
                        indirect_offset: read_u32_le(&head, at + 56)?,
                        indirect_count: read_u32_le(&head, at + 60)?,
                    });
                }
                LC_DYLD_CHAINED_FIXUPS => linkedit[0] = data(at)?,
                LC_DYLD_INFO_ONLY => {
                    let pair = |offset| -> Option<(u32, u32)> {
                        Some((read_u32_le(&head, at + offset)?, read_u32_le(&head, at + offset + 4)?))
                    };
                    dyld_info = Some(DyldInfo {
                        command: at,
                        rebase: pair(8)?,
                        bind: pair(16)?,
                        weak_bind: pair(24)?,
                        lazy_bind: pair(32)?,
                        export: pair(40)?,
                    });
                }
                LC_DYLD_EXPORTS_TRIE => linkedit[1] = data(at)?,
                LC_FUNCTION_STARTS => linkedit[2] = data(at)?,
                LC_DATA_IN_CODE => linkedit[3] = data(at)?,
                LC_CODE_SIGNATURE => linkedit[4] = data(at)?,
                _ => {}
            }
        }
        let [chained, exports, function_starts, data_in_code, mut signature] = linkedit;
        if (chained.command == 0) == dyld_info.is_none() {
            return None;
        }
        let file_len = file.metadata().ok()?.len();
        if signature.command == 0 {
            signature.offset = u32::try_from(file_len).ok()?;
        }
        Some(Self {
            head,
            arch,
            uuid_field: uuid_field?,
            segments,
            sections,
            symtab: symtab?,
            dysymtab: dysymtab?,
            chained,
            dyld_info,
            exports,
            function_starts,
            data_in_code,
            signature,
            file_len,
            dylibs,
        })
    }

    pub fn segment(&self, name: &str) -> Option<&Segment> {
        self.segments.iter().find(|segment| segment.name == name)
    }

    /// The image's base address: `__TEXT`'s.
    pub fn base(&self) -> u64 {
        self.segment("__TEXT").map_or(0, |segment| segment.vmaddr)
    }

    /// The file offset of `address`, through the segment holding it.
    pub fn file_offset(&self, address: u64) -> Option<u64> {
        let segment = (self.segments.iter())
            .find(|segment| address >= segment.vmaddr && address < segment.vmaddr + segment.filesize)?;
        Some(segment.fileoff + (address - segment.vmaddr))
    }

    /// Read `len` bytes at file offset `at`.
    pub fn read_at(file: &File, at: u64, len: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0; len];
        read_exact_at(file, &mut bytes, at).ok()?;
        Some(bytes)
    }
}

#[cfg(not(unix))]
pub fn read_ahead(_file: &std::fs::File, _ranges: &[(u64, u64)]) {}

/// Fill `bytes` from file offset `at`.
#[cfg(unix)]
pub(crate) fn read_exact_at(file: &File, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    file.read_exact_at(bytes, at)
}

/// Fill `bytes` from file offset `at`.
#[cfg(windows)]
pub fn read_exact_at(file: &File, mut bytes: &mut [u8], mut at: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt as _;
    while !bytes.is_empty() {
        match file.seek_read(bytes, at) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                bytes = &mut bytes[n..];
                at += n as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Ask the system to read the file's `ranges` (offset, length) into its
/// cache in the background. A large output's pages often leave the cache
/// soon after the link that wrote them, and a patch reading them one by
/// one would wait on each.
#[cfg(unix)]
pub fn read_ahead(file: &std::fs::File, ranges: &[(u64, u64)]) {
    use std::os::fd::AsRawFd as _;
    for &(offset, len) in ranges {
        let (Ok(offset), Ok(len)) = (i64::try_from(offset), i32::try_from(len.min(1 << 30))) else {
            continue;
        };
        #[cfg(target_vendor = "apple")]
        {
            let advice = libc::radvisory { ra_offset: offset, ra_count: len };
            // SAFETY: an advisory read of an open file; it changes nothing.
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_RDADVISE, &advice) };
        }
        #[cfg(not(target_vendor = "apple"))]
        {
            // SAFETY: as above.
            unsafe { libc::posix_fadvise(file.as_raw_fd(), offset, i64::from(len), libc::POSIX_FADV_WILLNEED) };
        }
    }
}
