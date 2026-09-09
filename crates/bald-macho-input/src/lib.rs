//! Parsing of Mach-O 64-bit relocatable object files (arm64 / x86-64).
//!
//! We read the whole object into memory and index its segments' sections,
//! symbol table (nlist_64 + string table) and per-section relocation arrays.
//! Mach-O objects carry a single anonymous `LC_SEGMENT_64` holding every
//! section; we flatten that into one section list.

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use std::path::Path;

use bald_macho::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26,
    ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_SUBTRACTOR,
    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED,
    CPU_TYPE_ARM64, DyldInfoCommand, DylibCommand, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_ID_DYLIB,
    LC_LINKER_OPTIMIZATION_HINT, LC_LINKER_OPTION, LC_SEGMENT_64, LC_SYMTAB, LOH_ARM64_ADRP_ADD,
    LOH_ARM64_ADRP_ADD_LDR, LOH_ARM64_ADRP_ADD_STR, LOH_ARM64_ADRP_ADRP, LOH_ARM64_ADRP_LDR,
    LOH_ARM64_ADRP_LDR_GOT, LOH_ARM64_ADRP_LDR_GOT_LDR, LOH_ARM64_ADRP_LDR_GOT_STR,
    LinkeditDataCommand, LoadCommand, MH_DYLIB, MH_MAGIC_64, MH_OBJECT, MachHeader64, N_INDR,
    Nlist64, RelocationInfo, S_ATTR_PURE_INSTRUCTIONS, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL,
    SECTION_TYPE, Section64, SegmentCommand64, SymtabCommand, X86_64_RELOC_BRANCH,
    X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD, X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1,
    X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4, X86_64_RELOC_TLV, name16,
};
use bald_macho_fat::{fat_slice, is_fat};
use bald_macho_ids::InputSectionId;

mod archive;
pub use archive::{ArchiveSymbols, scan_archive_symbols};

/// Read a fixed-size Pod struct at `off`, bounds-checked. A malformed object
/// can point any load-command field anywhere, so every structured read from the
/// file goes through here rather than a raw `data[off..off+N]` slice (which
/// would panic on out-of-range input instead of erroring).
fn read_at<T: bytemuck::Pod>(data: &[u8], off: usize, what: &str) -> Result<T> {
    bald_binary_read::pod(data, off)
        .with_context(|| format!("{what}: read past end of Mach-O object"))
}

/// Validate that `count` records of `size` bytes starting at `off` fit in the
/// file, returning the exclusive end offset. Guards both out-of-range reads and
/// the `Vec::with_capacity` that would otherwise abort on a huge count.
fn array_bounds(data: &[u8], off: usize, count: usize, size: usize, what: &str) -> Result<usize> {
    bald_binary_read::array_end(data, off, count, size)
        .with_context(|| format!("{what}: array out of range in Mach-O object"))
}

fn validate_string_table(name: &str, table: &[u8], what: &str) -> Result<()> {
    // Mach-O defines n_strx == 0 to mean the empty name; it does not require
    // byte zero of the table itself to be NUL. In particular, current
    // Homebrew libz3 dylibs put padding there and are accepted by both
    // Apple's and LLVM's Mach-O readers. The final NUL is still required so
    // every in-range nonzero index has a bounded terminator.
    if table.last() != Some(&0) {
        bail!("{name}: {what} must end with a NUL byte");
    }
    Ok(())
}

fn relocation_write_width(is_arm64: bool, relocation: RelocationInfo) -> Result<u64> {
    // The two-bit Mach-O length field encodes exactly 1, 2, 4, or 8 bytes.
    let declared = relocation.field_width() as u64;
    let required = if is_arm64 {
        match relocation.r_type() {
            ARM64_RELOC_ADDEND => return Ok(0),
            ARM64_RELOC_AUTHENTICATED_POINTER => 8,
            ARM64_RELOC_BRANCH26
            | ARM64_RELOC_PAGE21
            | ARM64_RELOC_PAGEOFF12
            | ARM64_RELOC_GOT_LOAD_PAGE21
            | ARM64_RELOC_GOT_LOAD_PAGEOFF12
            | ARM64_RELOC_TLVP_LOAD_PAGE21
            | ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => 4,
            ARM64_RELOC_POINTER_TO_GOT => {
                if relocation.pcrel() {
                    4
                } else {
                    8
                }
            }
            ARM64_RELOC_SUBTRACTOR if matches!(declared, 4 | 8) => declared,
            ARM64_RELOC_SUBTRACTOR => {
                return Err(bald_error::unsupported(format!(
                    "ARM64 SUBTRACTOR width {declared} is unsupported"
                )));
            }
            _ => declared,
        }
    } else {
        match relocation.r_type() {
            X86_64_RELOC_BRANCH
            | X86_64_RELOC_SIGNED
            | X86_64_RELOC_SIGNED_1
            | X86_64_RELOC_SIGNED_2
            | X86_64_RELOC_SIGNED_4
            | X86_64_RELOC_GOT
            | X86_64_RELOC_GOT_LOAD
            | X86_64_RELOC_TLV => 4,
            _ => declared,
        }
    };
    if declared != required {
        bail!(
            "relocation type {} declares a {declared}-byte field but requires {required} bytes",
            relocation.r_type()
        );
    }
    Ok(required)
}

fn validate_relocation_pair(
    name: &str,
    is_arm64: bool,
    relocs: &[RelocationInfo],
    index: usize,
) -> Result<()> {
    let relocation = relocs[index];
    let addend = is_arm64 && relocation.r_type() == ARM64_RELOC_ADDEND;
    let subtractor = if is_arm64 {
        relocation.r_type() == ARM64_RELOC_SUBTRACTOR
    } else {
        relocation.r_type() == bald_macho::X86_64_RELOC_SUBTRACTOR
    };
    if !addend && !subtractor {
        return Ok(());
    }
    let Some(next) = relocs.get(index + 1) else {
        bail!("{name}: paired relocation at index {index} has no following relocation");
    };
    let valid_type = if addend {
        next.r_type() != ARM64_RELOC_ADDEND
    } else if is_arm64 {
        next.r_type() == ARM64_RELOC_UNSIGNED
    } else {
        next.r_type() == bald_macho::X86_64_RELOC_UNSIGNED
    };
    if !valid_type
        || next.r_address != relocation.r_address
        || (subtractor && next.field_width() != relocation.field_width())
    {
        bail!("{name}: invalid paired relocation at index {index}");
    }
    Ok(())
}

pub struct MachoSection {
    pub segname: String,
    pub sectname: String,
    /// Address assigned by the assembler within the object (used to resolve
    /// section-relative symbol values and local relocation targets).
    pub addr: u64,
    pub size: u64,
    /// File offset of the section's bytes (0 and no bytes for zerofill/bss).
    pub offset: u32,
    /// Alignment as a power-of-two exponent (e.g. 4 ⇒ 16-byte).
    pub align_pow2: u32,
    pub flags: u32,
    pub relocs: Vec<RelocationInfo>,
    /// Bytes that REPLACE the object's own, when the linker has rewritten the
    /// section. `__eh_frame` pruning is the only user: dropping the FDEs of
    /// stripped functions changes the contents, not just which of them are
    /// used, so the section can no longer be a window onto the input file.
    pub rewritten: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug)]
pub struct MachoLoh {
    pub kind: u8,
    pub args: [u64; 3],
}

impl MachoSection {
    pub fn sect_type(&self) -> u32 {
        self.flags & SECTION_TYPE
    }
    pub fn is_zerofill(&self) -> bool {
        matches!(self.sect_type(), S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL)
    }
    pub fn is_code(&self) -> bool {
        self.flags & S_ATTR_PURE_INSTRUCTIONS != 0
    }
}

pub struct MachoObject<'link> {
    pub name: String,
    /// The object's bytes, borrowed from this link's input storage.
    ///
    /// Owning a `Vec` here meant a full copy of every input — `fs::read` per
    /// object, which was most of what made parsing 79% of a Mach-O link. The
    /// bytes now come from `mmap_input` (which reads small files straight
    /// into a thread-local arena and maps larger ones) or, for an archive
    /// member, are a subslice of the archive's own mapping.
    pub data: &'link [u8],
    pub cputype: i32,
    /// Distinguishes arm64e from plain arm64, which changes the pointer
    /// format the image must use.
    pub cpusubtype: i32,
    /// mach_header_64.flags. `MH_SUBSECTIONS_VIA_SYMBOLS` is the one that
    /// matters: it is the compiler's promise that every symbol in a section
    /// starts an independently-relocatable subsection, which is what makes
    /// splitting `__text` into per-function atoms legal.
    pub flags: u32,
    pub sections: Vec<MachoSection>,
    pub symbols: Vec<Nlist64>,
    sym_name_lens: Vec<u32>,
    /// Computed with name lengths during parsing, reused before input symbol
    /// names are rewritten. Parallel to the original symbol table.
    sym_name_hashes: Vec<u64>,
    /// Arguments from this object's `LC_LINKER_OPTION` commands, one Vec per
    /// command (`["-lswiftCore"]`, or `["-framework", "IOKit"]`).
    ///
    /// Swift depends on these entirely: `swiftc` names only `-lswiftCore` on
    /// the link line and expects the linker to pull the rest from the
    /// objects. Ignoring them left every Swift program with undefined
    /// `__swift_FORCE_LOAD_$_*` symbols.
    pub linker_options: Vec<Vec<String>>,
    /// ARM64 linker optimization hints. Arguments are instruction addresses
    /// in the object's section-address space.
    pub optimization_hints: Vec<MachoLoh>,
    /// Which section each symbol is defined in, 0-based, parallel to
    /// `symbols`. Meaningful only where `is_defined_sect()`.
    ///
    /// Not read off `n_sect`, which is a BYTE. Splitting `__text` into atoms
    /// for `--icf` routinely gives an object more than 255 sections, and the
    /// on-disk field cannot count that high — it would wrap and point symbols
    /// at unrelated atoms. This is the linker's own numbering, and the only
    /// one anything downstream should use.
    pub sym_sect: Vec<InputSectionId>,
    /// Symbol string table (the LC_SYMTAB stroff blob).
    pub strtab_off: usize,
    pub strtab_len: usize,
}

impl MachoObject<'_> {
    /// As with cached name lengths, existing symbols must retain their parsed
    /// names. Copied or appended symbol records fall back to hashing the bytes.
    pub fn sym_name_hashed(&self, sym: &Nlist64) -> (&[u8], u64) {
        let bytes = self.sym_name(sym);
        let width = std::mem::size_of::<Nlist64>();
        let offset = (sym as *const Nlist64 as usize).wrapping_sub(self.symbols.as_ptr() as usize);
        let hash = offset
            .is_multiple_of(width)
            .then(|| self.sym_name_hashes.get(offset / width).copied())
            .flatten()
            .unwrap_or_else(|| bald_macho_names::name_hash(bytes));
        (bytes, hash)
    }

    pub fn sym_name(&self, sym: &Nlist64) -> &[u8] {
        let base = self.strtab_off + sym.n_strx as usize;
        if sym.n_strx == 0 || base >= self.strtab_off + self.strtab_len {
            return b"";
        }
        let rest = &self.data[base..self.strtab_off + self.strtab_len];
        let symbol_size = std::mem::size_of::<Nlist64>();
        let symbol_offset =
            (sym as *const Nlist64 as usize).wrapping_sub(self.symbols.as_ptr() as usize);
        let end = if symbol_offset.is_multiple_of(symbol_size) {
            self.sym_name_lens
                .get(symbol_offset / symbol_size)
                .copied()
                .map(|len| len as usize)
                .unwrap_or_else(|| memchr::memchr(0, rest).unwrap_or(rest.len()))
        } else {
            memchr::memchr(0, rest).unwrap_or(rest.len())
        };
        &rest[..end]
    }

    /// Raw bytes of a section (empty for zerofill).
    pub fn section_bytes<'a>(&'a self, sec: &'a MachoSection) -> &'a [u8] {
        if let Some(b) = &sec.rewritten {
            return b;
        }
        if sec.is_zerofill() || sec.size == 0 {
            return &[];
        }
        let start = sec.offset as usize;
        // Parsing rejected non-zerofill sections whose size does not fit the
        // host or whose complete byte range lies outside the input.
        let size = sec.size as usize;
        debug_assert_eq!(size as u64, sec.size);
        &self.data[start..start + size]
    }
}

/// Detect whether a byte slice begins with a 64-bit Mach-O magic.
pub fn is_macho(data: &[u8]) -> bool {
    bald_binary_read::read_u32_le(data, 0) == Some(MH_MAGIC_64)
}

// --- universal ("fat") files ------------------------------------------------
//
// Apple ships SDK libraries as universal files: a header indexing one slice
// per architecture, each slice a complete Mach-O image OR a complete ar
// archive at a byte offset. `libclang_rt.osx.a` is five slices (i386,
// x86_64, x86_64h, arm64, arm64e) of ar archive, and a macOS C++ link pulls
// it in through the driver — so without this a driver-run link fails on a
// file the real linker takes.
//
// The index is BIG-endian whatever the slices are, which is the one thing
// that makes it easy to misread on a little-endian host.

/// The Mach-O filetype of a byte slice (0 if not a 64-bit Mach-O).
pub fn filetype(data: &[u8]) -> u32 {
    if !is_macho(data) || data.len() < 32 {
        return 0;
    }
    // pod_read_unaligned, not from_bytes: a slice of a universal file
    // starts wherever that file's index says, so `data` is no longer
    // guaranteed to be the head of a page-aligned mapping — and
    // from_bytes PANICS on a slice not aligned to the header's 4 bytes.
    let hdr: MachHeader64 = bytemuck::pod_read_unaligned(&data[..32]);
    hdr.filetype
}

/// A shared library on the link line: its install name (recorded as an
/// `LC_LOAD_DYLIB` dependency) and the set of symbols it exports.
pub struct MachoDylib {
    pub install_name: String,
    pub exports: Vec<Vec<u8>>,
    /// `reexported-libraries` from a text stub: install names whose exports
    /// this library republishes as its own.
    ///
    /// Following these is not optional. `Foundation.tbd` declares barely any
    /// Objective-C classes itself — `NSArray`, `NSData`, `NSDictionary` and
    /// most of the rest live in `CoreFoundation.tbd`, which Foundation
    /// re-exports — so a link that stops at the first stub cannot resolve
    /// `_OBJC_CLASS_$_NSArray` and no Objective-C program links.
    pub reexported: Vec<String>,
    /// The dependency's own LC_ID_DYLIB versions, packed. A client records
    /// these in its LC_LOAD_DYLIB, and dyld refuses at load time to satisfy
    /// it with a library whose compatibility version is LOWER. Hardcoding
    /// 1.0.0 here defeats that check silently.
    pub compatibility_version: u32,
    pub current_version: u32,
}

/// A dotted-decimal version (`3`, `1.2`, `1.2.3`) as Mach-O packs it: 16 bits
/// of major, 8 each of minor and patch.
fn parse_dotted(v: &str) -> Option<u32> {
    let mut it = v.trim().split('.');
    let major: u32 = it.next()?.trim().parse().ok()?;
    let minor: u32 = it.next().map_or(Ok(0), |t| t.trim().parse()).ok()?;
    let patch: u32 = it.next().map_or(Ok(0), |t| t.trim().parse()).ok()?;
    if major > 0xffff || minor > 0xff || patch > 0xff {
        return None;
    }
    Some((major << 16) | (minor << 8) | patch)
}

pub fn parse_dylib(path: &Path, cputype: i32) -> bald_error::Result<MachoDylib> {
    parse_dylib_impl(path, cputype).with_kind(ErrorKind::MalformedInput)
}

fn parse_dylib_impl(path: &Path, cputype: i32) -> Result<MachoDylib> {
    let whole = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let name = path.display().to_string();
    parse_dylib_bytes_impl(&name, &whole, cputype)
}

pub fn parse_dylib_bytes(name: &str, whole: &[u8], cputype: i32) -> bald_error::Result<MachoDylib> {
    parse_dylib_bytes_impl(name, whole, cputype).with_kind(ErrorKind::MalformedInput)
}

fn parse_dylib_bytes_impl(name: &str, whole: &[u8], cputype: i32) -> Result<MachoDylib> {
    let data = if is_fat(whole) {
        fat_slice(name, whole, cputype)?
    } else {
        whole
    };
    if filetype(data) != MH_DYLIB {
        bail!("{name}: not a Mach-O dylib");
    }
    // pod_read_unaligned, not from_bytes: a slice of a universal file
    // starts wherever that file's index says, so `data` is no longer
    // guaranteed to be the head of a page-aligned mapping — and
    // from_bytes PANICS on a slice not aligned to the header's 4 bytes.
    let hdr: MachHeader64 = bytemuck::pod_read_unaligned(&data[..32]);
    let mut install_name = name.to_string();
    let mut reexported = Vec::new();
    let mut compatibility_version = 0x1_0000u32;
    let mut current_version = 0x1_0000u32;
    let mut exports: Vec<Vec<u8>> = Vec::new();
    let mut symtab: Option<(usize, usize, usize, usize)> = None; // symoff,nsyms,stroff,strsize

    let mut off = 32usize;
    for _ in 0..hdr.ncmds {
        if off + 8 > data.len() {
            bail!("{name}: truncated load commands");
        }
        let lc: LoadCommand = read_at(data, off, "load command")?;
        let cmdsize = lc.cmdsize as usize;
        if cmdsize < 8 || off + cmdsize > data.len() {
            bail!("{name}: bad load command size");
        }
        match lc.cmd {
            LC_ID_DYLIB | bald_macho::LC_REEXPORT_DYLIB => {
                let dc: DylibCommand = read_at(data, off, "LC_ID_DYLIB")?;
                if lc.cmd == LC_ID_DYLIB {
                    compatibility_version = dc.compatibility_version;
                    current_version = dc.current_version;
                }
                let command_end = off + cmdsize;
                let nstart = off
                    .checked_add(dc.name_off as usize)
                    .filter(|&start| start >= off && start < command_end)
                    .with_context(|| format!("{name}: bad LC_ID_DYLIB name offset"))?;
                let rest = &data[nstart..command_end];
                let end = rest
                    .iter()
                    .position(|&byte| byte == 0)
                    .with_context(|| format!("{name}: unterminated LC_ID_DYLIB name"))?;
                let dylib_name = std::str::from_utf8(&rest[..end])
                    .with_context(|| format!("{name}: LC_ID_DYLIB name is not UTF-8"))?
                    .to_owned();
                if lc.cmd == LC_ID_DYLIB {
                    install_name = dylib_name;
                } else {
                    reexported.push(dylib_name);
                }
            }
            LC_DYLD_INFO_ONLY | LC_DYLD_INFO => {
                let di: DyldInfoCommand = read_at(data, off, "LC_DYLD_INFO")?;
                if di.export_size > 0 {
                    let s = di.export_off as usize;
                    let e = array_bounds(data, s, di.export_size as usize, 1, "export trie")?;
                    exports.extend(
                        decode_export_trie(&data[s..e])
                            .with_context(|| format!("{name}: malformed export trie"))?,
                    );
                }
            }
            LC_SYMTAB => {
                let st: SymtabCommand = read_at(data, off, "LC_SYMTAB")?;
                symtab = Some((
                    st.symoff as usize,
                    st.nsyms as usize,
                    st.stroff as usize,
                    st.strsize as usize,
                ));
            }
            _ => {}
        }
        off += cmdsize;
    }

    // If the export trie was empty, fall back to external-defined symtab
    // entries (e.g. a stripped-info dylib).
    if let Some((symoff, nsyms, stroff, strsize)) = symtab.filter(|_| exports.is_empty()) {
        array_bounds(data, symoff, nsyms, 16, "dylib symbol table")?;
        let strtab_end = array_bounds(data, stroff, strsize, 1, "dylib string table")?;
        let strtab = &data[stroff..strtab_end];
        validate_string_table(name, strtab, "dylib string table")?;
        for i in 0..nsyms {
            let sym: Nlist64 = read_at(data, symoff + i * 16, "dylib symbol")?;
            if sym.n_strx as usize >= strtab.len() {
                let offset = sym.n_strx;
                bail!("{name}: dylib symbol {i} name offset {offset} is outside its string table");
            }
            if sym.is_stab() || !sym.is_ext() || !sym.is_defined_sect() {
                continue;
            }
            if sym.n_strx == 0 {
                bail!("{name}: exported dylib symbol {i} has an empty name");
            }
            let base = stroff + sym.n_strx as usize;
            let rest = &data[base..strtab_end];
            let end = rest.iter().position(|&b| b == 0).unwrap();
            exports.push(rest[..end].to_vec());
        }
    }

    Ok(MachoDylib {
        install_name,
        exports,
        reexported,
        compatibility_version,
        current_version,
    })
}

/// Walk an export trie, collecting the full exported symbol names.
fn decode_export_trie(blob: &[u8]) -> Result<Vec<Vec<u8>>> {
    fn read_uleb(blob: &[u8], pos: &mut usize) -> Result<u64> {
        bald_binary_read::read_uleb128(blob, pos).map_err(|error| match error {
            bald_binary_read::Leb128Error::Truncated => anyhow::anyhow!("truncated ULEB"),
            _ => anyhow::anyhow!("overflowing ULEB"),
        })
    }

    fn walk(
        blob: &[u8],
        node: usize,
        prefix: &mut Vec<u8>,
        out: &mut Vec<Vec<u8>>,
        visited: &mut [bool],
        depth: usize,
    ) -> Result<()> {
        if depth > 4096 {
            bail!("export trie exceeds maximum depth");
        }
        let Some(was_visited) = visited.get_mut(node) else {
            bail!("export-trie child offset {node:#x} is out of range");
        };
        if *was_visited {
            bail!("export trie contains a cycle or shared child at {node:#x}");
        }
        *was_visited = true;

        let mut pos = node;
        let term_size = usize::try_from(read_uleb(blob, &mut pos)?)
            .context("export-trie terminal size exceeds memory")?;
        let after_term = pos
            .checked_add(term_size)
            .filter(|&after_term| after_term <= blob.len())
            .context("export-trie terminal extends past end of data")?;
        if term_size > 0 {
            // A full name ends here (skip re-exports for now, which carry a
            // different flags encoding; a plain export is enough for imports).
            out.push(prefix.to_vec());
        }
        let mut p = after_term;
        let child_count = *blob
            .get(p)
            .context("export-trie node is missing its child count")?;
        p += 1;
        for _ in 0..child_count {
            // Edge substring (NUL-terminated), then child node offset (ULEB).
            let start = p;
            let edge_len =
                memchr::memchr(0, &blob[start..]).context("unterminated export-trie edge")?;
            p = start + edge_len;
            let prefix_len = prefix.len();
            prefix.extend_from_slice(&blob[start..p]);
            p += 1; // skip NUL
            let child = usize::try_from(read_uleb(blob, &mut p)?)
                .context("export-trie child offset exceeds memory")?;
            walk(blob, child, prefix, out, visited, depth + 1)?;
            prefix.truncate(prefix_len);
        }
        Ok(())
    }

    let mut out = Vec::new();
    let mut prefix = Vec::new();
    let mut visited = vec![false; blob.len()];
    walk(blob, 0, &mut prefix, &mut out, &mut visited, 0)?;
    Ok(out)
}

// NOTE: there is no `parse(path)` here on purpose. Mapping policy — mmap
// versus a staged read, and who keeps the bytes alive — belongs to the
// driver, which already owns it for every other input kind; this crate only
// turns bytes into a MachoObject.

pub fn parse_bytes(name: String, data: &[u8]) -> bald_error::Result<MachoObject<'_>> {
    parse_bytes_impl(name, data).with_kind(ErrorKind::MalformedInput)
}

fn parse_bytes_impl(name: String, data: &[u8]) -> Result<MachoObject<'_>> {
    if !is_macho(data) || data.len() < 32 {
        bail!("{name}: not a 64-bit Mach-O object");
    }
    // pod_read_unaligned, not from_bytes: a slice of a universal file
    // starts wherever that file's index says, so `data` is no longer
    // guaranteed to be the head of a page-aligned mapping — and
    // from_bytes PANICS on a slice not aligned to the header's 4 bytes.
    let hdr: MachHeader64 = bytemuck::pod_read_unaligned(&data[..32]);
    if hdr.filetype != MH_OBJECT {
        bail!(
            "{name}: not a Mach-O relocatable object (filetype {})",
            hdr.filetype
        );
    }

    let mut sections: Vec<MachoSection> = Vec::new();
    let mut linker_options: Vec<Vec<String>> = Vec::new();
    let mut optimization_hints: Vec<MachoLoh> = Vec::new();
    let mut symbols: Vec<Nlist64> = Vec::new();
    let mut strtab_off = 0usize;
    let mut strtab_len = 0usize;
    let mut has_symtab = false;

    let mut off = 32usize; // past the header
    for _ in 0..hdr.ncmds {
        if off + 8 > data.len() {
            bail!("{name}: truncated load commands");
        }
        let lc: LoadCommand = read_at(data, off, "load command")?;
        let cmdsize = lc.cmdsize as usize;
        if cmdsize < 8 || off + cmdsize > data.len() {
            bail!("{name}: bad load command size");
        }
        match lc.cmd {
            LC_SEGMENT_64 => {
                let seg: SegmentCommand64 = read_at(data, off, "LC_SEGMENT_64")?;
                let mut so = off + 72;
                for _ in 0..seg.nsects {
                    let sc: Section64 = read_at(data, so, "Mach-O section header")?;
                    let nreloc = sc.nreloc as usize;
                    let ro = sc.reloff as usize;
                    array_bounds(data, ro, nreloc, 8, "relocations")?;
                    let mut relocs = Vec::with_capacity(nreloc);
                    for k in 0..nreloc {
                        relocs.push(read_at::<RelocationInfo>(data, ro + k * 8, "relocation")?);
                    }
                    // A non-zerofill section's bytes must lie within the file so
                    // section_bytes() can slice them without a bounds check.
                    let zerofill = matches!(
                        sc.flags & SECTION_TYPE,
                        S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
                    );
                    if !zerofill && sc.size != 0 {
                        let size = usize::try_from(sc.size)
                            .with_context(|| format!("{name}: section size exceeds memory"))?;
                        array_bounds(data, sc.offset as usize, size, 1, "section data")?;
                    }
                    let segname = name16(&sc.segname)
                        .with_context(|| format!("{name}: section has a non-UTF-8 segment name"))?;
                    let sectname = name16(&sc.sectname)
                        .with_context(|| format!("{name}: section has a non-UTF-8 section name"))?;
                    sections.push(MachoSection {
                        segname: segname.to_string(),
                        sectname: sectname.to_string(),
                        addr: sc.addr,
                        size: sc.size,
                        offset: sc.offset,
                        // Clamp the alignment exponent: a bogus value (e.g. 63)
                        // makes `1 << align` overflow the layout's align_up math.
                        // 15 (32 KiB) is already beyond any real section.
                        align_pow2: sc.align.min(15),
                        flags: sc.flags,
                        relocs,
                        rewritten: None,
                    });
                    so += 80;
                }
            }
            LC_LINKER_OPTION => {
                // count, then that many NUL-terminated strings, padded to
                // cmdsize. Bounds come from cmdsize, which was checked above.
                let n = read_at::<u32>(data, off + 8, "LC_LINKER_OPTION count")? as usize;
                if n > 64 {
                    bail!("{name}: LC_LINKER_OPTION contains too many arguments ({n})");
                }
                let mut p = off + 12;
                let end = off + cmdsize;
                let mut args = Vec::with_capacity(n.min(16));
                for _ in 0..n {
                    if p >= end {
                        bail!("{name}: truncated LC_LINKER_OPTION arguments");
                    }
                    let rest = &data[p..end];
                    let len = rest.iter().position(|&byte| byte == 0).with_context(|| {
                        format!("{name}: unterminated LC_LINKER_OPTION argument")
                    })?;
                    args.push(
                        std::str::from_utf8(&rest[..len])
                            .with_context(|| {
                                format!("{name}: LC_LINKER_OPTION argument is not UTF-8")
                            })?
                            .to_owned(),
                    );
                    p += len + 1;
                }
                if !args.is_empty() {
                    linker_options.push(args);
                }
            }
            LC_LINKER_OPTIMIZATION_HINT => {
                let command: LinkeditDataCommand =
                    read_at(data, off, "LC_LINKER_OPTIMIZATION_HINT")?;
                let start = command.dataoff as usize;
                let end = array_bounds(
                    data,
                    start,
                    command.datasize as usize,
                    1,
                    "linker optimization hints",
                )?;
                let mut pos = start;
                let read_uleb = |pos: &mut usize| -> Result<u64> {
                    use bald_binary_read::Leb128Error;

                    bald_binary_read::read_uleb128(&data[..end], pos).map_err(|error| {
                        match error {
                            Leb128Error::Truncated => {
                                anyhow::anyhow!("truncated ULEB in linker optimization hints")
                            }
                            // The old decoder checked the command boundary before
                            // inspecting an eleventh byte. Preserve its diagnostic.
                            Leb128Error::TooLong if *pos == end => {
                                anyhow::anyhow!("truncated ULEB in linker optimization hints")
                            }
                            Leb128Error::Overflow | Leb128Error::TooLong => {
                                anyhow::anyhow!("overflowing ULEB in linker optimization hints")
                            }
                        }
                    })
                };
                while pos < end {
                    let kind = read_uleb(&mut pos)?;
                    if kind == 0 {
                        break;
                    }
                    let count = read_uleb(&mut pos)?;
                    if count > 64 {
                        bail!("too many arguments in linker optimization hint");
                    }
                    let count = count as usize;
                    let mut args = [0u64; 3];
                    for index in 0..count {
                        let value = read_uleb(&mut pos)?;
                        if index < args.len() {
                            args[index] = value;
                        }
                    }
                    let Ok(kind) = u8::try_from(kind) else {
                        continue;
                    };
                    let expected = match kind {
                        LOH_ARM64_ADRP_ADRP
                        | LOH_ARM64_ADRP_LDR
                        | LOH_ARM64_ADRP_ADD
                        | LOH_ARM64_ADRP_LDR_GOT => 2,
                        LOH_ARM64_ADRP_ADD_LDR
                        | LOH_ARM64_ADRP_LDR_GOT_LDR
                        | LOH_ARM64_ADRP_ADD_STR
                        | LOH_ARM64_ADRP_LDR_GOT_STR => 3,
                        _ => 0,
                    };
                    if expected != 0 && count == expected {
                        optimization_hints.push(MachoLoh { kind, args });
                    }
                }
            }
            LC_SYMTAB => {
                let st: SymtabCommand = read_at(data, off, "LC_SYMTAB")?;
                let nsyms = st.nsyms as usize;
                let sy = st.symoff as usize;
                array_bounds(data, sy, nsyms, 16, "symbol table")?;
                symbols.reserve(nsyms);
                for k in 0..nsyms {
                    symbols.push(read_at::<Nlist64>(data, sy + k * 16, "symbol")?);
                }
                strtab_off = st.stroff as usize;
                strtab_len = st.strsize as usize;
                // The string table must lie within the file; sym_name indexes it.
                array_bounds(data, strtab_off, strtab_len, 1, "string table")?;
                has_symtab = true;
            }
            _ => {}
        }
        off += cmdsize;
    }

    // Relocations are validated here, once both the symbol and section tables
    // are known (their load commands can appear in either order): an extern
    // relocation's symbolnum indexes `symbols`, a non-extern one names a
    // 1-based section. The relocation-application fast paths index these
    // without bounds checks, so a malformed object must be rejected now.
    let nsyms = u32::try_from(symbols.len()).context("too many Mach-O symbols")?;
    let nsects = u32::try_from(sections.len()).context("too many Mach-O sections")?;
    if has_symtab {
        let strtab_end = strtab_off + strtab_len;
        validate_string_table(name.as_str(), &data[strtab_off..strtab_end], "string table")?;
    }
    // A symbol defined in a section names it via n_sect (1-based); the layout
    // indexes `sections`/`placements` by n_sect-1, so it must be in range.
    for (index, sym) in symbols.iter().enumerate() {
        if sym.n_strx as usize >= strtab_len {
            let offset = sym.n_strx;
            bail!("{name}: symbol {index} name offset {offset} is outside its string table");
        }
        if sym.n_type_field() == N_INDR {
            let target = usize::try_from(sym.n_value)
                .with_context(|| format!("{name}: indirect symbol {index} target is too large"))?;
            if target == 0 || target >= strtab_len {
                bail!(
                    "{name}: indirect symbol {index} target offset {} is outside its string table",
                    sym.n_value
                );
            }
        }
        if sym.is_defined_sect() && (sym.n_sect == 0 || sym.n_sect as u32 > nsects) {
            bail!("{name}: symbol section number {} out of range", sym.n_sect);
        }
    }
    let is_arm64 = hdr.cputype == CPU_TYPE_ARM64;
    for sec in &sections {
        if sec.is_zerofill() && !sec.relocs.is_empty() {
            bail!("{name}: zerofill section cannot contain relocations");
        }
        for (index, r) in sec.relocs.iter().enumerate() {
            validate_relocation_pair(&name, is_arm64, &sec.relocs, index)?;
            // Prove the complete field here. Relocation application can then
            // use direct fixed-width loads and stores without repeating a
            // bounds branch in the hot loop.
            let Some(field_start) = u64::try_from(r.r_address).ok() else {
                bail!(
                    "{name}: relocation address {:#x} outside its section",
                    r.r_address
                );
            };
            let width = relocation_write_width(is_arm64, *r)
                .with_context(|| format!("{name}: invalid relocation at {:#x}", r.r_address))?;
            if field_start
                .checked_add(width)
                .is_none_or(|field_end| field_end > sec.size)
            {
                bail!(
                    "{name}: relocation field at {:#x} exceeds its section",
                    r.r_address
                );
            }
            if r.is_extern() {
                if r.symbolnum() >= nsyms {
                    bail!(
                        "{name}: relocation symbol index {} out of range",
                        r.symbolnum()
                    );
                }
            } else if is_arm64 && r.r_type() == ARM64_RELOC_ADDEND {
                // A PSEUDO-relocation: its r_symbolnum field is a 24-bit
                // addend for the following relocation, not a symbol or section
                // index, so the range check below does not apply to it. rustc
                // emits these routinely — a real .rlib was the first input to
                // hit it, with an addend of 1560 read as a section number.
            } else if r.symbolnum() == 0 || r.symbolnum() > nsects {
                bail!(
                    "{name}: relocation section index {} out of range",
                    r.symbolnum()
                );
            }
        }
    }

    let strtab_end = strtab_off + strtab_len;
    let (sym_name_lens, sym_name_hashes) = symbols
        .iter()
        .map(|sym| {
            let base = strtab_off + sym.n_strx as usize;
            if sym.n_strx == 0 || base >= strtab_end {
                return (0, bald_macho_names::name_hash(b""));
            }
            let rest = &data[base..strtab_end];
            // LC_SYMTAB's strsize is u32, so every position in its validated
            // string-table slice is representable without another check.
            let len = memchr::memchr(0, rest).unwrap();
            (len as u32, bald_macho_names::name_hash(&rest[..len]))
        })
        .unzip();

    Ok(MachoObject {
        name,
        data,
        cputype: hdr.cputype,
        cpusubtype: hdr.cpusubtype,
        flags: hdr.flags,
        linker_options,
        optimization_hints,
        sym_sect: symbols
            .iter()
            .map(|symbol| {
                InputSectionId::from_usize_unchecked(usize::from(symbol.n_sect.saturating_sub(1)))
            })
            .collect(),
        sections,
        symbols,
        sym_name_lens,
        sym_name_hashes,
        strtab_off,
        strtab_len,
    })
}

/// Does this file look like a TAPI text stub (.tbd)?
pub fn is_tbd(data: &[u8]) -> bool {
    let head = &data[..data.len().min(64)];
    let Ok(s) = std::str::from_utf8(head) else {
        return false;
    };
    s.trim_start().starts_with("--- !tapi-tbd")
}

/// Parse a TAPI text stub (.tbd v2–v4) into the same shape as a binary
/// dylib: install name + exported symbol list. macOS SDKs ship these instead
/// of dylib binaries. `arch` (e.g. "x86_64", "arm64") filters export entries
/// to the target; None takes the union.
///
/// A .tbd may hold several YAML documents: the first is the library itself,
/// the rest are inlined re-exported libraries whose symbols the parent
/// provides — so symbols from every document count (ld64 semantics).
/// Parse a TAPI text stub, keeping only exports `keep` accepts.
///
/// libSystem.tbd carries ~10 400 symbols and a link references a few dozen.
/// Materialising the rest cost ~1.2 ms per link — the largest single phase
/// once input I/O was accounted for — and the cost scales with symbol count,
/// so the filter is applied HERE rather than after collecting: a rejected
/// symbol never allocates. `keep` returning true for everything reproduces
/// the old behaviour exactly.
pub fn parse_tbd(
    path: &Path,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_impl(path, arch, keep).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_impl(
    path: &Path,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text_impl::<true>(&text, arch, keep)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

pub fn parse_tbd_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_bytes_impl(path, data, arch, keep).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_bytes_impl(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    let text = std::str::from_utf8(data).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text_impl::<true>(text, arch, keep)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

pub fn parse_tbd_metadata(path: &Path, arch: Option<&str>) -> bald_error::Result<MachoDylib> {
    parse_tbd_metadata_impl(path, arch).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_metadata_impl(path: &Path, arch: Option<&str>) -> Result<MachoDylib> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text_impl::<false>(&text, arch, &|_| false)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

pub fn parse_tbd_metadata_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_metadata_bytes_impl(path, data, arch).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_metadata_bytes_impl(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
) -> Result<MachoDylib> {
    let text = std::str::from_utf8(data).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text_impl::<false>(text, arch, &|_| false)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

fn tbd_unquote(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .or_else(|| {
            value
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
        })
        .unwrap_or(value)
}

fn tbd_list(value: &str) -> impl Iterator<Item = &str> {
    let inner = value
        .trim()
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(value);
    inner
        .split(',')
        .map(tbd_unquote)
        .filter(|item| !item.is_empty())
}

fn tbd_records(text: &str) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut specials = memchr::memchr3_iter(b'[', b']', b'\n', bytes);
    std::iter::from_fn(move || {
        for offset in specials.by_ref() {
            match bytes[offset] {
                b'[' => depth += 1,
                b']' => depth = (depth - 1).max(0),
                b'\n' if depth == 0 => {
                    let record = &text[start..offset];
                    start = offset + 1;
                    return Some(record);
                }
                _ => {}
            }
        }
        if start < bytes.len() {
            let record = &text[start..];
            start = bytes.len();
            Some(record)
        } else {
            None
        }
    })
}

#[doc(hidden)]
pub fn parse_tbd_text<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_text_impl::<EXPORTS>(text, arch, keep).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_text_impl<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    // v4 targets are "<arch>-<platform>"; v2/v3 archs are bare arch names.
    let arch_matches = |entries: &str| -> bool {
        match arch {
            None => true,
            Some(a) => tbd_list(entries).any(|t| t == a || t.split('-').next() == Some(a)),
        }
    };

    let mut install_name: Option<String> = None;
    let mut embedded_install_names: Vec<String> = Vec::new();
    let mut document_install_name: Option<String> = None;
    let mut document_live = true;
    // None until the first document states one; a stub that says nothing
    // means 1.0.0, which is what ld64 records.
    let mut tbd_compat: Option<u32> = None;
    let mut tbd_current: Option<u32> = None;
    // -1 so the first `---` makes it 0: the file opens with one.
    let mut doc_index: i32 = -1;
    // Which spelling the objc-class lists use. tbd v2 wrote class names with
    // the leading underscore already attached (`_NSObject`); v3 and later
    // write them bare (`NSObject`). Stripping unconditionally is wrong for
    // any class whose name genuinely BEGINS with an underscore — Swift's
    // runtime is full of them (`_TtCs12_SwiftObject`), and turning that into
    // `_OBJC_CLASS_$_TtCs12_SwiftObject` left every Swift program with an
    // undefined symbol.
    let mut tbd_version = 4u32;
    let mut exports: Vec<Vec<u8>> = Vec::new();
    let mut reexported: Vec<String> = Vec::new();
    let mut in_exports = false; // inside an exports:/reexports: block
    // `reexported-libraries` lists LIBRARY PATHS, not symbols, so it needs
    // its own state rather than joining the exports blocks.
    let mut in_reex_libs = false;
    let mut entry_live = true; // current "- targets/archs:" entry matches

    for raw in tbd_records(text) {
        let line = raw.trim_end();
        if line.starts_with("---") {
            if let Some(name) = document_install_name.take() {
                if doc_index == 0 {
                    install_name = Some(name);
                } else if document_live {
                    embedded_install_names.push(name);
                }
            }
            in_exports = false; // new document; keep collecting symbols
            in_reex_libs = false;
            doc_index += 1;
            document_live = true;
            // `--- !tapi-tbd-v2` / `-v3`; a bare `--- !tapi-tbd` carries its
            // version in the `tbd-version:` key below.
            if let Some(v) = line.split("!tapi-tbd-v").nth(1)
                && let Ok(n) = v.trim().parse::<u32>()
            {
                tbd_version = n;
            }
            continue;
        }
        let trimmed = line.trim_start();
        let top_level = !line.starts_with(' ') && !trimmed.starts_with('-');
        if top_level {
            in_exports = matches!(trimmed, "exports:" | "reexports:");
            in_reex_libs = trimmed == "reexported-libraries:";
            if let Some(v) = trimmed.strip_prefix("tbd-version:")
                && let Ok(n) = v.trim().parse::<u32>()
            {
                tbd_version = n;
            }
            if let Some(v) = trimmed
                .strip_prefix("targets:")
                .or_else(|| trimmed.strip_prefix("archs:"))
            {
                document_live = arch_matches(v);
            }
            if let Some(v) = trimmed.strip_prefix("install-name:") {
                document_install_name = Some(tbd_unquote(v).to_string());
            }
            // A client records these in its LC_LOAD_DYLIB and dyld enforces
            // them at load time. Written dotted-decimal, and a stub may give
            // only a major ("1319").
            //
            // FIRST DOCUMENT only, not first occurrence. A .tbd holds one
            // document per library it re-exports — libSystem.tbd has dozens —
            // and its own document declares no compatibility version at all
            // while document 8 declares 0. Taking the first match anywhere
            // therefore recorded 0.0.0 for libSystem, which tells dyld to
            // accept any version of it.
            if doc_index == 0 {
                if let Some(v) = trimmed.strip_prefix("current-version:") {
                    tbd_current = parse_dotted(tbd_unquote(v));
                }
                if let Some(v) = trimmed.strip_prefix("compatibility-version:") {
                    tbd_compat = parse_dotted(tbd_unquote(v));
                }
            }
            continue;
        }
        if in_reex_libs {
            let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            if let Some((key, value)) = body.split_once(':') {
                match key.trim() {
                    "targets" | "archs" => entry_live = arch_matches(value),
                    "libraries" if entry_live => {
                        reexported.extend(tbd_list(value).map(str::to_string))
                    }
                    _ => {}
                }
            }
            continue;
        }
        if !in_exports {
            continue;
        }
        // Inside an exports block: entries start with "- "; keys may sit on
        // the same line as the dash.
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let Some((key, value)) = body.split_once(':') else {
            continue;
        };
        match key.trim() {
            "targets" | "archs" => entry_live = arch_matches(value),
            "symbols" | "weak-symbols" | "weak-def-symbols" | "thread-local-symbols"
                if entry_live && EXPORTS =>
            {
                for name in tbd_list(value) {
                    if keep(name.as_bytes()) {
                        exports.push(name.as_bytes().to_vec());
                    }
                }
            }
            "objc-classes" if entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    // Only v2 attached the underscore; later versions mean it
                    // literally (see `tbd_version`).
                    let name = if tbd_version <= 2 {
                        name.strip_prefix('_').unwrap_or(name)
                    } else {
                        name
                    };
                    for v in [
                        format!("_OBJC_CLASS_$_{name}").into_bytes(),
                        format!("_OBJC_METACLASS_$_{name}").into_bytes(),
                    ] {
                        if keep(&v) {
                            exports.push(v);
                        }
                    }
                }
            }
            "objc-ivars" if entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    let name = if tbd_version <= 2 {
                        name.strip_prefix('_').unwrap_or(name)
                    } else {
                        name
                    };
                    let v = format!("_OBJC_IVAR_$_{name}").into_bytes();
                    if keep(&v) {
                        exports.push(v);
                    }
                }
            }
            "objc-eh-types" if entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    let name = if tbd_version <= 2 {
                        name.strip_prefix('_').unwrap_or(name)
                    } else {
                        name
                    };
                    let v = format!("_OBJC_EHTYPE_$_{name}").into_bytes();
                    if keep(&v) {
                        exports.push(v);
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(name) = document_install_name {
        if doc_index <= 0 {
            install_name = Some(name);
        } else if document_live {
            embedded_install_names.push(name);
        }
    }

    reexported.retain(|name| {
        !embedded_install_names
            .iter()
            .any(|embedded| embedded == name)
    });
    let install_name =
        install_name.ok_or_else(|| anyhow::anyhow!("text stub has no install-name"))?;
    Ok(MachoDylib {
        reexported,
        install_name,
        exports,
        compatibility_version: tbd_compat.unwrap_or(0x1_0000),
        current_version: tbd_current.unwrap_or(0x1_0000),
    })
}

#[cfg(test)]
mod optimization_hint_tests {
    use super::*;

    fn object(payload: &[u8]) -> Vec<u8> {
        let mut bytes: Vec<u8> = [
            MH_MAGIC_64,
            CPU_TYPE_ARM64 as u32,
            0,
            MH_OBJECT,
            1,
            16,
            0,
            0,
            LC_LINKER_OPTIMIZATION_HINT,
            16,
            48,
            payload.len() as u32,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn decodes_hint_arguments_with_absolute_command_offsets() {
        let bytes = object(&[LOH_ARM64_ADRP_ADRP, 2, 0x80, 0x20, 0x84, 0x20, 0]);
        let parsed = parse_bytes("hints.o".into(), &bytes).unwrap();
        assert_eq!(parsed.optimization_hints.len(), 1);
        assert_eq!(parsed.optimization_hints[0].kind, LOH_ARM64_ADRP_ADRP);
        assert_eq!(parsed.optimization_hints[0].args, [4096, 4100, 0]);
    }

    #[test]
    fn malformed_hints_preserve_boundary_and_overflow_diagnostics() {
        for (payload, reason) in [
            (&[0x80][..], "truncated"),
            (&[0x80; 10][..], "truncated"),
            (&[0x80; 11][..], "overflowing"),
            (
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 2][..],
                "overflowing",
            ),
        ] {
            let mut bytes = object(payload);
            // Bytes outside the command's payload cannot terminate its ULEB.
            bytes.push(0);
            let error = match parse_bytes("hints.o".into(), &bytes) {
                Ok(_) => panic!("malformed hint was accepted"),
                Err(error) => error,
            };
            assert_eq!(
                error.to_string(),
                format!("{reason} ULEB in linker optimization hints")
            );
        }
    }
}

#[cfg(test)]
mod export_trie_tests {
    use super::decode_export_trie;

    #[test]
    fn decodes_export_names() {
        // Root: one `_foo` edge to a terminal leaf at offset 8.
        let blob = [0, 1, b'_', b'f', b'o', b'o', 0, 8, 2, 0, 1, 0];
        assert_eq!(decode_export_trie(&blob).unwrap(), [b"_foo".to_vec()]);
    }

    #[test]
    fn rejects_truncated_uleb() {
        assert!(decode_export_trie(&[0x80]).is_err());
    }

    #[test]
    fn rejects_overflowing_uleb() {
        assert!(decode_export_trie(&[0x81; 11]).is_err());
    }

    #[test]
    fn rejects_unterminated_edge() {
        assert!(decode_export_trie(&[0, 1, b'x']).is_err());
    }

    #[test]
    fn rejects_cycles() {
        assert!(decode_export_trie(&[0, 1, b'x', 0, 0]).is_err());
    }
}
