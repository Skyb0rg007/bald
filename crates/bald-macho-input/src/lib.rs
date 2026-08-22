//! Parsing of Mach-O 64-bit relocatable object files (arm64 / x86-64).
//!
//! We read the whole object into memory and index its segments' sections,
//! symbol table (nlist_64 + string table) and per-section relocation arrays.
//! Mach-O objects carry a single anonymous `LC_SEGMENT_64` holding every
//! section; we flatten that into one section list.

use anyhow::{Context, Result, bail};
use std::path::Path;

use bald_macho::*;

/// Read a fixed-size Pod struct at `off`, bounds-checked. A malformed object
/// can point any load-command field anywhere, so every structured read from the
/// file goes through here rather than a raw `data[off..off+N]` slice (which
/// would panic on out-of-range input instead of erroring).
fn read_at<T: bytemuck::Pod>(data: &[u8], off: usize, what: &str) -> Result<T> {
    let end = off
        .checked_add(std::mem::size_of::<T>())
        .filter(|&e| e <= data.len())
        .with_context(|| format!("{what}: read past end of Mach-O object"))?;
    // pod_read_unaligned (not from_bytes): a malformed object can place a
    // structure at any offset, and from_bytes panics on a misaligned slice.
    Ok(bytemuck::pod_read_unaligned(&data[off..end]))
}

/// Validate that `count` records of `size` bytes starting at `off` fit in the
/// file, returning the exclusive end offset. Guards both out-of-range reads and
/// the `Vec::with_capacity` that would otherwise abort on a huge count.
fn array_bounds(data: &[u8], off: usize, count: usize, size: usize, what: &str) -> Result<usize> {
    count
        .checked_mul(size)
        .and_then(|n| off.checked_add(n))
        .filter(|&e| e <= data.len())
        .with_context(|| format!("{what}: array out of range in Mach-O object"))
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
    #[allow(dead_code)] // part of the section API; used as the backend grows
    pub fn is_code(&self) -> bool {
        self.flags & S_ATTR_PURE_INSTRUCTIONS != 0
    }
}

pub struct MachoObject {
    pub name: String,
    /// The object's bytes, BORROWED for the life of the process.
    ///
    /// Owning a `Vec` here meant a full copy of every input — `fs::read` per
    /// object, which was most of what made parsing 79% of a Mach-O link. The
    /// bytes now come from `mmap_input` (which reads small files straight
    /// into a thread-local arena and maps larger ones) or, for an archive
    /// member, are a subslice of the archive's own mapping. A linker leaks by
    /// design; nothing here outlives the process.
    pub data: &'static [u8],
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
    pub sym_sect: Vec<u32>,
    /// Symbol string table (the LC_SYMTAB stroff blob).
    pub strtab_off: usize,
    pub strtab_len: usize,
}

impl MachoObject {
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
        &self.data[start..start + sec.size as usize]
    }
}

/// Detect whether a byte slice begins with a 64-bit Mach-O magic.
pub fn is_macho(data: &[u8]) -> bool {
    data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == MH_MAGIC_64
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

pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
/// Capability bits (pointer auth, etc.) — not part of a subtype's identity.
const CPU_SUBTYPE_MASK: i32 = 0xff00_0000u32 as i32;

fn be32(data: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(read_at(data, off, "universal header")?))
}

fn be64(data: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(read_at(data, off, "universal header")?))
}

/// Does this begin with a universal-file magic?
///
/// 0xcafebabe is also the magic of a Java class file, which is why this is a
/// hint and not a verdict: everything `fat_slice` reads afterwards is
/// bounds-checked, so a misidentified file produces an error naming the file
/// rather than a panic or a wrong slice.
pub fn is_fat(data: &[u8]) -> bool {
    data.len() >= 8
        && matches!(
            u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
            FAT_MAGIC | FAT_MAGIC_64
        )
}

fn cputype_name(ct: i32) -> String {
    match ct {
        CPU_TYPE_ARM64 => "arm64".to_string(),
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        other => format!("cputype {other}"),
    }
}

/// The slice of a universal file built for `cputype`.
///
/// Where several slices share a cputype (arm64 and arm64e; x86_64 and the
/// Haswell x86_64h), the baseline subtype wins — arm64e is a different ABI,
/// and x86_64h assumes instructions the baseline target may not have. Any
/// other matching slice is taken only if the baseline one is absent.
pub fn fat_slice<'a>(name: &str, data: &'a [u8], cputype: i32) -> Result<&'a [u8]> {
    let is64 = be32(data, 0)? == FAT_MAGIC_64;
    let nfat = be32(data, 4)? as usize;
    // A real universal file holds a handful of slices. The cap stops a corrupt
    // (or merely misidentified) header from spinning a huge loop before the
    // per-entry bounds checks below reject it.
    if nfat > 64 {
        bail!("{name}: not a usable universal file ({nfat} slices claimed)");
    }
    let esize = if is64 { 32 } else { 20 };
    let want_sub = match cputype {
        CPU_TYPE_ARM64 => CPU_SUBTYPE_ARM64_ALL,
        CPU_TYPE_X86_64 => CPU_SUBTYPE_X86_64_ALL,
        _ => 0,
    };
    let mut present: Vec<String> = Vec::new();
    let mut fallback: Option<&'a [u8]> = None;
    for i in 0..nfat {
        let e = 8 + i * esize;
        let ct = be32(data, e)? as i32;
        let sub = be32(data, e + 4)? as i32;
        let (off, size) = if is64 {
            (be64(data, e + 8)? as usize, be64(data, e + 16)? as usize)
        } else {
            (be32(data, e + 8)? as usize, be32(data, e + 12)? as usize)
        };
        present.push(cputype_name(ct));
        if ct != cputype {
            continue;
        }
        let end = array_bounds(data, off, size, 1, "universal slice")?;
        let slice = &data[off..end];
        if sub & !CPU_SUBTYPE_MASK == want_sub {
            return Ok(slice);
        }
        fallback.get_or_insert(slice);
    }
    fallback.with_context(|| {
        format!(
            "{name}: universal file has no {} slice (has {})",
            cputype_name(cputype),
            if present.is_empty() {
                "none".to_string()
            } else {
                present.join(", ")
            }
        )
    })
}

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

pub fn parse_dylib(path: &Path, cputype: i32) -> Result<MachoDylib> {
    let whole = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let name = path.display().to_string();
    parse_dylib_bytes(&name, &whole, cputype)
}

pub fn parse_dylib_bytes(name: &str, whole: &[u8], cputype: i32) -> Result<MachoDylib> {
    let data = if is_fat(&whole) {
        fat_slice(&name, &whole, cputype)?
    } else {
        &whole[..]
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
            LC_ID_DYLIB => {
                let dc: DylibCommand = read_at(data, off, "LC_ID_DYLIB")?;
                compatibility_version = dc.compatibility_version;
                current_version = dc.current_version;
                let nstart = off + dc.name_off as usize;
                if nstart >= off && nstart < off + cmdsize {
                    let rest = &data[nstart..off + cmdsize];
                    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                    install_name = String::from_utf8_lossy(&rest[..end]).into_owned();
                }
            }
            LC_DYLD_INFO_ONLY | LC_DYLD_INFO => {
                let di: DyldInfoCommand = read_at(data, off, "LC_DYLD_INFO")?;
                if di.export_size > 0 {
                    let s = di.export_off as usize;
                    let e = array_bounds(data, s, di.export_size as usize, 1, "export trie")?;
                    decode_export_trie(&data[s..e], &mut exports);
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
        for i in 0..nsyms {
            let sym: Nlist64 = read_at(data, symoff + i * 16, "dylib symbol")?;
            if sym.is_stab() || !sym.is_ext() || !sym.is_defined_sect() {
                continue;
            }
            let base = stroff + sym.n_strx as usize;
            if base >= strtab_end {
                continue;
            }
            let rest = &data[base..strtab_end];
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            exports.push(rest[..end].to_vec());
        }
    }

    Ok(MachoDylib {
        install_name,
        exports,
        reexported: Vec::new(),
        compatibility_version,
        current_version,
    })
}

/// Walk an export trie, collecting the full exported symbol names.
fn decode_export_trie(blob: &[u8], out: &mut Vec<Vec<u8>>) {
    fn read_uleb(blob: &[u8], pos: &mut usize) -> u64 {
        let mut v = 0u64;
        let mut shift = 0;
        while *pos < blob.len() {
            let b = blob[*pos];
            *pos += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        v
    }
    fn walk(
        blob: &[u8],
        node: usize,
        prefix: &[u8],
        out: &mut Vec<Vec<u8>>,
        depth: u32,
        budget: &mut u32,
    ) {
        // A malformed trie can have child offsets pointing backward, so bound
        // both depth and total nodes visited — without the budget a high-fanout
        // cyclic trie expands exponentially (a hang, not a crash).
        if node >= blob.len() || depth > 4096 || *budget == 0 {
            return;
        }
        *budget -= 1;
        let mut pos = node;
        let term_size = read_uleb(blob, &mut pos) as usize;
        let after_term = pos + term_size;
        if term_size > 0 {
            // A full name ends here (skip re-exports for now, which carry a
            // different flags encoding; a plain export is enough for imports).
            out.push(prefix.to_vec());
        }
        if after_term >= blob.len() {
            return;
        }
        let mut p = after_term;
        let child_count = blob[p];
        p += 1;
        for _ in 0..child_count {
            // Edge substring (NUL-terminated), then child node offset (ULEB).
            let start = p;
            while p < blob.len() && blob[p] != 0 {
                p += 1;
            }
            let edge = &blob[start..p];
            p += 1; // skip NUL
            let child = read_uleb(blob, &mut p) as usize;
            let mut np = prefix.to_vec();
            np.extend_from_slice(edge);
            walk(blob, child, &np, out, depth + 1, budget);
        }
    }
    // At most this many trie nodes are visited across the whole walk.
    let mut budget = 1_000_000u32;
    walk(blob, 0, &[], out, 0, &mut budget);
}

// NOTE: there is no `parse(path)` here on purpose. Mapping policy — mmap
// versus a staged read, and who keeps the bytes alive — belongs to the
// driver, which already owns it for every other input kind; this crate only
// turns bytes into a MachoObject.

pub fn parse_bytes(name: String, data: &'static [u8]) -> Result<MachoObject> {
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
                        array_bounds(
                            data,
                            sc.offset as usize,
                            sc.size as usize,
                            1,
                            "section data",
                        )?;
                    }
                    sections.push(MachoSection {
                        segname: name16(&sc.segname).to_string(),
                        sectname: name16(&sc.sectname).to_string(),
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
                let mut p = off + 12;
                let end = off + cmdsize;
                let mut args = Vec::with_capacity(n.min(16));
                for _ in 0..n.min(64) {
                    if p >= end {
                        break;
                    }
                    let rest = &data[p..end];
                    let len = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                    if len > 0 {
                        args.push(String::from_utf8_lossy(&rest[..len]).into_owned());
                    }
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
                    let mut value = 0u64;
                    let mut shift = 0u32;
                    loop {
                        if *pos >= end {
                            bail!("truncated ULEB in linker optimization hints");
                        }
                        let byte = data[*pos];
                        *pos += 1;
                        let payload = (byte & 0x7f) as u64;
                        if shift > 63 || (shift == 63 && payload > 1) {
                            bail!("overflowing ULEB in linker optimization hints");
                        }
                        value |= payload << shift;
                        if byte & 0x80 == 0 {
                            return Ok(value);
                        }
                        shift += 7;
                    }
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
    let nsyms = symbols.len() as u32;
    let nsects = sections.len() as u32;
    // A symbol defined in a section names it via n_sect (1-based); the layout
    // indexes `sections`/`placements` by n_sect-1, so it must be in range.
    for sym in &symbols {
        if sym.is_defined_sect() && (sym.n_sect == 0 || sym.n_sect as u32 > nsects) {
            bail!("{name}: symbol section number {} out of range", sym.n_sect);
        }
    }
    let is_arm64 = hdr.cputype == CPU_TYPE_ARM64;
    for sec in &sections {
        for r in &sec.relocs {
            // r_address is the patch site's offset within this section; keeping
            // it in range bounds the output write offset (out_base + r_address)
            // the apply pass computes.
            if (r.r_address as u64) >= sec.size {
                bail!(
                    "{name}: relocation address {:#x} outside its section",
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
            } else if r.symbolnum() > nsects {
                bail!(
                    "{name}: relocation section index {} out of range",
                    r.symbolnum()
                );
            }
        }
    }

    let strtab_end = strtab_off + strtab_len;
    let sym_name_lens = symbols
        .iter()
        .map(|sym| {
            let base = strtab_off + sym.n_strx as usize;
            if sym.n_strx == 0 || base >= strtab_end {
                return 0;
            }
            let rest = &data[base..strtab_end];
            memchr::memchr(0, rest).unwrap_or(rest.len()) as u32
        })
        .collect();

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
            .map(|s| (s.n_sect as u32).saturating_sub(1))
            .collect(),
        sections,
        symbols,
        sym_name_lens,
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
) -> Result<MachoDylib> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text::<true>(&text, arch, keep)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

pub fn parse_tbd_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    let text = std::str::from_utf8(data).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text::<true>(text, arch, keep)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

pub fn parse_tbd_metadata(path: &Path, arch: Option<&str>) -> Result<MachoDylib> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text::<false>(&text, arch, &|_| false)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

pub fn parse_tbd_metadata_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
) -> Result<MachoDylib> {
    let text = std::str::from_utf8(data).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text::<false>(text, arch, &|_| false)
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

fn parse_tbd_text<const EXPORTS: bool>(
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
                && let Ok(n) = v.trim().parse::<u32>() {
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
                && let Ok(n) = v.trim().parse::<u32>() {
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
mod tbd_tests {
    use super::parse_tbd_text;

    #[test]
    fn v4_multi_doc_with_arch_filter() {
        let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
current-version: 1319
reexported-libraries:
  - targets:    [ x86_64-macos, arm64-macos ]
    libraries:  [ '/usr/lib/system/libsystem_c.dylib' ]
exports:
  - targets:  [ x86_64-macos, arm64-macos ]
    symbols:  [ _both, _also_both ]
  - targets:  [ arm64-macos ]
    symbols:  [ _arm_only ]
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos ]
install-name:    '/usr/lib/system/libsystem_c.dylib'
exports:
  - targets:  [ x86_64-macos, arm64-macos ]
    symbols:  [ _printf,
                _malloc ]
...
"#;
        let d = parse_tbd_text::<true>(tbd, Some("x86_64"), &|_| true).unwrap();
        assert_eq!(d.install_name, "/usr/lib/libSystem.B.dylib");
        let has = |n: &str| d.exports.iter().any(|e| e == n.as_bytes());
        assert!(has("_both") && has("_also_both"));
        assert!(!has("_arm_only"), "arch filter failed");
        assert!(has("_printf") && has("_malloc"), "inlined reexport lost");
        assert!(
            d.reexported.is_empty(),
            "inlined reexport would be reparsed"
        );
    }

    #[test]
    fn external_reexport_is_left_for_the_driver() {
        let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/System/Library/Frameworks/Parent.framework/Parent'
reexported-libraries:
  - targets:    [ arm64-macos ]
    libraries:  [ '/System/Library/Frameworks/Child.framework/Child' ]
exports:
  - targets:    [ arm64-macos ]
    symbols:    [ _parent ]
...
"#;
        let d = parse_tbd_text::<true>(tbd, Some("arm64"), &|_| true).unwrap();
        assert_eq!(
            d.reexported,
            ["/System/Library/Frameworks/Child.framework/Child"]
        );
    }

    #[test]
    fn reexport_embedded_only_for_another_arch_is_left_for_the_driver() {
        let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/System/Library/Frameworks/Parent.framework/Parent'
reexported-libraries:
  - targets:    [ arm64-macos ]
    libraries:  [ '/System/Library/Frameworks/Child.framework/Child' ]
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos ]
install-name:    '/System/Library/Frameworks/Child.framework/Child'
exports:
  - targets:    [ x86_64-macos ]
    symbols:    [ _child ]
...
"#;
        let d = parse_tbd_text::<true>(tbd, Some("arm64"), &|_| true).unwrap();
        assert_eq!(
            d.reexported,
            ["/System/Library/Frameworks/Child.framework/Child"]
        );
    }

    #[test]
    fn v3_archs_and_objc() {
        let tbd = r#"--- !tapi-tbd-v3
archs:           [ x86_64, arm64 ]
install-name:    /usr/lib/libobjc.A.dylib
exports:
  - archs:        [ x86_64, arm64 ]
    symbols:      [ _objc_msgSend ]
    objc-classes: [ NSObject ]
...
"#;
        let d = parse_tbd_text::<true>(tbd, Some("arm64"), &|_| true).unwrap();
        assert_eq!(d.install_name, "/usr/lib/libobjc.A.dylib");
        let has = |n: &str| d.exports.iter().any(|e| e == n.as_bytes());
        assert!(has("_objc_msgSend"));
        assert!(has("_OBJC_CLASS_$_NSObject") && has("_OBJC_METACLASS_$_NSObject"));
    }

    #[test]
    fn metadata_mode_skips_exports() {
        let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/usr/lib/libUnused.dylib'
exports:
  - targets:      [ arm64-macos ]
    symbols:      [ _unused ]
    objc-classes: [ Unused ]
...
"#;
        let d = parse_tbd_text::<false>(tbd, Some("arm64"), &|_| {
            panic!("metadata parser inspected an export")
        })
        .unwrap();
        assert_eq!(d.install_name, "/usr/lib/libUnused.dylib");
        assert!(d.exports.is_empty());
    }
}

#[cfg(test)]
mod fat_tests {
    use super::*;

    const CPU_SUBTYPE_ARM64E: i32 = 2;
    const CPU_SUBTYPE_X86_64_H: i32 = 8;

    /// Assemble a universal file from (cputype, cpusubtype, payload) slices.
    fn fat(magic64: bool, slices: &[(i32, i32, &[u8])]) -> Vec<u8> {
        let magic = if magic64 { FAT_MAGIC_64 } else { FAT_MAGIC };
        let mut out = Vec::new();
        out.extend_from_slice(&magic.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        // Payloads start past any index this builder produces.
        let mut off = 0x1000usize;
        let mut placed = Vec::new();
        for (ct, sub, data) in slices {
            out.extend_from_slice(&ct.to_be_bytes());
            out.extend_from_slice(&sub.to_be_bytes());
            if magic64 {
                out.extend_from_slice(&(off as u64).to_be_bytes());
                out.extend_from_slice(&(data.len() as u64).to_be_bytes());
                out.extend_from_slice(&14u32.to_be_bytes()); // align
                out.extend_from_slice(&0u32.to_be_bytes()); // reserved
            } else {
                out.extend_from_slice(&(off as u32).to_be_bytes());
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(&14u32.to_be_bytes()); // align
            }
            placed.push((off, *data));
            off += data.len();
        }
        out.resize(off, 0);
        for (o, d) in placed {
            out[o..o + d.len()].copy_from_slice(d);
        }
        out
    }

    #[test]
    fn universal_slice_is_chosen_by_cputype_not_by_position() {
        let f = fat(
            false,
            &[
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, b"intel"),
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, b"apple"),
            ],
        );
        assert!(is_fat(&f));
        assert_eq!(fat_slice("u", &f, CPU_TYPE_ARM64).unwrap(), b"apple");
        assert_eq!(fat_slice("u", &f, CPU_TYPE_X86_64).unwrap(), b"intel");
    }

    #[test]
    fn universal_slice_prefers_the_baseline_subtype_in_either_order() {
        // arm64e is a different ABI and x86_64h assumes Haswell: picking one
        // because it came first in the index would be silently wrong, so the
        // order must not matter. libclang_rt.osx.a ships both pairs.
        let pac = (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &b"pac"[..]);
        let base = (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"base"[..]);
        let e_first = fat(false, &[pac, base]);
        let base_first = fat(false, &[base, pac]);
        assert_eq!(fat_slice("u", &e_first, CPU_TYPE_ARM64).unwrap(), b"base");
        assert_eq!(
            fat_slice("u", &base_first, CPU_TYPE_ARM64).unwrap(),
            b"base"
        );
        let f = fat(
            false,
            &[
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, &b"haswell"[..]),
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &b"base"[..]),
            ],
        );
        assert_eq!(fat_slice("u", &f, CPU_TYPE_X86_64).unwrap(), b"base");
    }

    #[test]
    fn universal_slice_falls_back_to_a_nonbaseline_subtype() {
        // Only arm64e present: taking it beats refusing to link.
        let f = fat(false, &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &b"pac"[..])]);
        assert_eq!(fat_slice("u", &f, CPU_TYPE_ARM64).unwrap(), b"pac");
    }

    #[test]
    fn universal_slice_reads_the_64_bit_index_form() {
        let f = fat(
            true,
            &[
                (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &b"intel"[..]),
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"apple"[..]),
            ],
        );
        assert!(is_fat(&f));
        assert_eq!(fat_slice("u", &f, CPU_TYPE_ARM64).unwrap(), b"apple");
    }

    #[test]
    fn universal_file_without_the_target_arch_names_what_it_has() {
        let f = fat(
            false,
            &[(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &b"intel"[..])],
        );
        let e = fat_slice("lib.a", &f, CPU_TYPE_ARM64)
            .unwrap_err()
            .to_string();
        // The message has to say what went wrong AND what the file holds —
        // "not a 64-bit Mach-O object" (the old behaviour) sent you looking
        // for a corrupt file instead of a missing architecture.
        assert!(
            e.contains("lib.a") && e.contains("arm64") && e.contains("x86_64"),
            "{e}"
        );
    }

    /// A slice starts wherever the index says — including at an ODD offset.
    ///
    /// Every caller before universal support was handed the head of a
    /// page-aligned mapping, so the header reads used `bytemuck::from_bytes`,
    /// which panics on a slice not aligned to the header's 4 bytes. A
    /// universal file is the first way to reach them misaligned, and the
    /// offset comes straight out of the input file.
    #[test]
    fn a_slice_at_an_odd_offset_is_read_not_panicked_on() {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        hdr.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        hdr.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_le_bytes());
        hdr.extend_from_slice(&MH_OBJECT.to_le_bytes());
        hdr.extend_from_slice(&[0u8; 16]); // ncmds, sizeofcmds, flags, reserved

        const AT: usize = 0x1001; // deliberately odd
        let mut f = Vec::new();
        f.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        f.extend_from_slice(&1u32.to_be_bytes());
        f.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        f.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_be_bytes());
        f.extend_from_slice(&(AT as u32).to_be_bytes());
        f.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        f.resize(AT, 0);
        f.extend_from_slice(&hdr);

        let s = fat_slice("odd.a", &f, CPU_TYPE_ARM64).unwrap();
        // If this were even, the test would prove nothing.
        assert_eq!(
            s.as_ptr() as usize % 4,
            1,
            "the slice must actually be misaligned"
        );
        assert_eq!(filetype(s), MH_OBJECT);
        // parse_bytes reads the same header; it wants a 'static input, which
        // is what the driver hands it (a leaked mapping).
        let leaked: &'static [u8] = Box::leak(f.into_boxed_slice());
        let s = fat_slice("odd.a", leaked, CPU_TYPE_ARM64).unwrap();
        // No load commands, so this errors on content — the point is that it
        // returns rather than panicking on the header read.
        let _ = parse_bytes("odd.a".to_string(), s);
    }

    /// A malformed universal header must error, never panic: these files come
    /// off the command line, and this crate is fuzzed.
    #[test]
    fn a_lying_universal_header_errors_instead_of_panicking() {
        // Slice offset/size past the end of the file.
        let mut f = fat(
            false,
            &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"apple"[..])],
        );
        f[8 + 8..8 + 12].copy_from_slice(&0xffff_0000u32.to_be_bytes());
        assert!(fat_slice("u", &f, CPU_TYPE_ARM64).is_err());

        // An index claiming more slices than any real file has.
        let mut f = fat(
            false,
            &[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &b"apple"[..])],
        );
        f[4..8].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        assert!(fat_slice("u", &f, CPU_TYPE_ARM64).is_err());

        // Truncated to the magic alone, and to nothing.
        assert!(fat_slice("u", &FAT_MAGIC.to_be_bytes(), CPU_TYPE_ARM64).is_err());
        assert!(fat_slice("u", &[], CPU_TYPE_ARM64).is_err());

        // 0xcafebabe is also a Java class file's magic. It must be rejected,
        // not mistaken for a slice index.
        let mut java = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
        java.extend_from_slice(&[0u8; 64]);
        assert!(fat_slice("Foo.class", &java, CPU_TYPE_ARM64).is_err());
    }
}

/// The source path a debug-info object was compiled from.
///
/// Needed for the DEBUG MAP: ld64 does not copy DWARF into the linked image,
/// it emits stabs naming each object file (N_OSO) and the source it came from
/// (N_SO), and the debugger reads the DWARF out of the objects on demand.
/// Nothing else in the object carries that path — clang emits no stabs — so
/// it has to come from the compile unit's `DW_AT_name`.
///
/// Only the first DIE of the first compile unit is read, which is the one
/// attribute this needs; anything unrecognised makes it give up rather than
/// guess, and the caller falls back to the object's own path.
/// The path a debug map's `N_OSO` entry should name.
///
/// Absolute, because it is resolved by whoever reads the map rather than by
/// this process: with the path as it appeared on the command line, `dsymutil`
/// run from any other directory reports "unable to open object file" for every
/// entry and then "no debug symbols in executable". ld64 writes an absolute
/// path for the same reason.
///
/// `std::path::absolute` rather than `canonicalize`: the object need not still
/// exist for the map to be well formed, and this touches no filesystem.
pub fn oso_path(name: &str) -> String {
    // An archive member is spelled `libfoo.a(bar.o)`; only the part before the
    // parenthesis is a path.
    let (path, member) = match name.find('(') {
        Some(i) if name.ends_with(')') => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    match std::path::absolute(path) {
        Ok(p) => format!("{}{member}", p.display()),
        Err(_) => name.to_string(),
    }
}

/// `oso_path` with a current directory the caller has already resolved.
///
/// Debug links emit one N_OSO per object. Resolving the working directory
/// once avoids a `getcwd` syscall for every relative object name.
pub fn oso_path_from_cwd(name: &str, cwd: &Path) -> String {
    let (path, member) = match name.find('(') {
        Some(i) if name.ends_with(')') => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    let path = Path::new(path);
    if path.is_absolute() {
        format!("{}{member}", path.display())
    } else {
        format!("{}{member}", cwd.join(path).display())
    }
}

pub fn dwarf_source_path(obj: &MachoObject) -> Option<String> {
    let sect = |name: &str| -> Option<&[u8]> {
        obj.sections
            .iter()
            .find(|s| s.sectname == name && s.segname == "__DWARF")
            .map(|s| obj.section_bytes(s))
    };
    let info = sect("__debug_info")?;
    let abbrev = sect("__debug_abbrev")?;

    // --- compile unit header ---
    let mut p = Cur::new(info);
    let unit_len = p.u32()?;
    if unit_len == 0xffff_ffff {
        return None; // 64-bit DWARF; not worth handling for one string
    }
    let version = p.u16()?;
    let abbrev_off = if version >= 5 {
        let _unit_type = p.u8()?;
        let _addr_size = p.u8()?;
        p.u32()?
    } else {
        let off = p.u32()?;
        let _addr_size = p.u8()?;
        off
    };

    // --- the abbreviation this DIE uses ---
    let code = p.uleb()?;
    let mut a = Cur::new(abbrev.get(abbrev_off as usize..)?);
    loop {
        let c = a.uleb()?;
        if c == 0 {
            return None; // end of table without finding it
        }
        let _tag = a.uleb()?;
        let _has_children = a.u8()?;
        if c == code {
            break;
        }
        loop {
            let at = a.uleb()?;
            let form = a.uleb()?;
            if form == 0x21 {
                a.uleb()?; // DW_FORM_implicit_const carries its value here
            }
            if at == 0 && form == 0 {
                break;
            }
        }
    }

    // Resolve a `DW_FORM_strx*` index through `.debug_str_offsets`, whose
    // Mach-O section is `__debug_str_offs`. Its header is self-describing —
    // unit_length, version, then two reserved bytes — so the table starts at
    // 8 for DWARF32, which is also what clang writes into
    // `DW_AT_str_offsets_base`. Reading it rather than trusting that
    // attribute matters because the attribute comes AFTER DW_AT_name in the
    // DIE, so it is not yet known here.
    let strx = |index: u64| -> Option<String> {
        let offs = sect("__debug_str_offs")?;
        let mut h = Cur::new(offs);
        let len = h.u32()?;
        if len == 0xffff_ffff {
            return None; // 64-bit DWARF
        }
        if h.u16()? != 5 {
            return None;
        }
        let _reserved = h.u16()?;
        let base = 8usize;
        let at = base.checked_add((index as usize).checked_mul(4)?)?;
        let off = u32::from_le_bytes(offs.get(at..at + 4)?.try_into().ok()?) as usize;
        cstr_at(sect("__debug_str")?, off)
    };

    // --- walk this DIE's attributes, collecting the name and the directory --
    //
    // Both, not just the name: DWARF records a compile unit's name exactly as
    // the compiler was given it, so `clang -c d1.c` yields the bare "d1.c".
    // ld64 emits the directory as its own N_SO ahead of the base name, and a
    // debugger has nothing to resolve a relative path against otherwise.
    const DW_AT_NAME: u64 = 0x03;
    const DW_AT_COMP_DIR: u64 = 0x1b;
    let mut name: Option<String> = None;
    let mut comp_dir: Option<String> = None;
    loop {
        let at = a.uleb()?;
        let form = a.uleb()?;
        let implicit = if form == 0x21 { Some(a.sleb()?) } else { None };
        if at == 0 && form == 0 {
            break;
        }
        if at == DW_AT_NAME || at == DW_AT_COMP_DIR {
            let value = match form {
                0x08 => p.cstr().map(|s| s.to_string()), // DW_FORM_string, inline
                0x0e => {
                    // DW_FORM_strp: offset into __debug_str
                    let off = p.u32()? as usize;
                    cstr_at(sect("__debug_str")?, off)
                }
                0x1f => {
                    // DW_FORM_line_strp: offset into __debug_line_str
                    let off = p.u32()? as usize;
                    cstr_at(sect("__debug_line_str")?, off)
                }
                // DW_FORM_strx / strx1..4 — what clang emits by default under
                // DWARF 5, and what this used to give up on, leaving every
                // debug map naming the OBJECT file instead of the source.
                0x1a => strx(p.uleb()?),
                0x25 => strx(p.u8()? as u64),
                0x26 => strx(p.u16()? as u64),
                0x27 => {
                    let b = [p.u8()?, p.u8()?, p.u8()?, 0];
                    strx(u32::from_le_bytes(b) as u64)
                }
                0x28 => strx(p.u32()? as u64),
                _ => {
                    let _ = implicit;
                    None
                }
            };
            if at == DW_AT_NAME {
                name = value;
            } else {
                comp_dir = value;
            }
            if name.is_some() && comp_dir.is_some() {
                break;
            }
            continue;
        }
        // Not it: step over the value.
        if implicit.is_some() {
            continue; // DW_FORM_implicit_const occupies no bytes in the DIE
        }
        skip_form(&mut p, form, version)?;
    }
    let name = name?;
    Some(match comp_dir {
        Some(dir) if !name.starts_with('/') && !dir.is_empty() => {
            format!("{}/{name}", dir.trim_end_matches('/'))
        }
        _ => name,
    })
}

fn cstr_at(sec: &[u8], off: usize) -> Option<String> {
    let rest = sec.get(off..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&rest[..end])
        .ok()
        .map(|s| s.to_string())
}

/// Advance past one attribute value. Returns None for any form whose size
/// cannot be determined, which aborts the whole read rather than desynchronise.
fn skip_form(p: &mut Cur, form: u64, _version: u16) -> Option<()> {
    let n = match form {
        0x01 => 8,                           // addr (64-bit targets only, as here)
        0x0b | 0x21_00 => 1,                 // data1
        0x05 => 2,                           // data2
        0x06 => 4,                           // data4
        0x07 => 8,                           // data8
        0x1e => 16,                          // data16
        0x08 => return p.cstr().map(|_| ()), // string
        0x09 => {
            let n = p.uleb()?;
            n as usize
        } // block
        0x0a => p.u8()? as usize,            // block1
        0x03 => 2,                           // block2
        0x04 => 4,                           // block4
        0x0c => 1,                           // flag
        0x19 => 0,                           // flag_present
        0x0d => return p.sleb().map(|_| ()), // sdata
        0x0f => return p.uleb().map(|_| ()), // udata
        0x0e | 0x17 | 0x1f | 0x10 => 4,      // strp, sec_offset, line_strp, ref_addr(32-bit)
        0x11 => 1,                           // ref1
        0x12 => 2,                           // ref2
        0x13 => 4,                           // ref4
        0x14 => 8,                           // ref8
        0x15 => return p.uleb().map(|_| ()), // ref_udata
        0x16 => {
            // indirect: the form itself is in the data
            let f = p.uleb()?;
            return skip_form(p, f, _version);
        }
        0x18 => {
            let n = p.uleb()?;
            n as usize
        } // exprloc
        // strx is a ULEB index; strx1 is one BYTE. Reading strx1 as a ULEB
        // agrees for indices under 128 and silently desynchronises the whole
        // DIE above that, which is the shape of bug that reads as "this
        // object has no name" rather than as a parse error.
        0x1a => return p.uleb().map(|_| ()), // strx
        0x25 => 1,                           // strx1
        0x1b => return p.uleb().map(|_| ()), // addrx
        0x20 => 8,                           // ref_sig8
        0x22 => return p.uleb().map(|_| ()), // loclistx
        0x23 => return p.uleb().map(|_| ()), // rnglistx
        0x26 => 2,                           // strx2
        0x27 => 3,                           // strx3
        0x28 => 4,                           // strx4
        0x29 => 1,                           // addrx1
        0x2a => 2,                           // addrx2
        0x2b => 3,                           // addrx3
        0x2c => 4,                           // addrx4
        _ => return None,
    };
    p.skip(n)
}

/// A bounds-checked cursor. Every read returns None past the end rather than
/// panicking: this is parsing attacker-shaped input in the general case.
struct Cur<'a> {
    d: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn new(d: &'a [u8]) -> Self {
        Cur { d, at: 0 }
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.at = self.at.checked_add(n)?;
        (self.at <= self.d.len()).then_some(())
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.d.get(self.at)?;
        self.at += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.d.get(self.at..self.at + 2)?;
        self.at += 2;
        Some(u16::from_le_bytes(b.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.d.get(self.at..self.at + 4)?;
        self.at += 4;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }
    fn uleb(&mut self) -> Option<u64> {
        let (mut v, mut shift) = (0u64, 0u32);
        loop {
            let b = self.u8()?;
            v |= u64::from(b & 0x7f).checked_shl(shift)?;
            if b & 0x80 == 0 {
                return Some(v);
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    }
    fn sleb(&mut self) -> Option<i64> {
        let (mut v, mut shift) = (0i64, 0u32);
        loop {
            let b = self.u8()?;
            v |= i64::from(b & 0x7f).checked_shl(shift)?;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                return Some(v);
            }
            if shift > 63 {
                return None;
            }
        }
    }
    fn cstr(&mut self) -> Option<&'a str> {
        let rest = self.d.get(self.at..)?;
        let end = rest.iter().position(|&b| b == 0)?;
        self.at += end + 1;
        std::str::from_utf8(&rest[..end]).ok()
    }
}
