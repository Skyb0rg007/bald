//! Parsing of Mach-O 64-bit relocatable object files (arm64 / x86-64).
//!
//! We read the whole object into memory and index its segments' sections,
//! symbol table (nlist_64 + string table) and per-section relocation arrays.
//! Mach-O objects carry a single anonymous `LC_SEGMENT_64` holding every
//! section; we flatten that into one section list.

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};

use bald_macho_ids::{InputSectionId, SymbolId};
use bald_macho_read::{array_bounds, command_iter, is_macho, read_at, validate_string_table};
use bald_macho_types::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_BRANCH26,
    ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_SUBTRACTOR,
    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED,
    CPU_TYPE_ARM64, LC_LINKER_OPTIMIZATION_HINT, LC_LINKER_OPTION, LC_SEGMENT_64, LC_SYMTAB,
    LOH_ARM64_ADRP_ADD, LOH_ARM64_ADRP_ADD_LDR, LOH_ARM64_ADRP_ADD_STR, LOH_ARM64_ADRP_ADRP,
    LOH_ARM64_ADRP_LDR, LOH_ARM64_ADRP_LDR_GOT, LOH_ARM64_ADRP_LDR_GOT_LDR,
    LOH_ARM64_ADRP_LDR_GOT_STR, LinkeditDataCommand, MH_OBJECT, MachHeader64, N_INDR, Nlist64,
    RelocationInfo, S_ATTR_PURE_INSTRUCTIONS, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL, SECTION_TYPE,
    Section64, SegmentCommand64, SymtabCommand, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT,
    X86_64_RELOC_GOT_LOAD, X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2,
    X86_64_RELOC_SIGNED_4, X86_64_RELOC_TLV, name16,
};

#[cfg(test)]
use bald_macho_types::MH_MAGIC_64;

pub mod archive;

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
        relocation.r_type() == bald_macho_types::X86_64_RELOC_SUBTRACTOR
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
        next.r_type() == bald_macho_types::X86_64_RELOC_UNSIGNED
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
    /// Atom offset within its original input section, for alignment congruence.
    pub alignment_offset: u64,
    pub flags: u32,
    /// Original section identity, preserved when this section splits into atoms.
    /// Atoms from one original section share an output segment and section name.
    pub input_section: InputSectionId,
    pub relocs: Vec<RelocationInfo>,
    /// Bytes that REPLACE the object's own, when the linker has rewritten the
    /// section. `__eh_frame` pruning is the only user: dropping the FDEs of
    /// stripped functions changes the contents, not just which of them are
    /// used, so the section can no longer be a window onto the input file.
    pub rewritten: Option<Vec<u8>>,
}

#[cfg(target_pointer_width = "64")]
const _: [(); 136] = [(); std::mem::size_of::<MachoSection>()];

#[derive(Clone, Copy, Debug)]
pub struct MachoLoh {
    pub kind: u8,
    pub args: [u64; 3],
}
impl MachoSection {
    /// Padding needed to preserve this atom's original alignment modulus.
    /// Input exponents have already been checked to be below 32.
    pub fn alignment_padding(&self, address: u64) -> u64 {
        let modulus = if self.sect_type() == bald_macho_types::S_CSTRING_LITERALS
            || self.flags & S_ATTR_PURE_INSTRUCTIONS != 0
        {
            0
        } else {
            self.alignment_offset
        };
        modulus.wrapping_sub(address) & ((1u64 << self.align_pow2) - 1)
    }

    /// Legacy compilers mark DWARF frames coalesced; modern compilers use
    /// regular sections. Both describe the same frame stream.
    #[inline]
    pub fn compatible_type(&self, flags: u32) -> bool {
        let kind = flags & SECTION_TYPE;
        self.sect_type() == kind
            || (self.segname == "__TEXT"
                && self.sectname == "__eh_frame"
                && matches!(self.sect_type(), 0 | 0xb)
                && matches!(kind, 0 | 0xb))
    }
    pub fn sect_type(&self) -> u32 {
        self.flags & SECTION_TYPE
    }
    pub fn is_zerofill(&self) -> bool {
        matches!(self.sect_type(), S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL)
    }
    pub fn is_code(&self) -> bool {
        self.flags & S_ATTR_PURE_INSTRUCTIONS != 0
    }
    /// `__DATA,__llvm_addrsig`, clang's `-faddrsig` table of the symbols
    /// whose addresses the program observes. It is for `--icf=safe`, not the
    /// image: a final link reads it and drops it, as ld64.lld does.
    pub fn is_addrsig(&self) -> bool {
        self.sectname == "__llvm_addrsig" && self.segname == "__DATA"
    }
}

pub struct MachoObject<'link> {
    /// Shared digests for copied inputs and verified predecessor pages.
    pub signature_reuse: Option<std::sync::Arc<bald_macho_sign_reuse::Reuse>>,
    pub copy_hashes: Option<&'link bald_input_copy_hash::Plans<'link>>,
    pub name: String,
    /// The object's bytes, borrowed from this link's input storage (a
    /// mapping, an arena, or a subslice of an archive's mapping) so parsing
    /// copies nothing.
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
    /// Apple platform, or zero for objects without a version command. This
    /// uses existing byte padding rather than widening per-object state.
    pub platform: u8,
    /// Computed during symbol validation; occupies existing per-object padding.
    pub has_weak_definitions: bool,
    pub sections: Vec<MachoSection>,
    pub symbols: Vec<Nlist64>,
    /// Allows ordinary links to skip the object-alias scan entirely.
    pub has_indirect_symbols: bool,
    sym_name_lens: Vec<u32>,
    /// Computed with name lengths during parsing, reused before input symbol
    /// names are rewritten. Parallel to the original symbol table.
    sym_name_hashes: Vec<u64>,
    /// Arguments from this object's `LC_LINKER_OPTION` commands, one Vec per
    /// command (`["-lswiftCore"]`, or `["-framework", "IOKit"]`).
    ///
    /// Swift depends on these: `swiftc` names only `-lswiftCore` on the link
    /// line and expects the linker to pull the rest from the objects.
    pub linker_options: Vec<Vec<String>>,
    /// ARM64 linker optimization hints. Arguments are instruction addresses
    /// in the object's section-address space.
    pub optimization_hints: Vec<MachoLoh>,
    /// Where this object's `LC_DATA_IN_CODE` entries are in `data`, and
    /// how many; see `data_in_code`.
    data_in_code: (u32, u32),
    /// Which section each symbol is defined in, 0-based, parallel to
    /// `symbols`. Meaningful only where `is_defined_sect()`.
    ///
    /// Use this, not `n_sect`: that is a BYTE, and splitting `__text` into
    /// atoms routinely gives an object more than 255 sections.
    pub sym_sect: Vec<InputSectionId>,
    /// Symbol string table (the LC_SYMTAB stroff blob).
    pub strtab_off: usize,
    pub strtab_len: usize,
}

impl<'link> MachoObject<'link> {
    /// Every symbol's name and `sym_name_hashed` hash, in symbol order,
    /// borrowed from the input rather than the object so they outlive a
    /// later mutable borrow of it.
    pub fn symbol_names(&self) -> Vec<(&'link [u8], u64)> {
        let data: &'link [u8] = self.data;
        (self.symbols.iter().enumerate())
            .map(|(index, symbol)| {
                let name = self.sym_name_in(data, symbol);
                let hash = (self.sym_name_hashes.get(index).copied())
                    .unwrap_or_else(|| bald_name_table::hash_bytes(name));
                (name, hash)
            })
            .collect()
    }
}

impl MachoObject<'_> {
    /// Legacy x86 objects may spell a simulator's device platform. That
    /// compatibility is within one OS family, never across Apple OSes.
    pub fn validate_platform(&self, expected: u32) -> Result<()> {
        let found = u32::from(self.platform);
        if found == 0
            || expected == 0
            || found == expected
            || bald_macho_read::supports_platform(self.data, expected)?
        {
            return Ok(());
        }
        bail!(
            "{}: object platform {found} differs from target platform {expected}",
            self.name
        )
    }

    /// An explicit target can link only dylibs or synthetic sections.
    pub fn empty(cputype: i32) -> Self {
        const HEADER: &[u8] =
            b"\xcf\xfa\xed\xfe\x0c\0\0\x01\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let mut object = parse_bytes("<linker>".into(), HEADER).expect("valid empty Mach-O object");
        object.cputype = cputype;
        object.cpusubtype = if cputype == bald_macho_types::CPU_TYPE_X86_64 {
            bald_macho_types::CPU_SUBTYPE_X86_64_ALL
        } else {
            0
        };
        object.sections.push(MachoSection {
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            addr: 0,
            size: 0,
            offset: 0,
            align_pow2: 0,
            flags: S_ATTR_PURE_INSTRUCTIONS,
            alignment_offset: 0,
            input_section: InputSectionId::from_u32(0),
            relocs: Vec::new(),
            rewritten: None,
        });
        object
    }

    /// The validated string-table target of an N_INDR symbol.
    pub fn indirect_target(&self, symbol: &Nlist64) -> &[u8] {
        let rest = &self.data
            [self.strtab_off + symbol.n_value as usize..self.strtab_off + self.strtab_len];
        &rest[..memchr::memchr(0, rest).unwrap()]
    }
    /// `LC_DATA_IN_CODE` entries: (address in the object's section-address
    /// space, length, kind).
    pub fn data_in_code(&self) -> impl Iterator<Item = (u32, u16, u16)> + '_ {
        let (start, count) = (self.data_in_code.0 as usize, self.data_in_code.1 as usize);
        (self.data[start..start + count * 8]
            .as_chunks::<8>()
            .0
            .iter())
        .map(|entry| {
            (
                u32::from_le_bytes(entry[..4].try_into().expect("four bytes")),
                u16::from_le_bytes(entry[4..6].try_into().expect("two bytes")),
                u16::from_le_bytes(entry[6..].try_into().expect("two bytes")),
            )
        })
    }

    /// `sym`'s index in the parsed symbol table, if it is one of its records.
    /// Copied or appended records have no cached name length or hash.
    fn parsed_index(&self, sym: &Nlist64) -> Option<usize> {
        let width = std::mem::size_of::<Nlist64>();
        let offset = (sym as *const Nlist64 as usize).wrapping_sub(self.symbols.as_ptr() as usize);
        offset.is_multiple_of(width).then_some(offset / width)
    }

    pub fn sym_name_hashed(&self, sym: &Nlist64) -> (&[u8], u64) {
        let bytes = self.sym_name(sym);
        let hash = (self.parsed_index(sym))
            .and_then(|index| self.sym_name_hashes.get(index).copied())
            .unwrap_or_else(|| bald_name_table::hash_bytes(bytes));
        (bytes, hash)
    }

    pub fn sym_name(&self, sym: &Nlist64) -> &[u8] {
        self.sym_name_in(self.data, sym)
    }

    /// `sym_name`, borrowed from `data`, which must be this object's input.
    fn sym_name_in<'data>(&self, data: &'data [u8], sym: &Nlist64) -> &'data [u8] {
        let base = self.strtab_off + sym.n_strx as usize;
        if sym.n_strx == 0 || base >= self.strtab_off + self.strtab_len {
            return b"";
        }
        let rest = &data[base..self.strtab_off + self.strtab_len];
        let end = (self.parsed_index(sym))
            .and_then(|index| self.sym_name_lens.get(index))
            .map(|&len| len as usize)
            .unwrap_or_else(|| memchr::memchr(0, rest).unwrap_or(rest.len()));
        &rest[..end]
    }

    /// The external symbol defined at `address` in `section`: what a
    /// section-based relocation names when the assembler resolved a
    /// reference to a global defined in the same object, as it does for a
    /// compact-unwind record's personality.
    pub fn external_symbol_at(&self, section: InputSectionId, address: u64) -> Option<SymbolId> {
        (self.symbols.iter().zip(&self.sym_sect))
            .position(|(symbol, &symbol_section)| {
                symbol.is_ext()
                    && symbol.is_defined_sect()
                    && !symbol.is_stab()
                    && symbol_section == section
                    && symbol.n_value == address
            })
            .map(SymbolId::from_usize_unchecked)
    }

    /// The symbol a pointer relocation in `bytes`, its section's contents,
    /// names: its own for an extern relocation, else a defined symbol at
    /// the in-object address the field holds.
    pub fn pointer_symbol(&self, bytes: &[u8], r: &RelocationInfo) -> Option<SymbolId> {
        if r.is_extern() {
            return Some(SymbolId::from_raw(r.symbolnum()));
        }
        let section = InputSectionId::from_macho_ordinal(r.symbolnum())?;
        let at = usize::try_from(r.r_address).ok()?;
        let address = match r.field_width() {
            8 => u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?),
            4 => u64::from(u32::from_le_bytes(
                bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
            )),
            _ => return None,
        };
        self.external_symbol_at(section, address).or_else(|| {
            self.symbols
                .iter()
                .enumerate()
                .find(|&(index, symbol)| {
                    !symbol.is_stab()
                        && symbol.is_defined_sect()
                        && self.sym_sect[index] == section
                        && symbol.n_value == address
                })
                .map(|(index, _)| SymbolId::from_usize_unchecked(index))
        })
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

// No `parse(path)`: mapping policy and ownership of the bytes belong to the
// driver; this crate only turns bytes into a MachoObject.

pub fn parse_bytes(name: String, data: &[u8]) -> bald_error::Result<MachoObject<'_>> {
    parse_bytes_impl(name, data).with_kind(ErrorKind::MalformedInput)
}

fn parse_bytes_impl(name: String, data: &[u8]) -> Result<MachoObject<'_>> {
    if !is_macho(data) || data.len() < 32 {
        bail!("{name}: not a 64-bit Mach-O object");
    }
    // Unaligned: a universal file's slice may start at any offset.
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
    let mut data_in_code = (0u32, 0u32);
    let mut symbols: Vec<Nlist64> = Vec::new();
    let mut strtab_off = 0usize;
    let mut strtab_len = 0usize;
    let mut has_symtab = false;
    let mut platform = 0;

    let commands = command_iter(data, &hdr)?;
    for (off, lc, command) in commands {
        let cmdsize = command.len();
        match lc.cmd {
            bald_macho_types::LC_BUILD_VERSION => {
                let version: bald_macho_types::BuildVersionCommand =
                    read_at(command, 0, "LC_BUILD_VERSION")?;
                platform =
                    u8::try_from(version.platform).context("unrecognized Mach-O platform")?;
            }
            0x24 | 0x25 | 0x2f | 0x30 => {
                let _: u32 = read_at(command, 12, "LC_VERSION_MIN SDK")?;
                let simulator = hdr.cputype == bald_macho_types::CPU_TYPE_X86_64;
                platform = match (lc.cmd, simulator) {
                    (0x24, _) => 1,
                    (0x25, false) => 2,
                    (0x25, true) => 7,
                    (0x2f, false) => 3,
                    (0x2f, true) => 8,
                    (0x30, false) => 4,
                    (0x30, true) => 9,
                    _ => unreachable!(),
                };
            }
            LC_SEGMENT_64 => {
                let seg: SegmentCommand64 = read_at(command, 0, "LC_SEGMENT_64")?;
                array_bounds(command, 72, seg.nsects as usize, 80, "section headers")?;
                let mut so = off + 72;
                for _ in 0..seg.nsects {
                    let sc: Section64 = read_at(command, so - off, "Mach-O section header")?;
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
                        let end = array_bounds(data, sc.offset as usize, size, 1, "section data")?;
                        if sc.flags & SECTION_TYPE == bald_macho_types::S_CSTRING_LITERALS
                            && data[end - 1] != 0
                        {
                            bail!("{name}: C string section is not null terminated");
                        }
                    }
                    let segname = name16(&sc.segname)
                        .with_context(|| format!("{name}: section has a non-UTF-8 segment name"))?;
                    let sectname = name16(&sc.sectname)
                        .with_context(|| format!("{name}: section has a non-UTF-8 section name"))?;
                    // `aligned(1 << 20)` is real; past 2^31 is not, and as
                    // ld64.lld does, it is refused rather than clamped.
                    if sc.align >= 32 {
                        bail!(
                            "{name}: alignment {} of section {segname},{sectname} is too large",
                            sc.align
                        );
                    }
                    sections.push(MachoSection {
                        segname: segname.to_string(),
                        sectname: sectname.to_string(),
                        addr: sc.addr,
                        size: sc.size,
                        offset: sc.offset,
                        // ld64 aligns each 4/8/16-byte literal naturally
                        // whatever the header says (`alignmentForAtom`).
                        align_pow2: match sc.flags & SECTION_TYPE {
                            bald_macho_types::S_4BYTE_LITERALS => sc.align.max(2),
                            bald_macho_types::S_8BYTE_LITERALS => sc.align.max(3),
                            bald_macho_types::S_16BYTE_LITERALS => sc.align.max(4),
                            _ => sc.align,
                        },
                        flags: sc.flags,
                        alignment_offset: 0,
                        input_section: InputSectionId::from_u32(
                            u32::try_from(sections.len()).context("too many Mach-O sections")?,
                        ),
                        relocs,
                        rewritten: None,
                    });
                    so += 80;
                }
            }
            LC_LINKER_OPTION => {
                // count, then that many NUL-terminated strings, padded to
                // cmdsize. Bounds come from cmdsize, which was checked above.
                let n = read_at::<u32>(command, 8, "LC_LINKER_OPTION count")? as usize;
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
                    read_at(command, 0, "LC_LINKER_OPTIMIZATION_HINT")?;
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
                    use bald_binary_read::leb128::Leb128Error;

                    bald_binary_read::leb128::read_uleb128(&data[..end], pos).map_err(|error| {
                        match error {
                            Leb128Error::Truncated => {
                                anyhow::anyhow!("truncated ULEB in linker optimization hints")
                            }
                            // Running into the command's end is truncation.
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
            bald_macho_types::LC_DATA_IN_CODE => {
                let start = read_at::<u32>(command, 8, "LC_DATA_IN_CODE offset")? as usize;
                let size = read_at::<u32>(command, 12, "LC_DATA_IN_CODE size")? as usize;
                if !size.is_multiple_of(8) {
                    bail!("{name}: partial data-in-code entry");
                }
                array_bounds(data, start, size / 8, 8, "data-in-code entries")?;
                data_in_code = (start as u32, (size / 8) as u32);
            }
            LC_SYMTAB => {
                let st: SymtabCommand = read_at(command, 0, "LC_SYMTAB")?;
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
    let mut has_indirect_symbols = false;
    let mut has_weak_definitions = false;
    for (index, sym) in symbols.iter().enumerate() {
        has_weak_definitions |= !sym.is_stab() && sym.is_ext() && sym.is_weak_def();
        if sym.n_strx as usize >= strtab_len {
            let offset = sym.n_strx;
            bail!("{name}: symbol {index} name offset {offset} is outside its string table");
        }
        if sym.n_type_field() == N_INDR {
            has_indirect_symbols |= !sym.is_stab() && sym.is_ext();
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
        // Output addresses are the placement plus `value - section.addr`; a
        // value outside its section (its end included) would wrap that.
        if sym.is_defined_sect() {
            let section = &sections[usize::from(sym.n_sect) - 1];
            if sym.n_value < section.addr
                || section
                    .addr
                    .checked_add(section.size)
                    .is_none_or(|end| sym.n_value > end)
            {
                bail!(
                    "{name}: symbol {index} address {:#x} is outside its section {}",
                    sym.n_value,
                    sym.n_sect
                );
            }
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
                // index, so the range check below does not apply to it.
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
                return (0, bald_name_table::hash_bytes(b""));
            }
            let rest = &data[base..strtab_end];
            // LC_SYMTAB's strsize is u32, so every position in its validated
            // string-table slice is representable without another check.
            let len = memchr::memchr(0, rest).unwrap();
            (len as u32, bald_name_table::hash_bytes(&rest[..len]))
        })
        .unzip();

    Ok(MachoObject {
        signature_reuse: None,
        copy_hashes: None,
        name,
        data,
        cputype: hdr.cputype,
        cpusubtype: hdr.cpusubtype,
        flags: hdr.flags,
        platform,
        linker_options,
        optimization_hints,
        data_in_code,
        sym_sect: symbols
            .iter()
            .map(|symbol| {
                InputSectionId::from_usize_unchecked(usize::from(symbol.n_sect.saturating_sub(1)))
            })
            .collect(),
        sections,
        symbols,
        has_indirect_symbols,
        has_weak_definitions,
        sym_name_lens,
        sym_name_hashes,
        strtab_off,
        strtab_len,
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
