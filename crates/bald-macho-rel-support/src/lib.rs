pub mod eh_frame;

use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_name_table::{NameEntry, find, hash_slice};
use hashbrown::HashTable;
use rustc_hash::FxHashMap;

use bald_macho_core::{Arch, BUILD_VERSION_CMD_SIZE, DYSYMTAB_CMD_SIZE, SYMTAB_CMD_SIZE, checked_align_up};
use bald_macho_ids::{InputSectionId, OutputSectionId};
use bald_macho_input::MachoObject;
use bald_macho_types::{
    ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED, BuildVersionCommand, DysymtabCommand, LC_BUILD_VERSION, LC_DYSYMTAB,
    LC_LINKER_OPTION, LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC_64, MH_OBJECT, MH_SUBSECTIONS_VIA_SYMBOLS, MachHeader64,
    N_BNSYM, N_ENSYM, N_FUN, N_GSYM, N_OSO, N_SO, N_STSYM, N_UNDF, Nlist64, RelocationInfo, S_ATTR_PURE_INSTRUCTIONS,
    Section64, SegmentCommand64, SymtabCommand, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE, X86_64_RELOC_BRANCH,
    X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4, X86_64_RELOC_SUBTRACTOR,
    X86_64_RELOC_UNSIGNED, to_name16,
};

pub struct OutSect {
    pub segname: String,
    pub sectname: String,
    pub flags: u32,
    pub align_pow2: u32,
    pub size: u64,
    pub addr: u64,
    pub offset: u32,
    pub zerofill: bool,
    /// Assembled contents (empty for zerofill).
    pub bytes: Vec<u8>,
    pub relocs: Vec<RelocationInfo>,
}

impl OutSect {
    /// Whether the section is in `segment`, by its segment name.
    #[inline]
    pub fn in_segment(&self, segment: bald_macho_types::Segment) -> bool {
        segment.is(&self.segname)
    }
    /// Whether the section is a `kind` one, by its name.
    #[inline]
    pub fn is_section(&self, kind: bald_macho_types::SectionKind) -> bool {
        kind.is(&self.sectname)
    }
}

/// Interning for the output string table.
pub struct Strtab {
    bytes: Vec<u8>,
    map: HashTable<StringEntry>,
}

struct StringEntry {
    hash: u64,
    offset: u32,
    len: u32,
}

impl NameEntry<Vec<u8>> for StringEntry {
    type Id = u32;
    fn name<'a>(&'a self, storage: &'a Vec<u8>) -> &'a [u8] {
        let start = self.offset as usize;
        &storage[start..start + self.len as usize]
    }
    fn hash(&self, _: &Vec<u8>) -> u64 {
        self.hash
    }
    fn id(&self) -> u32 {
        self.offset
    }
}

impl Strtab {
    pub fn new() -> Self {
        // Index 0 is the empty string, which is what `n_strx == 0` means.
        Strtab { bytes: vec![0], map: HashTable::new() }
    }
    pub fn intern(&mut self, name: &[u8]) -> Result<u32> {
        if name.is_empty() {
            return Ok(0);
        }
        // With one nonempty name, the complete key follows byte zero.
        // Answer a repeated name without hashing or probing a bucket.
        if self.map.len() == 1 && self.bytes[1..self.bytes.len() - 1] == *name {
            return Ok(1);
        }
        self.intern_hashed(name, hash_slice(name))
    }
    #[inline]
    fn intern_hashed(&mut self, name: &[u8], hash: u64) -> Result<u32> {
        if let Some(off) = find(&self.map, &self.bytes, hash, name) {
            return Ok(off);
        }
        let off =
            u32::try_from(self.bytes.len()).map_err(|e| int_context(e, "Mach-O -r string table exceeds 4 GiB"))?;
        let new_len = self
            .bytes
            .len()
            .checked_add(name.len())
            .and_then(|size| size.checked_add(1))
            .context("Mach-O -r string-table size exceeds usize")?;
        u32::try_from(new_len).map_err(|e| int_context(e, "Mach-O -r string table exceeds 4 GiB"))?;
        self.bytes.extend_from_slice(name);
        self.bytes.push(0);
        self.map.insert_unique(hash, StringEntry { hash, offset: off, len: name.len() as u32 }, |entry| entry.hash);
        Ok(off)
    }
}

impl Default for Strtab {
    fn default() -> Self {
        Self::new()
    }
}

/// Can a section-based relocation of this type be corrected by plain integer
/// arithmetic on its field?
pub fn field_is_plain_integer(arch: Arch, rtype: u8) -> bool {
    match arch {
        // arm64 stores PAGE21/PAGEOFF12/BRANCH26 in instruction immediates.
        Arch::Arm64 => matches!(rtype, ARM64_RELOC_UNSIGNED | ARM64_RELOC_SUBTRACTOR),
        // Every x86-64 type that can appear without a symbol writes a plain
        // 4- or 8-byte value; GOT/TLV forms are symbol-only by definition.
        Arch::X86_64 => matches!(
            rtype,
            X86_64_RELOC_UNSIGNED
                | X86_64_RELOC_SIGNED
                | X86_64_RELOC_BRANCH
                | X86_64_RELOC_SUBTRACTOR
                | X86_64_RELOC_SIGNED_1
                | X86_64_RELOC_SIGNED_2
                | X86_64_RELOC_SIGNED_4
        ),
    }
}

pub fn is_subtractor(arch: Arch, rtype: u8) -> bool {
    match arch {
        Arch::Arm64 => rtype == ARM64_RELOC_SUBTRACTOR,
        Arch::X86_64 => rtype == X86_64_RELOC_SUBTRACTOR,
    }
}

/// Name of the symbol an `N_INDR` entry aliases: its `n_value` is a string
/// table offset, not an address.
pub fn indr_target<'a>(obj: &'a MachoObject, sym: &Nlist64) -> &'a [u8] {
    let Some(base) = usize::try_from(sym.n_value).ok().and_then(|value| obj.strtab_off.checked_add(value)) else {
        return b"";
    };
    let Some(end) = obj.strtab_off.checked_add(obj.strtab_len) else {
        return b"";
    };
    if sym.n_value == 0 || base >= end {
        return b"";
    }
    let rest = &obj.data[base..end];
    let stop = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    &rest[..stop]
}

fn stab(n_type: u8, n_strx: u32, n_sect: u8, n_desc: u16, n_value: u64) -> Nlist64 {
    Nlist64 { n_strx, n_type, n_sect, n_desc, n_value }
}

/// Append a debug map, as ld64 does: the `__DWARF` sections are dropped, so
/// stabs name each ORIGINAL object (`N_OSO`) and its source (`N_SO`), with an
/// `N_FUN` pair per function giving where it landed HERE, for `dsymutil` to
/// follow back to the objects' DWARF. They go first in the table, where ld64
/// puts them, since stabs count as local symbols.
pub fn append_debug_map(
    objects: &[MachoObject],
    strtab: &mut Strtab,
    syms: &mut Vec<Nlist64>,
    located: impl Fn(usize, usize, &Nlist64) -> Option<(u8, u64)>,
) -> Result<()> {
    let mut oso_paths = bald_macho_debug::OsoPathResolver::default();
    for (oi, obj) in objects.iter().enumerate() {
        if !obj.sections.iter().any(|s| s.in_segment(bald_macho_types::Segment::Dwarf)) {
            continue;
        }
        // Where the compile unit says it came from; the object's own path is
        // a serviceable stand-in when the DWARF cannot be read.
        //
        // Three N_SO entries open a unit, as ld64 writes them: an empty one,
        // then the directory (trailing slash included), then the base name.
        let src = bald_macho_debug::dwarf_source_path(obj).unwrap_or_else(|| obj.name.clone());
        syms.push(stab(N_SO, 0, 1, 0, 0));
        let (dir, base) = match src.rfind('/') {
            Some(k) => (&src[..k + 1], &src[k + 1..]),
            None => ("", src.as_str()),
        };
        if !dir.is_empty() {
            syms.push(stab(N_SO, strtab.intern(dir.as_bytes())?, 0, 0, 0));
        }
        syms.push(stab(N_SO, strtab.intern(base.as_bytes())?, 0, 0, 0));
        // N_OSO names the object to read DWARF from. Its value is a timestamp
        // ld64 uses to detect a stale object; 0 disables that check, which is
        // what keeps the output reproducible.
        let oso =
            oso_paths.resolve(&obj.name).with_context(|| format!("cannot resolve debug object path {}", obj.name))?;
        syms.push(stab(N_OSO, strtab.intern(&oso)?, 0, 1, oso_paths.timestamp(&obj.name)?));

        // One entry per defined symbol, mapping it to where it landed. A
        // function needs its SIZE too, as a second N_FUN with an empty name.
        // After atom splitting the atom IS the section, so its size is the
        // function's — no gap-to-the-next-symbol guess needed.
        let mut by_sect: FxHashMap<InputSectionId, Vec<(u64, usize)>> = FxHashMap::default();
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_common() {
                // A partial link retains tentative storage as a common symbol.
                // A sectionless GSYM lets the final linker describe its eventual
                // allocation while keeping this declaration's source owner.
                if let Some((section, address)) = located(oi, syi, sym) {
                    syms.push(stab(N_GSYM, strtab.intern(obj.sym_name(sym))?, section, 0, address));
                }
                continue;
            }
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let name = obj.sym_name(sym);
            if name.is_empty() || name.starts_with(b"L") || name.starts_with(b"l") {
                continue;
            }
            by_sect.entry(obj.sym_sect[syi]).or_default().push((sym.n_value, syi));
        }
        let mut sects: Vec<InputSectionId> = by_sect.keys().copied().collect();
        sects.sort_unstable();
        for section_id in sects {
            let si = section_id.index();
            let Some(in_sec) = obj.sections.get(si) else {
                continue;
            };
            let mut group = by_sect.remove(&section_id).unwrap_or_default();
            group.sort_unstable();
            let is_code = in_sec.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
            for (k, &(value, syi)) in group.iter().enumerate() {
                let sym = &obj.symbols[syi];
                // A definition that was left out has no address to name.
                let Some((n_sect, addr)) = located(oi, syi, sym) else {
                    continue;
                };
                let name = strtab.intern(obj.sym_name(sym))?;
                if is_code {
                    let section_end =
                        in_sec.addr.checked_add(in_sec.size).context("Mach-O -r debug-map section end exceeds u64")?;
                    let end = group.get(k + 1).map(|&(v, _)| v).unwrap_or(section_end);
                    // N_BNSYM/N_ENSYM bracket the pair, both carrying the
                    // function's ADDRESS, as ld64 writes them; ld64's own
                    // reader requires them.
                    syms.push(stab(N_BNSYM, 0, n_sect, 0, addr));
                    syms.push(stab(N_FUN, name, n_sect, 0, addr));
                    syms.push(stab(N_FUN, 0, 0, 0, end.saturating_sub(value)));
                    syms.push(stab(N_ENSYM, 0, n_sect, 0, addr));
                } else {
                    let n_type = if sym.is_ext() { N_GSYM } else { N_STSYM };
                    syms.push(stab(n_type, name, n_sect, 0, addr));
                }
            }
        }
        // Closes the compile unit.
        syms.push(stab(N_SO, 0, 1, 0, 0));
    }
    Ok(())
}

pub struct OutputSpec<'a> {
    pub objects: &'a [MachoObject<'a>],
    pub arch: Arch,
    pub platform_version: (u32, u32, u32),
    pub placements: &'a bald_macho_core::MachoPlacements,
    pub out: &'a mut [OutSect],
    pub order: &'a [OutputSectionId],
    pub max_align: u32,
    pub filesize: u64,
    pub vmsize: u64,
    pub syms: &'a [Nlist64],
    pub strtab: &'a Strtab,
}

fn file_offset(offset: u64) -> Result<u32> {
    u32::try_from(offset).map_err(|_| anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets"))
}

fn linker_option_size(option: &[String]) -> Result<u32> {
    let strings = option.iter().try_fold(0usize, |total, value| {
        total
            .checked_add(value.len())
            .and_then(|size| size.checked_add(1))
            .context("Mach-O -r linker-option strings exceed usize")
    })?;
    let strings = u32::try_from(strings).map_err(|e| int_context(e, "Mach-O -r linker-option strings exceed u32"))?;
    let unaligned = 12u32.checked_add(strings).context("Mach-O -r linker-option command exceeds u32")?;
    unaligned.checked_add(7).map(|size| size & !7).context("Mach-O -r linker-option command exceeds u32")
}

pub fn build_output(spec: OutputSpec<'_>) -> Result<Vec<u8>> {
    let OutputSpec {
        objects,
        arch,
        platform_version,
        placements,
        out,
        order,
        max_align,
        filesize,
        vmsize,
        syms,
        strtab,
    } = spec;
    // LC_LINKER_OPTION is the one input command worth carrying forward: it is
    // how `swiftc` names the runtime libraries a link needs.
    let mut linker_options: Vec<Vec<String>> = Vec::new();
    {
        let mut seen: rustc_hash::FxHashSet<Vec<String>> = Default::default();
        for obj in objects {
            for opt in &obj.linker_options {
                if seen.insert(opt.clone()) {
                    linker_options.push(opt.clone());
                }
            }
        }
    }
    let section_count = u32::try_from(out.len()).map_err(|e| int_context(e, "Mach-O -r section count exceeds u32"))?;
    let seg_cmd_size = section_count
        .checked_mul(80)
        .and_then(|size| size.checked_add(72))
        .context("Mach-O -r segment command size exceeds u32")?;
    let lo_size = linker_options.iter().try_fold(0u32, |total, option| {
        total.checked_add(linker_option_size(option)?).context("Mach-O -r linker-option commands exceed u32")
    })?;
    let data_in_code = data_in_code(objects, placements, out)?;
    let dic_cmd_size = if data_in_code.is_empty() { 0 } else { 16 };
    let hints = optimization_hints(objects, placements, out);
    let loh_cmd_size = if hints.is_empty() { 0 } else { 16 };
    let sizeofcmds =
        [seg_cmd_size, BUILD_VERSION_CMD_SIZE, SYMTAB_CMD_SIZE, DYSYMTAB_CMD_SIZE, lo_size, dic_cmd_size, loh_cmd_size]
            .into_iter()
            .try_fold(0u32, |total, size| {
                total.checked_add(size).context("Mach-O -r load-command region exceeds u32")
            })?;
    let linker_option_count = u32::try_from(linker_options.len())
        .map_err(|e| int_context(e, "Mach-O -r linker-option command count exceeds u32"))?;
    let ncmds = (4u32 + u32::from(dic_cmd_size != 0) + u32::from(loh_cmd_size != 0))
        .checked_add(linker_option_count)
        .context("Mach-O -r load-command count exceeds u32")?;

    let header_end = 32u64.checked_add(u64::from(sizeofcmds)).context("Mach-O -r header size exceeds u64")?;
    let alignment = 1u64.checked_shl(max_align).context("Mach-O -r maximum alignment exponent is too large")?;
    let data_start = checked_align_up(header_end, alignment, "-r data start")?;
    for &i in order {
        let section = out
            .get_mut(i.index())
            .with_context(|| format!("Mach-O -r order references missing output section {}", i.index()))?;
        if !section.zerofill {
            let offset = data_start.checked_add(section.addr).context("Mach-O -r section file offset exceeds u64")?;
            section.offset = file_offset(offset)?;
        }
    }
    let mut cursor = data_start.checked_add(filesize).context("Mach-O -r section data end exceeds u64")?;
    cursor = checked_align_up(cursor, 8, "-r relocation table start")?;
    let mut reloff = vec![0u32; out.len()];
    let mut reloc_counts = vec![0u32; out.len()];
    for &i in order {
        let section = out
            .get(i.index())
            .with_context(|| format!("Mach-O -r order references missing output section {}", i.index()))?;
        if section.relocs.is_empty() {
            continue;
        }
        reloff[i.index()] = file_offset(cursor)?;
        let count = u32::try_from(section.relocs.len())
            .map_err(|error| int_context(error, "Mach-O -r section relocation count exceeds u32"))?;
        reloc_counts[i.index()] = count;
        cursor = cursor
            .checked_add(u64::from(count).checked_mul(8).context("Mach-O -r relocation table size exceeds u64")?)
            .context("Mach-O -r relocation tables exceed u64")?;
    }
    let dic_off = file_offset(cursor)?;
    cursor = cursor.checked_add(data_in_code.len() as u64).context("Mach-O -r data-in-code table exceeds u64")?;
    let loh_off = file_offset(cursor)?;
    cursor = cursor.checked_add(hints.len() as u64).context("Mach-O -r optimization hints exceed u64")?;
    let symoff = checked_align_up(cursor, 8, "-r symbol table start")?;
    let symbol_count = u32::try_from(syms.len()).map_err(|e| int_context(e, "Mach-O -r symbol count exceeds u32"))?;
    let symbol_bytes = u64::from(symbol_count).checked_mul(16).context("Mach-O -r symbol table size exceeds u64")?;
    let stroff = symoff.checked_add(symbol_bytes).context("Mach-O -r string-table offset exceeds u64")?;
    let string_size =
        u32::try_from(strtab.bytes.len()).map_err(|e| int_context(e, "Mach-O -r string table exceeds 4 GiB"))?;
    let total = stroff.checked_add(u64::from(string_size)).context("Mach-O -r output size exceeds u64")?;
    let symoff = file_offset(symoff)?;
    let stroff = file_offset(stroff)?;

    let total = usize::try_from(total).map_err(|e| int_context(e, "Mach-O -r output exceeds addressable memory"))?;
    let mut buf = vec![0u8; total];

    // Header. MH_SUBSECTIONS_VIA_SYMBOLS is a promise about every byte of the
    // output, so it survives only if every input made it.
    let subsections = !objects.is_empty() && objects.iter().all(|o| o.flags & MH_SUBSECTIONS_VIA_SYMBOLS != 0);
    let header = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: arch.cputype(),
        // Preserved, not recomputed: arm64e is a different pointer ABI from
        // arm64 and the distinction lives only in this field.
        cpusubtype: objects.first().context("cannot build Mach-O -r output without an input object")?.cpusubtype,
        filetype: MH_OBJECT,
        ncmds,
        sizeofcmds,
        flags: if subsections { MH_SUBSECTIONS_VIA_SYMBOLS } else { 0 },
        reserved: 0,
    };
    let mut off = 0usize;
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&header));

    // One anonymous LC_SEGMENT_64 holding every section, as an object file has.
    let seg = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: seg_cmd_size,
        segname: [0u8; 16],
        vmaddr: 0,
        vmsize,
        fileoff: data_start,
        filesize,
        maxprot: VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
        initprot: VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
        nsects: section_count,
        flags: 0,
    };
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&seg));
    for &i in order {
        let s = &out[i.index()];
        let sect = Section64 {
            sectname: to_name16(&s.sectname),
            segname: to_name16(&s.segname),
            addr: s.addr,
            size: s.size,
            offset: s.offset,
            align: s.align_pow2,
            reloff: reloff[i.index()],
            nreloc: reloc_counts[i.index()],
            flags: s.flags,
            // reserved1/2 index the indirect symbol table for stub and
            // pointer sections. A relocatable object has no such tables, and
            // an input's indices would name entries that no longer exist.
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
        };
        bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&sect));
    }

    let (platform, minos, sdk) = platform_version;
    let bv =
        BuildVersionCommand { cmd: LC_BUILD_VERSION, cmdsize: BUILD_VERSION_CMD_SIZE, platform, minos, sdk, ntools: 0 };
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&bv));

    for opt in &linker_options {
        let cmdsize = linker_option_size(opt)?;
        bald_macho_core::put(&mut buf, &mut off, &LC_LINKER_OPTION.to_le_bytes());
        bald_macho_core::put(&mut buf, &mut off, &cmdsize.to_le_bytes());
        let option_count =
            u32::try_from(opt.len()).map_err(|e| int_context(e, "Mach-O -r linker-option count exceeds u32"))?;
        bald_macho_core::put(&mut buf, &mut off, &option_count.to_le_bytes());
        let start = off;
        for s in opt {
            bald_macho_core::put(&mut buf, &mut off, s.as_bytes());
            bald_macho_core::put(&mut buf, &mut off, &[0]);
        }
        off = start.checked_add(cmdsize as usize - 12).context("Mach-O -r linker-option output range exceeds usize")?;
    }

    let symtab = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: SYMTAB_CMD_SIZE,
        symoff,
        nsyms: symbol_count,
        stroff,
        strsize: string_size,
    };
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&symtab));
    // Locals (stabs among them), then defined externals, then undefined
    // ones: the symbol builder emits them in that order.
    let nlocal = syms.iter().position(Nlist64::is_ext).unwrap_or(syms.len());
    // Commons are undefined here too.
    let undefined = |sym: &Nlist64| sym.n_type_field() == N_UNDF;
    let nextdef = syms[nlocal..].iter().position(undefined).unwrap_or(syms.len() - nlocal);
    debug_assert!(syms[nlocal + nextdef..].iter().all(undefined));
    let dysymtab = DysymtabCommand {
        cmd: LC_DYSYMTAB,
        cmdsize: DYSYMTAB_CMD_SIZE,
        ilocalsym: 0,
        nlocalsym: nlocal as u32,
        iextdefsym: nlocal as u32,
        nextdefsym: nextdef as u32,
        iundefsym: (nlocal + nextdef) as u32,
        nundefsym: (syms.len() - nlocal - nextdef) as u32,
        ..bytemuck::Zeroable::zeroed()
    };
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&dysymtab));
    if dic_cmd_size != 0 {
        for word in [bald_macho_types::LC_DATA_IN_CODE, 16, dic_off, data_in_code.len() as u32] {
            bald_macho_core::put(&mut buf, &mut off, &word.to_le_bytes());
        }
        let start = dic_off as usize;
        buf[start..start + data_in_code.len()].copy_from_slice(&data_in_code);
    }
    if loh_cmd_size != 0 {
        let size = hints.len() as u32;
        for word in [bald_macho_types::LC_LINKER_OPTIMIZATION_HINT, 16, loh_off, size] {
            bald_macho_core::put(&mut buf, &mut off, &word.to_le_bytes());
        }
        buf[loh_off as usize..loh_off as usize + hints.len()].copy_from_slice(&hints);
    }
    debug_assert_eq!(off, 32 + sizeofcmds as usize);

    // Contents, relocations, symbols, strings.
    for &i in order {
        let s = &out[i.index()];
        if !s.zerofill {
            let start = s.offset as usize;
            let end = start.checked_add(s.bytes.len()).context("Mach-O -r section output range exceeds usize")?;
            buf.get_mut(start..end)
                .context("Mach-O -r section output range exceeds the file")?
                .copy_from_slice(&s.bytes);
        }
        // Written outside the zerofill check: a zerofill section holds no
        // bytes but its `nreloc`/`reloff` were still counted above, so
        // skipping it here would leave a header pointing at zeros.
        if !s.relocs.is_empty() {
            let start = reloff[i.index()] as usize;
            let bytes: &[u8] = bytemuck::cast_slice(&s.relocs);
            let end = start.checked_add(bytes.len()).context("Mach-O -r relocation output range exceeds usize")?;
            buf.get_mut(start..end)
                .context("Mach-O -r relocation output range exceeds the file")?
                .copy_from_slice(bytes);
        }
    }
    let sym_bytes: &[u8] = bytemuck::cast_slice(syms);
    let symbol_start = symoff as usize;
    let symbol_end =
        symbol_start.checked_add(sym_bytes.len()).context("Mach-O -r symbol output range exceeds usize")?;
    buf.get_mut(symbol_start..symbol_end)
        .context("Mach-O -r symbol output range exceeds the file")?
        .copy_from_slice(sym_bytes);
    let string_start = stroff as usize;
    let string_end =
        string_start.checked_add(strtab.bytes.len()).context("Mach-O -r string output range exceeds usize")?;
    buf.get_mut(string_start..string_end)
        .context("Mach-O -r string output range exceeds the file")?
        .copy_from_slice(&strtab.bytes);

    Ok(buf)
}

/// The inputs' linker optimization hints, their addresses moved to where
/// their sections went, for the final link to apply as ld64's `-r` keeps
/// them. A hint naming a dropped section's instruction is dropped.
fn optimization_hints(
    objects: &[MachoObject<'_>],
    placements: &bald_macho_core::MachoPlacements,
    out: &[OutSect],
) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        let moved = |address: u64| {
            let (si, section) = (object.sections.iter().enumerate())
                .find(|(_, section)| address >= section.addr && address - section.addr < section.size)?;
            let place = placements.get(bald_macho_ids::AtomId::from_indices_unchecked(oi, si))?;
            out[place.out_sec.index()].addr.checked_add(place.offset)?.checked_add(address - section.addr)
        };
        for hint in &object.optimization_hints {
            // ADRP_ADD_LDR, ADRP_LDR_GOT_LDR, ADRP_ADD_STR and ADRP_LDR_GOT_STR
            // name three instructions; the others two.
            let count = if matches!(hint.kind, 3..=6) { 3 } else { 2 };
            let Some(args) = hint.args[..count].iter().map(|&address| moved(address)).collect::<Option<Vec<u64>>>()
            else {
                continue;
            };
            bald_binary_write::write_uleb128(&mut bytes, u64::from(hint.kind));
            bald_binary_write::write_uleb128(&mut bytes, count as u64);
            args.into_iter().for_each(|address| bald_binary_write::write_uleb128(&mut bytes, address));
        }
    }
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    bytes
}

// MH_OBJECT data-in-code offsets live in the object's section-address space,
// as they do in clang objects, rather than the final image's file-offset space.
fn data_in_code(
    objects: &[MachoObject<'_>],
    placements: &bald_macho_core::MachoPlacements,
    out: &[OutSect],
) -> Result<Vec<u8>> {
    let mut entries = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        for (address, length, kind) in object.data_in_code() {
            let address = u64::from(address);
            let Some((si, section)) = object
                .sections
                .iter()
                .enumerate()
                .find(|(_, section)| address >= section.addr && address - section.addr < section.size)
            else {
                continue;
            };
            let Some(place) = placements.get(bald_macho_ids::AtomId::from_indices_unchecked(oi, si)) else {
                continue;
            };
            anyhow::ensure!(
                u64::from(length) <= section.size - (address - section.addr),
                "Mach-O data-in-code entry extends past its section"
            );
            let offset = out[place.out_sec.index()]
                .addr
                .checked_add(place.offset)
                .and_then(|base| base.checked_add(address - section.addr))
                .context("Mach-O -r data-in-code address overflows")?;
            entries.push((file_offset(offset)?, length, kind));
        }
    }
    entries.sort_unstable();
    let mut bytes = Vec::with_capacity(entries.len() * 8);
    for (address, length, kind) in entries {
        bytes.extend_from_slice(&u32::to_le_bytes(address));
        bytes.extend_from_slice(&u16::to_le_bytes(length));
        bytes.extend_from_slice(&u16::to_le_bytes(kind));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocatable_string_table_interns_without_duplicate_bytes() {
        let mut strings = Strtab::new();
        assert_eq!(strings.intern(b"alpha").unwrap(), 1);
        assert_eq!(strings.intern(b"beta").unwrap(), 7);
        assert_eq!(strings.intern(b"alpha").unwrap(), 1);
        assert_eq!(&strings.bytes, b"\0alpha\0beta\0");
    }

    #[test]
    fn colliding_string_spans_survive_growth_and_preserve_binary_names() {
        let mut strings = Strtab::new();
        let mut expected = vec![0];
        let mut names = Vec::new();
        let mut offsets = Vec::new();
        for i in 0..512u16 {
            let mut name = vec![0xff, 0];
            name.extend_from_slice(&i.to_le_bytes());
            name.resize(5 + usize::from(i % 61), b'x');
            let offset = expected.len() as u32;
            assert_eq!(strings.intern_hashed(&name, 7).unwrap(), offset);
            expected.extend_from_slice(&name);
            expected.push(0);
            names.push(name);
            offsets.push(offset);
        }
        for (name, &offset) in names.iter().zip(&offsets).rev() {
            assert_eq!(strings.intern_hashed(name, 7).unwrap(), offset);
        }
        assert_eq!(strings.bytes, expected);
        assert_eq!(strings.map.len(), names.len());
    }

    #[test]
    fn relocatable_command_sizes_are_checked() {
        assert_eq!(linker_option_size(&["-lswiftCore".into()]).unwrap(), 24);
    }
}
