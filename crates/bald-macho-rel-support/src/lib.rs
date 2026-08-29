//! Support phases for Mach-O relocatable output.

use anyhow::{Context, Result};
use rustc_hash::FxHashMap;

use bald_macho::{
    ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED, BuildVersionCommand, LC_BUILD_VERSION,
    LC_LINKER_OPTION, LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC_64, MH_OBJECT, MH_SUBSECTIONS_VIA_SYMBOLS,
    MachHeader64, N_BNSYM, N_ENSYM, N_FUN, N_GSYM, N_OSO, N_SO, Nlist64, RelocationInfo,
    S_ATTR_PURE_INSTRUCTIONS, Section64, SegmentCommand64, SymtabCommand, VM_PROT_EXECUTE,
    VM_PROT_READ, VM_PROT_WRITE, X86_64_RELOC_BRANCH, X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1,
    X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4, X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_UNSIGNED,
    to_name16,
};
use bald_macho_core::{Arch, BUILD_VERSION_CMD_SIZE, SYMTAB_CMD_SIZE};
use bald_macho_ids::{InputSectionId, OutputSectionId};
use bald_macho_input::MachoObject;

/// One merged output section.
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

/// Interning for the output string table.
pub struct Strtab {
    pub bytes: Vec<u8>,
    map: FxHashMap<Vec<u8>, u32>,
}

impl Strtab {
    pub fn new() -> Self {
        // Index 0 is the empty string, which is what `n_strx == 0` means.
        Strtab {
            bytes: vec![0],
            map: FxHashMap::default(),
        }
    }
    pub fn intern(&mut self, name: &[u8]) -> Result<u32> {
        if name.is_empty() {
            return Ok(0);
        }
        if let Some(&off) = self.map.get(name) {
            return Ok(off);
        }
        let off =
            u32::try_from(self.bytes.len()).context("Mach-O -r string table exceeds 4 GiB")?;
        let new_len = self
            .bytes
            .len()
            .checked_add(name.len())
            .and_then(|size| size.checked_add(1))
            .context("Mach-O -r string-table size exceeds usize")?;
        u32::try_from(new_len).context("Mach-O -r string table exceeds 4 GiB")?;
        self.bytes.extend_from_slice(name);
        self.bytes.push(0);
        self.map.insert(name.to_vec(), off);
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
    let Some(base) = usize::try_from(sym.n_value)
        .ok()
        .and_then(|value| obj.strtab_off.checked_add(value))
    else {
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

pub fn append_debug_map(
    objects: &[MachoObject],
    strtab: &mut Strtab,
    syms: &mut Vec<Nlist64>,
    located: impl Fn(usize, usize, &Nlist64) -> Option<(u8, u64)>,
) -> Result<()> {
    // --- The debug map, first of all. --------------------------------------
    //
    // Dropping the `__DWARF` sections above is only half of what ld64 does,
    // and on its own it destroys debuggability rather than relocating it. The
    // other half is this: stabs naming each ORIGINAL object (`N_OSO`) and the
    // source it was built from (`N_SO`), with an `N_FUN` pair per function
    // giving the address it landed at HERE. `dsymutil` follows those back to
    // the .o files, which still hold the DWARF.
    //
    // Measured, the difference is total. A program linked through a partial
    // object that carried this reports two entries under
    // `dsymutil -dump-debug-map` and yields full line tables; through one that
    // did not, zero entries and no debug info at all.
    //
    // First in the table because that is where ld64 puts them, and because
    // stabs count as local symbols to anything reading the grouping.
    let oso_cwd = std::env::current_dir().ok();
    for (oi, obj) in objects.iter().enumerate() {
        if !obj.sections.iter().any(|s| s.segname == "__DWARF") {
            continue;
        }
        // Where the compile unit says it came from; the object's own path is
        // a serviceable stand-in when the DWARF cannot be read.
        //
        // Three N_SO entries open a unit, as ld64 writes them: an empty one,
        // then the directory (trailing slash included), then the base name.
        let src = bald_macho_debug::dwarf_source_path(obj).unwrap_or_else(|| obj.name.clone());
        syms.push(Nlist64 {
            n_strx: 0,
            n_type: N_SO,
            n_sect: 1,
            n_desc: 0,
            n_value: 0,
        });
        let (dir, base) = match src.rfind('/') {
            Some(k) => (&src[..k + 1], &src[k + 1..]),
            None => ("", src.as_str()),
        };
        if !dir.is_empty() {
            let strx = strtab.intern(dir.as_bytes())?;
            syms.push(Nlist64 {
                n_strx: strx,
                n_type: N_SO,
                n_sect: 0,
                n_desc: 0,
                n_value: 0,
            });
        }
        let strx = strtab.intern(base.as_bytes())?;
        syms.push(Nlist64 {
            n_strx: strx,
            n_type: N_SO,
            n_sect: 0,
            n_desc: 0,
            n_value: 0,
        });
        // N_OSO names the object to read DWARF from. Its value is a timestamp
        // ld64 uses to detect a stale object; 0 disables that check, which is
        // what keeps the output reproducible.
        let oso = oso_cwd.as_deref().map_or_else(
            || bald_macho_debug::oso_path(&obj.name),
            |cwd| bald_macho_debug::oso_path_from_cwd(&obj.name, cwd),
        );
        let strx = strtab.intern(oso.as_bytes())?;
        syms.push(Nlist64 {
            n_strx: strx,
            n_type: N_OSO,
            n_sect: 0,
            n_desc: 1,
            n_value: 0,
        });

        // One entry per defined symbol, mapping it to where it landed. A
        // function needs its SIZE too, as a second N_FUN with an empty name.
        // After atom splitting the atom IS the section, so its size is the
        // function's — no gap-to-the-next-symbol guess needed.
        let mut by_sect: FxHashMap<InputSectionId, Vec<(u64, usize)>> = FxHashMap::default();
        for (syi, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_defined_sect() {
                continue;
            }
            let name = obj.sym_name(sym);
            if name.is_empty() || name.starts_with(b"L") || name.starts_with(b"l") {
                continue;
            }
            by_sect
                .entry(obj.sym_sect[syi])
                .or_default()
                .push((sym.n_value, syi));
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
                    let section_end = in_sec
                        .addr
                        .checked_add(in_sec.size)
                        .context("Mach-O -r debug-map section end exceeds u64")?;
                    let end = group.get(k + 1).map(|&(v, _)| v).unwrap_or(section_end);
                    // N_BNSYM/N_ENSYM bracket the pair, both carrying the
                    // function's ADDRESS (not its end — that is what ld64
                    // writes). They are not decoration: ld64's own reader
                    // segfaulted on a debug map that had the N_FUN entries
                    // without them.
                    syms.push(Nlist64 {
                        n_strx: 0,
                        n_type: N_BNSYM,
                        n_sect,
                        n_desc: 0,
                        n_value: addr,
                    });
                    syms.push(Nlist64 {
                        n_strx: name,
                        n_type: N_FUN,
                        n_sect,
                        n_desc: 0,
                        n_value: addr,
                    });
                    syms.push(Nlist64 {
                        n_strx: 0,
                        n_type: N_FUN,
                        n_sect: 0,
                        n_desc: 0,
                        n_value: end.saturating_sub(value),
                    });
                    syms.push(Nlist64 {
                        n_strx: 0,
                        n_type: N_ENSYM,
                        n_sect,
                        n_desc: 0,
                        n_value: addr,
                    });
                } else if sym.is_ext() {
                    syms.push(Nlist64 {
                        n_strx: name,
                        n_type: N_GSYM,
                        n_sect,
                        n_desc: 0,
                        n_value: addr,
                    });
                }
            }
        }
        // Closes the compile unit.
        syms.push(Nlist64 {
            n_strx: 0,
            n_type: N_SO,
            n_sect: 1,
            n_desc: 0,
            n_value: 0,
        });
    }
    Ok(())
}

pub struct OutputSpec<'a> {
    pub objects: &'a [MachoObject<'a>],
    pub arch: Arch,
    pub platform_version: (u32, u32, u32),
    pub out: &'a mut [OutSect],
    pub order: &'a [OutputSectionId],
    pub max_align: u32,
    pub filesize: u64,
    pub vmsize: u64,
    pub syms: &'a [Nlist64],
    pub strtab: &'a Strtab,
}

fn checked_align_up(value: u64, alignment: u64, what: &str) -> Result<u64> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .with_context(|| format!("Mach-O -r {what} overflows while aligning"))
}

fn linker_option_size(option: &[String]) -> Result<u32> {
    let strings = option.iter().try_fold(0usize, |total, value| {
        total
            .checked_add(value.len())
            .and_then(|size| size.checked_add(1))
            .context("Mach-O -r linker-option strings exceed usize")
    })?;
    let strings = u32::try_from(strings).context("Mach-O -r linker-option strings exceed u32")?;
    let unaligned = 12u32
        .checked_add(strings)
        .context("Mach-O -r linker-option command exceeds u32")?;
    unaligned
        .checked_add(7)
        .map(|size| size & !7)
        .context("Mach-O -r linker-option command exceeds u32")
}

pub fn build_output(spec: OutputSpec<'_>) -> Result<Vec<u8>> {
    let OutputSpec {
        objects,
        arch,
        platform_version,
        out,
        order,
        max_align,
        filesize,
        vmsize,
        syms,
        strtab,
    } = spec;
    // --- Load commands. ----------------------------------------------------
    //
    // LC_LINKER_OPTION is the one input command worth carrying forward: it is
    // how `swiftc` names the runtime libraries a link needs, and a partial
    // object that dropped them would leave the final link with undefined
    // `__swift_FORCE_LOAD_$_*` symbols and no way to know why.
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
    let section_count = u32::try_from(out.len()).context("Mach-O -r section count exceeds u32")?;
    let seg_cmd_size = section_count
        .checked_mul(80)
        .and_then(|size| size.checked_add(72))
        .context("Mach-O -r segment command size exceeds u32")?;
    let lo_size = linker_options.iter().try_fold(0u32, |total, option| {
        total
            .checked_add(linker_option_size(option)?)
            .context("Mach-O -r linker-option commands exceed u32")
    })?;
    let sizeofcmds = [
        seg_cmd_size,
        BUILD_VERSION_CMD_SIZE,
        SYMTAB_CMD_SIZE,
        lo_size,
    ]
    .into_iter()
    .try_fold(0u32, |total, size| {
        total
            .checked_add(size)
            .context("Mach-O -r load-command region exceeds u32")
    })?;
    let linker_option_count = u32::try_from(linker_options.len())
        .context("Mach-O -r linker-option command count exceeds u32")?;
    let ncmds = 3u32
        .checked_add(linker_option_count)
        .context("Mach-O -r load-command count exceeds u32")?;

    let header_end = 32u64
        .checked_add(u64::from(sizeofcmds))
        .context("Mach-O -r header size exceeds u64")?;
    let alignment = 1u64
        .checked_shl(max_align)
        .context("Mach-O -r maximum alignment exponent is too large")?;
    let data_start = checked_align_up(header_end, alignment, "data start")?;
    for &i in order {
        let section = out.get_mut(i.index()).with_context(|| {
            format!(
                "Mach-O -r order references missing output section {}",
                i.index()
            )
        })?;
        if !section.zerofill {
            let offset = data_start
                .checked_add(section.addr)
                .context("Mach-O -r section file offset exceeds u64")?;
            section.offset = u32::try_from(offset).map_err(|_| {
                anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets")
            })?;
        }
    }
    let mut cursor = data_start
        .checked_add(filesize)
        .context("Mach-O -r section data end exceeds u64")?;
    cursor = checked_align_up(cursor, 8, "relocation table start")?;
    let mut reloff = vec![0u32; out.len()];
    let mut reloc_counts = vec![0u32; out.len()];
    for &i in order {
        let section = out.get(i.index()).with_context(|| {
            format!(
                "Mach-O -r order references missing output section {}",
                i.index()
            )
        })?;
        if section.relocs.is_empty() {
            continue;
        }
        reloff[i.index()] = u32::try_from(cursor).map_err(|_| {
            anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets")
        })?;
        let count = u32::try_from(section.relocs.len())
            .context("Mach-O -r section relocation count exceeds u32")?;
        reloc_counts[i.index()] = count;
        cursor = cursor
            .checked_add(
                u64::from(count)
                    .checked_mul(8)
                    .context("Mach-O -r relocation table size exceeds u64")?,
            )
            .context("Mach-O -r relocation tables exceed u64")?;
    }
    let symoff = checked_align_up(cursor, 8, "symbol table start")?;
    let symbol_count = u32::try_from(syms.len()).context("Mach-O -r symbol count exceeds u32")?;
    let symbol_bytes = u64::from(symbol_count)
        .checked_mul(16)
        .context("Mach-O -r symbol table size exceeds u64")?;
    let stroff = symoff
        .checked_add(symbol_bytes)
        .context("Mach-O -r string-table offset exceeds u64")?;
    let string_size =
        u32::try_from(strtab.bytes.len()).context("Mach-O -r string table exceeds 4 GiB")?;
    let total = stroff
        .checked_add(u64::from(string_size))
        .context("Mach-O -r output size exceeds u64")?;
    let symoff = u32::try_from(symoff)
        .map_err(|_| anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets"))?;
    let stroff = u32::try_from(stroff)
        .map_err(|_| anyhow::anyhow!("-r output is too large for 32-bit Mach-O file offsets"))?;

    let total = usize::try_from(total).context("Mach-O -r output exceeds addressable memory")?;
    let mut buf = vec![0u8; total];

    // Header. MH_SUBSECTIONS_VIA_SYMBOLS is a promise about every byte of the
    // output, so it survives only if every input made it.
    let subsections = !objects.is_empty()
        && objects
            .iter()
            .all(|o| o.flags & MH_SUBSECTIONS_VIA_SYMBOLS != 0);
    let header = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: arch.cputype(),
        // Preserved, not recomputed: arm64e is a different pointer ABI from
        // arm64 and the distinction lives only in this field.
        cpusubtype: objects
            .first()
            .context("cannot build Mach-O -r output without an input object")?
            .cpusubtype,
        filetype: MH_OBJECT,
        ncmds,
        sizeofcmds,
        flags: if subsections {
            MH_SUBSECTIONS_VIA_SYMBOLS
        } else {
            0
        },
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
    let bv = BuildVersionCommand {
        cmd: LC_BUILD_VERSION,
        cmdsize: BUILD_VERSION_CMD_SIZE,
        platform,
        minos,
        sdk,
        ntools: 0,
    };
    bald_macho_core::put(&mut buf, &mut off, bytemuck::bytes_of(&bv));

    for opt in &linker_options {
        let cmdsize = linker_option_size(opt)?;
        bald_macho_core::put(&mut buf, &mut off, &LC_LINKER_OPTION.to_le_bytes());
        bald_macho_core::put(&mut buf, &mut off, &cmdsize.to_le_bytes());
        let option_count =
            u32::try_from(opt.len()).context("Mach-O -r linker-option count exceeds u32")?;
        bald_macho_core::put(&mut buf, &mut off, &option_count.to_le_bytes());
        let start = off;
        for s in opt {
            bald_macho_core::put(&mut buf, &mut off, s.as_bytes());
            bald_macho_core::put(&mut buf, &mut off, &[0]);
        }
        off = start
            .checked_add(cmdsize as usize - 12)
            .context("Mach-O -r linker-option output range exceeds usize")?;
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
    debug_assert_eq!(off, 32 + sizeofcmds as usize);

    // Contents, relocations, symbols, strings.
    for &i in order {
        let s = &out[i.index()];
        if !s.zerofill {
            let start = s.offset as usize;
            let end = start
                .checked_add(s.bytes.len())
                .context("Mach-O -r section output range exceeds usize")?;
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
            let end = start
                .checked_add(bytes.len())
                .context("Mach-O -r relocation output range exceeds usize")?;
            buf.get_mut(start..end)
                .context("Mach-O -r relocation output range exceeds the file")?
                .copy_from_slice(bytes);
        }
    }
    let sym_bytes: &[u8] = bytemuck::cast_slice(syms);
    let symbol_start = symoff as usize;
    let symbol_end = symbol_start
        .checked_add(sym_bytes.len())
        .context("Mach-O -r symbol output range exceeds usize")?;
    buf.get_mut(symbol_start..symbol_end)
        .context("Mach-O -r symbol output range exceeds the file")?
        .copy_from_slice(sym_bytes);
    let string_start = stroff as usize;
    let string_end = string_start
        .checked_add(strtab.bytes.len())
        .context("Mach-O -r string output range exceeds usize")?;
    buf.get_mut(string_start..string_end)
        .context("Mach-O -r string output range exceeds the file")?
        .copy_from_slice(&strtab.bytes);

    Ok(buf)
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
    fn relocatable_command_sizes_are_checked_and_aligned() {
        assert_eq!(linker_option_size(&["-lswiftCore".into()]).unwrap(), 24);
        assert_eq!(checked_align_up(0x1001, 0x1000, "test").unwrap(), 0x2000);
        assert!(checked_align_up(u64::MAX, 0x1000, "test").is_err());
    }
}
