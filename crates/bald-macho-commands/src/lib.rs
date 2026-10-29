//! Mach-O header, load-command, and segment emission.

use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_macho_core::{
    ARM_THREAD_STATE64, ARM_THREAD_STATE64_COUNT, Arch, BUILD_VERSION_CMD_SIZE, DYLD_INFO_CMD_SIZE,
    DYSYMTAB_CMD_SIZE, LINKEDIT_DATA_CMD_SIZE, MAIN_CMD_SIZE, OutSec, OutputMode,
    SOURCE_VERSION_CMD_SIZE, SYMTAB_CMD_SIZE, SegOut, X86_THREAD_STATE64, X86_THREAD_STATE64_COUNT,
    command_string_size, put, put_load_dylib_kind, put_rpath,
};
use bald_macho_ids::OutputSectionId;
use bald_macho_types::{
    BuildVersionCommand, DyldInfoCommand, DylibCommand, DylinkerCommand, DysymtabCommand,
    EntryPointCommand, LC_BUILD_VERSION, LC_CODE_SIGNATURE, LC_DATA_IN_CODE,
    LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO_ONLY, LC_DYSYMTAB,
    LC_FUNCTION_STARTS, LC_ID_DYLIB, LC_LOAD_DYLINKER, LC_MAIN, LC_SEGMENT_64, LC_SOURCE_VERSION,
    LC_SUB_FRAMEWORK, LC_SYMTAB, LC_UNIXTHREAD, LC_UUID, LinkeditDataCommand,
    MH_APP_EXTENSION_SAFE, MH_BINDS_TO_WEAK, MH_BUNDLE, MH_DEAD_STRIPPABLE_DYLIB, MH_DYLDLINK,
    MH_DYLIB, MH_EXECUTE, MH_HAS_TLV_DESCRIPTORS, MH_MAGIC_64, MH_NO_REEXPORTED_DYLIBS,
    MH_NOUNDEFS, MH_PIE, MH_TWOLEVEL, MH_WEAK_DEFINES, MachHeader64, S_THREAD_LOCAL_VARIABLES,
    SECTION_TYPE, Section64, SegmentCommand64, SymtabCommand, UUID_CMD_SIZE, VM_PROT_EXECUTE,
    VM_PROT_READ, to_name16,
};

/// 1-based output section number, given the section indices in the order the
/// segments emit them (`text_out` then `data_out`).
///
/// This has to be driven by the emission order rather than recomputed from
/// `out_secs`, because the two differ: the synthetic sections (__stubs, __got,
/// __thread_ptrs) are appended to `out_secs` after the input-derived ones but
/// emitted first within their segment.
pub fn out_sec_number(order: &[OutputSectionId], target: OutputSectionId) -> usize {
    order.iter().position(|&i| i == target).map_or(0, |p| p + 1)
}

pub struct CommandInputs<'a> {
    pub header: CommandHeader<'a>,
    pub segments: CommandSegments,
    pub linkedit: CommandLinkedit,
}

pub struct CommandHeader<'a> {
    pub mode: OutputMode,
    pub install_name: &'a str,
    /// `-flat_namespace`: clears MH_TWOLEVEL in the header flags.
    pub flat_namespace: bool,
    /// LC_ID_DYLIB versions; `None` uses LLD's 0.0.0 default.
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    /// LC_BUILD_VERSION: (platform id, minimum OS, SDK version).
    pub platform_version: (u32, u32, u32),
    /// Parallel to `dylib_names`: how each is loaded.
    pub dylib_uses: Vec<bald_macho_core::DylibUse>,
    /// MH_WEAK_DEFINES; see `DyldBlobs::weak_defines`.
    pub weak_defines: bool,
    /// MH_BINDS_TO_WEAK; see `DyldBlobs::binds_to_weak`.
    pub binds_to_weak: bool,
    pub dylib_names: Vec<String>,
    /// Parallel to `dylib_names`: each dependency's (compatibility, current)
    /// version, taken from its own LC_ID_DYLIB or text stub.
    pub dylib_versions: Vec<(u32, u32)>,
    /// `-rpath` entries, emitted as LC_RPATH.
    pub rpaths: Vec<String>,
    /// Emit LC_DYLD_CHAINED_FIXUPS + LC_DYLD_EXPORTS_TRIE instead of
    /// LC_DYLD_INFO_ONLY.
    pub chained: bool,
    pub cputype: i32,
    pub cpusubtype: i32,
    pub arch: Arch,
    pub options: &'a bald_macho_core::HeaderOptions,
}

pub struct CommandSegments {
    pub sizeofcmds: u32,
    pub text_vmsize: u64,
    pub text_filesize: u64,
    /// The data segments, in address order: __DATA_CONST then __DATA today,
    /// but the writer only loops over whatever it is given.
    pub data_segs: Vec<SegOut>,
    pub linkedit_fileoff: u64,
    pub linkedit_vmaddr: u64,
    pub linkedit_vmsize: u64,
    pub linkedit_size: u64,
    pub entry_addr: u64,
    pub init_routine: Option<u64>,
    pub base: u64,
    pub page: u64,
}

pub struct CommandLinkedit {
    pub rebase_off: u32,
    pub rebase_size: u32,
    pub bind_off: u32,
    pub bind_size: u32,
    pub weak_bind_off: u32,
    pub weak_bind_size: u32,
    pub export_off: u32,
    pub export_size: u32,
    pub chained_off: u32,
    pub chained_size: u32,
    pub func_starts_off: u32,
    pub func_starts_size: u32,
    pub data_in_code_off: u32,
    pub data_in_code_size: u32,
    pub symoff: u32,
    pub nsyms: u32,
    /// Locals come first in the symbol table; LC_DYSYMTAB's ranges
    /// describe that split and dyld relies on it.
    pub nlocal: u32,
    pub ndef: u32,
    pub nundef: u32,
    pub indirect_off: u32,
    pub nindirect: u32,
    pub stroff: u32,
    pub strsize: u32,
    pub code_sig_off: u32,
    pub code_sig_size: u32,
}

pub fn write_header_and_commands(
    out: &mut [u8],
    commands: &CommandInputs,
    out_secs: &[OutSec],
    text_out: &[OutputSectionId],
) -> Result<()> {
    let CommandInputs {
        header,
        segments,
        linkedit,
    } = commands;
    let commands_end = 32usize
        .checked_add(
            usize::try_from(segments.sizeofcmds)
                .map_err(|e| int_context(e, "Mach-O command size exceeds usize"))?,
        )
        .context("Mach-O command range overflows usize")?;
    if commands_end > out.len() {
        anyhow::bail!(
            "Mach-O header reserves commands through {commands_end:#x}, past the {:#x}-byte image",
            out.len()
        );
    }
    command_string_size(header.install_name, 24, "install name")?;
    for name in &header.dylib_names {
        command_string_size(name, 24, "dependency name")?;
    }
    for path in &header.rpaths {
        command_string_size(path, 12, "rpath")?;
    }

    let mach_header = build_mach_header(header, segments, linkedit, out_secs)?;
    out[..32].copy_from_slice(bytemuck::bytes_of(&mach_header));

    let mut offset = 32;
    write_segment_commands(out, &mut offset, header, segments, out_secs, text_out)?;
    write_dyld_commands(out, &mut offset, header, linkedit);
    write_symbol_commands(out, &mut offset, linkedit);
    if let Some(address) = segments.init_routine {
        // dyld adds the image slide and runs this before source constructors.
        // Unlike a pointer section, this needs no writable page or rebase.
        put(
            out,
            &mut offset,
            &bald_macho_types::LC_ROUTINES_64.to_le_bytes(),
        );
        put(
            out,
            &mut offset,
            &bald_macho_core::ROUTINES_64_CMD_SIZE.to_le_bytes(),
        );
        put(out, &mut offset, &address.to_le_bytes());
        put(out, &mut offset, &[0u8; 56]);
    }
    write_dylib_identity(out, &mut offset, header)?;
    if matches!(header.mode, OutputMode::Dylib)
        && let Some(umbrella) = &header.options.umbrella
    {
        let cmdsize = command_string_size(umbrella, 12, "umbrella name")?;
        put(out, &mut offset, &LC_SUB_FRAMEWORK.to_le_bytes());
        put(out, &mut offset, &cmdsize.to_le_bytes());
        put(out, &mut offset, &12u32.to_le_bytes());
        put_padded_string(out, &mut offset, umbrella.as_bytes(), cmdsize, 12);
    }
    for (cmd, string) in &header.options.string_commands {
        let cmdsize = command_string_size(string, 12, "load-command string")?;
        put(out, &mut offset, &cmd.to_le_bytes());
        put(out, &mut offset, &cmdsize.to_le_bytes());
        put(out, &mut offset, &12u32.to_le_bytes());
        put_padded_string(out, &mut offset, string.as_bytes(), cmdsize, 12);
    }

    if header.mode.is_dylib_like() {
        write_dependencies(out, &mut offset, header);
    }

    if !header.options.no_function_starts {
        write_function_starts(out, &mut offset, linkedit);
    }
    if !header.options.no_data_in_code {
        put(
            out,
            &mut offset,
            bytemuck::bytes_of(&LinkeditDataCommand {
                cmd: LC_DATA_IN_CODE,
                cmdsize: LINKEDIT_DATA_CMD_SIZE,
                dataoff: linkedit.data_in_code_off,
                datasize: linkedit.data_in_code_size,
            }),
        );
    }
    if header.options.encryptable {
        let cryptoff = text_out
            .iter()
            .map(|section| u64::from(out_secs[section.index()].offset))
            .min()
            .unwrap_or(segments.text_filesize);
        let cryptsize = segments
            .text_filesize
            .checked_sub(cryptoff)
            .context("encrypted text precedes its payload")?;
        let cryptoff = u32::try_from(cryptoff)
            .map_err(|e| int_context(e, "encrypted text offset exceeds u32"))?;
        let cryptsize = u32::try_from(cryptsize)
            .map_err(|e| int_context(e, "encrypted text size exceeds u32"))?;
        for field in [
            bald_macho_types::LC_ENCRYPTION_INFO_64,
            bald_macho_types::ENCRYPTION_INFO_64_CMD_SIZE,
            cryptoff,
            cryptsize,
            0,
            0,
        ] {
            put(out, &mut offset, &field.to_le_bytes());
        }
    }
    write_uuid_and_build_version(out, &mut offset, header);

    if header.mode.is_dynamic_executable() {
        write_dynamic_executable_commands(out, &mut offset, header, segments)?;
    } else if matches!(header.mode, OutputMode::StaticExecutable) {
        write_unix_thread(out, &mut offset, header.arch, segments.entry_addr);
    }

    if !header.options.no_code_signature {
        write_code_signature(out, &mut offset, linkedit);
    }
    if offset != commands_end {
        anyhow::bail!(
            "Mach-O command plan reserved {} bytes, but the writer emitted {}",
            segments.sizeofcmds,
            offset - 32
        );
    }
    Ok(())
}

fn build_mach_header(
    header: &CommandHeader<'_>,
    segments: &CommandSegments,
    linkedit: &CommandLinkedit,
    out_secs: &[OutSec],
) -> Result<MachHeader64> {
    // dyld only installs the real thread-local accessor for images advertising
    // descriptors, even when the section contents themselves are correct.
    let has_tlv = out_secs
        .iter()
        .any(|section| section.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES);
    let dylib = matches!(header.mode, OutputMode::Dylib);
    let tlv_flag = if has_tlv { MH_HAS_TLV_DESCRIPTORS } else { 0 }
        | if header.weak_defines {
            MH_WEAK_DEFINES
        } else {
            0
        }
        | if header.binds_to_weak {
            MH_BINDS_TO_WEAK
        } else {
            0
        }
        | if dylib && header.options.app_extension_safe {
            MH_APP_EXTENSION_SAFE
        } else {
            0
        }
        | if dylib && header.options.dead_strippable_dylib {
            MH_DEAD_STRIPPABLE_DYLIB
        } else {
            0
        };

    // The historical command counts assumed one data segment. The signed
    // adjustment also handles images with no data segment at all.
    let data_segment_count = u32::try_from(segments.data_segs.len())
        .map_err(|e| int_context(e, "Mach-O data-segment count exceeds u32"))?;
    let adjust = |count: u32| -> Result<u32> {
        count
            .checked_sub(1)
            .and_then(|count| count.checked_add(data_segment_count))
            .context("Mach-O load-command count exceeds u32")
    };
    let dependency_count = u32::try_from(header.dylib_names.len())
        .map_err(|e| int_context(e, "Mach-O dependency count exceeds u32"))?;
    let rpath_count = u32::try_from(header.rpaths.len())
        .map_err(|e| int_context(e, "Mach-O rpath count exceeds u32"))?;
    let two_level = if header.flat_namespace {
        0
    } else {
        MH_TWOLEVEL
    };
    let noundefs = if header.flat_namespace && linkedit.nundef > 0 {
        0
    } else {
        MH_NOUNDEFS
    };

    let (filetype, flags, ncmds) = match header.mode {
        OutputMode::Dylib | OutputMode::Bundle => {
            let bundle = header.mode.is_bundle();
            // Only a flat-namespace image has undefined symbols in ld64's
            // sense: two-level imports each name the dylib to find them in.
            let flags = MH_DYLDLINK
                | two_level
                | noundefs
                | tlv_flag
                | if dylib && !header.dylib_uses.iter().any(|dylib_use| dylib_use.reexport) {
                    MH_NO_REEXPORTED_DYLIBS
                } else {
                    0
                };
            (
                if bundle { MH_BUNDLE } else { MH_DYLIB },
                flags,
                adjust(
                    13u32
                        .checked_sub(u32::from(bundle))
                        .and_then(|count| count.checked_add(u32::from(header.chained)))
                        .and_then(|count| count.checked_add(dependency_count))
                        .and_then(|count| count.checked_add(rpath_count))
                        .context("Mach-O load-command count exceeds u32")?,
                )?,
            )
        }
        OutputMode::DynamicExecutable => (
            MH_EXECUTE,
            MH_DYLDLINK
                | two_level
                | noundefs
                | if header.options.no_pie { 0 } else { MH_PIE }
                | tlv_flag,
            adjust(
                15u32
                    .checked_add(u32::from(header.chained))
                    .and_then(|count| count.checked_add(dependency_count))
                    .and_then(|count| count.checked_add(rpath_count))
                    .context("Mach-O load-command count exceeds u32")?,
            )?,
        ),
        OutputMode::StaticExecutable => (MH_EXECUTE, MH_NOUNDEFS | tlv_flag, adjust(13)?),
    };
    let ncmds = ncmds
        .checked_add(u32::from(segments.init_routine.is_some()))
        .context("Mach-O load-command count exceeds u32")?
        .checked_add_signed(header.options.command_count_change(header.mode))
        .context("Mach-O load-command count exceeds u32")?;

    Ok(MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: header.cputype,
        cpusubtype: header.cpusubtype
            | if header.mode.is_dynamic_executable()
                && header.arch == Arch::X86_64
                && header.platform_version.0 == 1
                && header.platform_version.1 >= 0x000a_0500
            {
                i32::MIN
            } else {
                0
            },
        filetype,
        ncmds,
        sizeofcmds: segments.sizeofcmds,
        flags,
        reserved: 0,
    })
}

fn write_segment_commands(
    out: &mut [u8],
    offset: &mut usize,
    header: &CommandHeader<'_>,
    segments: &CommandSegments,
    out_secs: &[OutSec],
    text_out: &[OutputSectionId],
) -> Result<()> {
    let protections = |name: &str, default| {
        header
            .options
            .segment_protections
            .iter()
            .find(|(segment, _, _)| segment == name)
            .map_or(default, |(_, max, init)| (*max, *init))
    };
    let page_zero_size = header.options.base(header.mode);
    if !header.mode.is_dylib_like() && page_zero_size > 0 {
        let page_zero = SegmentCommand64 {
            cmd: LC_SEGMENT_64,
            cmdsize: 72,
            segname: to_name16("__PAGEZERO"),
            vmaddr: 0,
            vmsize: page_zero_size,
            fileoff: 0,
            filesize: 0,
            maxprot: protections("__PAGEZERO", (0, 0)).0,
            initprot: protections("__PAGEZERO", (0, 0)).1,
            nsects: 0,
            flags: 0,
        };
        put(out, offset, bytemuck::bytes_of(&page_zero));
    }

    write_segment_with_sects(
        out,
        offset,
        out_secs,
        &SegmentInputs {
            name: "__TEXT",
            vmaddr: segments.base,
            vmsize: segments.text_vmsize,
            fileoff: 0,
            filesize: segments.text_filesize,
            maxprot: protections(
                "__TEXT",
                (
                    VM_PROT_READ | VM_PROT_EXECUTE,
                    VM_PROT_READ | VM_PROT_EXECUTE,
                ),
            )
            .0,
            initprot: protections(
                "__TEXT",
                (
                    VM_PROT_READ | VM_PROT_EXECUTE,
                    VM_PROT_READ | VM_PROT_EXECUTE,
                ),
            )
            .1,
            flags: 0,
            members: text_out,
        },
    )?;

    for segment in &segments.data_segs {
        write_segment_with_sects(
            out,
            offset,
            out_secs,
            &SegmentInputs {
                name: &segment.name,
                vmaddr: segment.vmaddr,
                vmsize: segment.vmsize,
                fileoff: segment.fileoff,
                filesize: segment.filesize,
                maxprot: segment.maxprot,
                initprot: segment.initprot,
                flags: segment.flags,
                members: &segment.members,
            },
        )?;
    }

    let linkedit = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: 72,
        segname: to_name16("__LINKEDIT"),
        vmaddr: segments.linkedit_vmaddr,
        vmsize: segments.linkedit_vmsize.max(segments.page),
        fileoff: segments.linkedit_fileoff,
        filesize: segments.linkedit_size,
        maxprot: VM_PROT_READ,
        initprot: VM_PROT_READ,
        nsects: 0,
        flags: 0,
    };
    put(out, offset, bytemuck::bytes_of(&linkedit));
    Ok(())
}

/// A __LINKEDIT table's offset, or zero when the table is empty.
fn present(offset: u32, size: u32) -> u32 {
    if size > 0 { offset } else { 0 }
}

fn write_dyld_commands(
    out: &mut [u8],
    offset: &mut usize,
    header: &CommandHeader<'_>,
    linkedit: &CommandLinkedit,
) {
    if !header.mode.has_dyld() {
        return;
    }
    if header.chained {
        for (cmd, dataoff, size) in [
            (
                LC_DYLD_CHAINED_FIXUPS,
                linkedit.chained_off,
                linkedit.chained_size,
            ),
            (
                LC_DYLD_EXPORTS_TRIE,
                linkedit.export_off,
                linkedit.export_size,
            ),
        ] {
            let command = LinkeditDataCommand {
                cmd,
                cmdsize: LINKEDIT_DATA_CMD_SIZE,
                dataoff: present(dataoff, size),
                datasize: size,
            };
            put(out, offset, bytemuck::bytes_of(&command));
        }
        return;
    }

    let command = DyldInfoCommand {
        cmd: LC_DYLD_INFO_ONLY,
        cmdsize: DYLD_INFO_CMD_SIZE,
        rebase_off: present(linkedit.rebase_off, linkedit.rebase_size),
        rebase_size: linkedit.rebase_size,
        bind_off: present(linkedit.bind_off, linkedit.bind_size),
        bind_size: linkedit.bind_size,
        weak_bind_off: present(linkedit.weak_bind_off, linkedit.weak_bind_size),
        weak_bind_size: linkedit.weak_bind_size,
        lazy_bind_off: 0,
        lazy_bind_size: 0,
        export_off: present(linkedit.export_off, linkedit.export_size),
        export_size: linkedit.export_size,
    };
    put(out, offset, bytemuck::bytes_of(&command));
}

fn write_symbol_commands(out: &mut [u8], offset: &mut usize, linkedit: &CommandLinkedit) {
    let symtab = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: SYMTAB_CMD_SIZE,
        symoff: linkedit.symoff,
        nsyms: linkedit.nsyms,
        stroff: linkedit.stroff,
        strsize: linkedit.strsize,
    };
    put(out, offset, bytemuck::bytes_of(&symtab));

    let dysymtab = DysymtabCommand {
        cmd: LC_DYSYMTAB,
        cmdsize: DYSYMTAB_CMD_SIZE,
        ilocalsym: 0,
        nlocalsym: linkedit.nlocal,
        iextdefsym: linkedit.nlocal,
        nextdefsym: linkedit.ndef,
        iundefsym: linkedit.nlocal + linkedit.ndef,
        nundefsym: linkedit.nundef,
        tocoff: 0,
        ntoc: 0,
        modtaboff: 0,
        nmodtab: 0,
        extrefsymoff: 0,
        nextrefsyms: 0,
        indirectsymoff: present(linkedit.indirect_off, linkedit.nindirect),
        nindirectsyms: linkedit.nindirect,
        extreloff: 0,
        nextrel: 0,
        locreloff: 0,
        nlocrel: 0,
    };
    put(out, offset, bytemuck::bytes_of(&dysymtab));
}

fn write_dylib_identity(
    out: &mut [u8],
    offset: &mut usize,
    header: &CommandHeader<'_>,
) -> Result<()> {
    if !matches!(header.mode, OutputMode::Dylib) {
        return Ok(());
    }
    let cmdsize = command_string_size(header.install_name, 24, "install name")?;
    let command = DylibCommand {
        cmd: LC_ID_DYLIB,
        cmdsize,
        name_off: 24,
        timestamp: 1,
        current_version: header.current_version.unwrap_or(0),
        compatibility_version: header.compatibility_version.unwrap_or(0),
    };
    put(out, offset, bytemuck::bytes_of(&command));
    put_padded_string(out, offset, header.install_name.as_bytes(), cmdsize, 24);
    Ok(())
}

fn write_dependencies(out: &mut [u8], offset: &mut usize, header: &CommandHeader<'_>) {
    for (index, dependency) in header.dylib_names.iter().enumerate() {
        put_load_dylib_kind(
            out,
            offset,
            dependency,
            header.dylib_uses.get(index).copied().unwrap_or_default(),
            header
                .dylib_versions
                .get(index)
                .copied()
                .unwrap_or((0x1_0000, 0x1_0000)),
        );
    }
    for rpath in &header.rpaths {
        put_rpath(out, offset, rpath);
    }
}

/// A load command's trailing string, zero-padded to the end of a command of
/// `cmdsize` bytes whose fixed part is `header_size`.
fn put_padded_string(
    out: &mut [u8],
    offset: &mut usize,
    value: &[u8],
    cmdsize: u32,
    header_size: u32,
) {
    put(out, offset, value);
    for _ in value.len()..(cmdsize - header_size) as usize {
        out[*offset] = 0;
        *offset += 1;
    }
}

fn write_function_starts(out: &mut [u8], offset: &mut usize, linkedit: &CommandLinkedit) {
    let command = LinkeditDataCommand {
        cmd: LC_FUNCTION_STARTS,
        cmdsize: LINKEDIT_DATA_CMD_SIZE,
        dataoff: present(linkedit.func_starts_off, linkedit.func_starts_size),
        datasize: linkedit.func_starts_size,
    };
    put(out, offset, bytemuck::bytes_of(&command));
}

fn write_uuid_and_build_version(out: &mut [u8], offset: &mut usize, header: &CommandHeader<'_>) {
    if !header.options.no_uuid {
        put(out, offset, &LC_UUID.to_le_bytes());
        put(out, offset, &UUID_CMD_SIZE.to_le_bytes());
        put(out, offset, &[0; 16]);
    }

    for (platform, minos, sdk) in [
        Some(header.platform_version),
        header.options.platform_variant,
    ]
    .into_iter()
    .flatten()
    {
        if let Some(command) = bald_macho_types::version_min_command(platform, minos)
            .filter(|_| header.options.platform_variant.is_none())
        {
            for field in [command, bald_macho_types::VERSION_MIN_CMD_SIZE, minos, sdk] {
                put(out, offset, &field.to_le_bytes());
            }
        } else {
            let command = BuildVersionCommand {
                cmd: LC_BUILD_VERSION,
                cmdsize: BUILD_VERSION_CMD_SIZE,
                platform,
                minos,
                sdk,
                ntools: 0,
            };
            put(out, offset, bytemuck::bytes_of(&command));
        }
    }
    put(out, offset, &LC_SOURCE_VERSION.to_le_bytes());
    put(out, offset, &SOURCE_VERSION_CMD_SIZE.to_le_bytes());
    put(out, offset, &header.options.source_version.to_le_bytes());
}

fn write_dynamic_executable_commands(
    out: &mut [u8],
    offset: &mut usize,
    header: &CommandHeader<'_>,
    segments: &CommandSegments,
) -> Result<()> {
    const DYLD_PATH: &str = "/usr/lib/dyld";
    let cmdsize = command_string_size(DYLD_PATH, 12, "dynamic-linker path")?;
    let dylinker = DylinkerCommand {
        cmd: LC_LOAD_DYLINKER,
        cmdsize,
        name_off: 12,
    };
    put(out, offset, bytemuck::bytes_of(&dylinker));
    put_padded_string(out, offset, DYLD_PATH.as_bytes(), cmdsize, 12);

    let main = EntryPointCommand {
        cmd: LC_MAIN,
        cmdsize: MAIN_CMD_SIZE,
        entryoff: segments.entry_addr - segments.base,
        stacksize: header.options.stack_size,
    };
    put(out, offset, bytemuck::bytes_of(&main));
    write_dependencies(out, offset, header);
    Ok(())
}

fn write_unix_thread(out: &mut [u8], offset: &mut usize, arch: Arch, entry_addr: u64) {
    let mut thread = Vec::new();
    thread.extend_from_slice(&LC_UNIXTHREAD.to_le_bytes());
    match arch {
        Arch::Arm64 => {
            let state_size = 8 + 8 + ARM_THREAD_STATE64_COUNT * 4;
            thread.extend_from_slice(&state_size.to_le_bytes());
            thread.extend_from_slice(&ARM_THREAD_STATE64.to_le_bytes());
            thread.extend_from_slice(&ARM_THREAD_STATE64_COUNT.to_le_bytes());
            let mut registers = [0u64; 33];
            registers[32] = entry_addr;
            for register in registers {
                thread.extend_from_slice(&register.to_le_bytes());
            }
            thread.extend_from_slice(&0u32.to_le_bytes());
            thread.extend_from_slice(&0u32.to_le_bytes());
        }
        Arch::X86_64 => {
            let state_size = 8 + 8 + X86_THREAD_STATE64_COUNT * 4;
            thread.extend_from_slice(&state_size.to_le_bytes());
            thread.extend_from_slice(&X86_THREAD_STATE64.to_le_bytes());
            thread.extend_from_slice(&X86_THREAD_STATE64_COUNT.to_le_bytes());
            let mut registers = [0u64; 21];
            registers[16] = entry_addr;
            for register in registers {
                thread.extend_from_slice(&register.to_le_bytes());
            }
        }
    }
    put(out, offset, &thread);
}

fn write_code_signature(out: &mut [u8], offset: &mut usize, linkedit: &CommandLinkedit) {
    let command = LinkeditDataCommand {
        cmd: LC_CODE_SIGNATURE,
        cmdsize: LINKEDIT_DATA_CMD_SIZE,
        dataoff: linkedit.code_sig_off,
        datasize: linkedit.code_sig_size,
    };
    put(out, offset, bytemuck::bytes_of(&command));
}
struct SegmentInputs<'a> {
    name: &'a str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
    flags: u32,
    members: &'a [OutputSectionId],
}

/// Write one segment command followed by its section records.
fn write_segment_with_sects(
    out: &mut [u8],
    off: &mut usize,
    out_secs: &[OutSec],
    segment: &SegmentInputs<'_>,
) -> Result<()> {
    let &SegmentInputs {
        name,
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        flags,
        members,
    } = segment;
    let nsects = u32::try_from(members.len())
        .map_err(|e| int_context(e, "too many sections in a Mach-O segment"))?;
    let cmdsize = nsects
        .checked_mul(80)
        .and_then(|size| size.checked_add(72))
        .context("Mach-O segment command size exceeds u32")?;
    let seg = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize,
        segname: to_name16(name),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        nsects,
        flags,
    };
    out[*off..*off + 72].copy_from_slice(bytemuck::bytes_of(&seg));
    *off += 72;
    for &i in members {
        let os = out_secs
            .get(i.index())
            .with_context(|| format!("Mach-O segment references missing section {}", i.index()))?;
        let sc = Section64 {
            sectname: to_name16(&os.sectname),
            segname: to_name16(&os.segname),
            addr: os.addr,
            size: os.size,
            offset: if os.zerofill { 0 } else { os.offset },
            align: os.align_pow2,
            reloff: 0,
            nreloc: 0,
            flags: os.flags,
            reserved1: os.reserved1, // indirect-symtab start for stubs/GOT
            reserved2: os.reserved2, // stub entry size
            reserved3: 0,
        };
        out[*off..*off + 80].copy_from_slice(bytemuck::bytes_of(&sc));
        *off += 80;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    static NO_OPTIONS: std::sync::LazyLock<bald_macho_core::HeaderOptions> =
        std::sync::LazyLock::new(bald_macho_core::HeaderOptions::default);

    fn static_commands(sizeofcmds: u32) -> CommandInputs<'static> {
        CommandInputs {
            header: CommandHeader {
                mode: OutputMode::StaticExecutable,
                install_name: "a.out",
                flat_namespace: false,
                compatibility_version: None,
                current_version: None,
                platform_version: (1, 11 << 16, 11 << 16),
                dylib_uses: Vec::new(),
                weak_defines: false,
                binds_to_weak: false,
                dylib_names: Vec::new(),
                dylib_versions: Vec::new(),
                rpaths: Vec::new(),
                chained: false,
                cputype: Arch::X86_64.cputype(),
                cpusubtype: Arch::X86_64.cpusubtype(),
                arch: Arch::X86_64,
                options: &NO_OPTIONS,
            },
            segments: CommandSegments {
                sizeofcmds,
                text_vmsize: 0x1000,
                text_filesize: 0x1000,
                data_segs: Vec::new(),
                linkedit_fileoff: 0x1000,
                linkedit_vmaddr: 0x1_0000_1000,
                linkedit_vmsize: 0x1000,
                linkedit_size: 0,
                entry_addr: 0x1_0000_0800,
                init_routine: None,
                base: 0x1_0000_0000,
                page: 0x1000,
            },
            linkedit: CommandLinkedit {
                rebase_off: 0,
                rebase_size: 0,
                bind_off: 0,
                bind_size: 0,
                weak_bind_off: 0,
                weak_bind_size: 0,
                export_off: 0,
                export_size: 0,
                chained_off: 0,
                chained_size: 0,
                func_starts_off: 0,
                func_starts_size: 0,
                data_in_code_off: 0,
                data_in_code_size: 0,
                symoff: 0,
                nsyms: 0,
                nlocal: 0,
                ndef: 0,
                nundef: 0,
                indirect_off: 0,
                nindirect: 0,
                stroff: 0,
                strsize: 0,
                code_sig_off: 0,
                code_sig_size: 0,
            },
        }
    }

    #[test]
    fn writes_and_counts_static_x86_commands() {
        const COMMAND_BYTES: u32 = 616;
        let mut output = vec![0u8; 32 + usize::try_from(COMMAND_BYTES).unwrap()];
        write_header_and_commands(&mut output, &static_commands(COMMAND_BYTES), &[], &[]).unwrap();
        assert_eq!(u32::from_le_bytes(output[16..20].try_into().unwrap()), 12);
        assert_eq!(
            u32::from_le_bytes(output[20..24].try_into().unwrap()),
            COMMAND_BYTES
        );
    }

    #[test]
    fn rejects_short_or_mismatched_command_regions() {
        const COMMAND_BYTES: u32 = 616;
        let error = write_header_and_commands(
            &mut vec![0u8; 647],
            &static_commands(COMMAND_BYTES),
            &[],
            &[],
        )
        .unwrap_err();
        assert!(error.to_string().contains("past the"), "{error}");

        let error = write_header_and_commands(
            &mut vec![0u8; 1024],
            &static_commands(COMMAND_BYTES - 1),
            &[],
            &[],
        )
        .unwrap_err();
        assert!(error.to_string().contains("writer emitted"), "{error}");
    }

    #[test]
    fn validates_variable_command_string_sizes() {
        assert_eq!(
            command_string_size("/usr/lib/dyld", 12, "path").unwrap(),
            32
        );
        assert_eq!(command_string_size("libx.dylib", 24, "name").unwrap(), 40);
    }
}
