//! Mach-O header, load-command, and segment emission.

use bald_macho::*;
use bald_macho_core::*;

/// 1-based output section number, given the section indices in the order the
/// segments emit them (`text_out` then `data_out`).
///
/// This has to be driven by the emission order rather than recomputed from
/// `out_secs`, because the two differ: the synthetic sections (__stubs, __got,
/// __thread_ptrs) are appended to `out_secs` after the input-derived ones but
/// emitted first within their segment. Deriving the number from `out_secs`
/// order gave every symbol `n_sect = 1` — nominally __TEXT,__stubs — so `nm`
/// typed them `S` instead of `T` and lldb could not resolve a single name.
pub fn out_sec_number(order: &[usize], target: usize) -> usize {
    order.iter().position(|&i| i == target).map_or(0, |p| p + 1)
}

// --- Field read/write helpers ----------------------------------------------

/// Emit one LC_LOAD_DYLIB with the dependency's install name.
pub struct CommandInputs<'a> {
    pub header: CommandHeader<'a>,
    pub segments: CommandSegments,
    pub linkedit: CommandLinkedit,
}

pub struct CommandHeader<'a> {
    pub dylib: bool,
    pub dynamic_exe: bool,
    pub install_name: &'a str,
    pub bundle: bool,
    /// `-flat_namespace`: clears MH_TWOLEVEL in the header flags.
    pub flat_namespace: bool,
    /// LC_ID_DYLIB versions; `None` keeps ld64's 1.0.0 default.
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    /// LC_BUILD_VERSION: (platform id, minimum OS, SDK version).
    pub platform_version: (u32, u32, u32),
    /// Parallel to `dylib_names`: emit LC_LOAD_WEAK_DYLIB instead.
    pub weak_dylibs: Vec<bool>,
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
    pub base: u64,
    pub page: u64,
}

pub struct CommandLinkedit {
    pub rebase_off: u32,
    pub rebase_size: u32,
    pub bind_off: u32,
    pub bind_size: u32,
    pub export_off: u32,
    pub export_size: u32,
    pub chained_off: u32,
    pub chained_size: u32,
    pub func_starts_off: u32,
    pub func_starts_size: u32,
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
    c: &CommandInputs,
    out_secs: &[OutSec],
    text_out: &[usize],
    _data_out: &[usize],
) {
    let CommandInputs {
        header,
        segments,
        linkedit,
    } = c;
    // dyld installs the real thread-local accessor only for images that
    // ADVERTISE descriptors. Emitting a correct __thread_vars section is not
    // enough: without this flag dyld never walks it, every descriptor keeps
    // the __tlv_bootstrap placeholder, and the first access aborts in
    // _tlv_bootstrap_error. ld64 sets it whenever such a section exists.
    let has_tlv = out_secs
        .iter()
        .any(|s| s.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES);
    let tlv_flag = if has_tlv { MH_HAS_TLV_DESCRIPTORS } else { 0 };

    // The counts below assume ONE data segment, which was true when __DATA
    // was the only one. The adjustment is SIGNED: splitting out __DATA_CONST
    // adds a command, and an image with no data at all — which happens, and
    // which several tests link — now emits none where the count still
    // expected one.
    //
    // Getting this wrong does not truncate the file; the later commands are
    // still written. It makes everything after them invisible, including
    // LC_CODE_SIGNATURE, and arm64 kills an unsigned image with no
    // diagnostic. Counting one too MANY is just as bad in the other
    // direction: dyld reads whatever follows as a load command.
    let seg_delta = segments.data_segs.len() as i64 - 1;
    let adjust = |n: u32| -> u32 { (n as i64 + seg_delta).max(0) as u32 };

    // Every command set also ends with LC_CODE_SIGNATURE (+1).
    // -flat_namespace: dyld resolves by name across every loaded image, which
    // is precisely what MH_TWOLEVEL says the image does NOT do.
    let two_level = if header.flat_namespace {
        0
    } else {
        MH_TWOLEVEL
    };
    let (filetype, flags, ncmds) = if header.dylib {
        // TEXT, DATA, LINKEDIT, DYLD_INFO, SYMTAB, DYSYMTAB, ID_DYLIB, BUILD,
        // CODE_SIGNATURE, and one LC_LOAD_DYLIB per dependency. A dylib with
        // no undefined symbols keeps MH_NOUNDEFS; imports clear it.
        let flags = if linkedit.nundef == 0 {
            MH_NOUNDEFS | MH_DYLDLINK | two_level
        } else {
            MH_DYLDLINK | two_level
        } | tlv_flag;
        // +1 when chained: LC_DYLD_INFO_ONLY is one command, the chained
        // scheme is two (fixups + exports trie). Getting this wrong does not
        // truncate the file — the later commands are still written — it makes
        // everything after them INVISIBLE, including LC_CODE_SIGNATURE, and
        // arm64 kills an unsigned image with no diagnostic.
        (
            if header.bundle { MH_BUNDLE } else { MH_DYLIB },
            flags,
            // A bundle omits LC_ID_DYLIB.
            adjust(
                11 - header.bundle as u32
                    + header.chained as u32
                    + header.dylib_names.len() as u32
                    + header.rpaths.len() as u32,
            ),
        )
    } else if header.dynamic_exe {
        // PAGEZERO, TEXT, DATA, LINKEDIT, DYLD_INFO, SYMTAB, DYSYMTAB, BUILD,
        // LOAD_DYLINKER, MAIN, LOAD_DYLIB×n.
        (
            MH_EXECUTE,
            MH_DYLDLINK | two_level | MH_PIE | tlv_flag,
            adjust(
                12 + header.chained as u32
                    + header.dylib_names.len() as u32
                    + header.rpaths.len() as u32
                    + 1,
            ),
        )
    } else {
        // PAGEZERO, TEXT, DATA, LINKEDIT, SYMTAB, DYSYMTAB, BUILD, UNIXTHREAD.
        (MH_EXECUTE, MH_NOUNDEFS | tlv_flag, adjust(10u32 + 1))
    };
    let hdr = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: header.cputype,
        cpusubtype: header.cpusubtype,
        filetype,
        ncmds,
        sizeofcmds: segments.sizeofcmds,
        flags,
        reserved: 0,
    };
    out[..32].copy_from_slice(bytemuck::bytes_of(&hdr));

    let mut off = 32usize;

    // __PAGEZERO (executables only).
    if !header.dylib {
        let pz = SegmentCommand64 {
            cmd: LC_SEGMENT_64,
            cmdsize: 72,
            segname: to_name16("__PAGEZERO"),
            vmaddr: 0,
            vmsize: PAGEZERO_SIZE,
            fileoff: 0,
            filesize: 0,
            maxprot: 0,
            initprot: 0,
            nsects: 0,
            flags: 0,
        };
        put(out, &mut off, bytemuck::bytes_of(&pz));
    }

    // __TEXT (with sections).
    write_segment_with_sects(
        out,
        &mut off,
        out_secs,
        &SegmentInputs {
            name: "__TEXT",
            vmaddr: segments.base,
            vmsize: segments.text_vmsize,
            fileoff: 0,
            filesize: segments.text_filesize,
            maxprot: VM_PROT_READ | VM_PROT_EXECUTE,
            initprot: VM_PROT_READ | VM_PROT_EXECUTE,
            flags: 0,
            members: text_out,
        },
    );

    // The data segments, each with its own sections and protections.
    for seg in &segments.data_segs {
        write_segment_with_sects(
            out,
            &mut off,
            out_secs,
            &SegmentInputs {
                name: &seg.name,
                vmaddr: seg.vmaddr,
                vmsize: seg.vmsize,
                fileoff: seg.fileoff,
                filesize: seg.filesize,
                maxprot: seg.maxprot,
                initprot: seg.initprot,
                flags: seg.flags,
                members: &seg.members,
            },
        );
    }

    // __LINKEDIT.
    let le = SegmentCommand64 {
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
    put(out, &mut off, bytemuck::bytes_of(&le));

    // dyld metadata: either the classic opcode streams in one LC_DYLD_INFO_ONLY,
    // or the two linkedit_data_commands the chained scheme uses. Both commands
    // are emitted in the chained case even when the exports trie is empty, so
    // the command count matches what sizeofcmds reserved.
    if (header.dylib || header.dynamic_exe) && header.chained {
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
            let ld = LinkeditDataCommand {
                cmd,
                cmdsize: LINKEDIT_DATA_CMD_SIZE,
                dataoff: if size > 0 { dataoff } else { 0 },
                datasize: size,
            };
            put(out, &mut off, bytemuck::bytes_of(&ld));
        }
    }
    if (header.dylib || header.dynamic_exe) && !header.chained {
        let di = DyldInfoCommand {
            cmd: LC_DYLD_INFO_ONLY,
            cmdsize: DYLD_INFO_CMD_SIZE,
            rebase_off: if linkedit.rebase_size > 0 {
                linkedit.rebase_off
            } else {
                0
            },
            rebase_size: linkedit.rebase_size,
            bind_off: if linkedit.bind_size > 0 {
                linkedit.bind_off
            } else {
                0
            },
            bind_size: linkedit.bind_size,
            weak_bind_off: 0,
            weak_bind_size: 0,
            lazy_bind_off: 0,
            lazy_bind_size: 0,
            export_off: if linkedit.export_size > 0 {
                linkedit.export_off
            } else {
                0
            },
            export_size: linkedit.export_size,
        };
        put(out, &mut off, bytemuck::bytes_of(&di));
    }

    // LC_SYMTAB.
    let st = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: SYMTAB_CMD_SIZE,
        symoff: linkedit.symoff,
        nsyms: linkedit.nsyms,
        stroff: linkedit.stroff,
        strsize: linkedit.strsize,
    };
    put(out, &mut off, bytemuck::bytes_of(&st));

    // LC_DYSYMTAB: defined externals then undefined imports; the indirect
    // symbol table backs __stubs/__got.
    let dst = DysymtabCommand {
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
        indirectsymoff: if linkedit.nindirect > 0 {
            linkedit.indirect_off
        } else {
            0
        },
        nindirectsyms: linkedit.nindirect,
        extreloff: 0,
        nextrel: 0,
        locreloff: 0,
        nlocrel: 0,
    };
    put(out, &mut off, bytemuck::bytes_of(&dst));

    // LC_ID_DYLIB (dylibs): the install name other images record as NEEDED.
    // A bundle has none — nothing links against it, it is dlopen'd by path.
    if header.dylib && !header.bundle {
        let name = header.install_name.as_bytes();
        let cmdsize = align_u32(24 + name.len() as u32 + 1, 8);
        let idc = DylibCommand {
            cmd: LC_ID_DYLIB,
            cmdsize,
            name_off: 24,
            timestamp: 1,
            current_version: header.current_version.unwrap_or(0x1_0000),
            compatibility_version: header.compatibility_version.unwrap_or(0x1_0000),
        };
        put(out, &mut off, bytemuck::bytes_of(&idc));
        put(out, &mut off, name);
        // Pad the name to cmdsize with NULs.
        let pad = cmdsize as usize - 24 - name.len();
        for _ in 0..pad {
            out[off] = 0;
            off += 1;
        }
    }

    // LC_LOAD_DYLIB per dependency (dylibs; dynamic executables emit theirs
    // alongside the dyld/main commands below).
    if header.dylib {
        for (i, dep) in header.dylib_names.iter().enumerate() {
            put_load_dylib_kind(
                out,
                &mut off,
                dep,
                header.weak_dylibs.get(i).copied().unwrap_or(false),
                header
                    .dylib_versions
                    .get(i)
                    .copied()
                    .unwrap_or((0x1_0000, 0x1_0000)),
            );
        }
        for rp in &header.rpaths {
            put_rpath(out, &mut off, rp);
        }
    }

    // LC_FUNCTION_STARTS: emitted always, as ld64 does, so a stripped image
    // can still be symbolicated. Empty is legal and means "no functions".
    {
        let fs = LinkeditDataCommand {
            cmd: LC_FUNCTION_STARTS,
            cmdsize: LINKEDIT_DATA_CMD_SIZE,
            dataoff: if linkedit.func_starts_size > 0 {
                linkedit.func_starts_off
            } else {
                0
            },
            datasize: linkedit.func_starts_size,
        };
        put(out, &mut off, bytemuck::bytes_of(&fs));
    }

    // LC_UUID, written as zeros here and filled in once the image is complete
    // — the UUID is a digest OF the image, so it cannot be known yet. dyld
    // identifies images by it, and without one a crash report says
    // "<no uuid>" and cannot symbolicate.
    put(out, &mut off, &LC_UUID.to_le_bytes());
    put(out, &mut off, &UUID_CMD_SIZE.to_le_bytes());
    put(out, &mut off, &[0u8; 16]);

    // LC_BUILD_VERSION, supplied by the compiler driver's -platform_version.
    let (platform, minos, sdk) = header.platform_version;
    let bv = BuildVersionCommand {
        cmd: LC_BUILD_VERSION,
        cmdsize: BUILD_VERSION_CMD_SIZE,
        platform,
        minos,
        sdk,
        ntools: 0,
    };
    put(out, &mut off, bytemuck::bytes_of(&bv));

    // Dynamic executable: dyld path, load dylibs, and the LC_MAIN entry.
    if header.dynamic_exe {
        // LC_LOAD_DYLINKER: /usr/lib/dyld.
        const DYLD_PATH: &str = "/usr/lib/dyld";
        let name = DYLD_PATH.as_bytes();
        let cmdsize = align_u32(12 + name.len() as u32 + 1, 8);
        let dl = DylinkerCommand {
            cmd: LC_LOAD_DYLINKER,
            cmdsize,
            name_off: 12,
        };
        put(out, &mut off, bytemuck::bytes_of(&dl));
        put(out, &mut off, name);
        for _ in 0..(cmdsize as usize - 12 - name.len()) {
            out[off] = 0;
            off += 1;
        }

        // LC_MAIN: entry as a file offset from the __TEXT segment start.
        let main = EntryPointCommand {
            cmd: LC_MAIN,
            cmdsize: MAIN_CMD_SIZE,
            entryoff: segments.entry_addr - segments.base,
            stacksize: 0,
        };
        put(out, &mut off, bytemuck::bytes_of(&main));

        // LC_LOAD_DYLIB per dependency (ordinal = position in this list).
        for (i, dep) in header.dylib_names.iter().enumerate() {
            put_load_dylib_kind(
                out,
                &mut off,
                dep,
                header.weak_dylibs.get(i).copied().unwrap_or(false),
                header
                    .dylib_versions
                    .get(i)
                    .copied()
                    .unwrap_or((0x1_0000, 0x1_0000)),
            );
        }
        // LC_RPATH after them: dyld reads the whole list regardless of order,
        // and keeping the dylibs contiguous keeps their ordinals obvious.
        for rp in &header.rpaths {
            put_rpath(out, &mut off, rp);
        }
    }

    // LC_UNIXTHREAD (static executables only): initial register state, pc.
    if !header.dylib && !header.dynamic_exe {
        let mut thread = Vec::new();
        thread.extend_from_slice(&LC_UNIXTHREAD.to_le_bytes());
        match header.arch {
            Arch::Arm64 => {
                let ts_size = 8 + 8 + ARM_THREAD_STATE64_COUNT * 4;
                thread.extend_from_slice(&ts_size.to_le_bytes());
                thread.extend_from_slice(&ARM_THREAD_STATE64.to_le_bytes());
                thread.extend_from_slice(&ARM_THREAD_STATE64_COUNT.to_le_bytes());
                // 34 u64: x0..x28, fp, lr, sp, pc, cpsr(+pad); pc is #32.
                let mut regs = [0u64; 33];
                regs[32] = segments.entry_addr;
                for r in regs {
                    thread.extend_from_slice(&r.to_le_bytes());
                }
                thread.extend_from_slice(&0u32.to_le_bytes()); // cpsr
                thread.extend_from_slice(&0u32.to_le_bytes()); // pad
            }
            Arch::X86_64 => {
                let ts_size = 8 + 8 + X86_THREAD_STATE64_COUNT * 4;
                thread.extend_from_slice(&ts_size.to_le_bytes());
                thread.extend_from_slice(&X86_THREAD_STATE64.to_le_bytes());
                thread.extend_from_slice(&X86_THREAD_STATE64_COUNT.to_le_bytes());
                // 21 u64: rax..r15 (16), rip(16), rflags, cs, fs, gs; rip is #16.
                let mut regs = [0u64; 21];
                regs[16] = segments.entry_addr;
                for r in regs {
                    thread.extend_from_slice(&r.to_le_bytes());
                }
            }
        }
        put(out, &mut off, &thread);
    }

    // LC_CODE_SIGNATURE (last): points at the ad-hoc signature in __LINKEDIT.
    let cs = LinkeditDataCommand {
        cmd: LC_CODE_SIGNATURE,
        cmdsize: LINKEDIT_DATA_CMD_SIZE,
        dataoff: linkedit.code_sig_off,
        datasize: linkedit.code_sig_size,
    };
    put(out, &mut off, bytemuck::bytes_of(&cs));
}

/// Values and member sections for one `LC_SEGMENT_64` command.
pub struct SegmentInputs<'a> {
    pub name: &'a str,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: i32,
    pub initprot: i32,
    pub flags: u32,
    pub members: &'a [usize],
}

/// Write one segment command followed by its section records.
pub fn write_segment_with_sects(
    out: &mut [u8],
    off: &mut usize,
    out_secs: &[OutSec],
    segment: &SegmentInputs<'_>,
) {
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
    let nsects = members.len() as u32;
    let seg = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: 72 + 80 * nsects,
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
        let os = &out_secs[i];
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
}
