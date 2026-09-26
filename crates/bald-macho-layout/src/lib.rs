use anyhow::{Context, Result};
use bald_macho::{
    CPU_SUBTYPE_ARM64E, S_ATTR_PURE_INSTRUCTIONS, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL,
    SECTION_TYPE, SG_READ_ONLY, UUID_CMD_SIZE, VM_PROT_READ, VM_PROT_WRITE,
};
use bald_macho_core::{
    ARM_THREAD_STATE64_COUNT, Arch, BUILD_VERSION_CMD_SIZE, DYLD_INFO_CMD_SIZE, DYSYMTAB_CMD_SIZE,
    LINKEDIT_DATA_CMD_SIZE, MAIN_CMD_SIZE, OutSec, OutputMode, SYMTAB_CMD_SIZE, SegOut,
    X86_THREAD_STATE64_COUNT, command_string_size, rpaths_size, seg_rank,
};
use bald_macho_dylib::MachoDylib;
use bald_macho_ids::OutputSectionId;
use bald_macho_input::MachoObject;
use std::path::Path;

pub struct ImageLayout {
    pub text_out: Vec<OutputSectionId>,
    pub data_out: Vec<OutputSectionId>,
    pub install_name: String,
    pub sizeofcmds: u32,
    pub arm64e: bool,
    pub chained: bool,
    pub text_vmsize: u64,
    pub text_filesize: u64,
    pub data_vmaddr: u64,
    pub data_vmsize: u64,
    pub data_fileoff: u64,
    pub data_segs: Vec<SegOut>,
    pub linkedit_fileoff: u64,
}

#[derive(Clone, Copy)]
pub struct LayoutOptions<'a> {
    pub sectalign: &'a [(String, String, u32)],
    pub install_name: Option<&'a str>,
    pub chained_fixups: bool,
    pub rpaths: &'a [String],
    pub headerpad: Option<u64>,
    pub headerpad_max: bool,
    pub segprot: &'a [(String, i32, i32)],
    pub header: &'a bald_macho_core::HeaderOptions,
}

pub struct LayoutRequest<'a> {
    pub output: &'a Path,
    pub options: LayoutOptions<'a>,
    pub objects: &'a [MachoObject<'a>],
    pub dylibs: &'a [MachoDylib],
    pub out_secs: &'a mut [OutSec],
    pub arch: Arch,
    pub page: u64,
    pub mode: OutputMode,
}

fn checked_align_up(value: u64, alignment: u64, field: &str) -> Result<u64> {
    if alignment <= 1 {
        return Ok(value);
    }
    bald_arithmetic::checked_align_up_pow2(value, alignment)
        .with_context(|| format!("Mach-O {field} overflows while aligning"))
}

fn segment_command_size(section_count: usize) -> Result<u32> {
    u32::try_from(section_count)
        .context("Mach-O segment section count exceeds u32")?
        .checked_mul(80)
        .and_then(|size| size.checked_add(72))
        .context("Mach-O segment command size exceeds u32")
}

fn checked_command_sum(total: u32, addition: u32, description: &'static str) -> Result<u32> {
    total.checked_add(addition).context(description)
}

fn validate_output_segment_capacity(dylib: bool, data_segments: usize) -> Result<()> {
    let text_segment_index = usize::from(!dylib);
    u8::try_from(
        text_segment_index
            .checked_add(data_segments)
            .context("Mach-O output-segment count overflows usize")?,
    )
    .context("Mach-O output-segment count exceeds u8")?;
    Ok(())
}

pub fn layout(request: LayoutRequest<'_>) -> Result<ImageLayout> {
    let LayoutRequest {
        output,
        options: opts,
        objects,
        dylibs,
        out_secs,
        arch,
        page,
        mode,
    } = request;
    let base = opts.header.base(mode);
    let dylib = mode.is_dylib_like();
    let bundle = mode.is_bundle();
    let dynamic_exe = mode.is_dynamic_executable();
    // -sectalign raises a section's alignment. It is applied after every
    // section exists (including the synthetic ones) and before addresses are
    // assigned, which is the only window where it can still take effect.
    for (seg, sect, align) in opts.sectalign {
        for os in out_secs.iter_mut() {
            if &os.segname == seg && &os.sectname == sect {
                os.align_pow2 = os.align_pow2.max(*align);
            }
        }
    }

    // Order output sections: by segment, then code/data/zerofill within.
    //
    // The thread-local DATA sections are kept adjacent, initialised part
    // first. dyld does not build a thread's TLS block by concatenating those
    // sections — it takes the single span from the first to the last of them
    // and copies that, so anything laid out in between becomes part of the
    // block and every variable after the gap sits at the wrong offset. Here
    // __thread_ptrs and __thread_vars are ordinary data and would otherwise
    // sort in between (they are neighbours by name), which put 0xe0 of
    // padding plus two unrelated sections inside the region. ld64 emits
    // __thread_vars, then __thread_data, then __thread_bss for this reason.
    //
    // Grouping keeps the invariant the file-size computation relies on: every
    // zerofill section still follows every non-zerofill one, because the only
    // zerofill section in the thread-local group is its last member.
    let mut order: Vec<OutputSectionId> = (0..out_secs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .collect();
    order.sort_by_key(|&i| {
        let s = &out_secs[i.index()];
        let is_code = s.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
        let ty = s.flags & SECTION_TYPE;
        let tls_data = matches!(ty, S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL);
        let group = if is_code {
            0u32 // code first within __TEXT
        } else if tls_data {
            2 // the thread-local region, kept whole
        } else if s.zerofill {
            3 // zerofill last within a segment
        } else {
            1
        };
        (
            seg_rank(&s.segname),
            group,
            u32::from(ty == S_THREAD_LOCAL_ZEROFILL), // initialised before zerofill
            s.sectname.clone(),
        )
    });

    // --- Assign addresses. --------------------------------------------------
    // __TEXT begins at the image base and holds the header + load commands at
    // its front; sections follow. We size the load commands first (their sizes
    // do not depend on addresses), so we know how far into __TEXT code starts.
    let text_out: Vec<OutputSectionId> = order
        .iter()
        .copied()
        .filter(|&i| out_secs[i.index()].segname == "__TEXT")
        .collect();
    // Everything that is not __TEXT, grouped into the segments it will be
    // emitted as, in address order. Today that is __DATA_CONST then __DATA;
    // the layout below works for any number of them.
    // __DATA_CONST holds what only DYLD writes: the fixups it applies at load
    // time and nothing after. dyld then makes the segment read-only (the
    // SG_READ_ONLY flag below), so a bug or an attacker cannot rewrite a GOT
    // entry or an initialiser pointer once the image is running. Everything
    // bald emitted went in one writable __DATA, which is strictly weaker than
    // what ld64 produces and than what the same objects get from any other
    // linker.
    //
    // Membership is by what the RUNTIME does with a section, which is a
    // property of its name — the compiler already assigns these names for
    // exactly this purpose, and modern clang emits `__DATA_CONST,__const`
    // itself.
    let const_data = |sec: &OutSec| -> bool {
        sec.segname == "__DATA_CONST" || matches!(sec.sectname.as_str(), "__got" | "__auth_got")
    };
    for sec in out_secs.iter_mut() {
        if sec.segname != "__TEXT" && const_data(sec) {
            sec.segname = "__DATA_CONST".to_string();
        }
    }

    let data_seg_names: Vec<String> = {
        let mut names: Vec<String> = Vec::new();
        for &i in &order {
            let n = &out_secs[i.index()].segname;
            if n != "__TEXT" && !names.iter().any(|x| x == n) {
                names.push(n.clone());
            }
        }
        names.sort_by_key(|n| seg_rank(n));
        names
    };
    let data_groups: Vec<Vec<OutputSectionId>> = data_seg_names
        .iter()
        .map(|n| {
            order
                .iter()
                .copied()
                .filter(|&i| &out_secs[i.index()].segname == n)
                .collect()
        })
        .collect();
    let data_out: Vec<OutputSectionId> = data_groups.iter().flatten().copied().collect();

    // Load-command sizing. The set is fixed per output kind (their sizes do
    // not depend on addresses), so we can size them before laying out.
    let text_segment_size = segment_command_size(text_out.len())?;
    let install_name = opts
        .install_name
        .map(|s| s.to_string())
        .unwrap_or_else(|| output.display().to_string());
    let id_dylib_size = command_string_size(&install_name, 24, "install name")?;
    let unixthread_size = 8
        + 8
        + match arch {
            Arch::Arm64 => ARM_THREAD_STATE64_COUNT,
            Arch::X86_64 => X86_THREAD_STATE64_COUNT,
        } * 4; // cmd + state header + registers
    const DYLD_PATH: &str = "/usr/lib/dyld";
    let dylinker_size = command_string_size(DYLD_PATH, 12, "dynamic-linker path")?;
    let load_dylibs_size = dylibs.iter().try_fold(0u32, |total, dylib| {
        let size = command_string_size(&dylib.install_name, 24, "dependency name")?;
        checked_command_sum(total, size, "Mach-O dependency load commands exceed u32")
    })?;
    let data_cmds_size = data_groups.iter().try_fold(0u32, |total, group| {
        checked_command_sum(
            total,
            segment_command_size(group.len())?,
            "Mach-O data-segment commands exceed u32",
        )
    })?;
    let fixed_command_sizes = [
        text_segment_size,        // __TEXT
        data_cmds_size,           // __DATA_CONST, __DATA
        segment_command_size(0)?, // __LINKEDIT
        SYMTAB_CMD_SIZE,
        DYSYMTAB_CMD_SIZE,
        BUILD_VERSION_CMD_SIZE,
        bald_macho_core::SOURCE_VERSION_CMD_SIZE,
        LINKEDIT_DATA_CMD_SIZE, // LC_DATA_IN_CODE
        if opts.header.no_uuid {
            0
        } else {
            UUID_CMD_SIZE
        },
        if opts.header.no_function_starts {
            0
        } else {
            LINKEDIT_DATA_CMD_SIZE // LC_FUNCTION_STARTS
        },
        if opts.header.no_code_signature {
            0
        } else {
            LINKEDIT_DATA_CMD_SIZE // LC_CODE_SIGNATURE
        },
        match &opts.header.umbrella {
            Some(umbrella) if dylib => command_string_size(umbrella, 12, "umbrella name")?,
            _ => 0,
        },
    ];
    let mut sizeofcmds = fixed_command_sizes
        .into_iter()
        .try_fold(0u32, |total, size| {
            checked_command_sum(total, size, "Mach-O load-command region exceeds u32")
        })?;
    // Chained fixups replace one 48-byte LC_DYLD_INFO_ONLY with TWO 16-byte
    // linkedit_data_commands (fixups + exports trie), so both the size and the
    // command COUNT change. This has to be settled before section layout,
    // which is why it is an option rather than something inferred later.
    // arm64e is a distinct cpusubtype of arm64, and its images must use the
    // authenticated chained-pointer format. Taken from the inputs, which is
    // where every other target property comes from.
    // The capability bits in the high byte carry the pointer-auth ABI
    // version, so the subtype has to be masked before comparing. Any object
    // settles it: a link mixing arm64 and arm64e is already rejected.
    let arm64e = matches!(arch, Arch::Arm64)
        && objects
            .iter()
            .any(|o| o.cpusubtype & 0x00FF_FFFF == CPU_SUBTYPE_ARM64E);
    // arm64e's authenticated pointers exist only as chained fixups.
    let chained = mode.has_dyld() && (opts.chained_fixups || arm64e);
    let dyld_meta_size = if chained {
        2 * LINKEDIT_DATA_CMD_SIZE
    } else {
        DYLD_INFO_CMD_SIZE
    };
    let rpaths_sz = rpaths_size(opts.rpaths)?;
    if dylib {
        for size in [
            dyld_meta_size,
            load_dylibs_size,
            rpaths_sz,
            if bundle { 0 } else { id_dylib_size },
        ] {
            sizeofcmds =
                checked_command_sum(sizeofcmds, size, "Mach-O load-command region exceeds u32")?;
        }
    } else if dynamic_exe {
        // __PAGEZERO, dyld metadata, LC_LOAD_DYLINKER, LC_MAIN, LC_LOAD_DYLIB×n.
        let page_zero_size = if opts.header.pagezero_size == Some(0) {
            0
        } else {
            segment_command_size(0)?
        };
        for size in [
            page_zero_size,
            dyld_meta_size,
            dylinker_size,
            MAIN_CMD_SIZE,
            load_dylibs_size,
            rpaths_sz,
        ] {
            sizeofcmds =
                checked_command_sum(sizeofcmds, size, "Mach-O load-command region exceeds u32")?;
        }
    } else {
        let page_zero_size = if opts.header.pagezero_size == Some(0) {
            0
        } else {
            segment_command_size(0)?
        };
        for size in [page_zero_size, unixthread_size] {
            sizeofcmds =
                checked_command_sum(sizeofcmds, size, "Mach-O load-command region exceeds u32")?;
        }
    }
    // Room between the load commands and the first section. install_name_tool
    // rewrites an install name IN PLACE, so making one longer needs slack that
    // was reserved at link time; without it the rewrite fails outright, and
    // that rewrite is what Homebrew's relocation step and most macOS
    // packaging depend on.
    //
    // `-headerpad_max_install_names` asks for enough that EVERY name in the
    // image could become a maximum-length path: MAXPATHLEN per install-name
    // load command, which is one per dependent dylib plus the image's own
    // LC_ID_DYLIB. Measured against ld64.lld, which reserves 1024 for an
    // executable with one dylib, 3072 with three, and 2048 for a dylib with
    // one dependency.
    const MAXPATHLEN: u64 = 1024;
    let headerpad = {
        // ld64 reserves 32 bytes even when nothing asks for it, which is
        // enough for a modest install-name change. Reserving none meant
        // install_name_tool failed on any binary not built with an explicit
        // -headerpad, where ld64 leaves a little room.
        const DEFAULT_HEADERPAD: u64 = 32;
        let explicit = opts.headerpad.unwrap_or(DEFAULT_HEADERPAD);
        let max = if opts.headerpad_max {
            let names = u64::try_from(dylibs.len())
                .context("Mach-O dependency count exceeds u64")?
                .checked_add(u64::from(dylib && !bundle))
                .context("Mach-O install-name count exceeds u64")?;
            names
                .checked_mul(MAXPATHLEN)
                .context("Mach-O maximum install-name padding exceeds u64")?
        } else {
            0
        };
        explicit.max(max)
    };
    let header_and_cmds = 32u64
        .checked_add(u64::from(sizeofcmds))
        .and_then(|size| size.checked_add(headerpad))
        .context("Mach-O header and command padding exceed u64")?;

    // __TEXT layout: sections begin after the header+commands.
    let mut addr = base
        .checked_add(header_and_cmds)
        .context("Mach-O image base plus header size exceeds u64")?;
    for &i in &text_out {
        let i = i.index();
        let align = 1u64
            .checked_shl(out_secs[i].align_pow2)
            .context("Mach-O section alignment exponent is too large")?;
        addr = checked_align_up(addr, align, "text-section address")?;
        out_secs[i].addr = addr;
        addr = addr
            .checked_add(out_secs[i].size)
            .context("Mach-O text-section addresses exceed u64")?;
    }
    let text_size = addr
        .checked_sub(base)
        .context("Mach-O text section precedes the image base")?;
    let text_vmsize = checked_align_up(text_size, page, "text-segment size")?;
    let text_filesize = text_vmsize; // header+cmds+code all file-backed

    // The data segments follow __TEXT, each starting on a page.
    let data_vmaddr = base
        .checked_add(text_vmsize)
        .context("Mach-O data-segment address exceeds u64")?;
    let mut seg_spans: Vec<(u64, u64, u64)> = Vec::new(); // (vmaddr, vmsize, filesz)
    addr = data_vmaddr;
    for g in &data_groups {
        let seg_start = checked_align_up(addr, page, "data-segment address")?;
        addr = seg_start;
        let mut filesz = 0u64;
        for &i in g {
            let i = i.index();
            let align = 1u64
                .checked_shl(out_secs[i].align_pow2)
                .context("Mach-O section alignment exponent is too large")?;
            addr = checked_align_up(addr, align, "data-section address")?;
            out_secs[i].addr = addr;
            if !out_secs[i].zerofill {
                filesz = addr
                    .checked_sub(seg_start)
                    .and_then(|size| size.checked_add(out_secs[i].size))
                    .context("Mach-O data-segment file size exceeds u64")?;
            }
            addr = addr
                .checked_add(out_secs[i].size)
                .context("Mach-O data-section addresses exceed u64")?;
        }
        let segment_size = addr
            .checked_sub(seg_start)
            .context("Mach-O data segment ends before it starts")?;
        seg_spans.push((
            seg_start,
            checked_align_up(segment_size, page, "data-segment size")?,
            filesz,
        ));
    }
    let data_vmsize = seg_spans.iter().try_fold(0u64, |total, span| {
        total
            .checked_add(span.1)
            .context("Mach-O data-segment sizes exceed u64")
    })?;

    // File offsets: __TEXT at 0, __DATA right after, __LINKEDIT after __DATA.
    for &i in &text_out {
        let i = i.index();
        let offset = out_secs[i]
            .addr
            .checked_sub(base)
            .context("Mach-O text section precedes the image base")?;
        out_secs[i].offset =
            u32::try_from(offset).context("Mach-O text-section file offset exceeds u32")?;
    }
    let data_fileoff = text_filesize;
    for &i in &data_out {
        let i = i.index();
        if out_secs[i].zerofill {
            out_secs[i].offset = 0;
        } else {
            let offset = out_secs[i]
                .addr
                .checked_sub(data_vmaddr)
                .and_then(|offset| data_fileoff.checked_add(offset))
                .context("Mach-O data-section file offset exceeds u64")?;
            out_secs[i].offset =
                u32::try_from(offset).context("Mach-O data-section file offset exceeds u32")?;
        }
    }
    // The emitted segments, which layout above has now fixed.
    let mut data_segs: Vec<SegOut> = data_seg_names
        .iter()
        .zip(data_groups.iter())
        .zip(seg_spans.iter())
        .map(
            |((name, members), &(vmaddr, vmsize, filesz))| -> Result<SegOut> {
                let fileoff = vmaddr
                    .checked_sub(data_vmaddr)
                    .and_then(|offset| data_fileoff.checked_add(offset))
                    .context("Mach-O data-segment file offset exceeds u64")?;
                Ok(SegOut {
                    name: name.clone(),
                    vmaddr,
                    vmsize,
                    fileoff,
                    // The CONTENT size, not the vm size. A segment must declare that
                    // the file backs only its initialised part so dyld zero-fills the
                    // rest; saying otherwise turned every __bss byte into a file byte
                    // and made a Rust binary 13 MB against rustc's 0.5 MB.
                    filesize: checked_align_up(filesz, page, "data-segment file size")?,
                    maxprot: VM_PROT_READ | VM_PROT_WRITE,
                    initprot: VM_PROT_READ | VM_PROT_WRITE,
                    // SG_READ_ONLY: dyld applies this segment's fixups and then drops
                    // write permission. It stays RW in the load command because the
                    // fixups have to land first.
                    flags: if name == "__DATA_CONST" {
                        SG_READ_ONLY
                    } else {
                        0
                    },
                    members: members.clone(),
                })
            },
        )
        .collect::<Result<_>>()?;
    // -segprot overrides whatever the defaults chose. Applied last, so it
    // wins over the SG_READ_ONLY treatment __DATA_CONST gets above — the
    // caller asking for particular protections means it.
    for (name, mx, ip) in opts.segprot {
        for sg in data_segs.iter_mut().filter(|s| &s.name == name) {
            sg.maxprot = *mx;
            sg.initprot = *ip;
        }
    }
    let data_segs = data_segs;
    validate_output_segment_capacity(dylib, data_segs.len())?;

    // __LINKEDIT's file offset must clear __DATA's WHOLE vm span, not just the
    // part with file content.
    //
    // __bss and __common are zerofill: they take vm space and no file space,
    // so data_vmsize exceeds data_filesize. Starting __LINKEDIT at
    // data_fileoff + data_filesize put its bytes at the file offsets that the
    // zerofill vm range maps to, and the loader handed those bytes to the
    // program as the initial contents of __bss. A C++ program then found a
    // ManagedStatic's pointer already non-null, skipped constructing it, and
    // dereferenced whatever the LINKEDIT blob happened to contain — a crash
    // in a static initializer, before main, with no bad relocation anywhere.
    //
    // ld64 keeps the two in lockstep (its file-to-vm delta is constant across
    // every segment); this does the same, at the cost of a zerofill-sized run
    // of zero bytes in the file. Those bytes are what __bss is supposed to
    // read.
    let linkedit_fileoff = data_fileoff
        .checked_add(data_vmsize)
        .context("Mach-O __LINKEDIT file offset exceeds u64")?;
    // filesize stays the CONTENT size, not the vm size.
    //
    // Only the file OFFSET of what follows has to clear the zerofill; __DATA
    // must still declare that the file backs just its initialised part, so
    // dyld zero-fills the rest instead of the file carrying it. Setting
    // filesize = vmsize made a Rust binary 13 MB against rustc's 0.5 MB —
    // 11.9 MB of it literal zeros for __bss — because every zerofill byte
    // became a file byte.
    Ok(ImageLayout {
        text_out,
        data_out,
        install_name,
        sizeofcmds,
        arm64e,
        chained,
        text_vmsize,
        text_filesize,
        data_vmaddr,
        data_vmsize,
        data_fileoff,
        data_segs,
        linkedit_fileoff,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_section(size: u64) -> OutSec {
        OutSec {
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            flags: S_ATTR_PURE_INSTRUCTIONS,
            align_pow2: 0,
            size,
            addr: 0,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        }
    }

    static HEADER: bald_macho_core::HeaderOptions = bald_macho_core::HeaderOptions {
        app_extension_safe: false,
        dead_strippable_dylib: false,
        stack_size: 0,
        umbrella: None,
        no_uuid: false,
        no_function_starts: false,
        no_code_signature: false,
        pagezero_size: None,
        source_version: 0,
    };

    fn request<'a>(out_secs: &'a mut [OutSec], headerpad: Option<u64>) -> LayoutRequest<'a> {
        LayoutRequest {
            output: Path::new("a.out"),
            options: LayoutOptions {
                sectalign: &[],
                install_name: None,
                chained_fixups: false,
                rpaths: &[],
                headerpad,
                headerpad_max: false,
                segprot: &[],
                header: &HEADER,
            },
            objects: &[],
            dylibs: &[],
            out_secs,
            arch: Arch::Arm64,
            page: 0x4000,
            mode: OutputMode::StaticExecutable,
        }
    }

    #[test]
    fn rejects_overflowing_header_padding() {
        let error = layout(request(&mut [], Some(u64::MAX))).err().unwrap();
        assert!(
            error.to_string().contains("header and command padding"),
            "{error}"
        );
    }

    #[test]
    fn rejects_overflowing_section_addresses() {
        let mut sections = [text_section(u64::MAX)];
        let error = layout(request(&mut sections, None)).err().unwrap();
        assert!(
            error.to_string().contains("addresses exceed u64"),
            "{error}"
        );
    }

    #[test]
    fn rejects_section_offsets_that_do_not_fit_macho() {
        let mut sections = [text_section(1)];
        let error = layout(request(&mut sections, Some(u64::from(u32::MAX))))
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("file offset exceeds u32"),
            "{error}"
        );
    }

    #[test]
    fn checked_alignment_reports_overflow() {
        let error = checked_align_up(u64::MAX, 0x4000, "test value").unwrap_err();
        assert!(error.to_string().contains("overflows while aligning"));
    }

    #[test]
    fn compact_segment_id_limit_is_fallible() {
        validate_output_segment_capacity(true, u8::MAX as usize).unwrap();
        assert!(validate_output_segment_capacity(true, u8::MAX as usize + 1).is_err());
        assert!(validate_output_segment_capacity(false, u8::MAX as usize).is_err());
    }
}
