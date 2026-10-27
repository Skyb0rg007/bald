mod reuse;
use anyhow::{Context, Result};
use bald_macho_core::{
    ARM_THREAD_STATE64_COUNT, Arch, BUILD_VERSION_CMD_SIZE, DYLD_INFO_CMD_SIZE, DYSYMTAB_CMD_SIZE,
    LINKEDIT_DATA_CMD_SIZE, MAIN_CMD_SIZE, OutSec, OutputMode, SYMTAB_CMD_SIZE, SegOut,
    X86_THREAD_STATE64_COUNT, checked_align_up, command_string_size, rpaths_size, seg_rank,
};
use bald_macho_dylib::MachoDylib;
use bald_macho_ids::OutputSectionId;
use bald_macho_input::MachoObject;
use bald_macho_types::{
    CPU_SUBTYPE_ARM64E, S_ATTR_PURE_INSTRUCTIONS, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL,
    SECTION_TYPE, SG_READ_ONLY, UUID_CMD_SIZE, VERSION_MIN_CMD_SIZE, VM_PROT_READ, VM_PROT_WRITE,
    version_min_command,
};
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

#[derive(Clone, Copy, Debug)]
pub struct LayoutOptions<'a> {
    pub sectalign: &'a [(String, String, u32)],
    pub install_name: Option<&'a str>,
    pub chained_fixups: bool,
    pub init_routine: bool,
    pub rpaths: &'a [String],
    pub headerpad: Option<u64>,
    pub headerpad_max: bool,
    pub segprot: &'a [(String, i32, i32)],
    pub header: &'a bald_macho_core::HeaderOptions,
    /// Segments `segment$` bounds name: emitted, empty, if nothing fills them.
    pub segments: &'a [String],
    /// Sections whose size must stay their contents: those `section$`
    /// bounds name, whose `section$end$` would take in an incremental
    /// reserve (a registry walked from start to end would read zeros; an
    /// image with such bounds is never patched anyway), and `-sectcreate`
    /// data, which a patch never rewrites and a reader takes whole.
    pub bounded: &'a [OutputSectionId],
    /// (platform, minimum OS, SDK): which version command the image has.
    pub platform_version: (u32, u32, u32),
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

/// __DATA_CONST holds what only dyld writes, at load time; it then makes
/// the segment read-only (SG_READ_ONLY below). By default that is what the
/// compiler put there and the GOTs; `-data_const` adds the sections lld
/// moves, and `-no_data_const` leaves the GOTs in __DATA.
fn const_data(data_const: Option<bool>, data_const_default: bool, sec: &OutSec) -> bool {
    let name = if sec.sectname == "__const_objcinfo" {
        "__const"
    } else {
        sec.sectname.as_str()
    };
    sec.segname == "__DATA_CONST"
        || match data_const {
            None if !data_const_default => matches!(name, "__got" | "__auth_got"),
            None | Some(true) => {
                sec.segname == "__DATA"
                    && matches!(
                        name,
                        "__got"
                            | "__auth_got"
                            | "__auth_ptr"
                            | "__nl_symbol_ptr"
                            | "__const"
                            | "__cfstring"
                            | "__mod_init_func"
                            | "__mod_term_func"
                            | "__objc_classlist"
                            | "__objc_nlclslist"
                            | "__objc_catlist"
                            | "__objc_nlcatlist"
                            | "__objc_protolist"
                            | "__objc_imageinfo"
                    )
            }
            Some(false) => false,
        }
}

/// `-rename_section`, then `-rename_segment`, as lld applies them to output
/// sections. __TEXT holds the header and __LINKEDIT is not a section's, so
/// neither may be renamed or be a new name, and a rename may not land on a
/// section that already exists.
fn rename(header: &bald_macho_core::HeaderOptions, out_secs: &mut [OutSec]) -> Result<Vec<usize>> {
    let mut renamed = Vec::new();
    let fixed = |segment: &str| matches!(segment, "__TEXT" | "__LINKEDIT" | "__PAGEZERO");
    for [from_seg, from_sect, to_seg, to_sect] in &header.section_renames {
        let Some(index) = (out_secs.iter())
            .position(|sec| &sec.segname == from_seg && &sec.sectname == from_sect)
        else {
            continue;
        };
        if (from_seg != to_seg && (fixed(from_seg) || fixed(to_seg)))
            || out_secs
                .iter()
                .any(|sec| &sec.segname == to_seg && &sec.sectname == to_sect)
        {
            anyhow::bail!(
                "-rename_section {from_seg} {from_sect} {to_seg} {to_sect} is not supported by bald"
            );
        }
        (out_secs[index].segname, out_secs[index].sectname) = (to_seg.clone(), to_sect.clone());
        renamed.push(index);
    }
    for (from, to) in &header.segment_renames {
        if fixed(from)
            || fixed(to)
            || (from != to
                && out_secs
                    .iter()
                    .any(|sec| &sec.segname == from && sec.size != 0 && !sec.parts.is_empty())
                && out_secs.iter().any(|sec| &sec.segname == to))
        {
            anyhow::bail!("-rename_segment {from} {to} is not supported by bald");
        }
        for (index, sec) in out_secs
            .iter_mut()
            .enumerate()
            .filter(|(_, sec)| &sec.segname == from)
        {
            sec.segname = to.clone();
            renamed.push(index);
        }
    }
    Ok(renamed)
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

/// Reuse the address plan when its complete input geometry is unchanged.
pub fn layout_reusing(
    request: LayoutRequest<'_>,
    session: Option<&bald_relink_reuse::Session>,
) -> Result<ImageLayout> {
    reuse::layout(request, session)
}

pub fn layout(request: LayoutRequest<'_>) -> Result<ImageLayout> {
    layout_regions(request, None)
}
fn layout_regions(
    request: LayoutRequest<'_>,
    session: Option<&bald_relink_reuse::Session>,
) -> Result<ImageLayout> {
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
    let renamed = rename(opts.header, out_secs)?;
    for (index, sec) in out_secs.iter_mut().enumerate() {
        // Explicit placement overrides automatic DATA_CONST classification.
        if !renamed.contains(&index)
            && sec.segname != "__TEXT"
            && const_data(opts.header.data_const, opts.header.data_const_default, sec)
        {
            sec.segname = "__DATA_CONST".to_string();
        }
    }
    // -sectalign raises a section's alignment. It is applied after every
    // section has its output name, before reserves and addresses are assigned.
    for (seg, sect, align) in opts.sectalign {
        for os in out_secs.iter_mut() {
            if &os.segname == seg && &os.sectname == sect {
                os.align_pow2 = os.align_pow2.max(*align);
            }
        }
    }
    // An incremental image keeps room at the end of the sections a later
    // link may write into (docs/macho-incremental.md).
    if opts.header.incremental {
        let selector_align = out_secs
            .iter()
            .filter(|s| s.sectname == "__objc_selrefs")
            .map(|s| s.align_pow2)
            .max()
            .unwrap_or(3)
            .max(3);
        for (index, os) in out_secs.iter_mut().enumerate() {
            if opts
                .bounded
                .contains(&OutputSectionId::from_usize_unchecked(index))
            {
                continue;
            }
            os.size += bald_macho_core::incremental_reserve(os);
            if os.segname == "__DATA" && os.sectname == "__data" {
                os.align_pow2 = os.align_pow2.max(selector_align);
                os.size = checked_align_up(
                    os.size,
                    1u64.checked_shl(selector_align)
                        .context("selector alignment exceeds u64")?,
                    "selector reserve",
                )?;
            }
        }
    }

    // Order output sections: by segment, then code/data/zerofill within.
    //
    // The thread-local DATA sections are kept adjacent, initialised part
    // first: dyld copies the single span from the first to the last of them
    // into each thread's TLS block, so anything sorted in between (e.g.
    // __thread_ptrs, a neighbour by name) would shift every later variable.
    //
    // Every zerofill section still follows every non-zerofill one, as the
    // file-size computation requires: the only zerofill section in the
    // thread-local group is its last member.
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
            if opts.header.incremental && s.sectname == "__objc_selrefs" {
                ("__data", 1u8)
            } else {
                (s.sectname.as_str(), 0)
            },
        )
    });

    // __TEXT begins at the image base with the header and load commands at
    // its front, so the commands are sized first to know where code starts.
    let text_out: Vec<OutputSectionId> = order
        .iter()
        .copied()
        .filter(|&i| out_secs[i.index()].segname == "__TEXT")
        .collect();
    // Everything that is not __TEXT, grouped into the segments it will be
    // emitted as, in address order.
    //
    // __DATA_CONST holds what only dyld writes, at load time; it then makes
    // the segment read-only (SG_READ_ONLY below). Membership follows the
    // section's name, which the compiler assigns for exactly this purpose.
    let data_seg_names: Vec<String> = {
        let mut names: Vec<String> = Vec::new();
        for &i in &order {
            let n = &out_secs[i.index()].segname;
            if n != "__TEXT" && !names.iter().any(|x| x == n) {
                names.push(n.clone());
            }
        }
        for n in opts.segments {
            if !matches!(n.as_str(), "__TEXT" | "__PAGEZERO") && !names.contains(n) {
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
        if opts.init_routine {
            bald_macho_core::ROUTINES_64_CMD_SIZE
        } else {
            0
        },
        SYMTAB_CMD_SIZE,
        DYSYMTAB_CMD_SIZE,
        match opts.platform_version {
            (platform, minos, _) if version_min_command(platform, minos).is_some() => {
                VERSION_MIN_CMD_SIZE
            }
            _ => BUILD_VERSION_CMD_SIZE,
        },
        bald_macho_core::SOURCE_VERSION_CMD_SIZE,
        if opts.header.no_data_in_code {
            0
        } else {
            LINKEDIT_DATA_CMD_SIZE // LC_DATA_IN_CODE
        },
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
        (opts.header.string_commands.iter()).try_fold(0u32, |total, (_, string)| {
            let size = command_string_size(string, 12, "load-command string")?;
            checked_command_sum(total, size, "Mach-O string load commands exceed u32")
        })?,
    ];
    let mut sizeofcmds = fixed_command_sizes
        .into_iter()
        .try_fold(0u32, |total, size| {
            checked_command_sum(total, size, "Mach-O load-command region exceeds u32")
        })?;
    // arm64e is a cpusubtype of arm64, taken from the inputs; the high byte
    // carries the pointer-auth ABI version and is masked off. Any object
    // settles it: a link mixing arm64 and arm64e is already rejected.
    let arm64e = matches!(arch, Arch::Arm64)
        && objects
            .iter()
            .any(|o| o.cpusubtype & 0x00FF_FFFF == CPU_SUBTYPE_ARM64E);
    // arm64e's authenticated pointers exist only as chained fixups, which
    // replace LC_DYLD_INFO_ONLY with two linkedit_data_commands.
    let chained = mode.has_dyld() && (opts.chained_fixups || arm64e);
    let dyld_meta_size = if chained {
        2 * LINKEDIT_DATA_CMD_SIZE
    } else {
        DYLD_INFO_CMD_SIZE
    };
    let rpaths_sz = rpaths_size(opts.rpaths)?;
    let page_zero_size = if opts.header.pagezero_size == Some(0) {
        0
    } else {
        segment_command_size(0)?
    };
    let mode_command_sizes: &[u32] = if dylib {
        &[
            dyld_meta_size,
            load_dylibs_size,
            rpaths_sz,
            if bundle { 0 } else { id_dylib_size },
        ]
    } else if dynamic_exe {
        // __PAGEZERO, dyld metadata, LC_LOAD_DYLINKER, LC_MAIN, LC_LOAD_DYLIB×n.
        &[
            page_zero_size,
            dyld_meta_size,
            dylinker_size,
            MAIN_CMD_SIZE,
            load_dylibs_size,
            rpaths_sz,
        ]
    } else {
        &[page_zero_size, unixthread_size]
    };
    for &size in mode_command_sizes {
        sizeofcmds =
            checked_command_sum(sizeofcmds, size, "Mach-O load-command region exceeds u32")?;
    }
    // Room between the load commands and the first section, so
    // install_name_tool can lengthen an install name in place.
    //
    // `-headerpad_max_install_names` asks for enough that EVERY name in the
    // image could become a maximum-length path: MAXPATHLEN per dependent
    // dylib plus the image's own LC_ID_DYLIB.
    const MAXPATHLEN: u64 = 1024;
    let headerpad = {
        // ld64 reserves 32 bytes even when nothing asks for it.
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
        let (end, addresses) =
            bald_layout_sequence::place(session, b"macho-text", addr, &[(align, out_secs[i].size)])
                .context("Mach-O text-section addresses exceed u64")?;
        out_secs[i].addr = addresses[0];
        addr = end;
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
            let (end, addresses) = bald_layout_sequence::place(
                session,
                b"macho-data",
                addr,
                &[(align, out_secs[i].size)],
            )
            .context("Mach-O data-section addresses exceed u64")?;
            addr = addresses[0];
            out_secs[i].addr = addr;
            if !out_secs[i].zerofill {
                filesz = addr
                    .checked_sub(seg_start)
                    .and_then(|size| size.checked_add(out_secs[i].size))
                    .context("Mach-O data-segment file size exceeds u64")?;
            }
            addr = end;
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

    // File offsets: __TEXT at 0, then each data segment's file content in
    // turn, then __LINKEDIT. Zerofill sections come last in their segment
    // and take no file space, as with ld64 and lld: a segment's file size
    // stops at its last initialised section, dyld zero-fills the rest of its
    // vm size, and the next segment's file data follows directly.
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
    let mut fileoff = data_fileoff;
    let mut data_segs: Vec<SegOut> = Vec::with_capacity(data_groups.len());
    for ((name, members), &(vmaddr, vmsize, filesz)) in
        data_seg_names.iter().zip(&data_groups).zip(&seg_spans)
    {
        for &i in members {
            let i = i.index();
            if out_secs[i].zerofill {
                out_secs[i].offset = 0;
                continue;
            }
            let offset = out_secs[i]
                .addr
                .checked_sub(vmaddr)
                .and_then(|offset| fileoff.checked_add(offset))
                .context("Mach-O data-section file offset exceeds u64")?;
            out_secs[i].offset =
                u32::try_from(offset).context("Mach-O data-section file offset exceeds u32")?;
        }
        // The CONTENT size, not the vm size: the file backs only the
        // initialised part and dyld zero-fills the rest.
        let filesize = checked_align_up(filesz, page, "data-segment file size")?;
        data_segs.push(SegOut {
            name: name.clone(),
            vmaddr,
            vmsize,
            fileoff,
            filesize,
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
        });
        fileoff = fileoff
            .checked_add(filesize)
            .context("Mach-O data-segment file offset exceeds u64")?;
    }
    // First -segprot wins, including __DATA_CONST overrides, as in LLD.
    for (name, mx, ip) in opts.segprot.iter().rev() {
        for sg in data_segs.iter_mut().filter(|s| &s.name == name) {
            sg.maxprot = *mx;
            sg.initprot = *ip;
        }
    }
    validate_output_segment_capacity(dylib, data_segs.len())?;

    // __LINKEDIT follows the last file-backed data. The file padding up to
    // each segment's page-aligned file size is zero, so the part of a page
    // that zerofill shares with initialised data maps as zeros.
    let linkedit_fileoff = fileoff;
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

    static HEADER: std::sync::LazyLock<bald_macho_core::HeaderOptions> =
        std::sync::LazyLock::new(bald_macho_core::HeaderOptions::default);

    fn request<'a>(out_secs: &'a mut [OutSec], headerpad: Option<u64>) -> LayoutRequest<'a> {
        LayoutRequest {
            output: Path::new("a.out"),
            options: LayoutOptions {
                sectalign: &[],
                install_name: None,
                chained_fixups: false,
                init_routine: false,
                rpaths: &[],
                headerpad,
                headerpad_max: false,
                segprot: &[],
                header: &HEADER,
                segments: &[],
                bounded: &[],
                platform_version: (1, 0x000b_0000, 0),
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
    fn rejects_pagezero_that_wraps_following_segments() {
        // Signed hexadecimal sizes can describe the final virtual page.
        // LLD wraps __LINKEDIT to zero here; keep our checked layout contract.
        for (arch, page) in [(Arch::X86_64, 0x1000), (Arch::Arm64, 0x4000)] {
            let header = bald_macho_core::HeaderOptions {
                pagezero_size: Some(!(page - 1)),
                ..Default::default()
            };
            let mut sections = [text_section(1)];
            let mut request = request(&mut sections, None);
            request.options.header = &header;
            request.arch = arch;
            request.page = page;
            let error = layout(request).err().unwrap();
            assert!(error.to_string().contains("exceeds u64"), "{error}");
        }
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
    fn compact_segment_id_limit_is_fallible() {
        validate_output_segment_capacity(true, u8::MAX as usize).unwrap();
        assert!(validate_output_segment_capacity(true, u8::MAX as usize + 1).is_err());
        assert!(validate_output_segment_capacity(false, u8::MAX as usize).is_err());
    }
}
