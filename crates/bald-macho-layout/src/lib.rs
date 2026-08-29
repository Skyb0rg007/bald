use bald_macho::{
    CPU_SUBTYPE_ARM64E, S_ATTR_PURE_INSTRUCTIONS, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL,
    SECTION_TYPE, SG_READ_ONLY, UUID_CMD_SIZE, VM_PROT_READ, VM_PROT_WRITE,
};
use bald_macho_core::{
    ARM_THREAD_STATE64_COUNT, Arch, BUILD_VERSION_CMD_SIZE, DYLD_INFO_CMD_SIZE, DYSYMTAB_CMD_SIZE,
    LINKEDIT_DATA_CMD_SIZE, MAIN_CMD_SIZE, OutSec, SYMTAB_CMD_SIZE, SegOut,
    X86_THREAD_STATE64_COUNT, align_u32, align_up, rpaths_size, seg_rank,
};
use bald_macho_ids::OutputSectionId;
use bald_macho_input::{MachoDylib, MachoObject};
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
}

pub struct LayoutRequest<'a> {
    pub output: &'a Path,
    pub options: LayoutOptions<'a>,
    pub objects: &'a [MachoObject<'a>],
    pub dylibs: &'a [MachoDylib],
    pub out_secs: &'a mut [OutSec],
    pub arch: Arch,
    pub page: u64,
    pub base: u64,
    pub dylib: bool,
    pub bundle: bool,
    pub dynamic_exe: bool,
    pub has_dyld: bool,
}

pub fn layout(request: LayoutRequest<'_>) -> ImageLayout {
    let LayoutRequest {
        output,
        options: opts,
        objects,
        dylibs,
        out_secs,
        arch,
        page,
        base,
        dylib,
        bundle,
        dynamic_exe,
        has_dyld,
    } = request;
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
        .map(OutputSectionId::from_usize)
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
    let n_text_sects = text_out.len() as u32;
    let sizeof_seg = |nsects: u32| 72 + 80 * nsects;
    let install_name = opts
        .install_name
        .map(|s| s.to_string())
        .unwrap_or_else(|| output.display().to_string());
    let id_dylib_size = align_u32(24 + install_name.len() as u32 + 1, 8);
    let unixthread_size = 8
        + 8
        + match arch {
            Arch::Arm64 => ARM_THREAD_STATE64_COUNT,
            Arch::X86_64 => X86_THREAD_STATE64_COUNT,
        } * 4; // cmd + state header + registers
    const DYLD_PATH: &str = "/usr/lib/dyld";
    let dylinker_size = align_u32(12 + DYLD_PATH.len() as u32 + 1, 8);
    let load_dylibs_size: u32 = dylibs
        .iter()
        .map(|d| align_u32(24 + d.install_name.len() as u32 + 1, 8))
        .sum();
    let data_cmds_size: u32 = data_groups.iter().map(|g| sizeof_seg(g.len() as u32)).sum();
    let mut sizeofcmds: u32 = sizeof_seg(n_text_sects)  // __TEXT
        + data_cmds_size                                // __DATA_CONST, __DATA
        + sizeof_seg(0)                                 // __LINKEDIT
        + SYMTAB_CMD_SIZE
        + DYSYMTAB_CMD_SIZE
        + BUILD_VERSION_CMD_SIZE
        + UUID_CMD_SIZE
        + LINKEDIT_DATA_CMD_SIZE // LC_FUNCTION_STARTS
        + LINKEDIT_DATA_CMD_SIZE; // LC_CODE_SIGNATURE (arm64 is always signed)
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
    let chained = has_dyld && opts.chained_fixups;
    let dyld_meta_size = if chained {
        2 * LINKEDIT_DATA_CMD_SIZE
    } else {
        DYLD_INFO_CMD_SIZE
    };
    let rpaths_sz = rpaths_size(opts.rpaths);
    if dylib {
        sizeofcmds +=
            dyld_meta_size + load_dylibs_size + rpaths_sz + if bundle { 0 } else { id_dylib_size };
    } else if dynamic_exe {
        // __PAGEZERO, dyld metadata, LC_LOAD_DYLINKER, LC_MAIN, LC_LOAD_DYLIB×n.
        sizeofcmds += sizeof_seg(0)
            + dyld_meta_size
            + dylinker_size
            + MAIN_CMD_SIZE
            + load_dylibs_size
            + rpaths_sz;
    } else {
        sizeofcmds += sizeof_seg(0) /* __PAGEZERO */ + unixthread_size;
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
            let names = dylibs.len() as u64 + u64::from(dylib && !bundle);
            names * MAXPATHLEN
        } else {
            0
        };
        explicit.max(max)
    };
    let header_and_cmds = 32 + sizeofcmds as u64 + headerpad;

    // __TEXT layout: sections begin after the header+commands.
    let mut addr = base + header_and_cmds;
    for &i in &text_out {
        let i = i.index();
        let align = 1u64 << out_secs[i].align_pow2;
        addr = align_up(addr, align);
        out_secs[i].addr = addr;
        addr += out_secs[i].size;
    }
    let text_vmsize = align_up(addr - base, page);
    let text_filesize = text_vmsize; // header+cmds+code all file-backed

    // The data segments follow __TEXT, each starting on a page.
    let data_vmaddr = base + text_vmsize;
    let mut seg_spans: Vec<(u64, u64, u64)> = Vec::new(); // (vmaddr, vmsize, filesz)
    addr = data_vmaddr;
    for g in &data_groups {
        let seg_start = align_up(addr, page);
        addr = seg_start;
        let mut filesz = 0u64;
        for &i in g {
            let i = i.index();
            let align = 1u64 << out_secs[i].align_pow2;
            addr = align_up(addr, align);
            out_secs[i].addr = addr;
            if !out_secs[i].zerofill {
                filesz = addr - seg_start + out_secs[i].size;
            }
            addr += out_secs[i].size;
        }
        seg_spans.push((seg_start, align_up(addr - seg_start, page), filesz));
    }
    let data_vmsize = seg_spans.iter().map(|s| s.1).sum::<u64>();

    // File offsets: __TEXT at 0, __DATA right after, __LINKEDIT after __DATA.
    for &i in &text_out {
        let i = i.index();
        out_secs[i].offset = (out_secs[i].addr - base) as u32;
    }
    let data_fileoff = text_filesize;
    for &i in &data_out {
        let i = i.index();
        if out_secs[i].zerofill {
            out_secs[i].offset = 0;
        } else {
            out_secs[i].offset = (data_fileoff + (out_secs[i].addr - data_vmaddr)) as u32;
        }
    }
    // The emitted segments, which layout above has now fixed.
    let mut data_segs: Vec<SegOut> = data_seg_names
        .iter()
        .zip(data_groups.iter())
        .zip(seg_spans.iter())
        .map(|((name, members), &(vmaddr, vmsize, filesz))| SegOut {
            name: name.clone(),
            vmaddr,
            vmsize,
            fileoff: data_fileoff + (vmaddr - data_vmaddr),
            // The CONTENT size, not the vm size. A segment must declare that
            // the file backs only its initialised part so dyld zero-fills the
            // rest; saying otherwise turned every __bss byte into a file byte
            // and made a Rust binary 13 MB against rustc's 0.5 MB.
            filesize: align_up(filesz, page),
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
        .collect();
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
    let linkedit_fileoff = data_fileoff + data_vmsize;
    // filesize stays the CONTENT size, not the vm size.
    //
    // Only the file OFFSET of what follows has to clear the zerofill; __DATA
    // must still declare that the file backs just its initialised part, so
    // dyld zero-fills the rest instead of the file carrying it. Setting
    // filesize = vmsize made a Rust binary 13 MB against rustc's 0.5 MB —
    // 11.9 MB of it literal zeros for __bss — because every zerofill byte
    // became a file byte.
    ImageLayout {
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
    }
}
