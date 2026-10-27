//! Exact default output descriptions for an INSERT group's own anchor.
use bald_elf_types::Arch;
use bald_script_sections::{Command, Sections};
use std::ops::Range;

// Missing and self-owned anchors are rare; keep their lookup off the hot loop.
#[cold]
#[inline(never)]
pub fn validate(
    sc: &Sections,
    arch: Arch,
    anchor: &[u8],
    commands: Range<usize>,
) -> anyhow::Result<()> {
    let describes =
        |cmd: &Command| matches!(cmd, Command::Output(os) if os.name.as_bytes() == anchor);
    if sc.commands()[commands.clone()].iter().any(describes)
        && (sc.lld || !default_anchor(arch, anchor))
        && !sc
            .commands()
            .iter()
            .enumerate()
            .any(|(index, cmd)| !commands.contains(&index) && describes(cmd))
    {
        anyhow::bail!(
            "cannot INSERT relative to the group's own section {}: no external anchor",
            String::from_utf8_lossy(anchor)
        );
    }
    Ok(())
}

/// Input-name wildcards do not create default output descriptions: `.text.x`
/// and `.note.custom` remain invalid self anchors even though their input
/// names can be recognized by the default layout. Called only for self INSERTs.
pub fn default_anchor(arch: Arch, name: &[u8]) -> bool {
    const COMMON: &[u8] = b".interp .hash .gnu.hash .dynsym .dynstr .gnu.version .gnu.version_d .gnu.version_r \
        .init .plt .text .fini .rodata .rodata1 .eh_frame_hdr .eh_frame .sframe .gcc_except_table \
        .gnu_extab .exception_ranges .tdata .tbss .preinit_array .init_array .fini_array .ctors .dtors \
        .jcr .data.rel.ro .dynamic .got .got.plt .data .data1 .bss .comment .gnu.build.attributes \
        .gnu.attributes .debug .line .stab .stabstr .stab.excl .stab.exclstr .stab.index .stab.indexstr \
        .note.gnu.build-id .note.build-id .note.GNU-stack .note.gnu-property .note.ABI-tag \
        .note.package .note.dlopen .note.netbsd.ident .note.openbsd.ident";
    if COMMON.split(|&c| c == b' ').any(|n| n == name) {
        return true;
    }
    if let Some(debug) = name.strip_prefix(b".debug_") {
        return matches!(
            debug,
            b"srcinfo"
                | b"sfnames"
                | b"aranges"
                | b"pubnames"
                | b"info"
                | b"abbrev"
                | b"line"
                | b"frame"
                | b"str"
                | b"loc"
                | b"macinfo"
                | b"weaknames"
                | b"funcnames"
                | b"typenames"
                | b"varnames"
                | b"pubtypes"
                | b"ranges"
                | b"addr"
                | b"line_str"
                | b"loclists"
                | b"macro"
                | b"names"
                | b"rnglists"
                | b"str_offsets"
                | b"sup"
        );
    }
    if name == b".relr.dyn" {
        return true;
    }
    if let Some(rel) = name.strip_prefix(if arch.uses_rela() {
        b".rela.".as_slice()
    } else {
        b".rel.".as_slice()
    }) {
        return matches!(rel, b"dyn" | b"plt");
    }
    let ppc = matches!(
        arch,
        Arch::Ppc32 | Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1
    );
    let small = ppc || arch.is_riscv() || arch.is_loongarch() || arch.is_sh4();
    if matches!(name, b".sdata" | b".sbss" | b".sdata2" | b".sbss2") {
        return small;
    }
    match name {
        b".plt.got" | b".plt.sec" => matches!(arch, Arch::X86 | Arch::X86_64),
        b".lrodata" | b".ldata" | b".lbss" => arch == Arch::X86_64,
        b".ARM.extab" | b".ARM.exidx" | b".gnu.sgstubs" => arch.is_arm(),
        b".ARM.attributes" | b".note.gnu.arm.ident" => arch.is_arm() || arch.is_aarch64(),
        b".fixup" | b".got1" | b".got2" => arch == Arch::Ppc32,
        b".toc" | b".toc1" | b".tocbss" | b".opd" | b".branch_lt" => ppc && arch != Arch::Ppc32,
        b".iplt" => {
            ppc || arch.is_arm() || arch.is_sh4() || matches!(arch, Arch::Sparc64 | Arch::M68k)
        }
        b".stack" => arch.is_sh4(),
        _ => false,
    }
}

/// An INSERT group cannot establish its own anchor through a cycle of groups.
/// Default-script anchors are independent in the GNU personality. Keep this
/// work on INSERT-only links, outside ordinary output-section ordering.
pub fn group_order(
    sc: &Sections,
    arch: Arch,
) -> anyhow::Result<std::borrow::Cow<'static, [usize]>> {
    if sc.insert().is_none() {
        return Ok(std::borrow::Cow::Borrowed(&[]));
    }
    if sc.insert_groups().nth(1).is_none() {
        return Ok(std::borrow::Cow::Borrowed(&[0]));
    }
    let groups: Vec<_> = sc.insert_groups().collect();
    let mut edges = vec![None; groups.len()];
    for (i, (insert, own)) in groups.iter().enumerate() {
        let anchor = insert.section.as_bytes();
        if !sc.lld && default_anchor(arch, anchor) {
            continue;
        }
        let external = sc.commands().iter().enumerate().rfind(|(ci, command)| {
            !own.contains(ci)
                && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor)
        });
        if let Some((command, _)) = external {
            edges[i] = groups
                .iter()
                .position(|(_, range)| range.contains(&command));
        }
    }
    let mut state = vec![0u8; groups.len()];
    let mut path = Vec::new();
    let mut order = Vec::with_capacity(groups.len());
    for start in 0..groups.len() {
        path.clear();
        let mut cursor = Some(start);
        while let Some(i) = cursor {
            if state[i] == 2 {
                break;
            }
            anyhow::ensure!(state[i] != 1, "cyclic INSERT section anchors");
            state[i] = 1;
            path.push(i);
            cursor = edges[i];
        }
        for &i in path.iter().rev() {
            state[i] = 2;
            order.push(i);
        }
    }
    // LLD applies valid INSERT commands in document order. GNU forward
    // dependencies can otherwise detach an explicitly described section.
    Ok(std::borrow::Cow::Owned(if sc.lld {
        (0..groups.len()).collect()
    } else {
        order
    }))
}
/// Empty descriptions still mark positions within an INSERT group. Resolve
/// them to a neighboring emitted description, or their group's own anchor.
pub fn effective_anchor<'a>(
    sc: &'a Sections,
    mut anchor: &'a [u8],
    mut after: bool,
    present: impl Fn(usize) -> bool,
) -> (&'a [u8], bool) {
    for _ in sc.insert_groups() {
        let Some(ci) = sc.commands().iter().enumerate().find_map(|(ci, command)| {
            (!sc.dropped(ci)
                && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor))
            .then_some(ci)
        }) else {
            break;
        };
        if present(ci) {
            break;
        }
        let Some((insert, mut range)) = sc.insert_groups().find(|(_, range)| range.contains(&ci))
        else {
            break;
        };
        let preceding = range
            .clone()
            .take_while(|&i| i < ci)
            .filter(|&i| present(i))
            .last();
        let following = range.find(|&i| i > ci && present(i));
        if let Some(neighbor) = preceding.or(following) {
            let Command::Output(output) = &sc.commands()[neighbor] else {
                break;
            };
            return (output.name.as_bytes(), preceding.is_some());
        }
        anchor = insert.section.as_bytes();
        after = insert.after;
    }
    (anchor, after)
}

pub fn permits_absent(sc: &Sections, arch: Arch, anchor: &[u8]) -> bool {
    (!sc.lld && default_anchor(arch, anchor))
        || sc.commands().iter().enumerate().any(|(ci, command)| {
            !sc.dropped(ci)
                && matches!(command, Command::Output(os) if os.name.as_bytes() == anchor)
        })
}
