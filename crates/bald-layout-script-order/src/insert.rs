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
    if sc.commands[commands.clone()].iter().any(describes)
        && !default_anchor(arch, anchor)
        && !sc
            .commands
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
fn default_anchor(arch: Arch, name: &[u8]) -> bool {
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
