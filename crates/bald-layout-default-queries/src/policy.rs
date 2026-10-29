use bald_args_elf::Magic;
use bald_elf_types::{
    Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS,
};

/// Reuse the canonical architecture-specific default descriptions used by
/// INSERT. Optional orphan notes are valid anchors once created, but are not
/// declarations in an otherwise empty GNU script.
pub fn description(
    arch: Arch,
    name: &[u8],
    shared: bool,
    raw: bool,
    magic: Magic,
) -> Option<(u64, u32, u64)> {
    let rel = name.strip_prefix(if arch.uses_rela() {
        b".rela.".as_slice()
    } else {
        b".rel.".as_slice()
    });
    let separate_reloc = magic != Magic::Normal
        && rel.is_some_and(|suffix| {
            matches!(
                suffix,
                b"init"
                    | b"text"
                    | b"fini"
                    | b"rodata"
                    | b"data"
                    | b"data.rel.ro"
                    | b"tdata"
                    | b"tbss"
                    | b"ctors"
                    | b"dtors"
                    | b"got"
                    | b"bss"
                    | b"ifunc"
            ) || arch == Arch::X86_64 && matches!(suffix, b"lrodata" | b"ldata" | b"lbss")
                || matches!(suffix, b"sdata" | b"sdata2" | b"sbss" | b"sbss2") && arch.is_riscv()
        });
    let attributes = name == b".riscv.attributes" && arch.is_riscv();
    if !(bald_layout_insert_contract::default_anchor(arch, name) || separate_reloc || attributes)
        || name.starts_with(b".note")
            && !matches!(name, b".note.gnu.build-id" | b".note.gnu.arm.ident")
        || shared
            && (name == b".interp" || arch.is_riscv() && matches!(name, b".sdata2" | b".sbss2"))
        || name == b".relr.auth.dyn"
        || name == b".relr.dyn" && (arch.is_aarch64() || arch.is_riscv())
        || magic != Magic::Normal && rel == Some(b"dyn".as_slice())
    {
        return None;
    }
    let nonalloc = name.starts_with(b".debug")
        || name.starts_with(b".stab")
        || matches!(
            name,
            b".line"
                | b".comment"
                | b".gnu.attributes"
                | b".ARM.attributes"
                | b".riscv.attributes"
                | b".note.gnu.arm.ident"
                | b".gnu.build.attributes"
        );
    let nobits = matches!(
        name,
        b".bss" | b".tbss" | b".lbss" | b".sbss" | b".sbss2" | b".tocbss" | b".stack"
    );
    let write = matches!(
        name,
        b".dynamic"
            | b".got"
            | b".got.plt"
            | b".got1"
            | b".got2"
            | b".data"
            | b".data1"
            | b".data.rel.ro"
            | b".ldata"
            | b".sdata"
            | b".sdata2"
            | b".ctors"
            | b".dtors"
            | b".jcr"
            | b".toc"
            | b".toc1"
            | b".opd"
            | b".branch_lt"
    );
    let mut flags = bald_gnu_section_policy::name_flags(name, false, arch == Arch::X86_64)
        | if nonalloc { 0 } else { SHF_ALLOC }
        | if write || nobits { SHF_WRITE } else { 0 };
    if matches!(
        name,
        b".plt" | b".iplt" | b".plt.got" | b".plt.sec" | b".gnu.sgstubs"
    ) {
        flags |= SHF_EXECINSTR;
    }
    if matches!(name, b".tdata" | b".tbss") {
        flags |= SHF_TLS | SHF_WRITE;
    }
    let x86 = matches!(arch, Arch::X86 | Arch::X86_64);
    let align = if shared && !raw && name == b".gnu.version" {
        2
    } else if shared && !raw && matches!(name, b".gnu.version_d" | b".gnu.version_r") {
        arch.word_size()
    } else if shared && !raw && x86 && name == b".plt.got" {
        8
    } else if shared && !raw && x86 && name == b".eh_frame" {
        arch.word_size()
    } else if (x86 || shared)
        && !raw
        && (matches!(name, b".got" | b".got.plt") || matches!(rel, Some(b"dyn" | b"plt" | b"got")))
    {
        arch.word_size()
    } else if shared && !raw && name == b".plt" {
        16
    } else if matches!(
        name,
        b".bss" | b".tdata" | b".ldata" | b".preinit_array" | b".init_array" | b".fini_array"
    ) || (!x86 || raw) && matches!(name, b".data" | b".sdata")
        || !raw && (x86 && name == b".plt" || !x86 && rel == Some(b"plt".as_slice()))
    {
        1
    } else {
        0
    };
    Some((flags, if nobits { SHT_NOBITS } else { SHT_PROGBITS }, align))
}

/// AArch64 materializes its backend PLT with instruction alignment, while
/// ordinary empty descriptions acquire only BFD's minimum alignment.
pub fn addressed_alignment(arch: Arch, name: &[u8], raw: bool) -> u64 {
    if arch.is_aarch64() && name == b".plt" && !raw {
        16
    } else {
        1
    }
}
