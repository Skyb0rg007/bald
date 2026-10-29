//! Cold unwind relocation diagnostics shared by the exact writer.
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_types::Arch;
use bald_input_types::ObjectFile;
/// Refuse an absolute field naming local symbol `si` of a section, which
/// moves with a PIC image, as lld does.
#[cold]
#[inline(never)]
pub fn absolute_in_pic(arch: Arch, obj: &ObjectFile<'_>, rtype: u32, si: usize) -> Result<()> {
    let symbol = &obj.symbols[si];
    if symbol.is_abs() || symbol.is_undef() {
        return Ok(());
    }
    Err(bald_error::unsupported(format!(
        "{}: {} against `{}` cannot be used in a position-independent output; recompile \
         with -fPIC",
        obj.name,
        bald_elf_reloc_names::rtype_name(arch, rtype),
        obj.sym_display_name(si),
    )))
}

/// A field out of its relocation's reach: a user-facing range error naming
/// where it is, as GNU ld's "relocation truncated to fit" does.
#[cold]
#[inline(never)]
pub fn range_error(arch: Arch, obj: &ObjectFile<'_>, rela: &Rela, si: usize) -> anyhow::Error {
    let target = format!("`{}`", obj.sym_display_name(si));
    bald_error::message(
        bald_error::ErrorKind::MalformedInput,
        format!(
            "{}:(.eh_frame+{:#x}): {} against {target} is out of range: the unwind \
             table cannot reach it from where the layout put it",
            obj.name,
            { rela.r_offset },
            bald_elf_reloc_names::rtype_name(arch, rela.rtype()),
        ),
    )
    .into_anyhow()
}
