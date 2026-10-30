//! Cold x86 relocation diagnostics and inspection policy.
use bald_args_diagnostics::Diagnostics;
use bald_elf_abi::Rela;
use bald_elf_x86_64::rtype_name;
use bald_input_types::{ObjectFile, SymbolId};
#[cold]
pub fn symbol_name<'a>(obj: &'a ObjectFile<'_>, relocation: &Rela) -> std::borrow::Cow<'a, str> {
    obj.sym_display_name(SymbolId::from_u32(relocation.sym()).index())
}

#[cold]
pub fn unsupported_relocation(obj: &ObjectFile<'_>, relocation: &Rela) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: unsupported relocation {} against {}",
        obj.name,
        rtype_name(relocation.rtype()),
        symbol_name(obj, relocation)
    ))
}

#[cold]
pub fn unsupported_imported_tls(obj: &ObjectFile<'_>, relocation: &Rela) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{}: TLS access form {} against imported `{}` is not supported \
         (only GD/IE for imported thread-locals); recompile with -fPIC",
        obj.name,
        rtype_name(relocation.rtype()),
        symbol_name(obj, relocation)
    ))
}

/// LLD can retain an inspection image of a forbidden shared local-exec access.
#[cold]
#[inline(never)]
pub fn shared_local_exec(
    obj: &ObjectFile<'_>,
    relocation: &Rela,
    diagnostics: Option<&Diagnostics>,
    lld: bool,
) -> anyhow::Result<()> {
    bald_elf_error_policy::report(
        diagnostics.filter(|_| lld),
        lld,
        bald_error::unsupported(format!(
            "{}: local-exec TLS access {} against `{}` cannot be used in a shared library (recompile with -fPIC)",
            obj.name,
            rtype_name(relocation.rtype()),
            symbol_name(obj, relocation)
        )),
    )
}

/// Protected definitions bind relative fields locally even when GNU absolute
/// pointers retain symbolic binding. Reuse the prepared relaxation flag.
#[inline(always)]
pub fn local_relative(flags: u8, rtype: u32) -> bool {
    flags & super::GF_RELAXABLE != 0
        && matches!(
            rtype,
            bald_elf_types::R_X86_64_PC8
                | bald_elf_types::R_X86_64_PC16
                | bald_elf_types::R_X86_64_PC32
                | bald_elf_types::R_X86_64_PC64
                | bald_elf_types::R_X86_64_GOTOFF64
        )
}
