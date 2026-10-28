//! Cold diagnostics for the architecture-neutral relocation loop.
use bald_elf_types::Arch;
use bald_input_types::ObjectFile;
/// Build relocation errors out of line, only when the hot loop fails.
#[cold]
#[inline(never)]
pub fn reloc_err(obj: &ObjectFile, rtype: u32, sym_idx: usize, what: &str) -> anyhow::Error {
    let name = match Arch::from_machine(obj.e_machine) {
        Some(arch) => bald_elf_reloc_names::rtype_name(arch, rtype),
        None => format!("type {rtype}"),
    };
    anyhow::anyhow!(
        "{}: relocation {} against `{}` {}",
        obj.name,
        name,
        obj.sym_display_name(sym_idx),
        what
    )
}
