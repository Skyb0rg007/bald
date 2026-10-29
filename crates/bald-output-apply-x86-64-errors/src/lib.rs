//! Cold x86 relocation diagnostics; scalar arguments keep site records out of hot loops.
use anyhow::Result;
use bald_elf_x86_64::rtype_name;
use bald_input_types::ObjectFile;
use bald_output_apply_types::RelocationLayout;
#[inline(always)]
pub fn range_error<const INSPECT: bool>(
    layout: &RelocationLayout<'_, '_>,
    obj: &ObjectFile<'_>,
    rtype: u32,
    sym_idx: usize,
    what: &str,
) -> Result<()> {
    if INSPECT {
        report_range_error(layout, obj, rtype, sym_idx, what)
    } else {
        Err(reloc_err(obj, rtype, sym_idx, what))
    }
}
#[cold]
#[inline(never)]
fn report_range_error(
    layout: &RelocationLayout<'_, '_>,
    obj: &ObjectFile<'_>,
    rtype: u32,
    sym_idx: usize,
    what: &str,
) -> Result<()> {
    bald_elf_error_policy::report(
        layout.report_errors,
        layout.lld,
        reloc_err(obj, rtype, sym_idx, what),
    )
}

#[cold]
#[inline(never)]
pub fn reloc_err(obj: &ObjectFile, rtype: u32, sym_idx: usize, what: &str) -> anyhow::Error {
    bald_error::implementation::message(format!(
        "{}: relocation {} against `{}` {}",
        obj.name,
        rtype_name(rtype),
        obj.sym_display_name(sym_idx),
        what
    ))
}
#[cold]
#[inline(never)]
pub fn internal_reloc_err(
    obj: &ObjectFile,
    rtype: u32,
    sym_idx: usize,
    what: &str,
) -> anyhow::Error {
    bald_error::categorize(
        bald_error::ErrorKind::InternalInvariant,
        reloc_err(obj, rtype, sym_idx, what),
    )
    .into_anyhow()
}
#[cold]
#[inline(never)]
pub fn unsupported_relocation(name: &str, rtype: u32) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{name}: unsupported relocation {}",
        rtype_name(rtype)
    ))
}
