//! A partial link keeps ELF relocations and cannot publish a raw image.
use anyhow::{Result, bail};
use bald_args_elf::LinkArgs;
use bald_elf_types::Arch;

pub(super) fn validate(args: &LinkArgs<'_, '_>, arch: Arch) -> Result<()> {
    if args.elf.optimization.oformat.is_some() {
        bail!(
            "relocatable linking requires an ELF output format compatible with its input relocations"
        );
    }
    let lld = args.elf.linking.ld_lld;
    // LLD's CLI elf* spellings select the ELF output kind, not its machine.
    // A script OUTPUT_FORMAT instead configures an input target in both drivers.
    for name in &args.elf.script.script_targets {
        native(
            bald_script_targets::select_format(name, args.elf.optimization.big_endian),
            arch,
            lld,
        )?;
    }
    Ok(())
}

fn native(name: &str, arch: Arch, lld: bool) -> Result<()> {
    if bald_script_targets::format_matches(name, arch, lld) != Some(true)
        || bald_script_targets::output_machine(Some(name), None, arch, lld) != arch.e_machine()
    {
        bail!(
            "output format `{name}` is incompatible with {} input relocations",
            bald_script_targets::canonical_format(arch)
        );
    }
    Ok(())
}
