//! A partial link keeps ELF relocations and cannot publish a raw image.
use anyhow::Result;
use bald_args_elf::LinkArgs;
use bald_elf_types::Arch;

pub(super) fn validate(args: &LinkArgs<'_, '_>, arch: Arch) -> Result<()> {
    if args.elf.optimization.oformat.is_some() {
        return Err(bald_error::implementation::literal(
            "relocatable linking requires an ELF output format compatible with its input relocations",
        ));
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
        return Err(bald_error::implementation::message(format!(
            "output format `{name}` is incompatible with {} input relocations",
            bald_script_targets::canonical_format(arch)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::native;
    use bald_elf_types::Arch;

    #[test]
    fn incompatible_partial_formats_keep_diagnostics_and_owned_payloads() {
        for lld in [false, true] {
            assert!(native("elf64-x86-64", Arch::X86_64, lld).is_ok());
            let error = native("elf32-i386", Arch::X86_64, lld).unwrap_err();
            let expected =
                "output format `elf32-i386` is incompatible with elf64-x86-64 input relocations";
            assert_eq!(error.to_string(), expected);
            assert_eq!(
                error.downcast_ref::<String>().map(String::as_str),
                Some(expected)
            );
            assert_eq!(error.chain().count(), 1);
        }
    }
}
