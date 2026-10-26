//! Validate selected SPARC reservations before either partial or final output.
use anyhow::{Result, bail};
use bald_args_elf::LinkArgs;
use bald_input_types::FileRef;

#[cold]
#[inline(never)]
pub(super) fn validate(files: &[FileRef<'_>], args: &LinkArgs<'_, '_>) -> Result<()> {
    let mut names: [Option<&[u8]>; 8] = [None; 8];
    for object in files {
        for symbol in object.symbols {
            if symbol.sym_type() != 13 {
                continue;
            }
            let value = symbol.st_value;
            let register = usize::try_from(value).unwrap_or(usize::MAX);
            if !matches!(register, 2 | 3 | 6 | 7) {
                bail!("{}: invalid SPARC register symbol {value}", object.name);
            }
            let name = object.sym_name(symbol);
            if let Some(previous) = names[register]
                && previous != name
            {
                bail!(
                    "{}: conflicting SPARC register reservations for %g{register}",
                    object.name
                );
            }
            names[register] = Some(name);
        }
    }
    // Scratch-only reservations have no ordinary-name namespace to validate.
    if !names.iter().flatten().any(|name| !name.is_empty()) {
        return Ok(());
    }
    let registered = |name: &[u8]| {
        !name.is_empty() && names.iter().flatten().any(|registered| *registered == name)
    };
    for object in files {
        for symbol in object.symbols {
            if symbol.sym_type() == 13 || symbol.binding() == 0 {
                continue;
            }
            let name = object.sym_name(symbol);
            if registered(name) {
                bail!(
                    "{}: symbol {} has both SPARC register and ordinary types",
                    object.name,
                    String::from_utf8_lossy(name)
                );
            }
        }
    }
    let defined = args
        .elf
        .dynamic
        .defsyms
        .iter()
        .map(|(name, _)| name.as_bytes())
        .chain(
            args.elf
                .dynamic
                .defsym_aliases
                .iter()
                .map(|(name, _)| name.as_bytes()),
        )
        .chain(
            args.elf
                .script
                .script_sections
                .iter()
                .flat_map(|script| script.symbols())
                .filter(|&(_, provide, _)| !provide)
                .map(|(name, ..)| name),
        );
    for name in defined {
        if registered(name) {
            bail!(
                "SPARC register {} also has an ordinary linker definition",
                String::from_utf8_lossy(name)
            );
        }
    }
    Ok(())
}
