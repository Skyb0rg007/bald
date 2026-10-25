//! Validate selected SPARC reservations before either partial or final output.
use anyhow::{Result, bail};
use bald_input_types::FileRef;

#[cold]
#[inline(never)]
pub(super) fn validate(files: &[FileRef<'_>]) -> Result<()> {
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
    for object in files {
        for symbol in object.symbols {
            if symbol.sym_type() == 13 || symbol.binding() == 0 {
                continue;
            }
            let name = object.sym_name(symbol);
            if !name.is_empty() && names.iter().flatten().any(|registered| *registered == name) {
                bail!(
                    "{}: symbol {} has both SPARC register and ordinary types",
                    object.name,
                    String::from_utf8_lossy(name)
                );
            }
        }
    }
    Ok(())
}
