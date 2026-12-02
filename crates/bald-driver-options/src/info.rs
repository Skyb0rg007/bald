use crate::Driver;
use std::ffi::OsStr;

struct Frontend<'a> {
    name: &'a str,
    format: &'static str,
    options: &'static str,
    detailed: &'static str,
}

fn frontend(program: Option<&OsStr>, driver: Driver) -> Option<Frontend<'_>> {
    let name = bald_args_spelling::program::name(program)?;
    let flavor = bald_args_spelling::program::flavor(program);
    match (driver, name, flavor) {
        (Driver::GnuPe | Driver::Mingw, _, _) => Some(Frontend {
            name,
            format: "GNU-style PE/COFF",
            options: include_str!("help-mingw.txt"),
            detailed: include_str!("help-mingw-details.txt"),
        }),
        (Driver::Macho, _, _) | (_, "bald-macho", _) | (_, _, Some(bald_args_spelling::program::Flavor::Macho)) => {
            Some(Frontend {
                name,
                format: "Mach-O",
                options: include_str!("help-macho.txt"),
                detailed: include_str!("help-macho-details.txt"),
            })
        }
        (_, "bald-pe", _) | (_, _, Some(bald_args_spelling::program::Flavor::Coff)) => Some(Frontend {
            name,
            format: "PE/COFF",
            options: include_str!("help-pe.txt"),
            detailed: include_str!("help-pe-details.txt"),
        }),
        _ => None,
    }
}

#[cold]
pub fn help(program: Option<&OsStr>, driver: Driver, detailed: bool) -> Option<String> {
    let Frontend { name, format, options, detailed: more } = frontend(program, driver)?;
    let mut text = format!("{name} — a fast {format} linker\n\nUSAGE: {name} [OPTIONS] <input>...\n\n{options}");
    if detailed {
        text.push_str(more);
    }
    text.push_str(include_str!("help-controls.txt"));
    Some(text)
}

#[cold]
pub fn version(program: Option<&OsStr>) -> Option<String> {
    // Compatible driver aliases retain the version markers build tools inspect.
    if !matches!(bald_args_spelling::program::name(program)?, "bald-macho" | "bald-pe") {
        return None;
    }
    let Frontend { name, format, .. } = frontend(program, Driver::Native)?;
    let version = bald_args_spelling::program::cli_version(env!("CARGO_PKG_VERSION"));
    Some(format!("{name} {version} ({format} linker)\n"))
}

/// GNU's configured-output probe has BFD names for ELF and PE, not Mach-O.
#[cold]
pub fn output_format(
    program: Option<&OsStr>,
    pe: bool,
    macho: bool,
    machine: Option<u16>,
    relocatable: bool,
    explicit: Option<&str>,
) -> Result<Option<&'static str>, &'static str> {
    use bald_args_spelling::program::{Flavor, flavor, name};
    let frontend = name(program);
    if macho || frontend == Some("bald-macho") || flavor(program) == Some(Flavor::Macho) {
        return Err("--print-output-format is only available for ELF and PE/COFF targets");
    }
    if !pe && machine.is_none() && frontend != Some("bald-pe") && flavor(program) != Some(Flavor::Coff) {
        return Ok(None);
    }
    if explicit.is_some() {
        return Err("--oformat requires ELF inputs; this link selects PE/COFF");
    }
    Ok(Some(pe_output_format(machine.unwrap_or(0x8664), relocatable)))
}

pub fn pe_output_format(machine: u16, relocatable: bool) -> &'static str {
    match (machine, relocatable) {
        (0x14c, false) => "pei-i386",
        (0x14c, true) => "pe-i386",
        (0xaa64, false) => "pei-aarch64-little",
        (0xaa64, true) => "pe-aarch64-little",
        (_, false) => "pei-x86-64",
        (_, true) => "pe-x86-64",
    }
}
