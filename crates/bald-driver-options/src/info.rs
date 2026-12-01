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
    Some(format!("{name} {} ({format} linker)\n", env!("CARGO_PKG_VERSION")))
}
