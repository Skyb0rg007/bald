use std::ffi::OsStr;

struct Frontend<'a> {
    name: &'a str,
    format: &'static str,
    options: &'static str,
    detailed: &'static str,
}

fn frontend(program: Option<&OsStr>) -> Option<Frontend<'_>> {
    let name = bald_args_spelling::program::name(program)?;
    let flavor = bald_args_spelling::program::flavor(program);
    match (name, flavor) {
        ("bald-macho", _) | (_, Some(bald_args_spelling::program::Flavor::Macho)) => Some(Frontend {
            name,
            format: "Mach-O",
            options: include_str!("help-macho.txt"),
            detailed: include_str!("help-macho-details.txt"),
        }),
        ("bald-pe", _) | (_, Some(bald_args_spelling::program::Flavor::Coff)) => Some(Frontend {
            name,
            format: "PE/COFF",
            options: include_str!("help-pe.txt"),
            detailed: include_str!("help-pe-details.txt"),
        }),
        _ => None,
    }
}

#[cold]
pub fn help(program: Option<&OsStr>, detailed: bool) -> Option<String> {
    let Frontend { name, format, options, detailed: more } = frontend(program)?;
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
    let Frontend { name, format, .. } = frontend(program)?;
    Some(format!("{name} {} ({format} linker)\n", env!("CARGO_PKG_VERSION")))
}
