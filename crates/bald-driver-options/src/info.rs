use std::ffi::OsStr;

struct Frontend {
    name: &'static str,
    format: &'static str,
    options: &'static str,
    schema: &'static str,
}

fn frontend(program: Option<&OsStr>) -> Option<Frontend> {
    let name = bald_args_spelling::program::name(program)?;
    match name {
        "bald-macho" => Some(Frontend {
            name: "bald-macho",
            format: "Mach-O",
            options: include_str!("help-macho.txt"),
            schema: include_str!("macho.txt"),
        }),
        "bald-pe" => Some(Frontend {
            name: "bald-pe",
            format: "PE/COFF",
            options: include_str!("help-pe.txt"),
            schema: include_str!("coff.txt"),
        }),
        _ => None,
    }
}

#[cold]
pub fn help(program: Option<&OsStr>, detailed: bool) -> Option<String> {
    use std::fmt::Write as _;
    let Frontend { name, format, options, schema } = frontend(program)?;
    let mut text = format!("{name} — a fast {format} linker\n\nUSAGE: {name} [OPTIONS] <input>...\n\n{options}");
    if detailed {
        text.push_str("\nLLD option spellings (availability varies):\n");
        for name in schema.lines().filter(|line| !line.starts_with('#')).filter_map(|line| line.split_once(' ')) {
            let (_, name) = name;
            if format != "PE/COFF" || name.starts_with('/') || name.starts_with("--") {
                writeln!(text, "  {name}").expect("writing to a String is infallible");
            }
        }
    }
    Some(text)
}

#[cold]
pub fn version(program: Option<&OsStr>) -> Option<String> {
    let Frontend { name, format, .. } = frontend(program)?;
    Some(format!("{name} {} ({format} linker)\n", env!("CARGO_PKG_VERSION")))
}
