use std::ffi::OsStr;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    Elf,
    Coff,
    Macho,
    Wasm,
}

/// Driver names used to carry an explicit library target through subprocess argv.
pub fn request_program(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::Elf => "lld-gnu-bald-elf",
        Flavor::Coff => "lld-link-bald-pe",
        Flavor::Macho => "ld64.lld-bald-macho",
        Flavor::Wasm => "wasm-ld-bald-wasm",
    }
}

pub fn request_flavor(program: Option<&OsStr>) -> Option<Flavor> {
    let name = program?.to_str()?;
    [Flavor::Elf, Flavor::Coff, Flavor::Macho, Flavor::Wasm].into_iter().find(|&flavor| name == request_program(flavor))
}

pub fn name(program: Option<&OsStr>) -> Option<&str> {
    let name = Path::new(program?).file_name()?.to_str()?;
    Some(match name.len().checked_sub(4) {
        Some(at) if name.get(at..).is_some_and(|suffix| suffix.eq_ignore_ascii_case(".exe")) => &name[..at],
        _ => name,
    })
}

/// LLD's flavor-bearing dash components also cover versioned driver names.
/// A target triple's `gnu` component remains a GNU/BFD convention, while an
/// explicit lld-gnu alias selects LLVM's ELF grammar.
pub fn flavor(program: Option<&OsStr>) -> Option<Flavor> {
    // Canonical drivers need neither UTF-8 validation nor dash-component scans.
    match Path::new(program?).file_name()?.as_encoded_bytes() {
        b"ld64.lld" | b"ld64" => return Some(Flavor::Macho),
        b"lld-link" | b"link" => return Some(Flavor::Coff),
        b"ld.lld" => return Some(Flavor::Elf),
        b"wasm-ld" | b"ld-wasm" => return Some(Flavor::Wasm),
        b"ld" => return None,
        _ => {}
    }
    let name = name(program)?;
    for component in name.split('-') {
        if component.eq_ignore_ascii_case("link") {
            return Some(Flavor::Coff);
        }
        if component.eq_ignore_ascii_case("ld64.lld")
            || component.eq_ignore_ascii_case("ld64")
            || component.eq_ignore_ascii_case("darwin")
        {
            return Some(Flavor::Macho);
        }
        if component.eq_ignore_ascii_case("wasm") {
            return Some(Flavor::Wasm);
        }
        if component.eq_ignore_ascii_case("ld.lld") || component.eq_ignore_ascii_case("gnu") && name.starts_with("lld-")
        {
            return Some(Flavor::Elf);
        }
    }
    None
}

/// Configured GNU cross-linker name, including binutils' tooldir installation.
pub fn target(program: Option<&OsStr>) -> Option<&str> {
    let path = Path::new(program?);
    let name = name(program)?;
    name.strip_suffix("-ld.lld")
        .or_else(|| name.strip_suffix("-ld.bfd"))
        .or_else(|| name.strip_suffix("-ld.gold"))
        .or_else(|| name.strip_suffix("-ld"))
        .or_else(|| {
            if !matches!(name, "ld" | "ld.bfd" | "ld.lld" | "ld.gold" | "ld.mold") {
                return None;
            }
            let bin = path.parent()?;
            (bin.file_name()? == "bin").then_some(())?;
            bin.parent()?.file_name()?.to_str()
        })
}

/// Unambiguous Darwin switches let the conventional name `ld` serve clang.
pub fn macho_options(argv: &[&str]) -> bool {
    argv.iter().copied().take_while(|arg| *arg != "--").any(|arg| {
        matches!(
            arg,
            "-arch"
                | "-platform_version"
                | "-syslibroot"
                | "-dynamic"
                | "-dylib"
                | "-bundle"
                | "-dead_strip"
                | "-all_load"
                | "-search_paths_first"
                | "-no_deduplicate"
                | "-U"
        ) || arg.starts_with('-') && arg.ends_with("_version_min")
    })
}

/// GNU embedded emulations use the target's firmware layout defaults.
pub fn bare_metal_emulation(name: &str) -> bool {
    matches!(name, "armelf" | "armelfb" | "aarch64elf" | "aarch64elfb")
}

/// Whether command-line conventions explicitly request the Wasm driver.
pub fn is_wasm_invocation(args: &[&str], program: Option<&OsStr>) -> bool {
    if let Some(flavor) = request_flavor(program) {
        return flavor == Flavor::Wasm;
    }
    if flavor(program) == Some(Flavor::Wasm) {
        return true;
    }
    let mut previous = "";
    for arg in args.iter().copied().take_while(|arg| *arg != "--") {
        if matches!(arg, "--wasm" | "-mwasm32" | "-mwasm64")
            || matches!((previous, arg), ("-m", "wasm32" | "wasm64") | ("-flavor", "wasm"))
        {
            return true;
        }
        previous = arg;
    }
    false
}
