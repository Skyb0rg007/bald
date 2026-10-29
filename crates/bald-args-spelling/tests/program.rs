use bald_args_spelling::program::{Flavor, flavor};
use std::ffi::OsStr;

#[test]
fn canonical_drivers_match_bare_and_installed_names() {
    for (name, expected) in [
        ("ld64.lld", Some(Flavor::Macho)),
        ("ld64", Some(Flavor::Macho)),
        ("lld-link", Some(Flavor::Coff)),
        ("link", Some(Flavor::Coff)),
        ("ld.lld", Some(Flavor::Elf)),
        ("wasm-ld", Some(Flavor::Wasm)),
        ("ld-wasm", Some(Flavor::Wasm)),
        ("ld", None),
    ] {
        assert_eq!(flavor(Some(OsStr::new(name))), expected);
        let installed = std::path::Path::new("toolchain").join("bin").join(name);
        assert_eq!(flavor(Some(installed.as_os_str())), expected);
    }
}

#[test]
fn versioned_case_folded_unicode_and_executable_suffix_names_keep_their_flavor() {
    for (name, expected) in [
        ("Ld64.LLD.EXE", Some(Flavor::Macho)),
        ("ld64.lld-23", Some(Flavor::Macho)),
        ("Δ-tool-ld64.lld-23.exe", Some(Flavor::Macho)),
        ("x86_64-apple-darwin-ld", Some(Flavor::Macho)),
        ("lld-link.exe", Some(Flavor::Coff)),
        ("prefix-LINK-18.ExE", Some(Flavor::Coff)),
        ("link-ld64.lld", Some(Flavor::Coff)),
        ("ld64.lld-link", Some(Flavor::Macho)),
        ("ld.lld.exe", Some(Flavor::Elf)),
        ("lld-GNU-23.exe", Some(Flavor::Elf)),
        ("WASM-ld-23.EXE", Some(Flavor::Wasm)),
        ("ld-wasm-23.exe", Some(Flavor::Wasm)),
        ("x86_64-linux-gnu-ld", None),
        ("ld.exe", None),
        ("ordinary-Δ-program", None),
    ] {
        assert_eq!(flavor(Some(OsStr::new(name))), expected, "{name}");
    }
    assert_eq!(flavor(None), None);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(flavor(Some(OsStr::from_bytes(b"\xff-link"))), None);
    }
}
