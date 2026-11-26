use crate::support::{Ld64Pairs, macho_tools};
use std::ffi::OsStr;
use std::path::Path;

#[test]
fn foreign_joined_prefixes_are_errors() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c("arm64", "int x;", &[]);
    t.write("weak.txt", "_x\n");
    for reference in [false, true] {
        for option in ["-fooo", "-fatal_warningsx", "-R/opt/x", "-Pfoo", "-force_symbols_weak_list"] {
            t.fails(reference, &[&obj], &["-dylib", option]);
        }
        t.link(reference, &[&obj], &["-dylib", "-yfoo"]);
        for option in ["-force_symbols_weak_list", "-force_symbols_not_weak_list"] {
            t.link(reference, &[&obj], &["-dylib", option, "weak.txt"]);
        }
    }
}

/// `-lto_library` is accepted and unused without bitcode or for a native
/// LTO link; `--lto-library` names the library bald loads.
#[test]
fn compatible_options_link_and_the_effective_lto_library_is_used() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c("arm64", "int root(void){return 42;}", &[]);
    for flags in [
        &["--icf=safe_thunks"][..],
        &[
            "--disable_verify",
            "--cs-profile-generate",
            "--pgo-warn-mismatch",
            "--no-pgo-warn-mismatch",
            "--warn-thin-archive-missing-members",
        ],
        &["-lto_library", "/missing/compatibility/libLTO"],
    ] {
        for reference in [false, true] {
            assert!(
                t.link(reference, &[&obj], &[&["-dylib"], flags].concat()).has("_root"),
                "{flags:?} reference={reference}"
            );
        }
    }
    let bitcode = t.c("arm64", "int root(void){return 42;}", &["-flto"]);
    for reference in [false, true] {
        let image = t.link(reference, &[&bitcode], &["-dylib", "-lto_library", "/missing/compatibility/libLTO"]);
        assert!(image.has("_root"), "reference={reference}");
    }
    let library = Path::new("/usr/lib/llvm-18/lib/libLTO.so.18.1");
    if library.is_file() {
        let joined = format!("--lto-library={}", library.display());
        for flags in [&["--lto-library", library.to_str().unwrap()][..], &[&joined]] {
            let image = t.link(false, &[&bitcode], &[&["-dylib"], flags].concat());
            assert_eq!(image.data[..4], [0xcf, 0xfa, 0xed, 0xfe], "{flags:?}");
            assert!(image.has("_root"), "{flags:?}");
        }
    } else {
        eprintln!("skipping: {} is missing", library.display());
    }
    let args = ["-arch", "arm64", "-platform_version", "macos", "13", "13", "-dylib"];
    let mut args: Vec<&OsStr> = args.map(OsStr::new).to_vec();
    args.extend([bitcode.as_os_str(), OsStr::new("--lto-library=/missing/effective/libLTO"), OsStr::new("-o")]);
    args.push(OsStr::new("bad"));
    let log = t.run(false, &args, false);
    assert!(log.contains("/missing/effective/libLTO") && !log.contains("Coff"), "{log}");
}

#[test]
fn boolean_options_reject_joined_values() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let obj = t.c("arm64", "int root(void){return 42;}", &[]);
    for flag in [
        "--no-separate-cstring-literal-sections",
        "--separate-cstring-literal-sections",
        "--warn-thin-archive-missing-members",
        "--disable_verify",
        "--cs-profile-generate",
        "--pgo-warn-mismatch",
        "--no-pgo-warn-mismatch",
    ] {
        let joined = format!("{flag}=value");
        for reference in [false, true] {
            let args = ["-arch", "arm64", "-platform_version", "macos", "13", "13", "-dylib"];
            let mut args: Vec<&OsStr> = args.map(OsStr::new).to_vec();
            args.extend([obj.as_os_str(), OsStr::new(&joined), OsStr::new("-o"), OsStr::new("bad")]);
            let log = t.run(reference, &args, false);
            assert!(log.contains("unknown argument") && log.contains(&joined), "{joined} reference={reference}: {log}");
        }
    }
    for flag in ["--keep-icf-stabs=value", "--cs-profile-path=unused"] {
        for reference in [false, true] {
            assert!(t.link(reference, &[&obj], &["-dylib", flag]).has("_root"), "{flag} reference={reference}");
        }
    }
}
