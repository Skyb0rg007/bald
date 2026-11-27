use crate::support::{Ld64Pairs, macho_tools};
use std::ffi::OsStr;
use std::path::Path;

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
