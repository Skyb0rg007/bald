//! Mach-O backend tests: ld64 options, as Apple `ld` treats them.
//!
//! Several of these were misread by the generic parser's prefix rules before
//! the ld64 options were claimed first: `-oso_prefix` as `-o so_prefix`,
//! `-exported_symbol`'s argument as an input, `-macos_version_min` as an
//! `-m` emulation.

use bald_test_support_macho::macho::*;

const MAIN: &str = "int exported_fn(void) { return 42; }
int helper(void) { return 7; }
int main(void) { return exported_fn() + helper(); }";

/// Load commands and header, as llvm-objdump prints them.
fn private_headers(path: &std::path::Path) -> String {
    let output = llvm_tool("llvm-objdump")
        .args(["--macho", "--private-headers"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "llvm-objdump: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Link `MAIN` (or a library) with `flags`; None when the tools are missing.
fn link(dylib: bool, flags: &[&str]) -> Option<(Md, std::path::PathBuf)> {
    if !have_tools() {
        eprintln!("skipping: no arm64 clang or LLVM tools");
        return None;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return None;
    };
    let t = Md::new();
    let object = if dylib {
        t.cc("lib.c", "int lib_fn(void) { return 1; }")
    } else {
        t.cc("main.c", MAIN)
    };
    let mut all = vec!["-arch", "arm64", "-syslibroot", &sdk, "-lSystem"];
    if dylib {
        all.extend(["-dylib", "-install_name", "/x/libq.dylib"]);
    }
    all.extend(flags);
    let (out, output) = t.link_to(if dylib { "libq.dylib" } else { "a.out" }, &[&object], &all);
    assert!(
        output.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some((t, out))
}

fn header_flags(path: &std::path::Path) -> String {
    let headers = private_headers(path);
    headers
        .lines()
        .skip_while(|line| !line.contains("magic"))
        .nth(1)
        .unwrap_or_default()
        .to_string()
}

/// Apple `ld` marks only a dylib extension-safe, and every dylib without a
/// re-export as having none; any two-level image has no undefined symbols
/// in the header's sense.
#[test]
fn header_flags_follow_apple_ld() {
    let Some((_t, dylib)) = link(true, &["-application_extension"]) else {
        return;
    };
    let flags = header_flags(&dylib);
    for flag in ["NOUNDEFS", "NO_REEXPORTED_DYLIBS", "APP_EXTENSION_SAFE"] {
        assert!(flags.contains(flag), "{flag} missing: {flags}");
    }
    let (_t, exe) = link(false, &["-application_extension"]).unwrap();
    let flags = header_flags(&exe);
    assert!(flags.contains("NOUNDEFS"), "{flags}");
    assert!(!flags.contains("APP_EXTENSION_SAFE"), "{flags}");
    let (_t, dylib) = link(true, &["-mark_dead_strippable_dylib"]).unwrap();
    assert!(header_flags(&dylib).contains("DEAD_STRIPPABLE_DYLIB"));
}

#[test]
fn optional_load_commands() {
    let Some((_t, exe)) = link(false, &["-no_uuid", "-no_function_starts"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(!headers.contains("LC_UUID"), "{headers}");
    assert!(!headers.contains("LC_FUNCTION_STARTS"), "{headers}");

    let (_t, exe) = link(false, &["-stack_size", "0x1000000"]).unwrap();
    assert!(
        private_headers(&exe).contains("stacksize 16777216"),
        "LC_MAIN stack size"
    );

    let (_t, dylib) = link(true, &["-umbrella", "Foo"]).unwrap();
    let headers = private_headers(&dylib);
    assert!(
        headers.contains("LC_SUB_FRAMEWORK") && headers.contains("umbrella Foo"),
        "{headers}"
    );
}

/// `-macos_version_min` sets the deployment target, and with no SDK
/// version given, the SDK too.
#[test]
fn macos_version_min_sets_the_deployment_target() {
    let Some((_t, exe)) = link(false, &["-macos_version_min", "13.0"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(
        headers.contains("minos 13.0") && headers.contains("sdk 13.0"),
        "{headers}"
    );
}

/// One name at a time, as the list files do; a hidden external stays a
/// private extern, as Apple `ld` leaves it.
#[test]
fn single_symbol_export_control() {
    let Some((_t, exe)) = link(
        false,
        &[
            "-exported_symbol",
            "_main",
            "-unexported_symbol",
            "_exported_fn",
        ],
    ) else {
        return;
    };
    let exports = exports_text(&exe);
    assert!(exports.contains("_main"), "{exports}");
    assert!(!exports.contains("_exported_fn"), "{exports}");
    let symbols = llvm_tool("llvm-nm").arg("-m").arg(&exe).output().unwrap();
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    assert!(
        symbols
            .lines()
            .any(|line| line.contains("was a private external") && line.contains("_exported_fn")),
        "{symbols}"
    );
}

/// `-oso_prefix` trims debug-map object paths, and names no output.
#[test]
fn oso_prefix_trims_object_paths() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let source = t.path("main.c");
    std::fs::write(&source, MAIN).unwrap();
    let object = t.path("main.o");
    let status = std::process::Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-g", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .status()
        .unwrap();
    assert!(status.success());
    // The path as clang was given it, which is how it reaches the map.
    let prefix = format!("{}/", t.dir.path().display());
    let (exe, output) = t.link(
        &[&object],
        &[
            "-arch",
            "arm64",
            "-undefined",
            "dynamic_lookup",
            "-oso_prefix",
            &prefix,
        ],
    );
    assert!(
        output.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stabs = llvm_tool("llvm-nm").arg("-pa").arg(&exe).output().unwrap();
    let stabs = String::from_utf8_lossy(&stabs.stdout);
    let oso = stabs.lines().find(|line| line.contains(" OSO ")).unwrap();
    assert!(oso.ends_with(" main.o"), "{oso}");
}

/// `-add_empty_section` creates the section with nothing in it.
#[test]
fn empty_section_is_created() {
    let Some((_t, exe)) = link(false, &["-add_empty_section", "__DATA", "__empty"]) else {
        return;
    };
    let headers = private_headers(&exe);
    let section = headers.split("sectname __empty").nth(1).expect(&headers);
    assert!(section.contains("size 0x0000000000000000"), "{section}");
}

/// `-search_dylibs_first` takes a later directory's dylib over an earlier
/// directory's archive.
#[test]
fn search_dylibs_first_prefers_any_dylib() {
    let Some((t, _)) = link(true, &[]) else {
        return;
    };
    let lib = t.cc("q.c", "int lib_fn(void) { return 1; }");
    let archive_dir = t.path("a");
    let dylib_dir = t.path("d");
    std::fs::create_dir_all(&archive_dir).unwrap();
    std::fs::create_dir_all(&dylib_dir).unwrap();
    let status = std::process::Command::new("ar")
        .arg("rcs")
        .arg(archive_dir.join("libq.a"))
        .arg(&lib)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::copy(t.path("libq.dylib"), dylib_dir.join("libq.dylib")).unwrap();
    let main = t.cc(
        "use.c",
        "int lib_fn(void); int main(void) { return lib_fn(); }",
    );
    for (first, expected) in [(false, false), (true, true)] {
        let mut flags = vec![
            "-arch",
            "arm64",
            "-undefined",
            "dynamic_lookup",
            "-L",
            archive_dir.to_str().unwrap(),
            "-L",
            dylib_dir.to_str().unwrap(),
            "-lq",
        ];
        if first {
            flags.push("-search_dylibs_first");
        }
        let (exe, output) = t.link(&[&main], &flags);
        assert!(output.status.success());
        assert_eq!(
            private_headers(&exe).contains("/x/libq.dylib"),
            expected,
            "search_dylibs_first={first}"
        );
    }
}

/// Accepted as Apple `ld` accepts them.
#[test]
fn accepted_ld64_spellings() {
    let Some((_t, _)) = link(
        false,
        &[
            "-objc_abi_version",
            "2",
            "-adhoc_codesign",
            "-thread_count",
            "2",
            "-no_application_extension",
        ],
    ) else {
        return;
    };
}
