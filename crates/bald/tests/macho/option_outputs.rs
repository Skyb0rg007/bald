//! Mach-O backend tests: option outputs.

use bald_test_support_macho::macho::{Md, have_arm64_clang, ld64, sdk_path};
use std::path::Path;
use std::process::Command;

fn success(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn library_warnings_follow_live_references_and_warning_controls() {
    if !have_arm64_clang() {
        return;
    }
    let t = Md::new();
    let object = t.cc("main.c", "int used(void); int unused(void); int dead(void) { return unused(); } int main(void) { return used(); }");
    let stub = |stem: &str| {
        let path = t.path(&format!("{stem}.tbd"));
        std::fs::write(&path, format!("--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /example/lib{stem}.dylib\nexports:\n  - archs: [ arm64 ]\n    symbols: [ _{stem} ]\n...\n")).unwrap();
        path
    };
    let used = stub("used");
    let unused = stub("unused");
    let alias = t.path("alias.tbd");
    std::fs::copy(&used, &alias).unwrap();
    let member = t.cc("archive.c", "int archived(void) { return 1; }");
    let archive = t.path("libarchive.a");
    success(Command::new("llvm-ar").arg("crs").arg(&archive).arg(member));
    let link = |flags: &[&str]| {
        let output = bald_test_support_macho::macho::link_command()
            .env("BALD_CACHE", t.path("cache"))
            .args(["--no-fork", "--stats", "-o"])
            .arg(t.path("out"))
            .arg(&object)
            .arg(&used)
            .arg(&alias)
            .arg(&unused)
            .arg(&archive)
            .arg(&archive)
            .args(flags)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.success(), stderr)
    };
    let flags = [
        "-dead_strip",
        "-warn_unused_dylibs",
        "-warn_duplicate_libraries",
    ];
    // Repeat the same command: a cached output must not hide diagnostics.
    for _ in 0..2 {
        let (ok, stderr) = link(&flags);
        assert!(ok, "{stderr}");
        assert_eq!(stderr.matches("duplicate library:").count(), 2, "{stderr}");
        assert!(
            stderr.contains("unused dylib: /example/libunused.dylib"),
            "{stderr}"
        );
        assert!(
            !stderr.contains("unused dylib: /example/libused.dylib"),
            "{stderr}"
        );
        assert!(!stderr.contains("null-link"), "{stderr}");
    }
    let symbols = success(Command::new("llvm-nm").arg("-u").arg(t.path("out")));
    assert!(
        symbols.contains("_used") && !symbols.contains("_unused"),
        "{symbols}"
    );
    let (ok, stderr) = link(&["-warn_unused_dylibs"]);
    assert!(ok && !stderr.contains("unused dylib:"), "{stderr}");
    let (ok, stderr) = link(&[&flags[..], &["--fatal-warnings"]].concat());
    assert!(!ok && stderr.contains("warning:"), "{stderr}");
    for disable in [
        vec!["-no_warn_unused_dylibs", "-no_warn_duplicate_libraries"],
        vec!["--no-warnings", "--fatal-warnings"],
    ] {
        let (ok, stderr) = link(&[&flags[..], &disable].concat());
        assert!(ok && !stderr.contains("warning:"), "{stderr}");
    }
}

#[test]
fn ast_paths_match_reference_debug_map() {
    if !have_arm64_clang() {
        eprintln!("skipping: Mach-O LLVM tools unavailable");
        return;
    }
    let t = Md::new();
    let object = t.cc("main.c", "int main(void) { return 0; }");
    let first = t.path("one.swiftmodule");
    let second = t.path("two.swiftmodule");
    let lld = ld64();
    for linker in [Path::new(env!("CARGO_BIN_EXE_bald")), &lld] {
        let out = t.path("out");
        success(
            Command::new(linker)
                .args([
                    "-arch",
                    "arm64",
                    "-platform_version",
                    "macos",
                    "11.0",
                    "11.0",
                    "-o",
                ])
                .arg(&out)
                .arg(&object)
                .arg("-add_ast_path")
                .arg(&first)
                .arg("-add_ast_path")
                .arg(&second)
                // No dylib: Bald, like Apple ld, then wants -static.
                .args((linker != lld).then_some("-static"))
                .args(["-e", "_main"]),
        );
        let table = success(Command::new("dsymutil").arg("-s").arg(&out));
        let rows: Vec<_> = table
            .lines()
            .filter(|line| line.contains("N_AST"))
            .collect();
        assert_eq!(rows.len(), 2, "{table}");
        assert!(
            rows[0].contains(first.to_str().unwrap()) && rows[1].contains(second.to_str().unwrap()),
            "{table}"
        );
        assert!(
            rows.iter().all(|line| line.contains("0000000000000000")),
            "{table}"
        );
    }
}

#[test]
fn redirected_reexports_are_tracked_and_do_not_change_install_names() {
    if !have_arm64_clang() {
        eprintln!("skipping: ARM64 clang unavailable");
        return;
    }
    let t = Md::new();
    let object = t.cc(
        "main.c",
        "int selected(void); int main(void) { return selected(); }",
    );
    let umbrella = t.path("umbrella.tbd");
    let replacement = t.path("replacement.tbd");
    let install = "/unavailable/libnested.dylib";
    std::fs::write(&umbrella, format!("--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /example/libumbrella.dylib\nexports:\n  - archs: [ arm64 ]\n    re-exports: [ '{install}' ]\n...\n")).unwrap();
    let stub = |symbol: &str| {
        format!(
            "--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: {install}\nexports:\n  - archs: [ arm64 ]\n    symbols: [ {symbol} ]\n...\n"
        )
    };
    std::fs::write(&replacement, stub("_selected")).unwrap();
    let mut command = bald_test_support_macho::macho::link_command();
    command.env("BALD_CACHE", t.path("cache"));
    command
        .arg("-o")
        .arg(t.path("out"))
        .arg(&object)
        .arg(&umbrella)
        .arg("-dylib_file")
        .arg(format!("{install}:{}", replacement.display()));
    success(
        bald_test_support_macho::macho::link_command()
            .args(command.get_args())
            .env("BALD_CACHE", t.path("cache"))
            .arg("-dependency_info")
            .arg(t.path("dependencies")),
    );
    let dependencies = std::fs::read(t.path("dependencies")).unwrap();
    assert!(
        dependencies
            .windows(replacement.as_os_str().as_encoded_bytes().len())
            .any(|window| window == replacement.as_os_str().as_encoded_bytes())
    );
    let libraries = success(
        Command::new("llvm-objdump")
            .args(["--macho", "--dylibs-used"])
            .arg(t.path("out")),
    );
    assert!(
        libraries.contains("/example/libumbrella.dylib") && !libraries.contains("replacement.tbd"),
        "{libraries}"
    );
    success(&mut command);
    success(&mut command);
    // A same-command relink must reread the selected replacement.
    std::fs::write(&replacement, stub("_different")).unwrap();
    let failed = command.output().unwrap();
    assert!(
        !failed.status.success(),
        "stale replacement exports accepted"
    );
    assert!(String::from_utf8_lossy(&failed.stderr).contains("selected"));
}

#[test]
fn retained_lto_object_supports_debugging_and_is_recreated() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: native macOS libLTO required");
        return;
    }
    let t = Md::new();
    let source = t.path("main.c");
    let object = t.path("main.o");
    let retained = t.path("retained.o");
    std::fs::write(&source, "int main(void) { return 0; }").unwrap();
    success(
        Command::new("xcrun")
            .args(["clang", "-flto", "-g", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&object),
    );
    let clang = success(Command::new("xcrun").args(["-f", "clang"]));
    let lto = Path::new(clang.trim())
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("lib/libLTO.dylib");
    let mut command = bald_test_support_macho::macho::link_command();
    command.env("BALD_CACHE", t.path("cache"));
    command
        .args(["-arch", "arm64", "-static", "-e", "_main", "-o"])
        .arg(t.path("out"))
        .arg(&object)
        .arg("-lto_library")
        .arg(lto)
        .arg("-object_path_lto")
        .arg(&retained);
    for _ in 0..2 {
        success(&mut command);
        assert!(retained.exists());
        let map = success(
            Command::new("dsymutil")
                .args(["--dump-debug-map"])
                .arg(t.path("out")),
        );
        assert!(
            map.contains(retained.to_str().unwrap()) && !map.contains("<lto>"),
            "{map}"
        );
        success(
            Command::new("dsymutil")
                .arg(t.path("out"))
                .arg("-o")
                .arg(t.path("out.dSYM")),
        );
        std::fs::remove_file(&retained).unwrap();
    }
    std::fs::write(&retained, b"previous side output").unwrap();
    // Failure after code generation must roll back the requested side output.
    let failed = command
        .args(["-sectcreate", "__TEXT", "__probe"])
        .arg(t.path("missing-section-data"))
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert_eq!(std::fs::read(&retained).unwrap(), b"previous side output");
}

#[test]
fn binary_reexport_override_matches_apple_linker() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: Apple linker required for -dylib_file reference");
        return;
    }
    let t = Md::new();
    let sdk = sdk_path().expect("macOS SDK");
    let nested = t.cc("nested.c", "int selected(void) { return 42; }");
    let umbrella = t.cc("umbrella.c", "int anchor(void) { return 0; }");
    let main = t.cc(
        "main.c",
        "int selected(void); int main(void) { return selected(); }",
    );
    let install = "/unavailable/libnested.dylib";
    let nested_dylib = t.path("nested.dylib");
    let umbrella_dylib = t.path("umbrella.dylib");
    let replacement = t.path("relocated.dylib");
    let base = || {
        let mut command = Command::new(ld64());
        command.args([
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
        ]);
        command
    };
    success(
        base()
            .args(["-dylib", "-install_name", install])
            .arg(nested)
            .arg("-o")
            .arg(&nested_dylib),
    );
    success(
        base()
            .args(["-dylib", "-install_name", "/example/umbrella.dylib"])
            .arg(umbrella)
            .arg("-reexport_library")
            .arg(&nested_dylib)
            .arg("-o")
            .arg(&umbrella_dylib),
    );
    std::fs::rename(nested_dylib, &replacement).unwrap();
    for linker in [env!("CARGO_BIN_EXE_bald"), "/usr/bin/ld"] {
        let output = t.path("out");
        success(
            Command::new(linker)
                .args([
                    "-arch",
                    "arm64",
                    "-platform_version",
                    "macos",
                    "11.0",
                    "11.0",
                    "-syslibroot",
                ])
                .arg(&sdk)
                .arg("-lSystem")
                .arg(&main)
                .arg(&umbrella_dylib)
                .arg("-dylib_file")
                .arg(format!("{install}:{}", replacement.display()))
                .arg("-o")
                .arg(&output),
        );
        let libs = success(
            Command::new("llvm-objdump")
                .args(["--macho", "--dylibs-used"])
                .arg(&output),
        );
        assert!(
            libs.contains("/example/umbrella.dylib") && !libs.contains("relocated.dylib"),
            "{libs}"
        );
    }
}

#[cfg(unix)]
#[test]
fn dependency_info_preserves_native_bytes_for_inputs_and_output() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    if !have_arm64_clang() {
        eprintln!("skipping: Mach-O LLVM tools unavailable");
        return;
    }
    let t = Md::new();
    let original = t.cc("main.c", "int main(void) { return 0; }");
    let raw = t
        .path("base")
        .with_file_name(OsString::from_vec(b"a\xff.o".to_vec()));
    let replacement = t.path("a\u{fffd}.o");
    std::fs::copy(&original, &raw).unwrap();
    let helper = t.cc("helper.c", "int helper(void) { return 7; }");
    std::fs::copy(&helper, &replacement).unwrap();
    let out = t.path("out-é");
    let ledger = t.path("dependencies");
    for linker in [std::path::PathBuf::from(env!("CARGO_BIN_EXE_bald")), ld64()] {
        success(
            Command::new(&linker)
                .args([
                    "-arch",
                    "arm64",
                    "-platform_version",
                    "macos",
                    "11.0",
                    "11.0",
                    "-e",
                    "_main",
                    "-o",
                ])
                .arg(&out)
                .arg(&raw)
                .arg(&replacement)
                .args((linker != ld64()).then_some("-static"))
                .arg("-dependency_info")
                .arg(&ledger),
        );
        let bytes = std::fs::read(&ledger).unwrap();
        let records: Vec<_> = bytes
            .split(|byte| *byte == 0)
            .filter(|record| !record.is_empty())
            .collect();
        for path in [&raw, &replacement] {
            let mut expected = vec![0x10];
            expected.extend_from_slice(path.as_os_str().as_encoded_bytes());
            assert!(
                records.contains(&expected.as_slice()),
                "missing native input {path:?}"
            );
        }
        let mut expected = vec![0x40];
        expected.extend_from_slice(out.as_os_str().as_encoded_bytes());
        assert!(
            records.contains(&expected.as_slice()),
            "missing native output"
        );
    }
}
