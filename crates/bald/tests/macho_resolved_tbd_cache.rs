//! Closed SDK rows reuse policy and symbol selection, with live external searches.
#![cfg(unix)]
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn closed_rows_track_imports_roots_targets_directives_and_corruption() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    std::fs::create_dir(t.path("fresh")).unwrap();
    let unused = (0..6000)
        .map(|i| format!("_unused_{i:05}"))
        .collect::<Vec<_>>()
        .join(", ");
    let write_stub = |directive: bool, external: bool| {
        let more = if directive {
            ", '$ld$previous$/usr/lib/libprevious.dylib$$1$11.0$12.0$_api$'"
        } else {
            ""
        };
        let reexport = if external {
            "reexported-libraries:\n  - targets: [ arm64-macos, x86_64-macos ]\n    libraries: [ '/usr/lib/libnested.dylib' ]\n"
        } else {
            ""
        };
        let bytes = format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '/usr/lib/libcache-test.dylib'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ _api, _spare, {unused}{more} ]\n    weak-symbols: [ _weak ]\n{reexport}...\n"
        );
        assert!(bytes.len() > 64 << 10);
        std::fs::write(t.path("stub.tbd"), bytes).unwrap();
    };
    let rows = || {
        std::fs::read_dir(t.path("."))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "resolved"))
            .collect::<Vec<PathBuf>>()
    };
    let run = |input: &std::path::Path, arch, min, extra: &[&str], cold| {
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "-dylib",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                min,
                "15",
                "-install_name",
                "/resolved-test",
            ])
            .args(extra)
            .arg(input)
            .arg(t.path("stub.tbd"))
            .args(["-syslibroot"])
            .arg(t.path("sdk"))
            .arg("-o")
            .arg(t.path(if cold { "fresh/out" } else { "out" }))
            .env(
                "BALD_CACHE",
                if cold {
                    "0".into()
                } else {
                    t.path("cache").into_os_string()
                },
            )
            .output()
            .unwrap();
        assert_success(&output, "resolved SDK link");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let compare = |input: &std::path::Path, arch, min, extra: &[&str]| {
        let bytes = std::fs::read(t.path("out")).unwrap();
        run(input, arch, min, extra, true);
        assert!(bytes == std::fs::read(t.path("fresh/out")).unwrap());
    };
    write_stub(false, false);
    let stage = |arch, count, name| {
        let (target, call) = if arch == "arm64" {
            ("arm64-apple-macos11", "b")
        } else {
            ("x86_64-apple-macos11", "jmp")
        };
        t.cc_for(target, "entry.s", &format!(".text\n.globl _call\n_call: {call} {name}\n.rept {count}\nnop\n.endr\n.subsections_via_symbols\n"))
    };
    let input = stage("arm64", 0, "_api");
    run(&input, "arm64", "11", &[], false);
    assert_eq!(rows().len(), 1);
    let row = rows().pop().unwrap();
    let held = std::fs::File::open(&row).unwrap();
    let inode = held.metadata().unwrap().ino();
    // Corrupt the raw parse row. A final-row hit must not read or repair it.
    let raw = std::fs::read_dir(t.path("."))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("cache.macho-tbd-")
                && p.extension().is_none_or(|e| e != "resolved")
        })
        .unwrap();
    std::fs::write(&raw, b"broken raw row").unwrap();
    let input = stage("arm64", 16, "_api");
    assert!(!run(&input, "arm64", "11", &[], false).contains("patch-link:"));
    assert_eq!(std::fs::metadata(&row).unwrap().ino(), inode);
    assert_eq!(std::fs::read(&raw).unwrap(), b"broken raw row");
    compare(&input, "arm64", "11", &[]);
    let good = std::fs::read(&row).unwrap();
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    std::fs::write(&row, bad).unwrap();
    let input = stage("arm64", 0, "_api");
    run(&input, "arm64", "11", &[], false);
    assert_eq!(std::fs::read(&row).unwrap(), good);
    assert_ne!(std::fs::metadata(&row).unwrap().ino(), inode);
    compare(&input, "arm64", "11", &[]);
    #[cfg(target_os = "macos")]
    {
        // Same contents with a new precise generation gets a distinct final
        // row. Content-only rows would incorrectly hide that distinction.
        let before = rows().len();
        let path = t.path("stub.tbd");
        let metadata = std::fs::metadata(&path).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(metadata.modified().unwrap() + std::time::Duration::from_secs(1))
            .unwrap();
        let input = stage("arm64", 16, "_api");
        run(&input, "arm64", "11", &[], false);
        if std::fs::metadata(&path).unwrap().ctime_nsec() % 10_000_000 != 0 {
            assert_eq!(
                rows().len(),
                before + 1,
                "precise generation must key the row"
            );
        }
        compare(&input, "arm64", "11", &[]);
    }
    for (arch, name, min, extra) in [
        ("arm64", "_spare", "11", vec![]),
        ("arm64", "_api", "11", vec!["-u", "_spare"]),
        ("arm64", "_api", "11", vec!["-exported_symbol", "_sp*"]),
        ("arm64", "_api", "12", vec![]),
        ("x86_64", "_api", "11", vec![]),
    ] {
        let before = rows().len();
        let input = stage(arch, 16, name);
        run(&input, arch, min, &extra, false);
        assert_eq!(
            rows().len(),
            before + 1,
            "symbol demand/target must change the key"
        );
        compare(&input, arch, min, &extra);
    }
    let previous_time = std::fs::metadata(t.path("stub.tbd"))
        .unwrap()
        .modified()
        .unwrap();
    write_stub(true, false);
    // Restoring mtime cannot make changed directives reuse the prior row.
    std::fs::File::options()
        .write(true)
        .open(t.path("stub.tbd"))
        .unwrap()
        .set_modified(previous_time)
        .unwrap();
    for min in ["11", "12"] {
        let input = stage("arm64", 0, "_api");
        run(&input, "arm64", min, &[], false);
        let input = stage("arm64", 16, "_api");
        run(&input, "arm64", min, &[], false);
        compare(&input, "arm64", min, &[]);
    }
    // External dependencies must still be read on every full fallback.
    std::fs::create_dir_all(t.path("sdk/usr/lib")).unwrap();
    let nested = |name| {
        std::fs::write(t.path("sdk/usr/lib/libnested.tbd"), format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libnested.dylib'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ {name} ]\n...\n")).unwrap()
    };
    write_stub(false, true);
    nested("_nested");
    let count = rows().len();
    let input = stage("arm64", 0, "_nested");
    run(&input, "arm64", "11", &[], false);
    compare(&input, "arm64", "11", &[]);
    assert_eq!(rows().len(), count);
    nested("_replacement");
    let input = stage("arm64", 16, "_replacement");
    run(&input, "arm64", "11", &[], false);
    compare(&input, "arm64", "11", &[]);
    assert_eq!(rows().len(), count);
}
