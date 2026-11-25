//! Stub inputs naming one file (libSystem's `-lc` and `-lm` aliases) link as
//! copies of that file do, including the libraries their stubs re-export.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const UMBRELLA: &str = concat!(
    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n",
    "install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1311\n",
    "reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ '/usr/lib/system/libinner.dylib' ]\n",
    "exports:\n  - targets: [ arm64-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n",
);

fn inner(unsafe_for_extensions: bool) -> String {
    let flags = if unsafe_for_extensions { "flags: [ not_app_extension_safe ]\n" } else { "" };
    format!(
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n{flags}\
         install-name: '/usr/lib/system/libinner.dylib'\nparent-umbrella:\n  - targets: [ arm64-macos ]\n    umbrella: System\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _inner_a, _inner_b ]\n...\n"
    )
}

/// An SDK whose `libc.tbd` and `libm.tbd` are `libSystem.tbd`, as symlinks or as copies.
fn sdk(t: &Md, name: &str, symlinks: bool, unsafe_for_extensions: bool) -> PathBuf {
    let lib = t.path(&format!("{name}/usr/lib"));
    std::fs::create_dir_all(lib.join("system")).unwrap();
    std::fs::write(lib.join("libSystem.tbd"), UMBRELLA).unwrap();
    std::fs::write(lib.join("system/libinner.tbd"), inner(unsafe_for_extensions)).unwrap();
    for alias in ["libc.tbd", "libm.tbd"] {
        if symlinks {
            std::os::unix::fs::symlink("libSystem.tbd", lib.join(alias)).unwrap();
        } else {
            std::fs::write(lib.join(alias), UMBRELLA).unwrap();
        }
    }
    t.path(name)
}

fn link(t: &Md, root: &Path, object: &Path, extra: &[&str]) -> (Output, Vec<u8>) {
    let dir = root.join("out");
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("a.out");
    let output = Command::new(bald_executable())
        .args(["--no-fork", "-arch", "arm64", "-platform_version", "macos", "14", "14", "-syslibroot"])
        .arg(root)
        .args(["-lSystem", "-lc", "-lm"])
        .args(extra)
        .arg(object)
        .arg("-o")
        .arg(&out)
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let image = std::fs::read(&out).unwrap_or_default();
    (output, image)
}

#[test]
fn aliased_stubs_link_as_copies_do() {
    if !have_tools() {
        eprintln!("skipping: Mach-O compiler or LLVM tools unavailable");
        return;
    }
    let t = Md::new();
    let object = t.cc_for(
        "arm64-apple-macos14",
        "main.s",
        ".globl _main\n.p2align 2\n_main:\n  bl _inner_a\n  bl _inner_b\n  ret\n",
    );
    for (unsafe_for_extensions, extra) in [(false, &[][..]), (true, &["-application_extension"][..])] {
        let tag = if unsafe_for_extensions { "warn" } else { "plain" };
        let aliased = sdk(&t, &format!("aliased-{tag}"), true, unsafe_for_extensions);
        let copied = sdk(&t, &format!("copied-{tag}"), false, unsafe_for_extensions);
        let (aliased_output, aliased_image) = link(&t, &aliased, &object, extra);
        let (copied_output, copied_image) = link(&t, &copied, &object, extra);
        assert_success(&aliased_output, "aliased stubs");
        assert_success(&copied_output, "copied stubs");
        assert!(!aliased_image.is_empty());
        assert!(aliased_image == copied_image, "{tag}: aliased and copied stubs linked differently");
        let stderr =
            |output: &Output| String::from_utf8_lossy(&output.stderr).replace("aliased-", "").replace("copied-", "");
        assert_eq!(stderr(&aliased_output), stderr(&copied_output), "{tag}");
        if unsafe_for_extensions {
            assert!(stderr(&aliased_output).contains("unsafe dylib"), "{}", stderr(&aliased_output));
        }
    }
}
