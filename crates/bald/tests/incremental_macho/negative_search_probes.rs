#![cfg(unix)]

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;

fn stub(t: &AsmLinks, arch: &str, path: &str, install: &str, reexport: Option<&str>) {
    let body = match reexport {
        Some(library) => {
            format!("reexported-libraries:\n  - targets: [ {arch}-macos ]\n    libraries: [ {library} ]\n")
        }
        None => format!("exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _foo ]\n"),
    };
    t.write(
        path,
        &format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: {install}\n{body}...\n"),
    );
}

/// Warm and fresh links of `main.o` with `flags` both succeed or both fail,
/// with the same bytes on success; the warm link's stderr.
fn compare(t: &AsmLinks, arch: &str, flags: &[&str], success: bool) -> String {
    let base = ["--threads=1", "-arch", arch, "-dylib", "-platform_version", "macos", "13", "13"];
    let args = [&base[..], &["-install_name", "/result", "-no_uuid", "main.o"], flags].concat();
    t.incremental_pair(&t.bald("bald"), &args, success)
}

/// Negative library and SDK probes (absent files, directories, dangling
/// symlinks) are inputs of a warm Mach-O link: changing what they find must
/// invalidate it.
#[test]
fn negative_library_and_sdk_probes_invalidate_warm_links() {
    if !have(&["clang"]) {
        return;
    }
    for arch in ["x86_64", "arm64"] {
        let t = AsmLinks::new();
        let path = |name: &str| t.path(name);
        t.obj_for("main", &format!("{arch}-apple-macos11"), &[], ".data\n.globl _ref\n_ref: .quad _foo\n");
        for name in ["hi", "lo", "sdk/private"] {
            std::fs::create_dir_all(path(name)).unwrap();
        }
        stub(&t, arch, "lo/libfoo.tbd", "/low", None);
        let flags = ["-Lhi", "-Llo", "-lfoo"];
        compare(&t, arch, &flags, true);
        assert!(compare(&t, arch, &flags, true).contains("null-link:"), "{arch}");
        stub(&t, arch, "hi/libfoo.tbd", "/high", None);
        assert!(!compare(&t, arch, &flags, true).contains("null-link:"), "{arch}: a new earlier library");
        assert!(compare(&t, arch, &flags, true).contains("null-link:"), "{arch}");
        std::fs::remove_file(path("hi/libfoo.tbd")).unwrap();
        compare(&t, arch, &flags, true);
        // A directory is a negative is_file probe; replacing it must retry.
        std::fs::create_dir(path("hi/libfoo.tbd")).unwrap();
        compare(&t, arch, &flags, false);
        std::fs::remove_dir(path("hi/libfoo.tbd")).unwrap();
        stub(&t, arch, "hi/libfoo.tbd", "/replacement", None);
        compare(&t, arch, &flags, true);
        std::fs::remove_file(path("hi/libfoo.tbd")).unwrap();
        std::os::unix::fs::symlink("../lo/libfoo.tbd", path("hi/libfoo.tbd")).unwrap();
        compare(&t, arch, &flags, true);
        stub(&t, arch, "alternate", "/alternate", None);
        std::fs::remove_file(path("hi/libfoo.tbd")).unwrap();
        std::os::unix::fs::symlink("../alternate", path("hi/libfoo.tbd")).unwrap();
        compare(&t, arch, &flags, true);
        std::fs::remove_file(path("alternate")).unwrap();
        compare(&t, arch, &flags, true);
        std::fs::remove_file(path("lo/libfoo.tbd")).unwrap();
        compare(&t, arch, &flags, false);
        stub(&t, arch, "lo/libfoo.tbd", "/restored", None);
        compare(&t, arch, &flags, true);
        // Re-export lookup probes an absent SDK stub before an override.
        stub(&t, arch, "parent.tbd", "/parent", Some("/private/child.dylib"));
        std::fs::create_dir_all(path("fallback/private")).unwrap();
        stub(&t, arch, "fallback/private/child.tbd", "/private/child.dylib", None);
        let (sdk, fallback) = (path("sdk"), path("fallback"));
        let flags = ["-syslibroot", sdk.to_str().unwrap(), "-syslibroot", fallback.to_str().unwrap(), "parent.tbd"];
        compare(&t, arch, &flags, true);
        assert!(compare(&t, arch, &flags, true).contains("null-link:"), "{arch}");
        stub(&t, arch, "sdk/private/child.tbd", "/private/child.dylib", None);
        assert!(!compare(&t, arch, &flags, true).contains("null-link:"), "{arch}: a new SDK stub");
        compare(&t, arch, &flags, true);
        std::fs::remove_dir_all(path("sdk/private")).unwrap();
        t.write("sdk/private", "not a directory");
        compare(&t, arch, &flags, true);
        std::fs::remove_file(path("sdk/private")).unwrap();
        std::fs::create_dir(path("sdk/private")).unwrap();
        compare(&t, arch, &flags, true);
    }
}
