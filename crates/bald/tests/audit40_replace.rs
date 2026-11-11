#![cfg(target_os = "linux")]
//! Round-40 audit: shared libraries the re-placing incremental patch
//! leaves (after cbab622c8), compared with a fresh (`BALD_CACHE=0`) link
//! of the same inputs and with GNU ld.
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// Runs `program` in `dir` with `args` and relink cache `cache`; returns
/// stderr.
fn checked(dir: &Path, program: &str, cache: &str, args: &[&str]) -> String {
    let output = Command::new(program).current_dir(dir).env("BALD_CACHE", cache).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn dynamic_symbols(image: &Path) -> String {
    let output = Command::new("readelf").args(["-W", "--dyn-syms"]).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated.
///
/// A function a header once marked `__attribute__((visibility("hidden")))`
/// (or `"internal"`) and that an edit makes a default-visibility API again
/// is exported by GNU ld and by a fresh bald link: `.dynsym` has it and a
/// program or `dlsym` finds it. bald's GNU personality writes the hidden
/// definition to the full link's `.symtab` as `STB_LOCAL`/`STV_DEFAULT`,
/// the same entry a version script's `local: *` leaves, and the re-placing
/// patch's visibility check (`bald-elf-replace-object`'s `visibility`)
/// exempts an image symbol that is local with default visibility: the
/// hidden-to-default transition is not seen, the edit is re-placed in
/// place, and the name stays a local of the image. The patched
/// `-shared` library (and a `-rdynamic` executable alike) lacks the export,
/// so a program linked against the fresh library fails to load against
/// it (`undefined symbol: extra`) and `dlsym` returns NULL. The ld.lld
/// personality links in full (`a global visibility transition needs a full
/// link`). Found toggling an export macro on one function of a
/// re-placed shared library.
#[test]
fn gnu_patch_exports_a_function_that_was_hidden() {
    if !tool_available("gcc") || !tool_available("readelf") {
        eprintln!("skipping: gcc or readelf not available");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
    let bin = format!("-B{}", dir.display());
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write(
        "a.c",
        "int api(int x) { return x + 1; }\n__attribute__((visibility(\"hidden\"))) int extra(int x) { return x + 1; }\n",
    );
    write("b.c", "int api(int); int twice(int x) { return api(x) * 2; }\n");
    checked(dir, "gcc", "0", &["-O1", "-fPIC", "-c", "a.c", "b.c"]);
    let link = |out: &str, cache: &str, extra: &str| {
        checked(dir, "gcc", cache, &[&bin, "-shared", "-Wl,-soname,libx.so", "a.o", "b.o", "-o", out, extra])
    };
    link("libx.so", cache, "-Wl,--incremental,--no-fork");
    // The edit: `extra` is part of the API again, its body the same size.
    write("a.c", "int api(int x) { return x + 1; }\nint extra(int x) { return x + 2; }\n");
    checked(dir, "gcc", "0", &["-O1", "-fPIC", "-c", "a.c"]);
    let stats = link("libx.so", cache, "-Wl,--incremental,--no-fork,--stats");
    std::fs::create_dir(dir.join("fresh")).unwrap();
    link("fresh/libx.so", "0", "-Wl,--no-fork");
    assert!(dynamic_symbols(&dir.join("fresh/libx.so")).contains(" extra"), "the fresh link exports extra");
    write("main.c", "#include <stdio.h>\nint extra(int);\nint main(void) { printf(\"%d\\n\", extra(1)); return 0; }\n");
    checked(dir, "gcc", "0", &["-O1", "main.c", "-o", "main", "-Lfresh", "-lx"]);
    let run = |libraries: &str| {
        let output = Command::new(dir.join("main")).env("LD_LIBRARY_PATH", dir.join(libraries)).output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    assert_eq!(run("fresh").1, "3\n");
    let (ok, out, err) = run(".");
    assert!(
        ok && out == "3\n",
        "the patched library does not export extra: {out:?} {err}\n{}\n{stats}",
        dynamic_symbols(&dir.join("libx.so"))
    );
}
