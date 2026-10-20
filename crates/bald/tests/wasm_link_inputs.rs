//! WebAssembly links that wasm-ld accepts: unusual inputs and spellings.
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::{Command, Output};

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let output = Command::new("clang")
        .current_dir(dir)
        .args(["--target=wasm32-unknown-unknown", "-O1", "-c"])
        .args(flags)
        .arg(format!("{name}.c"))
        .args(["-o", &format!("{name}.o")])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn bald(dir: &Path, args: &[&str]) -> Output {
    Command::new(bald_executable())
        .current_dir(dir)
        .arg("--wasm")
        .args(args)
        .output()
        .unwrap()
}

fn linked(dir: &Path, args: &[&str]) -> String {
    let output = bald(dir, args);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{args:?}: {stderr}");
    stderr
}

/// A weak undefined function taken only by address has no function index;
/// `--emit-relocs` and the link map leave it out instead of panicking.
#[test]
fn address_taken_weak_undefined_functions_need_no_index() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(
        dir,
        "wf",
        "extern __attribute__((weak)) int w(void);\n\
         unsigned long get(void) { return (unsigned long)&w; }\n",
        &[],
    );
    let base = ["wf.o", "--no-entry", "--export=get", "-o", "out.wasm"];
    for extra in [&["--emit-relocs"][..], &["--Map=out.map"], &["--print-map"]] {
        let args: Vec<&str> = base.iter().copied().chain(extra.iter().copied()).collect();
        linked(dir, &args);
    }
}

/// wasm-ld's boolean options take one dash as well as two.
#[test]
fn single_dash_stack_first_spellings_are_accepted() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "m", "int m(void) { return 3; }\n", &[]);
    for option in ["-stack-first", "-no-stack-first"] {
        linked(
            dir,
            &["m.o", option, "--no-entry", "--export=m", "-o", "out.wasm"],
        );
    }
}

/// A lazy archive member that is neither Wasm nor bitcode is skipped with
/// wasm-ld's warning; under `--whole-archive` it is still an error.
#[test]
fn foreign_archive_members_are_skipped_with_a_warning() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "x", "int x(void) { return 5; }\n", &[]);
    compile(
        dir,
        "m",
        "int x(void);\nint m(void) { return x() + 7; }\n",
        &[],
    );
    std::fs::write(dir.join("junk.txt"), "hello\n").unwrap();
    // Keep the fixture identical on hosts where llvm-ar defaults to Darwin.
    let output = Command::new("llvm-ar")
        .current_dir(dir)
        .args(["--format=gnu", "rc", "junk.a", "junk.txt", "x.o"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = linked(
        dir,
        &[
            "m.o",
            "junk.a",
            "--no-entry",
            "--export=m",
            "-o",
            "out.wasm",
        ],
    );
    assert!(
        stderr.contains("is neither Wasm object file nor LLVM bitcode"),
        "{stderr}"
    );
    let whole = bald(
        dir,
        &[
            "m.o",
            "--whole-archive",
            "junk.a",
            "--no-entry",
            "--export=m",
            "-o",
            "out.wasm",
        ],
    );
    assert!(!whole.status.success());
}

/// A name only a linked shared library defines is defined to wasm-ld 23:
/// `--export` of it links, and exports nothing (the name stays an import).
#[test]
fn exports_of_shared_library_definitions_link() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let pic = ["-fPIC", "-fvisibility=default"];
    compile(
        dir,
        "so",
        "int so_data = 5;\nint so_fn(int x) { return x + so_data; }\n",
        &pic,
    );
    compile(
        dir,
        "mn",
        "int so_fn(int);\nint mymain(void) { return so_fn(1); }\n",
        &pic,
    );
    linked(dir, &["--shared", "so.o", "-o", "libso.so"]);
    let base = ["mn.o", "libso.so", "--pie", "--no-entry", "--export=mymain"];
    linked(dir, &[&base[..], &["-o", "plain.wasm"]].concat());
    for name in ["so_fn", "so_data"] {
        let export = format!("--export={name}");
        linked(
            dir,
            &[&base[..], &[export.as_str(), "-o", "plain.wasm"]].concat(),
        );
    }
}

/// A `-r` patch relink rewrites the content-derived build ID too: the
/// output equals a cold link's.
#[test]
fn relocatable_patch_relinks_refresh_the_build_id() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("cold")).unwrap();
    compile(
        dir,
        "a",
        "int helper(int);\nint foo(int x) { return x * 3 + helper(x); }\n",
        &[],
    );
    for id in ["--build-id=sha1", "--build-id=fast"] {
        let _ = std::fs::remove_file(dir.join("out.wasm"));
        compile(dir, "b", "int helper(int x) { return x + 7; }\n", &[]);
        let args = ["--incremental", "--stats", id, "-r", "a.o", "b.o", "-o"];
        linked(dir, &[&args[..], &["out.wasm"]].concat());
        compile(dir, "b", "int helper(int x) { return x + 9; }\n", &[]);
        let log = linked(dir, &[&args[..], &["out.wasm"]].concat());
        assert!(log.contains("patch-link:"), "{log}");
        let cold = Command::new(bald_executable())
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg("--wasm")
            .args(args)
            .arg("cold/out.wasm")
            .output()
            .unwrap();
        assert!(cold.status.success());
        assert!(
            std::fs::read(dir.join("out.wasm")).unwrap()
                == std::fs::read(dir.join("cold/out.wasm")).unwrap(),
            "{id}: the patched output differs from a cold link"
        );
    }
}
