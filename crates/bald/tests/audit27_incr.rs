#![cfg(target_os = "linux")]
//! Round-27 audit: incremental relinks (in-place and re-placing patches)
//! compared with fresh links of the same inputs.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn checked(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs `exe` under wine and returns its exit code.
fn wine_exit(dir: &Path, exe: &str) -> Option<i32> {
    Command::new("wine").current_dir(dir).arg(exe).env("WINEDEBUG", "-all").output().unwrap().status.code()
}

/// Severity: runtime. Input: compiler-generated.
///
/// `docs/pe-incremental.md` promises that the re-placing patch's output
/// "matches a full link in behaviour". lld-link (and a fresh bald link)
/// lays `.CRT$XCU` initializer entries out in input order, so the CRT's
/// `_initterm` walk over `__xc_a..__xc_z` runs `u1.o`'s dynamic initializer
/// before `main.o`'s. Here an edit turns `u1_base = 5` into
/// `u1_base = compute(5)`: `u1.o` gains its first dynamic initializer
/// (`.CRT$XCU`), and `main.o`'s existing initializer reads `u1_base`. Under
/// `/incremental` bald re-places `u1.o` and puts the new initializer into
/// one of the spare null entries it left in `.CRT$XCV`
/// (`bald-pe-incr-state` `spare_initializers`), which sorts after every
/// `.CRT$XCU` entry: the patched program runs `main.o`'s initializer first,
/// sees the zero-initialized `u1_base` and exits 0, while the fresh link and
/// the reference lld-link run them in input order and exit 15. Any
/// link-order-dependent initialization (registries, globals built from
/// another TU's globals) silently changes after a one-line edit, and back
/// again at the next full link. Found by editing a global's initializer in a
/// two-TU clang-cl-style program with an `_initterm`-style CRT.
#[test]
fn pe_new_initializer_runs_in_its_objects_place_after_a_patch() {
    if !tool_available("clang") || !tool_available("wine") {
        eprintln!("skipping: clang or wine not available");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    std::fs::write(
        dir.join("crt.c"),
        "typedef void (*pfn)(void);\n#pragma section(\".CRT$XCA\", long, read)\n\
         #pragma section(\".CRT$XCZ\", long, read)\n\
         __declspec(allocate(\".CRT$XCA\")) const pfn __xc_a[] = {0};\n\
         __declspec(allocate(\".CRT$XCZ\")) const pfn __xc_z[] = {0};\nint main(void);\n\
         int mainCRTStartup(void) {\n  for (const pfn *p = __xc_a; p < __xc_z; p++)\n    if (*p) (*p)();\n  return main();\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("main.cpp"),
        "extern \"C\" int u1_base;\nstruct Seen { int value; Seen() : value(u1_base) {} };\n\
         static Seen seen;\nint main() { return seen.value; }\n",
    )
    .unwrap();
    let compile = |source: &str, object: &str| {
        let cxx = source.ends_with(".cpp");
        checked(Command::new(if cxx { "clang++" } else { "clang" }).current_dir(dir).args([
            "--target=x86_64-pc-windows-msvc",
            "-O1",
            "-c",
            source,
            "-o",
            object,
        ]));
    };
    compile("crt.c", "crt.o");
    compile("main.cpp", "main.o");
    let edit = |text: &str, object: &str| {
        std::fs::write(dir.join("u1.cpp"), text).unwrap();
        compile("u1.cpp", object);
    };
    edit("extern \"C\" int u1_base = 5;\n", "v1.o");
    edit(
        "static int compute(int v) { volatile int k = v; return k * 3; }\nextern \"C\" int u1_base = compute(5);\n",
        "v2.o",
    );
    let lld_link = dir.join("lld-link");
    std::os::unix::fs::symlink(bald_executable(), &lld_link).unwrap();
    let args = [
        "/nologo",
        "/machine:x64",
        "/entry:mainCRTStartup",
        "/subsystem:console",
        "/incremental",
        "/timestamp:0",
        "--no-fork",
        "--stats",
        "crt.o",
        "u1.o",
        "main.o",
    ];
    let link = |out: &str, cache: &str| {
        checked(Command::new(&lld_link).current_dir(dir).args(args).arg(format!("/out:{out}")).env("BALD_CACHE", cache))
    };
    std::fs::copy(dir.join("v1.o"), dir.join("u1.o")).unwrap();
    link("out.exe", "cache");
    assert_eq!(wine_exit(dir, "out.exe"), Some(5));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::copy(dir.join("v2.o"), dir.join("u1.o")).unwrap();
    let log = link("out.exe", "cache");
    assert!(log.contains("patch-link"), "initializer edit should retain incremental patching: {log}");
    link("scratch/out.exe", "0");
    assert_eq!(wine_exit(dir, "scratch/out.exe"), Some(15), "fresh link");
    let reference = reference_lld_path(Flavor::LldLink);
    if reference.exists() {
        checked(Command::new(reference).current_dir(dir).args(&args[..4]).args([
            "crt.o",
            "u1.o",
            "main.o",
            "/out:ref.exe",
        ]));
        assert_eq!(wine_exit(dir, "ref.exe"), Some(15), "reference lld-link");
    }
    assert_eq!(wine_exit(dir, "out.exe"), Some(15), "patched output runs initializers out of input order: {log}");
}
