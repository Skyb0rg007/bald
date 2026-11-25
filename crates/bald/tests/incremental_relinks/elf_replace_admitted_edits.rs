#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn gnu_dir() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld")).unwrap();
    temp
}

/// Runs `driver` in `dir` with `args` and relink cache `cache`; returns
/// stderr.
fn run_driver(dir: &Path, driver: &str, cache: &str, args: &[&str]) -> String {
    let output = Command::new(driver)
        .current_dir(dir)
        .env("BALD_CACHE", cache)
        .arg(format!("-B{}", dir.display()))
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{driver} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn run(program: &Path) -> String {
    let output = Command::new(program).output().unwrap();
    assert!(output.status.success(), "{}: {}", program.display(), String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Links `inputs` (compiled by `driver` from `sources`) with
/// `--incremental` under a cache, applies `edit` to one source, relinks
/// under the cache and links fresh. Returns (patched output, fresh output,
/// relink stats).
fn edit_and_relink(
    driver: &str,
    compile: &[&str],
    sources: &[(&str, &str)],
    edit: (&str, &str),
    objects: &[&str],
    link: &[&str],
) -> (String, String, String) {
    let temp = gnu_dir();
    let dir = temp.path();
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();
    let compile_all = |files: &[&str]| {
        let mut args: Vec<&str> = compile.to_vec();
        args.push("-c");
        args.extend_from_slice(files);
        run_driver(dir, driver, "0", &args);
    };
    for (name, text) in sources {
        std::fs::write(dir.join(name), text).unwrap();
    }
    compile_all(&sources.iter().map(|(name, _)| *name).collect::<Vec<_>>());
    let link_to = |out: &str, cache: &str, extra: &[&str]| {
        let mut args: Vec<&str> = objects.to_vec();
        args.extend_from_slice(&["-o", out]);
        args.extend_from_slice(link);
        args.extend_from_slice(extra);
        run_driver(dir, driver, cache, &args)
    };
    link_to("out", cache, &["-Wl,--incremental,--no-fork"]);
    std::fs::write(dir.join(edit.0), edit.1).unwrap();
    compile_all(&[edit.0]);
    let stats = link_to("out", cache, &["-Wl,--incremental,--no-fork,--stats"]);
    link_to("fresh", "0", &[]);
    (run(&dir.join("out")), run(&dir.join("fresh")), stats)
}

const REG_H: &str = "#include <cstdio>\n\
    struct Reg { const char *n; Reg(const char *n) : n(n) { std::printf(\"init %s\\n\", n); } };\n";
const MAIN_CPP: &str = "#include \"reg.h\"\nReg early(\"main\");\nint registry_size();\n\
    int main() { std::printf(\"size %d\\n\", registry_size()); }\n";

/// Adding `init_priority` moves the constructor to another `.init_array`
/// slot: GNU ld constructs `registry` first. The same holds for
/// `constructor(N)`/`destructor(N)` in C and for changing or dropping a
/// priority.
#[test]
fn replace_keeps_initializer_priority_order() {
    if !tool_available("g++") {
        eprintln!("skipping: g++ not available");
        return;
    }
    let registry = "#include \"reg.h\"\nReg registry(\"registry\");\nint registry_size() { return 1; }\n";
    let edited = "#include \"reg.h\"\n__attribute__((init_priority(200))) Reg registry(\"registry\");\n\
                  int registry_size() { return 2; }\n";
    let (patched, fresh, stats) = edit_and_relink(
        "g++",
        &["-O1"],
        &[("reg.h", REG_H), ("main.cpp", MAIN_CPP), ("registry.cpp", registry)],
        ("registry.cpp", edited),
        &["main.o", "registry.o"],
        &[],
    );
    assert_eq!(fresh, "init registry\ninit main\nsize 2\n");
    assert_eq!(patched, fresh, "the patched program runs its initializers out of priority order\n{stats}");
}

/// Under `--export-dynamic` (or a dynamic list / `--export-dynamic-symbol` that
/// names it) GNU ld and ld.lld export a protected-visibility definition: it
/// goes in `.dynsym` as `GLOBAL PROTECTED`, and `dlsym` finds it. Protected
/// data behaves the same.
#[test]
fn replace_exports_a_new_protected_definition() {
    if !tool_available("gcc") {
        eprintln!("skipping: gcc not available");
        return;
    }
    let main = "#include <stdio.h>\n#include <dlfcn.h>\nint f(int);\n\
                int main(void) { void *h = dlopen(0, RTLD_NOW); void *p = dlsym(h, \"api_new\");\n\
                printf(\"f=%d api_new %s\\n\", f(3), p ? \"found\" : \"absent\"); return 0; }\n";
    let body = |k: u32| {
        format!("{{ volatile int s = {k}; for (int i = 0; i < x; i++) s = s * 3 + i * {k} ^ (s >> 2); return s; }}")
    };
    let before = format!("int f(int x) {}\n", body(1));
    let after = format!(
        "int f(int x) {}\n__attribute__((visibility(\"protected\"))) int api_new(int x) {}\n",
        body(2),
        body(4)
    );
    let (patched, fresh, stats) = edit_and_relink(
        "gcc",
        &["-O1", "-fPIE", "-ffunction-sections"],
        &[("main.c", main), ("api.c", &before)],
        ("api.c", &after),
        &["main.o", "api.o"],
        &["-rdynamic", "-ldl"],
    );
    assert_eq!(fresh, "f=70 api_new found\n");
    assert_eq!(patched, fresh, "the patched image does not export the new protected definition\n{stats}");
}
