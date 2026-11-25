#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// Compiles C `source` for wasm32 at `-O2` into `dir/name.o`.
fn wasm_compile(dir: &Path, name: &str, source: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O2", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn wasm_link(out: &Path, cache: &str, inputs: &[PathBuf]) -> String {
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", cache)
        .args(["--wasm", "--stats"])
        .args(inputs)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A WASI-style command whose `_start` calls `__wasm_call_ctors` (what
/// wasi-libc's `crt1-command.o` does) because a translation unit has a
/// constructor gets a synthetic `__wasm_call_ctors` body as the first entry of
/// the CODE section, also with `--no-gc-sections` or `--export-all`.
#[test]
fn wasm_patch_counts_the_synthetic_constructor_body() {
    if !tool_available("clang") {
        eprintln!("skipping: clang not available");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let start = wasm_compile(
        dir,
        "start",
        "extern void __wasm_call_ctors(void);\nextern int f(int);\nint result;\nstatic int seed;\n\
         __attribute__((constructor)) static void init(void) { seed = 1000; }\n\
         void _start(void) { __wasm_call_ctors(); result = f(2) + seed; }\n\
         __attribute__((export_name(\"get\"))) int get(void) { return result; }\n",
    );
    let f = wasm_compile(dir, "f", "int f(int x) { return x * 3; }\n");
    let inputs = [start, f];
    let image = dir.join("app.wasm");
    let cache = dir.join("app.cache");
    let cache = cache.to_str().unwrap();
    wasm_link(&image, cache, &inputs);
    wasm_compile(dir, "f", "int f(int x) { return x * 7; }\n");
    let stats = wasm_link(&image, cache, &inputs);
    let fresh_dir = dir.join("fresh");
    std::fs::create_dir(&fresh_dir).unwrap();
    let fresh = fresh_dir.join("app.wasm");
    wasm_link(&fresh, "0", &inputs);
    if tool_available("node") {
        let script = "const fs=require('fs');const i=new WebAssembly.Instance(new WebAssembly.Module(\
                      fs.readFileSync(process.argv[1])),{});i.exports._start();console.log(i.exports.get());";
        for module in [&fresh, &image] {
            let run = Command::new("node").args(["-e", script]).arg(module).output().unwrap();
            assert!(
                run.status.success() && String::from_utf8_lossy(&run.stdout).trim() == "1014",
                "{}: {}{}\n{stats}",
                module.display(),
                String::from_utf8_lossy(&run.stdout),
                String::from_utf8_lossy(&run.stderr)
            );
        }
    }
    assert!(
        std::fs::read(&image).unwrap() == std::fs::read(&fresh).unwrap(),
        "the relinked module must equal a fresh link\n{stats}"
    );
}

fn have_gnu_cc() -> bool {
    tool_available("gcc") && tool_available("gdb")
}

fn gnu_dir() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld")).unwrap();
    temp
}

fn gcc(dir: &Path, cache: &str, args: &[&str]) -> String {
    let output = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", cache)
        .arg(format!("-B{}", dir.display()))
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}

/// What `gdb -batch -ex 'break work'` says about `program`.
fn gdb_break(program: &Path, function: &str) -> String {
    let output = Command::new("gdb")
        .args(["-nx", "-q", "-batch", "-ex"])
        .arg(format!("break {function}"))
        .arg(program)
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// gdb takes a GLOBAL minimal symbol that no debug information covers as a
/// second breakpoint location, so a moved function's `.symtab` entry must
/// follow its body, not stay at the thunk.
#[test]
fn replaced_function_has_one_debugger_location() {
    if !have_gnu_cc() {
        eprintln!("skipping: gcc or gdb not available");
        return;
    }
    let temp = gnu_dir();
    let dir = temp.path();
    write(
        dir,
        "main.c",
        "#include <stdio.h>\nint work(int);\nint main(void) { printf(\"%d\\n\", work(3)); return 0; }\n",
    );
    write(dir, "w.c", "int work(int x) {\n  return x * 5 + 1;\n}\n");
    gcc(dir, "0", &["-g", "-O1", "-c", "main.c", "w.c"]);
    let link = ["-Wl,--stats,--no-fork,--incremental", "main.o", "w.o", "-o"];
    let cache = dir.join("app.cache");
    let cache = cache.to_str().unwrap();
    gcc(dir, cache, &[&link[..], &["app"]].concat());
    write(
        dir,
        "w.c",
        "#include <string.h>\nint work(int x) {\n  char buf[64];\n  memset(buf, x, sizeof buf);\n  int acc = buf[3];\n\
         \x20 for (int i = 0; i < x; i++)\n    acc += i * buf[i];\n  return acc;\n}\n",
    );
    gcc(dir, "0", &["-g", "-O1", "-c", "w.c"]);
    let stats = gcc(dir, cache, &[&link[..], &["app"]].concat());
    gcc(dir, "0", &[&link[..], &["fresh"]].concat());
    let fresh = gdb_break(&dir.join("fresh"), "work");
    assert!(fresh.contains("file w.c, line"), "fresh link: {fresh}");
    let relinked = gdb_break(&dir.join("app"), "work");
    assert!(
        relinked.contains("file w.c, line") && !relinked.contains("locations"),
        "relinked program: {relinked}\nfresh link: {fresh}\n{stats}"
    );
}

/// `objdump --ctf` of `image`, without the file name line.
fn ctf_dump(image: &Path) -> String {
    let output = Command::new("objdump").arg("--ctf=.ctf").arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).lines().skip(2).collect::<Vec<_>>().join("\n")
}

/// GNU-mode links merge the inputs' `-gctf` dictionaries into the output's
/// `.ctf`, so a re-placing patch must rewrite it.
#[test]
fn replaced_object_types_reach_the_merged_ctf() {
    let probe = tempfile::tempdir().unwrap();
    let ctf = Command::new("gcc")
        .args(["-gctf", "-c", "-x", "c", "/dev/null", "-o"])
        .arg(probe.path().join("p.o"))
        .output()
        .is_ok_and(|output| output.status.success());
    if !ctf || !tool_available("objdump") {
        eprintln!("skipping: gcc -gctf or objdump not available");
        return;
    }
    let temp = gnu_dir();
    let dir = temp.path();
    write(dir, "main.c", "#include <stdio.h>\nint k(void);\nint main(void) { printf(\"%d\\n\", k()); return 0; }\n");
    write(dir, "a.c", "int k(void) { return 5; }\n");
    gcc(dir, "0", &["-O1", "-gctf", "-c", "main.c", "a.c"]);
    let link = ["-Wl,--stats,--no-fork,--incremental", "main.o", "a.o", "-o"];
    let cache = dir.join("app.cache");
    let cache = cache.to_str().unwrap();
    gcc(dir, cache, &[&link[..], &["app"]].concat());
    write(
        dir,
        "a.c",
        "struct extra { long a; char b[3]; };\nstruct extra gx;\nint k(void) { return 6 + (int)gx.a; }\n",
    );
    gcc(dir, "0", &["-O1", "-gctf", "-c", "a.c"]);
    let stats = gcc(dir, cache, &[&link[..], &["app"]].concat());
    gcc(dir, "0", &[&link[..], &["fresh"]].concat());
    let fresh = ctf_dump(&dir.join("fresh"));
    assert!(fresh.contains("gx -> ") && fresh.contains("struct extra"), "fresh link CTF: {fresh}");
    let relinked = ctf_dump(&dir.join("app"));
    assert!(
        relinked.contains("gx -> ") && relinked.contains("struct extra"),
        "relinked CTF lacks the edited object's types:\n{relinked}\n{stats}"
    );
}

/// Renaming a struct member keeps `a.o`'s code, sections and symbols the same
/// size, so the relink takes the in-place patch, which must still rewrite `.ctf`.
#[test]
fn in_place_patch_rewrites_the_merged_ctf() {
    let probe = tempfile::tempdir().unwrap();
    let ctf = Command::new("gcc")
        .args(["-gctf", "-c", "-x", "c", "/dev/null", "-o"])
        .arg(probe.path().join("p.o"))
        .output()
        .is_ok_and(|output| output.status.success());
    if !ctf || !tool_available("objdump") {
        eprintln!("skipping: gcc -gctf or objdump not available");
        return;
    }
    let temp = gnu_dir();
    let dir = temp.path();
    write(dir, "main.c", "#include <stdio.h>\nint k(void);\nint main(void) { printf(\"%d\\n\", k()); return 0; }\n");
    write(
        dir,
        "a.c",
        "struct extra { long a; char b[3]; };\nstruct extra gx;\nint k(void) { return 6 + (int)gx.a; }\n",
    );
    gcc(dir, "0", &["-O1", "-gctf", "-c", "main.c", "a.c"]);
    let link = ["-Wl,--stats,--no-fork", "main.o", "a.o", "-o"];
    let cache = dir.join("app.cache");
    let cache = cache.to_str().unwrap();
    gcc(dir, cache, &[&link[..], &["app"]].concat());
    write(
        dir,
        "a.c",
        "struct extra { long q; char b[3]; };\nstruct extra gx;\nint k(void) { return 7 + (int)gx.q; }\n",
    );
    gcc(dir, "0", &["-O1", "-gctf", "-c", "a.c"]);
    let stats = gcc(dir, cache, &[&link[..], &["app"]].concat());
    gcc(dir, "0", &[&link[..], &["fresh"]].concat());
    let fresh = ctf_dump(&dir.join("fresh"));
    assert!(fresh.contains("] q: "), "fresh link CTF: {fresh}");
    let relinked = ctf_dump(&dir.join("app"));
    assert!(relinked.contains("] q: "), "patched CTF keeps the old member name:\n{relinked}\n{stats}");
    assert!(
        std::fs::read(dir.join("app")).unwrap() == std::fs::read(dir.join("fresh")).unwrap(),
        "a patch must write the full link's bytes\n{stats}"
    );
}
