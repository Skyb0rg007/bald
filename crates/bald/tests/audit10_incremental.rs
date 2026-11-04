#![cfg(target_os = "linux")]
//! Round-10 audit: relink-cache and incremental relinks compared with a
//! fresh (`BALD_CACHE=0`) link of the same inputs, after realistic edit
//! sequences.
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

/// Links `inputs` into `out` with bald's wasm-ld personality under `cache`
/// and returns `--stats` output.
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

/// Severity: runtime. Input: compiler-generated.
///
/// A WASI-style command whose `_start` calls `__wasm_call_ctors` (what
/// wasi-libc's `crt1-command.o` does) because a translation unit has a
/// constructor gets a synthetic `__wasm_call_ctors` body as the first entry
/// of the CODE section. A same-size edit of another object (`f` returning
/// `x * 7` instead of `x * 3`) takes bald's Wasm in-place patch, which the
/// README promises writes "the output a full link writes". The snapshot
/// (`bald-wasm-image/src/image.rs`, `bodies` built from `functions` and
/// read back by `bald-wasm-incr-snapshot`'s `Layout::bodies`) numbers
/// object bodies without the synthetic one, so each body lands one slot
/// early: `f`'s new body overwrites `__wasm_call_ctors`, and V8 rejects the
/// module ("Compiling function #0:\"__wasm_call_ctors\" failed: invalid local
/// index"). The same happens with `--no-gc-sections` or `--export-all`
/// (there a body overwrites the exported function before it and the
/// program silently returns the wrong value). A fresh link is correct.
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

/// A scratch directory holding an `ld` symlink to bald for `gcc -B`.
fn gnu_dir() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld")).unwrap();
    temp
}

/// Runs `gcc` in `dir` with `args`, linking through bald's GNU personality
/// with relink cache `cache`; returns stderr.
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

/// Severity: wrong-output. Input: compiler-generated.
///
/// `docs/elf-incremental.md`: when an edit grows a pinned function out of
/// its slot, the re-placing patch moves the body to the patch code segment,
/// turns the old address into a `jmp`, and makes the object's old compile
/// unit empty "so a debugger sees one description of each function". But
/// the rewritten `.symtab` keeps the GLOBAL `work` at the old address (with
/// the new body's size) and adds a LOCAL `work` at the new body. gdb takes
/// the GLOBAL minimal symbol, which no debug information covers, as a
/// second location: `break work` reports "2 locations", and running the
/// program first stops at the thunk with no line or argument information
/// (`0x... in work ()`), then again in the real body. A fresh link (and
/// GNU ld) gives one breakpoint at `file w.c, line N`. Found editing a C
/// function under `gcc -g -Wl,--incremental` and debugging the relinked
/// program.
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

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU-mode links merge the inputs' `-gctf` dictionaries into the output's
/// `.ctf` (the new native CTF linker). After an `--incremental` full link,
/// an edit that adds a global of a new struct type to `a.c` (and grows
/// `k`) is handled by the ELF re-placing patch ("incremental re-place: 1
/// objects changed"), which relocates code, unwind, symbol and DWARF data
/// but leaves the old merged `.ctf` as it was. The relinked program's CTF
/// has no `gx` variable and no `struct extra`, which a fresh link of the
/// same inputs (bald with `BALD_CACHE=0`, as GNU ld) records, so
/// CTF consumers (`objdump --ctf`, libctf/DTrace-style type lookup) see the
/// types of the previous build.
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

/// Severity: wrong-output. Input: compiler-generated.
///
/// The shape-preserving in-place patch (no `--incremental`; "byte-identical
/// to a full link" in docs/compatibility.md) also ignores `.ctf`. Renaming
/// a struct member (`long a` to `long q`) and changing a constant keeps
/// `a.o`'s code, sections and symbols the same size, so the relink takes
/// `patch-link`; it copies the new code but keeps the old merged `.ctf`,
/// whose `struct extra` still has a member `a`. A fresh link names it `q`,
/// so the patched output is neither byte-identical to the full link nor
/// correct for CTF consumers. (Separate from the re-placing patch above:
/// `bald-input-cache-patch` rather than `bald-elf-replace`.)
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
