#![cfg(target_os = "linux")]
//! Round-18 differential fuzzing of LTO combined with linker scripts
//! (GNU-default-like scripts, `INSERT AFTER/BEFORE` fragments, `PROVIDE`
//! symbols referenced from bitcode, `EXTERN`, `ENTRY`), `--gc-sections`,
//! `-z start-stop-gc`, `--icf`, `--symbol-ordering-file`, `--lto-partitions`
//! and `--thinlto-jobs` in the ld.lld personality against LLD 23 (x86-64,
//! aarch64 and riscv64 under qemu), observing `__start_`/`__stop_`
//! registries, constructor order, TLS, weak overrides and symbol bindings.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// LLVMgold for the system clang (bald drives it for bitcode inputs).
fn have_lto() -> bool {
    have("clang") && Path::new("/usr/lib/llvm-18/lib/LLVMgold.so").exists()
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(bald_executable(), bin.join("ld.lld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// `clang -c -O2 <flags> name.c -o name.o`.
    fn cc(&self, name: &str, source: &str, flags: &[&str]) {
        self.write(&format!("{name}.c"), source);
        let out = Command::new("clang")
            .args(["-c", "-O2"])
            .args(flags)
            .arg(format!("{name}.c"))
            .arg("-o")
            .arg(format!("{name}.o"))
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn linker(&self, bald: bool) -> PathBuf {
        if bald { self.dir.join("bin/ld.lld") } else { reference_lld_path(Flavor::LdLld) }
    }

    /// clang driving the reference LLD (`bald == false`) or bald as `ld.lld`.
    fn link(&self, bald: bool, out: &str, args: &[&str]) -> Output {
        Command::new("clang")
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", self.linker(bald).display()))
            .arg("-o")
            .arg(out)
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap()
    }

    /// `ld.lld args` run directly (reference or bald).
    fn ld(&self, bald: bool, args: &[&str]) -> Output {
        Command::new(self.linker(bald)).env("BALD_CACHE", "0").args(args).current_dir(&self.dir).output().unwrap()
    }

    fn run(&self, image: &str) -> String {
        let out = Command::new(self.dir.join(image)).output().unwrap();
        assert!(out.status.success(), "{image} failed: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The `(binding, value)` llvm-readelf reports for `name` in the
    /// dynamic (`dynamic == true`) or static symbol table of `image`.
    fn binding(&self, image: &str, name: &str, dynamic: bool) -> Option<(String, String)> {
        let out = Command::new("llvm-readelf")
            .arg(if dynamic { "--dyn-syms" } else { "--syms" })
            .arg("-W")
            .arg(image)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[7] == name).then(|| (fields[4].to_string(), fields[1].to_string()))
        })
    }
}

fn ok(out: &Output, what: &str) {
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Severity: wrong-output. Input: compiler-generated (a `-flto` C library
/// defining a hook function strongly, linked with a linker script that
/// supplies a default for it, `PROVIDE(hook = default_hook);`, the shape of
/// firmware/SDK scripts that `PROVIDE` defaults for overridable handlers;
/// round-18 fuzzer seeds 16 and 4027, reduced).
///
/// A `PROVIDE` only defines its symbol when nothing else does; a symbol the
/// link defines keeps that definition, binding included. LLD 23 (and GNU ld
/// 2.44, and bald's own GNU personality with LLVMgold) export the bitcode's
/// strong `hook` as `GLOBAL`, as they do for the same object compiled
/// natively. bald's ld.lld personality writes it `WEAK` in `.dynsym` and
/// `.symtab` of the shared library (and in an executable's `.symtab`,
/// `.dynsym` under `-E`) whenever a `PROVIDE`/`PROVIDE_HIDDEN` names it and
/// the definition comes from LTO; `EXTERN(hook)` or a plain assignment that
/// reads it keep it `GLOBAL`. Consumers of the symbol tables see a strong
/// definition demoted: `nm -D`/ABI checkers (abidiff reports the binding
/// change), and a later `-r`/static relink no longer diagnoses a second
/// strong definition.
#[test]
fn lld_provide_default_keeps_strong_binding_of_lto_definition() {
    if !have_lto() || !have("llvm-readelf") {
        eprintln!("skipping: clang/LLVMgold/llvm-readelf missing");
        return;
    }
    let case = Case::new();
    case.cc("hook", "int hook(int x) { return 7000 + x; }\n", &["-flto", "-fPIC"]);
    case.write("defaults.ld", "PROVIDE(hook = default_hook);\n");
    let mut seen = Vec::new();
    for bald in [false, true] {
        let image = if bald { "bald.so" } else { "ref.so" };
        ok(&case.ld(bald, &["-shared", "hook.o", "defaults.ld", "-o", image]), image);
        let dynamic = case.binding(image, "hook", true).expect("hook exported");
        let symtab = case.binding(image, "hook", false).expect("hook in .symtab");
        seen.push((dynamic.0, symtab.0));
    }
    assert_eq!(seen[0], ("GLOBAL".to_string(), "GLOBAL".to_string()), "LLD 23 keeps hook strong");
    assert_eq!(
        seen[1], seen[0],
        "bald demotes the strong bitcode definition of a PROVIDEd name to WEAK (.dynsym, .symtab)"
    );
}

/// Severity: wrong-output. Input: compiler-generated (`clang -no-pie` C
/// program that reads `__executable_start` without naming `__ehdr_start`,
/// as glibc's `gcrt1.o` does for `-pg` profiling; found by the round-18
/// fuzzer's `bounds` probe on every non-PIE seed, e.g. 5001).
///
/// LLD defines `__executable_start` like `__ehdr_start`
/// (`addOptionalRegular(..., ctx.out.elfHeader, 0)`): the address of the
/// ELF header, 0x200000 in a default x86-64 non-PIE executable. bald's
/// ld.lld personality derives that address from a header policy it builds
/// only when `__ehdr_start` is in the symbol table; when only
/// `__executable_start` (or `__dso_handle`) is referenced it falls back to
/// 0 and writes an absolute local `__executable_start = 0`. A weak
/// reference reads null, `[__executable_start, etext)` covers the whole
/// low address space, and `clang -pg -no-pie -fuse-ld=lld` programs write a
/// histogram from address 0 (a 1 MB `gmon.out` instead of 3 KB for a small
/// program). With `__ehdr_start` also referenced, or in PIEs, the value
/// agrees.
#[test]
fn lld_non_pie_executable_start_is_the_image_base_without_ehdr_start() {
    if !have("clang") || !have("llvm-readelf") {
        eprintln!("skipping: clang/llvm-readelf missing");
        return;
    }
    let case = Case::new();
    case.write(
        "start.c",
        "#include <stdio.h>\n\
         extern char __executable_start[] __attribute__((weak));\n\
         int main(void) { printf(\"%d\\n\", __executable_start != 0 && __executable_start <= (char *)main); return 0; }\n",
    );
    let mut seen = Vec::new();
    for bald in [false, true] {
        let image = if bald { "bald" } else { "ref" };
        ok(&case.link(bald, image, &["-O1", "-no-pie", "start.c"]), image);
        let value = case.binding(image, "__executable_start", false).map(|(_, value)| value);
        seen.push((case.run(image), value));
    }
    assert_eq!(seen[0].0, "1\n", "LLD 23 maps __executable_start at the headers");
    assert_eq!(seen[1], seen[0], "bald's __executable_start is 0 when __ehdr_start is not referenced");
}

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

/// Severity: runtime. Input: real-script idiom
/// (`sym = DEFINED(sym) ? sym : default;`, the override-or-default form
/// embedded scripts use for handlers and sizes) with a `-flto` C unit that
/// supplies the override; clang `-flto` with LLVMgold and gcc `-flto` with
/// GCC's plugin behave the same.
///
/// GNU ld 2.44 keeps the bitcode's `hook` as the prevailing definition when
/// the only script assignment to `hook` reads `hook` itself: `DEFINED(hook)`
/// is true and the assignment re-assigns the same value, exactly as when
/// `hook` comes from a native object (bald agrees there). bald's GNU
/// personality treats the assignment as preempting the IR definition, so
/// the plugin drops `hook`'s body, `DEFINED(hook)` then reads false and the
/// fallback wins: the program calls `default_hook` (prints `6`) instead of
/// the user's override (`7005`), silently replacing an interrupt/trap
/// handler or hook in LTO builds.
#[test]
fn gnu_self_defaulting_assignment_keeps_the_lto_override() {
    if !have_lto() || !Path::new(GNU_LD).exists() {
        eprintln!("skipping: clang/LLVMgold or GNU ld 2.44 missing");
        return;
    }
    let case = Case::new();
    for (dir, target) in [("gnu-ref", PathBuf::from(GNU_LD)), ("gnu-bald", bald_executable())] {
        std::fs::create_dir_all(case.dir.join(dir)).unwrap();
        std::os::unix::fs::symlink(target, case.dir.join(dir).join("ld.bfd")).unwrap();
    }
    case.cc(
        "main",
        "#include <stdio.h>\n\
         int hook(int);\n\
         int default_hook(int x) { return x + 1; }\n\
         int main(void) { printf(\"%d\\n\", hook(5)); return 0; }\n",
        &[],
    );
    case.cc("override", "int hook(int x) { return 7000 + x; }\n", &["-flto"]);
    case.write("hooks.ld", "hook = DEFINED(hook) ? hook : default_hook;\n");
    let mut seen = Vec::new();
    for dir in ["gnu-ref", "gnu-bald"] {
        let out = Command::new("clang")
            .env("BALD_CACHE", "0")
            .args(["-flto", "-fuse-ld=bfd"])
            .arg(format!("-B{}", case.dir.join(dir).display()))
            .args(["main.o", "override.o", "hooks.ld", "-o", &format!("{dir}.out")])
            .current_dir(&case.dir)
            .output()
            .unwrap();
        ok(&out, dir);
        seen.push(case.run(&format!("{dir}.out")));
    }
    assert_eq!(seen[0], "7005\n", "GNU ld keeps the bitcode override");
    assert_eq!(seen[1], seen[0], "bald drops the LTO definition and takes the script's fallback");
}
