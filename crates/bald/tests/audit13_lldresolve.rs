#![cfg(target_os = "linux")]
//! Round-13 differential fuzzing of symbol resolution and archive extraction
//! in bald's `ld.lld` personality against LLD 23: generated sets of objects,
//! archives (regular, thin, `--start-lib`), shared libraries and clang
//! `-flto`/`-flto=thin` bitcode with overlapping strong/weak/common/IFUNC/TLS
//! definitions; programs print which definition won and constructors print
//! their member, so extraction and load order are observable.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// LLVMgold for the system clang (bald drives it for bitcode inputs).
fn have_lto() -> bool {
    have("clang")
        && have("llvm-ar")
        && Command::new("clang").arg("-print-file-name=LLVMgold.so").output().is_ok_and(|out| {
            out.status.success() && std::str::from_utf8(&out.stdout).is_ok_and(|path| Path::new(path.trim()).is_file())
        })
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

    /// `clang -c -O1 <flags> name.c -o name.o`.
    fn cc(&self, name: &str, source: &str, flags: &[&str]) {
        let c = self.dir.join(format!("{name}.c"));
        std::fs::write(&c, source).unwrap();
        let out = Command::new("clang")
            .args(["-c", "-O1"])
            .args(flags)
            .arg(&c)
            .arg("-o")
            .arg(self.dir.join(format!("{name}.o")))
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn ar(&self, name: &str, members: &[&str]) {
        let out = Command::new("llvm-ar").arg("rcs").arg(name).args(members).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-ar {name}");
    }

    /// Link `args` with clang driving the reference LLD (`bald == false`) or
    /// bald as `ld.lld` into `exe`, from the case directory.
    fn link(&self, bald: bool, exe: &str, args: &[&str]) {
        let linker = if bald { self.dir.join("bin/ld.lld") } else { reference_lld_path(Flavor::LdLld) };
        let out = Command::new("clang")
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", linker.display()))
            .arg("-o")
            .arg(exe)
            .args(args)
            .arg("-Wl,-rpath,$ORIGIN")
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{} link of {args:?} failed: {}",
            if bald { "bald" } else { "LLD" },
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn run(&self, exe: &str) -> String {
        let out = Command::new(self.dir.join(exe)).current_dir(&self.dir).output().unwrap();
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    /// Link `args` with both linkers and return (LLD's, bald's) program output.
    fn both(&self, args: &[&str]) -> (String, String) {
        self.link(false, "prog_ref", args);
        self.link(true, "prog_bald", args);
        (self.run("prog_ref"), self.run("prog_bald"))
    }

    fn needed(&self, exe: &str) -> Vec<String> {
        let out = Command::new("llvm-readelf").arg("-d").arg(self.dir.join(exe)).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains("(NEEDED)"))
            .filter_map(|l| l.split('[').nth(1).map(|s| s.trim_end_matches(']').to_string()))
            .collect()
    }
}

/// A bitcode object with nothing to do with the rest of the program: its
/// presence alone makes the link an LTO link.
const UNRELATED_IR: &str = "int lto_unrelated(void) { return 3; }\n";

/// Severity: runtime. Input: compiler-generated (a partly `-flto` C program
/// and an ordinary static library whose members have constructors; seen by
/// the round-13 fuzzer in about one seed in forty, seeds 126, 318, 650).
///
/// LLD 23 parses an archive member when a reference extracts it, so the
/// member takes its place in the object list (and so in `.init_array`,
/// `.text`, `.data`) at extraction time, and among weak or `-z muldefs`
/// duplicates the definition loaded first wins. For `main.o lib.a` with
/// `lib.a = [ma.o mb.o]` and `main → x (mb.o) → y (ma.o)`, LLD's order is
/// `main.o mb.o ma.o`. bald gets that order without LTO, but as soon as any
/// input is bitcode (here an unrelated `-flto` object) it orders the native
/// members by archive position: the constructors run `ma` before `mb`.
/// The same misranking decides resolution: with `lib.a main.o` where the
/// member and `main.o` both define `f0` weakly and the member is extracted
/// by `main.o`, LLD keeps `main.o`'s `f0` (loaded first); bald with an LTO
/// input present takes the member's, as if it had loaded before `main.o`
/// (and likewise picks the member's copy under `-z muldefs`).
#[test]
fn lld_lto_link_ranks_native_members_at_extraction() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    t.cc("ma", "#include <stdio.h>\nint y(void) { return 1; }\n__attribute__((constructor)) static void c(void) { puts(\"ctor ma\"); }\n", &[]);
    t.cc(
        "mb",
        "#include <stdio.h>\nint y(void);\nint x(void) { return y(); }\n__attribute__((constructor)) static void c(void) { puts(\"ctor mb\"); }\n",
        &[],
    );
    t.cc(
        "main",
        "#include <stdio.h>\nint x(void);\n__attribute__((constructor)) static void c(void) { puts(\"ctor main\"); }\nint main(void) { return x() - 1; }\n",
        &[],
    );
    t.cc("ir", UNRELATED_IR, &["-flto"]);
    t.ar("lib.a", &["ma.o", "mb.o"]);
    let (reference, bald) = t.both(&["main.o", "lib.a"]);
    assert_eq!(bald, reference, "without LTO bald already matches LLD");
    let (reference, bald) = t.both(&["main.o", "ir.o", "lib.a"]);
    assert_eq!(reference, "ctor main\nctor mb\nctor ma\n", "LLD 23 loads mb.o when main.o's x extracts it");
    assert_eq!(bald, reference, "an LTO input must not reorder the native archive members' constructors");

    t.cc("w", "__attribute__((weak)) int f0(void) { return 200; }\nint f1(void) { return 210; }\n", &[]);
    t.cc(
        "wm",
        "#include <stdio.h>\nint f1(void);\n__attribute__((weak)) int f0(void) { return 1; }\nint main(void) { printf(\"%d %d\\n\", f0(), f1()); return 0; }\n",
        &[],
    );
    t.ar("w.a", &["w.o"]);
    let (reference, bald) = t.both(&["w.a", "wm.o", "ir.o"]);
    assert_eq!(reference, "1 210\n", "LLD 23 keeps wm.o's weak f0, loaded before the member");
    assert_eq!(bald, reference, "the member extracted by wm.o must not win the weak tie over it");
}

/// Severity: runtime. Input: compiler-generated (`-fcommon` C, as legacy
/// code that defines globals in headers is still built with GCC 10+ and
/// clang 11+, linked with `-flto` objects and a static library; round-13
/// fuzzer seeds 648, 763, 1071).
///
/// LLD 23 extracts an archive member only for a symbol that is still
/// undefined; a symbol defined by any loaded file (bitcode included) is
/// not, and LLD never extracts a member merely because it defines a
/// `COMMON` (`--no-fortran-common`). With `main.o ir.o lib.a`, where the
/// bitcode `ir.o` defines `int v2 = 90;` and `lib.a`'s member has the
/// tentative definition `int v2;` plus a constructor, LLD leaves the member
/// out. bald extracts it whenever the existing definition is IR (with a
/// native `ir.o` it does not): the member's constructor runs, and its other
/// definitions join the link (in the fuzzer a `COMMON` from such a member
/// then beat a weak IR definition, changing the variable's value from 80
/// to 0; in seed 9053 the needlessly extracted member's other function
/// collides with the one LLD took, and bald refuses the link with
/// "duplicate symbol").
#[test]
fn lld_ir_definition_does_not_extract_a_common_member() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    t.cc("ir", "int v2 = 90;\n", &["-flto"]);
    t.cc("native", "int v2 = 90;\n", &[]);
    t.cc(
        "tent",
        "#include <stdio.h>\nint v2;\n__attribute__((constructor)) static void c(void) { puts(\"ctor tent\"); }\n",
        &["-fcommon"],
    );
    t.cc("main", "#include <stdio.h>\nextern int v2;\nint main(void) { printf(\"%d\\n\", v2); return 0; }\n", &[]);
    t.ar("lib.a", &["tent.o"]);
    let (reference, bald) = t.both(&["main.o", "native.o", "lib.a"]);
    assert_eq!(bald, reference, "with a native definition bald already matches LLD");
    let (reference, bald) = t.both(&["main.o", "ir.o", "lib.a"]);
    assert_eq!(reference, "90\n", "LLD 23 does not extract tent.o for a defined v2");
    assert_eq!(bald, reference, "an IR definition must stop the COMMON member's extraction");
}

/// Severity: runtime. Input: compiler-generated (a `-flto` object with a
/// weak default implementation, a static library with another weak
/// default, and a later object with the strong override; round-13 fuzzer
/// seeds 2231, 1634).
///
/// LLD 23 decides each archive member when it reads the archive: with
/// `main.o ir.o lib.a strong.o`, `f0` is defined (weakly, by the bitcode
/// `ir.o`) when `lib.a` is read, so `lib.a`'s member defining a weak `f0`
/// stays out; `strong.o` later preempts `ir.o`'s copy. bald extracts the
/// member (its constructor runs) because the IR definition ends up
/// preempted, as if it had never defined `f0`. With a native `ir.o`, or
/// without the later override, bald matches LLD. The same happens when
/// `--defsym=f0=...` is what preempts the IR definition. The preempted IR
/// definition's visibility is forgotten the same way (seed 1128): in a
/// `-shared --defsym=f1=f0` link of a bitcode object that defines a hidden
/// `f1`, LLD keeps `f1` hidden (as with a native object, and as
/// docs/compatibility.md promises for preempted IR definitions), while
/// bald exports it.
#[test]
fn lld_preempted_ir_definition_still_blocks_extraction() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    t.cc("ir", "__attribute__((weak)) int f0(void) { return 50; }\n", &["-flto"]);
    t.cc("native", "__attribute__((weak)) int f0(void) { return 50; }\n", &[]);
    t.cc(
        "dflt",
        "#include <stdio.h>\n__attribute__((weak)) int f0(void) { return 40; }\n__attribute__((constructor)) static void c(void) { puts(\"ctor dflt\"); }\n",
        &[],
    );
    t.cc("strong", "int f0(void) { return 100; }\n", &[]);
    t.cc("main", "#include <stdio.h>\nint f0(void);\nint main(void) { printf(\"%d\\n\", f0()); return 0; }\n", &[]);
    t.ar("lib.a", &["dflt.o"]);
    let (reference, bald) = t.both(&["main.o", "native.o", "lib.a", "strong.o"]);
    assert_eq!(bald, reference, "with a native weak definition bald already matches LLD");
    let (reference, bald) = t.both(&["main.o", "ir.o", "lib.a", "strong.o"]);
    assert_eq!(reference, "100\n", "LLD 23 leaves dflt.o out: f0 was defined when lib.a was read");
    assert_eq!(bald, reference, "an IR definition preempted later must not extract dflt.o");
    t.cc("hid", "__attribute__((weak)) int f0(void) { return 20; }\n__attribute__((visibility(\"hidden\"))) int f1(void) { return 30; }\n", &["-flto=thin", "-fPIC"]);
    let lib = ["-shared", "-Wl,--defsym=f1=f0", "hid.o"];
    t.link(false, "libhid_ref.so", &lib);
    t.link(true, "libhid_bald.so", &lib);
    let exports_f1 = |so: &str| {
        let out = Command::new("llvm-readelf").args(["--dyn-syms", "-W"]).arg(t.dir.join(so)).output().unwrap();
        String::from_utf8_lossy(&out.stdout).lines().any(|l| l.ends_with(" f1"))
    };
    assert!(!exports_f1("libhid_ref.so"), "LLD 23 keeps the IR definition's hidden visibility");
    assert!(!exports_f1("libhid_bald.so"), "a --defsym over a hidden IR definition must stay hidden");
}

/// Severity: runtime. Input: compiler-generated (a native object that tests
/// an optional dependency with a weak reference, as glibc/libstdc++'s
/// `__gthread_active_p`-style checks do, and a `-flto` object whose strong
/// call to it is optimized away; `--as-needed` library; round-13 fuzzer
/// seed 1841).
///
/// LLD 23 merges a symbol's binding from all its undefined references,
/// bitcode ones included, so a strong IR reference makes `fx` a strong
/// undefined symbol even when LTO later removes the call; as the symbol is
/// also used from a regular object, `--as-needed libx.so` stays in
/// `DT_NEEDED` and `fx` is a GLOBAL import: the program finds `fx`
/// (prints 1). bald drops `libx.so` and writes `fx` as a WEAK undefined
/// symbol, so the native weak check reads null at run time (prints -1).
/// Without the native weak reference both linkers drop the library.
#[test]
fn lld_ir_strong_reference_keeps_as_needed_library_for_native_weak_use() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    t.cc("x", "int fx(void) { return 1; }\n", &["-fPIC"]);
    let so = Command::new("clang")
        .args(["-shared", "-o", "libx.so", "x.o", "-Wl,-soname,libx.so"])
        .current_dir(&t.dir)
        .output()
        .unwrap();
    assert!(so.status.success(), "libx.so");
    t.cc("ir", "int fx(void);\nint use_fx(void) { return fx(); }\n", &["-flto"]);
    t.cc(
        "main",
        "#include <stdio.h>\n__attribute__((weak)) int fx(void);\nint main(void) { printf(\"%d\\n\", &fx ? fx() : -1); return 0; }\n",
        &["-fPIC"],
    );
    let args = ["main.o", "ir.o", "-Wl,--as-needed", "./libx.so"];
    let (reference, bald) = t.both(&args);
    assert_eq!(reference, "1\n", "LLD 23 keeps libx.so and binds fx");
    assert!(t.needed("prog_ref").iter().any(|n| n == "libx.so"));
    assert_eq!(
        t.needed("prog_bald"),
        t.needed("prog_ref"),
        "the IR file's strong reference keeps the --as-needed library"
    );
    assert_eq!(bald, reference);
}

/// Severity: runtime. Input: compiler-generated (a `-flto` program that
/// tests an optional hook with a weak reference, a plugin-style shared
/// library that calls the hook, and a static library with a default
/// implementation; round-13 fuzzer seed 1808).
///
/// LLD 23 ignores a shared library's undefined references when it merges a
/// symbol's binding (`Symbol::resolve`: "Undefined symbols in a SharedFile
/// do not change the binding"), so with `main.o --as-needed libplug.so
/// lib.a` the hook stays a weak undefined reference, weak references do not
/// extract archive members, and the program sees no hook (prints -1). With
/// a native `main.o` bald agrees, but when the weak reference comes from
/// bitcode bald lets the library's reference make it strong and extracts
/// the default hook from `lib.a` (prints 20). Where the extracted member
/// brings its own undefined references or duplicates (fuzzer seed 1211),
/// bald then refuses a link LLD completes ("undefined symbol", "duplicate
/// symbol").
#[test]
fn lld_shared_library_reference_does_not_strengthen_weak_ir_reference() {
    if !have_lto() {
        eprintln!("skipping: needs clang, llvm-ar and LLVMgold");
        return;
    }
    let t = Case::new();
    t.cc("plug", "int hook(void);\nvoid *plug_refs[] = {(void *)&hook};\n", &["-fPIC"]);
    let so = Command::new("clang")
        .args(["-shared", "-o", "libplug.so", "plug.o", "-Wl,-soname,libplug.so"])
        .current_dir(&t.dir)
        .output()
        .unwrap();
    assert!(so.status.success(), "libplug.so");
    t.cc("dflt", "__attribute__((weak)) int hook(void) { return 20; }\n", &[]);
    t.ar("lib.a", &["dflt.o"]);
    let main = "#include <stdio.h>\n__attribute__((weak)) int hook(void);\nint main(void) { printf(\"%d\\n\", &hook ? hook() : -1); return 0; }\n";
    t.cc("native", main, &["-fPIC"]);
    t.cc("main", main, &["-flto=thin"]);
    let (reference, bald) = t.both(&["native.o", "-Wl,--as-needed", "./libplug.so", "-Wl,--no-as-needed", "lib.a"]);
    assert_eq!(bald, reference, "with a native weak reference bald already matches LLD");
    let (reference, bald) = t.both(&["main.o", "-Wl,--as-needed", "./libplug.so", "-Wl,--no-as-needed", "lib.a"]);
    assert_eq!(reference, "-1\n", "LLD 23 does not extract dflt.o for a weak reference");
    assert_eq!(bald, reference, "the shared library's reference must not make the IR reference strong");
}

/// Severity: runtime. Input: compiler-generated (a shared library that
/// bundles a static archive under `--exclude-libs` and interposes one of
/// the archive's functions with `--wrap`, the wrapper living in the
/// program, as unit-test mocking setups do; round-13 fuzzer seed 1577).
///
/// `--exclude-libs` hides the *definitions* that come from the named
/// archives. LLD 23 leaves `__wrap_f3`, the undefined symbol the wrapped
/// calls now reference, a default-visibility import in `.dynsym`. bald
/// carries the excluded `f3`'s hiding over to `__wrap_f3` and writes it as
/// an `STV_HIDDEN` undefined symbol: LLD then refuses to link the program
/// against the library ("non-exported symbol '__wrap_f3' in 'main.o' is
/// referenced by DSO"), and a GNU ld 2.42-linked program crashes. The same
/// library without `--exclude-libs`, or with `f3` in a plain object, is
/// fine.
#[test]
fn lld_exclude_libs_does_not_hide_the_wrap_import() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: needs clang and llvm-ar");
        return;
    }
    let t = Case::new();
    t.cc("impl", "int f3(void) { return 50; }\n", &["-fPIC"]);
    t.cc("api", "int f3(void);\nint api(void) { return f3(); }\n", &["-fPIC"]);
    t.ar("libimpl.a", &["impl.o"]);
    t.cc(
        "main",
        "#include <stdio.h>\nint api(void);\nint __wrap_f3(void) { return 1000; }\nint main(void) { printf(\"%d\\n\", api()); return 0; }\n",
        &[],
    );
    let lib = ["-shared", "-Wl,--wrap=f3", "-Wl,--exclude-libs=ALL", "api.o", "libimpl.a"];
    t.link(false, "libw_ref.so", &lib);
    t.link(true, "libw_bald.so", &lib);
    let wrap_import = |so: &str| {
        let out = Command::new("llvm-readelf").args(["--dyn-syms", "-W"]).arg(t.dir.join(so)).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|l| l.ends_with(" __wrap_f3"))
            .map(|l| l.split_whitespace().nth(5).unwrap_or("").to_string())
    };
    assert_eq!(wrap_import("libw_ref.so").as_deref(), Some("DEFAULT"), "LLD 23 imports __wrap_f3");
    assert_eq!(wrap_import("libw_bald.so"), wrap_import("libw_ref.so"), "__wrap_f3 must not be a hidden import");
    // The program defining the wrapper links against bald's library and runs.
    t.link(false, "prog", &["main.o", "./libw_bald.so", "-Wl,--export-dynamic"]);
    assert_eq!(t.run("prog"), "1000\n");
}

/// Severity: runtime. Input: compiler-generated (a program that wraps
/// `malloc` with `--wrap=malloc`, roots a symbol with `-u` in every build
/// variant, and links an `--as-needed` shared library that happens to define
/// that symbol; round-13 fuzzer seeds 5111, 5147, 5155).
///
/// LLD 23 adds `-u` names as unused undefined symbols (`addUnusedUndefined`)
/// before reading the inputs: one that only a shared library defines is not
/// a use, so `--as-needed libl2.so` is dropped and no `.dynsym` import is
/// written. bald agrees without `--wrap`, but as soon as some `--wrap` name
/// resolves to a shared library (here libc's `malloc`) it turns the `-u`
/// name into a real import: `libl2.so` lands in `DT_NEEDED` with a `foo`
/// import, and the library's constructor runs in a program LLD links
/// without it.
#[test]
fn lld_wrap_does_not_turn_undefined_roots_into_shared_imports() {
    if !have("clang") {
        eprintln!("skipping: needs clang");
        return;
    }
    let t = Case::new();
    t.cc(
        "l2",
        "#include <stdio.h>\nint foo(void) { return 1; }\n__attribute__((constructor)) static void c(void) { puts(\"libl2 ctor\"); }\n",
        &["-fPIC"],
    );
    let so = Command::new("clang")
        .args(["-shared", "-o", "libl2.so", "l2.o", "-Wl,-soname,libl2.so"])
        .current_dir(&t.dir)
        .output()
        .unwrap();
    assert!(so.status.success(), "libl2.so");
    t.cc(
        "main",
        "#include <stdlib.h>\n#include <unistd.h>\nvoid *__real_malloc(size_t);\n\
         void *__wrap_malloc(size_t n) { write(1, \"wrapped\\n\", 8); return __real_malloc(n); }\n\
         int main(void) { void *volatile p = malloc(4); free(p); return 0; }\n",
        &[],
    );
    t.cc("plain", "#include <stdio.h>\nint main(void) { puts(\"wrapped\"); return 0; }\n", &[]);
    let (reference, bald) = t.both(&["plain.o", "-Wl,-ufoo", "-Wl,--as-needed", "./libl2.so"]);
    assert_eq!(bald, reference, "without --wrap bald already matches LLD");
    let (reference, bald) = t.both(&["main.o", "-Wl,-ufoo", "-Wl,--wrap=malloc", "-Wl,--as-needed", "./libl2.so"]);
    assert_eq!(reference, "wrapped\n", "LLD 23 drops the --as-needed library that only -u names");
    assert_eq!(t.needed("prog_bald"), t.needed("prog_ref"), "a -u root defined only by a DSO is no use of it");
    assert_eq!(bald, reference);

    // A literal wrapped root is not a use of the original DSO definition,
    // even when an ordinary native reference is redirected to its wrapper.
    t.cc("wrapped_foo", "#include <stdio.h>\nint foo(void); int __wrap_foo(void){return 1000;} int main(void){printf(\"%d\\n\",foo());}", &[]);
    let (reference, actual) =
        t.both(&["wrapped_foo.o", "-Wl,-ufoo", "-Wl,--wrap=foo", "-Wl,--as-needed", "./libl2.so"]);
    assert_eq!(reference, "1000\n");
    assert_eq!(actual, reference);
    assert_eq!(t.needed("prog_bald"), t.needed("prog_ref"));

    // A real-alias option does strengthen an actual weak real-alias use.
    // The corresponding ordinary option keeps that native use weak.
    t.cc("real_weak", "#include <stdio.h>\n__attribute__((weak)) int __real_foo(void); int __wrap_foo(void){return 1000;} int main(void){printf(\"%d\\n\",&__real_foo?__real_foo():-1);}", &[]);
    for (root, expected) in [("-Wl,-u__real_foo", "libl2 ctor\n1\n"), ("-Wl,-ufoo", "-1\n")] {
        let (reference, actual) = t.both(&["real_weak.o", root, "-Wl,--wrap=foo", "-Wl,--as-needed", "./libl2.so"]);
        assert_eq!(reference, expected);
        assert_eq!(actual, reference);
        assert_eq!(t.needed("prog_bald"), t.needed("prog_ref"));
    }
}

/// Original IR bindings must leave already-selected members intact, including
/// a member first needed by a backend-generated call and native COMDAT groups.
#[test]
#[cfg(target_arch = "x86_64")]
fn lld_original_ir_history_preserves_selected_and_codegen_helper_members() {
    assert!(have_lto(), "requires matching installed clang/LLVMgold");
    let t = Case::new();
    t.cc("ir", "int v2=90;", &["-flto"]);
    t.cc("member", "#include <stdio.h>\nint v2;int helper(void){return 7;} __attribute__((constructor)) static void c(void){puts(\"helper\");}", &["-fcommon"]);
    t.cc(
        "main",
        "#include <stdio.h>\nextern int v2;int helper(void);int main(void){printf(\"%d %d\\n\",v2,helper());}",
        &[],
    );
    t.ar("lib.a", &["member.o"]);
    let (reference, actual) = t.both(&["main.o", "ir.o", "lib.a"]);
    assert_eq!(reference, "helper\n90 7\n");
    assert_eq!(actual, reference);

    t.cc("ir", "__attribute__((weak)) int f(void){return 50;} unsigned __int128 divide(unsigned __int128 a,unsigned __int128 b){return a/b;}", &["-flto"]);
    t.cc(
        "member",
        "int f(void){return 100;} unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return 7;}",
        &[],
    );
    t.cc("main", "int f(void);unsigned __int128 divide(unsigned __int128,unsigned __int128);void _start(void){volatile unsigned long a=37,b=2;unsigned long code=f()+(unsigned long)divide(a,b);__asm__ volatile(\"syscall\"::\"a\"(60L),\"D\"(code):\"rcx\",\"r11\",\"memory\");__builtin_unreachable();}", &[]);
    t.ar("lib.a", &["member.o"]);
    let inputs = ["-nostdlib", "-static", "-Wl,-e,_start", "main.o", "ir.o", "lib.a"];
    t.link(false, "helper_ref", &inputs);
    t.link(true, "helper_bald", &inputs);
    assert_eq!(Command::new(t.dir.join("helper_ref")).status().unwrap().code(), Some(107));
    assert_eq!(Command::new(t.dir.join("helper_bald")).status().unwrap().code(), Some(107));

    fn mark_unique(file: &Path) {
        let mut bytes = std::fs::read(file).unwrap();
        let word = |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap()) as usize;
        let shoff = word(40);
        let section_size = u16::from_le_bytes(bytes[58..60].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
        let mut found = None;
        for section in 0..count {
            let header = shoff + section * section_size;
            if u32::from_le_bytes(bytes[header + 4..header + 8].try_into().unwrap()) != 2 {
                continue;
            }
            let offset = word(header + 24);
            let size = word(header + 32);
            let link = u32::from_le_bytes(bytes[header + 40..header + 44].try_into().unwrap()) as usize;
            let strings = word(shoff + link * section_size + 24);
            for symbol in (offset..offset + size).step_by(24) {
                let name = strings + u32::from_le_bytes(bytes[symbol..symbol + 4].try_into().unwrap()) as usize;
                let end = name + bytes[name..].iter().position(|&byte| byte == 0).unwrap();
                if &bytes[name..end] == b"f" {
                    assert!(found.replace(symbol + 4).is_none());
                }
            }
        }
        let at = found.expect("native f definition");
        bytes[at] = (10 << 4) | (bytes[at] & 15);
        std::fs::write(file, bytes).unwrap();
    }
    for ir_weak in [false, true] {
        for native_binding in [1, 2, 10] {
            let ir_attribute = if ir_weak { "__attribute__((weak)) " } else { "" };
            let native_attribute = if native_binding == 2 { "__attribute__((weak)) " } else { "" };
            t.cc("ir", &[ir_attribute, "int f(void){return 50;} unsigned __int128 divide(unsigned __int128 a,unsigned __int128 b){return a/b;}"].concat(), &["-flto"]);
            t.cc("member", &[native_attribute, "int f(void){return 100;} unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return 7;}"].concat(), &[]);
            if native_binding == 10 {
                mark_unique(&t.dir.join("member.o"));
            }
            t.ar("lib.a", &["member.o"]);
            for allow_multiple in [false, true] {
                for bald in [false, true] {
                    let linker = if bald { t.dir.join("bin/ld.lld") } else { reference_lld_path(Flavor::LdLld) };
                    let exe = if bald { "matrix_bald" } else { "matrix_ref" };
                    let mut command = Command::new("clang");
                    command
                        .env("BALD_CACHE", "0")
                        .arg("-fuse-ld=lld")
                        .arg(format!("--ld-path={}", linker.display()))
                        .args(["-nostdlib", "-static", "-Wl,-e,_start", "main.o", "ir.o", "lib.a", "-o", exe])
                        .current_dir(&t.dir);
                    if allow_multiple {
                        command.arg("-Wl,-z,muldefs");
                    }
                    let out = command.output().unwrap();
                    if !ir_weak && native_binding != 2 && !allow_multiple {
                        assert!(!out.status.success(), "strong late definition must diagnose a duplicate: {command:?}");
                        assert!(String::from_utf8_lossy(&out.stderr).contains("duplicate"));
                    } else {
                        assert!(out.status.success(), "{command:?}: {}", String::from_utf8_lossy(&out.stderr));
                        let expected = if ir_weak && native_binding == 1 { 107 } else { 57 };
                        assert_eq!(
                            Command::new(t.dir.join(exe)).status().unwrap().code(),
                            Some(expected),
                            "IRweak={ir_weak}/nativebinding={native_binding}/muldefs={allow_multiple}/bald={bald}"
                        );
                    }
                }
            }
        }
    }

    t.cc(
        "ir",
        "__attribute__((noinline)) inline int f(){return 3;} extern \"C\" int ir(){return f();}",
        &["-x", "c++", "-flto"],
    );
    t.cc(
        "member",
        "__attribute__((noinline)) inline int f(){return 9;} extern \"C\" int helper(){return f();}",
        &["-x", "c++"],
    );
    t.cc(
        "main",
        "#include <stdio.h>\nint ir(void),helper(void);int main(void){printf(\"%d %d\\n\",ir(),helper());}",
        &[],
    );
    t.ar("lib.a", &["member.o"]);
    let (reference, actual) = t.both(&["main.o", "ir.o", "lib.a"]);
    assert_eq!(reference, "3 3\n");
    assert_eq!(actual, reference);
}
