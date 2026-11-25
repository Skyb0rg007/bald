#![cfg(target_os = "linux")]
//! Round-16 option-combination fuzzing of bald's `ld.lld` personality against
//! LLD 23: a fixed corpus of realistic programs (TLS, IFUNC, C++ exceptions,
//! constructors, a versioned library, a dlopen plugin, archives,
//! `__start_`/`__stop_` registries, ThinLTO C++, debug info with identical
//! functions) linked with random subsets of everyday ld.lld options; the
//! oracle compares link status, warnings, run output and a semantic summary
//! (program headers, dynamic tags, exports, relocations, notes).

use bald_test_support_base::bald_executable;
use bald_test_support_lld::reference_lld_dir;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("bin/ld.lld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    /// `<compiler> -c <flags> <src> -o <obj>` in the case directory.
    fn compile(&self, compiler: &str, src: &str, obj: &str, flags: &[&str]) {
        let out =
            Command::new(compiler).args(flags).args(["-c", src, "-o", obj]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{compiler} {src}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Link with `driver -fuse-ld=lld --ld-path=<ld.lld>`, the reference LLD
    /// (`bald == false`) or bald, into `output`.
    fn link(&self, bald: bool, driver: &str, output: &str, args: &[&str]) {
        let ld = if bald { self.dir.join("bin/ld.lld") } else { reference_lld_dir().join("ld.lld") };
        let out = Command::new(driver)
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", ld.display()))
            .args(args)
            .args(["-o", output])
            .env("BALD_CACHE", "0")
            .current_dir(&self.dir)
            .output()
            .unwrap();
        let who = if bald { "bald" } else { "LLD 23" };
        assert!(out.status.success(), "{who} link of {output}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

/// Defined dynamic symbol names of `image`.
fn dynamic_exports(image: &Path) -> Vec<String> {
    let out = Command::new("llvm-nm").args(["-D", "--defined-only", "-j"]).arg(image).output().unwrap();
    assert!(out.status.success(), "llvm-nm -D {}", image.display());
    String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect()
}

/// Names of `image`'s `T` symbols in address order.
fn text_symbols_by_address(image: &Path) -> Vec<String> {
    let out = Command::new("llvm-nm").args(["-n"]).arg(image).output().unwrap();
    assert!(out.status.success(), "llvm-nm -n {}", image.display());
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (_, kind, name) = (fields.next()?, fields.next()?, fields.next()?);
            (kind == "T").then(|| name.to_string())
        })
        .collect()
}

const IMPL_F: &str = "_ZNK4ImplILi3EE1fEv";

/// Severity: wrong-output. Input: compiler-generated (`clang++ -O2 -fPIC
/// -flto=thin` C++ library whose template class has inline virtual members;
/// found by the option fuzzer on the corpus's ThinLTO shape library linked
/// with `--export-dynamic-symbol=<inline virtual member>`, also seen with
/// `--dynamic-list` in an executable).
///
/// Rule (LLD 23, `LTO.cpp`): a symbol named by `--export-dynamic-symbol` or
/// a `--dynamic-list` is exported on purpose, so the bitcode definition is
/// reported to LTO as visible to regular objects and is kept and exported
/// even when it is `linkonce_odr unnamed_addr` (`canBeOmittedFromSymbolTable`).
/// Only definitions exported merely by default (`-shared`, `-E`) may be
/// omitted. Native objects behave the same in both linkers.
///
/// bald applies the F608 "IR-only, exported" answer to explicitly listed
/// symbols too, so LTO internalises `Impl<3>::f() const` and the library's
/// `.dynsym` lacks it in full and ThinLTO links (GNU mode agrees with GNU ld +
/// LLVMgold, which also omits it). A consumer that `dlsym`s the listed
/// entry point, or links against it, does not find it.
#[test]
fn lld_explicitly_exported_omittable_ir_definition_stays_in_dynsym() {
    if !have("clang++")
        || !have("llvm-nm")
        || !(Path::new("/usr/lib/llvm-18/lib/LLVMgold.so").exists()
            || Command::new("llvm-config").arg("--libdir").output().is_ok_and(|output| {
                output.status.success()
                    && Path::new(String::from_utf8_lossy(&output.stdout).trim()).join("LLVMgold.so").exists()
            }))
    {
        eprintln!("skipping: clang++/llvm-nm/LLVMgold not installed");
        return;
    }
    let t = Case::new();
    t.write(
        "impl.cc",
        "struct Base { virtual ~Base(); virtual int f() const = 0; };\n\
         Base::~Base() {}\n\
         template <int N> struct Impl : Base { int f() const override { return N; } };\n\
         Base *make() { return new Impl<3>; }\n",
    );
    t.write("impl.list", &format!("{{ {IMPL_F}; }};\n"));
    t.compile("clang++", "impl.cc", "impl.o", &["-O2", "-fPIC", "-flto=thin"]);
    let export = format!("-Wl,--export-dynamic-symbol={IMPL_F}");
    for (option, name) in [(export.as_str(), "symbol"), ("-Wl,--dynamic-list=impl.list", "list")] {
        let lib = format!("libimpl-{name}.so");
        t.link(false, "clang++", &lib, &["-shared", "impl.o", option]);
        assert!(
            dynamic_exports(&t.path(&lib)).iter().any(|s| s == IMPL_F),
            "LLD 23 is expected to export {IMPL_F} with {option}"
        );
        t.link(true, "clang++", &lib, &["-shared", "impl.o", option]);
        let bald = dynamic_exports(&t.path(&lib));
        assert!(
            bald.iter().any(|s| s == IMPL_F),
            "{option} names {IMPL_F}, so it must stay in .dynsym of the LTO library (LLD 23 exports it); bald exports {bald:?}"
        );
    }
}

/// Severity: wrong-output. Input: compiler-generated (`gcc -O1
/// -ffunction-sections` objects) plus a realistic INSERT script; found by the
/// option fuzzer (`--symbol-ordering-file` combined with a one-statement
/// `SECTIONS { .mydata : { *(.data.kept*) } } INSERT AFTER .bss;` script),
/// and the same holds for `--call-graph-ordering-file`.
///
/// Rule (LLD 23): an INSERT script only adds statements to the default
/// layout; section priorities from `--symbol-ordering-file` (and call-graph
/// ordering) still sort every input section description that has no explicit
/// `SORT`, exactly as without a script and as with a full `-T` script.
///
/// bald honours the ordering file with no script and with a full `SECTIONS`
/// script, but ignores it (silently: not even the "no such symbol" warning)
/// as soon as an INSERT script is on the command line, so `.text` keeps input
/// order. The function order an order file asks for (startup locality,
/// hot/cold grouping) is lost.
#[test]
fn lld_symbol_ordering_file_applies_with_an_insert_script() {
    if !have("gcc") || !have("clang") || !have("llvm-nm") {
        eprintln!("skipping: gcc/clang/llvm-nm not installed");
        return;
    }
    let t = Case::new();
    t.write(
        "f.c",
        "int first(int x) { return x * 3 + 7; }\n\
         int second(int x) { return x * 5 + 1; }\n\
         int third(int x) { return x * 7 + 2; }\n",
    );
    t.write(
        "main.c",
        "int first(int), second(int), third(int);\nint main(void) { return first(1) + second(2) + third(3) - 41; }\n",
    );
    t.write("order.txt", "third\nsecond\nfirst\n");
    t.write("insert.lds", "SECTIONS { .mydata : { *(.data.kept*) } } INSERT AFTER .bss;\n");
    t.compile("gcc", "f.c", "f.o", &["-O1", "-ffunction-sections"]);
    t.compile("gcc", "main.c", "main.o", &["-O1", "-ffunction-sections"]);
    let args = ["main.o", "f.o", "-Wl,--symbol-ordering-file=order.txt", "-Wl,-T,insert.lds"];
    let order = |image: &str| {
        text_symbols_by_address(&t.path(image))
            .into_iter()
            .filter(|s| ["first", "second", "third"].contains(&s.as_str()))
            .collect::<Vec<_>>()
    };
    t.link(false, "clang", "ref.out", &args);
    assert_eq!(order("ref.out"), ["third", "second", "first"], "LLD 23 follows the ordering file");
    t.link(true, "clang", "bald.out", &args);
    assert_eq!(
        order("bald.out"),
        ["third", "second", "first"],
        "--symbol-ordering-file must still order .text when an INSERT script is given (LLD 23 does)"
    );
}

/// Severity: runtime. Input: compiler-generated (`gcc -O1` archive members
/// with registration constructors, pulled in by two `--undefined-glob`
/// patterns; found by the option fuzzer as a constructor-order difference
/// between the corpus's `libextra.a` members under
/// `--undefined-glob=opt_extra_other --undefined-glob=opt_extra_fn`).
///
/// Rule (LLD 23, `Driver.cpp`): after all inputs are read, each
/// `--undefined-glob` is handled in command-line order
/// (`handleUndefinedGlob` per option), and every match extracts its lazy
/// archive member then, so members join the link — and their
/// `.init_array` entries the constructor order — in the order of the glob
/// options. (`-u` names are different: they are pending before the archive
/// is read, so its members load in archive order; bald matches that.)
///
/// bald extracts all glob matches in archive order regardless of which
/// option matched them, so `--undefined-glob=beta_* --undefined-glob=plugin_*`
/// runs `alpha`'s constructor before `beta`'s; LLD runs `beta`'s first.
/// Programs whose registrations depend on that order behave differently.
#[test]
fn lld_undefined_glob_extracts_members_in_option_order() {
    if !have("gcc") || !have("clang") || !have("ar") {
        eprintln!("skipping: gcc/clang/ar not installed");
        return;
    }
    let t = Case::new();
    t.write(
        "alpha.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void reg(void) { puts(\"alpha registered\"); }\n\
         int plugin_alpha(void) { return 1; }\n",
    );
    t.write(
        "beta.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void reg(void) { puts(\"beta registered\"); }\n\
         int beta_plugin(void) { return 2; }\n",
    );
    t.write("main.c", "int main(void) { return 0; }\n");
    for name in ["alpha", "beta", "main"] {
        t.compile("gcc", &format!("{name}.c"), &format!("{name}.o"), &["-O1"]);
    }
    let ar = Command::new("ar").args(["rcs", "libreg.a", "alpha.o", "beta.o"]).current_dir(&t.dir).output().unwrap();
    assert!(ar.status.success(), "ar");
    let args = ["main.o", "libreg.a", "-Wl,--undefined-glob=beta_*", "-Wl,--undefined-glob=plugin_*"];
    let run = |image: &str| {
        let out = Command::new(t.path(image)).output().unwrap();
        assert!(out.status.success(), "{image} failed");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let expected = "beta registered\nalpha registered\n";
    t.link(false, "clang", "ref.out", &args);
    assert_eq!(run("ref.out"), expected, "LLD 23 extracts the first glob's member first");
    t.link(true, "clang", "bald.out", &args);
    assert_eq!(
        run("bald.out"),
        expected,
        "members matched by --undefined-glob must be extracted in option order (LLD 23)"
    );
}
