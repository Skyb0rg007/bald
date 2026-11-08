#![cfg(target_os = "linux")]
//! Round-33 audit of the GNU personality mixing native and LLVM IR
//! (LLVMgold, and GCC's liblto_plugin for comparison) definitions of COMDAT,
//! weak, alias and versioned symbols, found by a native+IR C++ fuzzer run
//! against GNU ld 2.44.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld.bfd` and `ref/ld.bfd` (GNU ld 2.44),
/// for `clang++ -fuse-ld=bfd -B<dir>/`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Option<Self> {
        if !gnu_ld().is_file() {
            eprintln!("skipping: GNU ld 2.44 missing");
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for (sub, linker) in [("bald", bald_executable()), ("ref", gnu_ld())] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            for name in ["ld", "ld.bfd"] {
                std::os::unix::fs::symlink(&linker, dir.join(sub).join(name)).unwrap();
            }
        }
        let case = Self { _tmp: tmp, dir };
        case.write("probe.cpp", "int probe() { return 0; }\n");
        let probe = Command::new("clang++")
            .args(["-flto=thin", "-c", "probe.cpp", "-o", "probe.o"])
            .current_dir(&case.dir)
            .output();
        if !probe.is_ok_and(|out| out.status.success()) {
            eprintln!("skipping: clang++ -flto=thin unavailable");
            return None;
        }
        Some(case)
    }

    fn write(&self, file: &str, text: &str) {
        std::fs::write(self.dir.join(file), text).unwrap();
    }

    /// Write `file` and compile it with `clang++ -O1 -fPIC <flags> -c`.
    fn compile(&self, flags: &[&str], file: &str, text: &str) {
        self.write(file, text);
        ok(
            Command::new("clang++").args(["-O1", "-fPIC"]).args(flags).args(["-c", file]).current_dir(&self.dir),
            "clang++ -c",
        );
    }

    /// `clang++ -fuse-ld=bfd -B<linker>/ <args>` (LLVMgold when `args` asks
    /// for LTO).
    fn link(&self, linker: &str, args: &[&str]) {
        ok(
            Command::new("clang++")
                .arg("-fuse-ld=bfd")
                .arg(format!("-B{}/", self.dir.join(linker).display()))
                .args(args)
                .env("BALD_CACHE", "0")
                .current_dir(&self.dir),
            &format!("{linker} link"),
        );
    }

    fn run(&self, program: &str) -> String {
        let out = Command::new(self.dir.join(program)).current_dir(&self.dir).output().unwrap();
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }
}

/// Severity: runtime. Input: compiler-generated (clang++ `-flto=thin`
/// shared library whose IR main module comes first, then a native and an IR
/// translation unit that both use one `inline thread_local` variable with a
/// dynamic initializer; native+IR mixing fuzzer seed 212, `-shared
/// -Bsymbolic`).
///
/// clang emits the TLS init function `_ZTH<var>` as a weak alias of each
/// TU's `__tls_init` (which initializes all of that TU's thread_locals).
/// LLVMgold gets the same resolutions from both linkers: the native `a.o`
/// copy prevails and `b.o`'s IR copy does not (`-r=b.o,_ZTH9shared_tl,`),
/// but ThinLTO still emits `b.o`'s alias, weak, in its backend object. GNU ld
/// 2.44 keeps the definition it already has from `a.o` when the plugin adds
/// that object (a weak definition never replaces an existing one), so
/// `use_a()` initializes `shared_tl` and `a_tl` (`init shared_tl`, `init
/// a_tl`). bald's GNU personality places the generated objects at the first
/// claimed file (`l.o`, before `a.o`) and lets their weak `_ZTH9shared_tl`
/// win there, so `a.o`'s wrapper runs `b.o`'s `__tls_init` instead and the
/// program prints `init shared_tl`, `init b_tl` (a non-prevailing body runs,
/// and `a_tl` is initialized later than with GNU ld). With `a.o` before
/// every IR file, with full LTO, or in an executable both linkers agree.
/// Likely: crates/bald-link-lto/src/lib.rs (`generated_at` /
/// `plugin_insertion`) with crates/bald-link-lto-generated/src/lib.rs
/// (`integrate_generated`): generated weak definitions of names the plugin
/// was told are preempted take part in positional resolution ahead of the
/// earlier native definition.
#[test]
fn gnu_thin_lto_generated_weak_tls_init_alias_does_not_replace_the_prevailing_native_one() {
    let Some(case) = Case::new() else {
        return;
    };
    case.compile(
        &[],
        "a.cpp",
        "extern \"C\" int init(const char *m);\n\
         inline thread_local int shared_tl = init(\"shared_tl\");\n\
         thread_local int a_tl = init(\"a_tl\");\n\
         extern \"C\" int use_a() { return shared_tl; }\n",
    );
    case.compile(
        &["-flto=thin"],
        "b.cpp",
        "extern \"C\" int init(const char *m);\n\
         inline thread_local int shared_tl = init(\"shared_tl\");\n\
         thread_local int b_tl = init(\"b_tl\");\n\
         extern \"C\" int use_b() { return shared_tl + b_tl; }\n",
    );
    case.compile(
        &["-flto=thin"],
        "l.cpp",
        "#include <cstdio>\n\
         extern \"C\" int init(const char *m) { std::printf(\"init %s\\n\", m); return 2; }\n\
         extern \"C\" int use_a();\n\
         extern \"C\" void run() { use_a(); }\n",
    );
    case.compile(&[], "main.cpp", "extern \"C\" void run();\nint main() { run(); }\n");
    let mut outputs = Vec::new();
    for linker in ["ref", "bald"] {
        let library = format!("lib{linker}.so");
        case.link(linker, &["-flto=thin", "-shared", "l.o", "a.o", "b.o", "-o", &library]);
        let program = format!("main.{linker}");
        case.link("ref", &["main.o", &format!("./{library}"), "-Wl,-rpath,$ORIGIN", "-o", &program]);
        outputs.push(case.run(&program));
    }
    assert_eq!(outputs[0], "init shared_tl\ninit a_tl\n", "GNU ld 2.44 reference changed");
    assert_eq!(
        outputs[1], outputs[0],
        "bald let the ThinLTO object's non-prevailing weak _ZTH alias replace the native a.o definition"
    );
}

impl Case {
    /// Write `file` and compile it with `gcc -O1 -fPIC <flags> -c`; false
    /// when gcc (or its LTO plugin) cannot.
    fn gcc(&self, flags: &[&str], file: &str, text: &str) -> bool {
        self.write(file, text);
        let out =
            Command::new("gcc").args(["-O1", "-fPIC"]).args(flags).args(["-c", file]).current_dir(&self.dir).output();
        let compiled = out.is_ok_and(|out| out.status.success());
        if !compiled {
            eprintln!("skipping: gcc {flags:?} -c {file} failed");
        }
        compiled
    }

    /// `gcc -B<linker>/ <args>`; the failure output when the link fails.
    fn gcc_link(&self, linker: &str, args: &[&str]) -> Result<(), String> {
        let out = Command::new("gcc")
            .arg(format!("-B{}/", self.dir.join(linker).display()))
            .args(args)
            .env("BALD_CACHE", "0")
            .current_dir(&self.dir)
            .output()
            .unwrap();
        if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).into_owned()) }
    }

    /// The `foo` entries of `file`'s `.dynsym`, with their versions.
    fn dynamic_foo(&self, file: &str) -> Vec<String> {
        let out = ok(Command::new("readelf").args(["-W", "--dyn-syms", file]).current_dir(&self.dir), "readelf");
        let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().nth(7).map(str::to_owned))
            .filter(|name| name == "foo" || name.starts_with("foo@"))
            .collect();
        names.sort();
        names
    }
}

/// Severity: rejection. Input: compiler-generated (a `gcc -flto` shared
/// library that versions `foo` with GCC's `__attribute__((symver))`, the
/// LTO-safe replacement for `.symver` asm, and has a weak fallback `foo` in
/// another translation unit; native+IR mixing fuzzer, `.symver` matrix).
///
/// GNU ld reads a plugin symbol named `foo@@V2` as the default version of
/// `foo`, so it is the same symbol as another IR file's weak `foo`: GNU ld
/// 2.44 answers `PREVAILING_DEF_IRONLY foo@@V2` for `impl.o` and
/// `PREEMPTED_IR foo` for `fallback.o`, GCC drops the fallback, the library
/// exports only `foo@@V2` and `call_foo()` returns 2. bald's GNU personality
/// keeps `foo` and `foo@@V2` apart in the plugin resolution
/// (`PREVAILING_DEF_IRONLY_EXP foo` for the weak fallback too), so GCC emits
/// both and bald then refuses its own LTO object: `duplicate symbol:
/// foo@@V2 defined in both ...ltrans0.ltrans.o and ...ltrans0.ltrans.o`
/// (with `foo` also listed in an earlier version node it instead exports
/// two default versions, `foo@@V1` and `foo@@V2`, and the library's own
/// call binds the fallback). With either file native, or with clang's
/// LLVMgold and `.symver` asm, both linkers agree.
/// Likely: crates/bald-lto-resolution/src/lib.rs (winners are keyed by the
/// raw plugin name; a `name@@VER` IR definition must also claim `name`).
#[test]
fn gnu_gcc_lto_default_version_definition_preempts_a_weak_ir_definition_of_the_plain_name() {
    let Some(case) = Case::new() else {
        return;
    };
    if !case.gcc(
        &["-flto"],
        "impl.c",
        "__attribute__((symver(\"foo@V1\"))) int foo_v1(void) { return 1; }\n\
         __attribute__((symver(\"foo@@V2\"))) int foo_v2(void) { return 2; }\n",
    ) || !case.gcc(
        &["-flto"],
        "fallback.c",
        "__attribute__((weak)) int foo(void) { return 0; }\n\
         int call_foo(void) { return foo(); }\n",
    ) || !case.gcc(
        &[],
        "main.c",
        "#include <stdio.h>\n\
         int foo(void);\nint call_foo(void);\n\
         int main(void) { printf(\"%d %d\\n\", foo(), call_foo()); return 0; }\n",
    ) {
        return;
    }
    case.write("lib.map", "V1 { global: call_foo; local: *; };\nV2 { global: foo; } V1;\n");
    let mut results = Vec::new();
    for linker in ["ref", "bald"] {
        let library = format!("libfoo_{linker}.so");
        let args = ["-flto", "-shared", "fallback.o", "impl.o", "-Wl,--version-script=lib.map", "-o", &library];
        if let Err(error) = case.gcc_link(linker, &args) {
            assert_eq!(linker, "bald", "GNU ld 2.44 reference failed:\n{error}");
            panic!("bald refused the library GNU ld 2.44 links:\n{error}");
        }
        let program = format!("main_{linker}");
        case.gcc_link("ref", &["main.o", &format!("./{library}"), "-Wl,-rpath,$ORIGIN", "-o", &program]).unwrap();
        results.push((case.dynamic_foo(&library), case.run(&program)));
    }
    assert_eq!(results[0], (vec!["foo@@V2".to_owned()], "2 2\n".to_owned()), "GNU ld 2.44 reference changed");
    assert_eq!(results[1], results[0], "bald's library differs from GNU ld 2.44's");
}
