#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-25 audit of the latest non-GNU-ELF repairs: ld.lld glob roots staged
//! at LLD's read phases (d1e5b7f67), Mach-O re-export ordinals under flat
//! lookup (d1e5b7f67), and PE optional-root and LTO codegen scheduling
//! (86c0f7230), compared with the pinned LLD 23 (programs run natively or
//! under wine).

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld, reference_lld_path};
use bald_test_support_pe::constructors::constructor_order;
use bald_test_support_pe::pe::{P, has, pe_command, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn cc(dir: &Path, name: &str, source: &str, flags: &[&str]) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let out = Command::new("clang")
        .args(["-c", "-O1", "-ffreestanding", "-fno-pic", "-fno-stack-protector"])
        .args(flags)
        .arg(format!("{name}.c"))
        .arg("-o")
        .arg(format!("{name}.o"))
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
}

fn ar(dir: &Path, name: &str, members: &[&str]) {
    let out = Command::new("llvm-ar").arg("rcs").arg(name).args(members).current_dir(dir).output().unwrap();
    assert!(out.status.success(), "llvm-ar {name}");
}

fn link_and_run(dir: &Path, linker: &Path, out: &str, args: &[&str]) -> String {
    let link = Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-static", "-o", out])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    if !link.status.success() {
        return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
    }
    let run = Command::new(dir.join(out)).output().unwrap();
    format!("rc={:?} {}", run.status.code(), String::from_utf8_lossy(&run.stdout))
}

const SAY: &str = r#"
static inline void say(const char *s, unsigned long n) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(1), "D"(1), "S"(s), "d"(n) : "rcx", "r11", "memory");
}
"#;

/// Severity: runtime. Input: compiler-generated (the round-24 freestanding
/// firmware layout: `_start` in `libcrt0.a` with a weak default
/// `board_init`, a driver library registered with
/// `--undefined-glob='driver_*'` carrying its own weak `board_init`, plus one
/// `-flto` object, as any project built with `-flto` has; ld.lld
/// extraction-phase fuzzer seed 25072, reduced).
///
/// LLD 23 extracts the entry member (default `_start`) before it walks the
/// symbol table for `--undefined-glob`, so `crt0.o` is loaded first and its
/// weak `board_init` prevails: "crt0 board_init". d1e5b7f67 fixed this for
/// native links (`bald-elf-archive-prepare` catalogs glob names and stages
/// them after the entry closure), and bald now agrees when every input is
/// native. As soon as any input is bitcode — here only `lto.o`, which is
/// unrelated to either archive — bald takes the LTO resolver, and
/// `crates/bald-link-lto/src/lib.rs` still expands the globs eagerly with
/// `bald_resolve_extract_globs::expand_inputs` and prepends them to the
/// roots: `uart.o` is extracted first and the program runs "uart board_init".
/// The other round-24 glob repair (weak references of members extracted
/// while reading are inserted before later archives' lazy names) is lost
/// the same way once a bitcode input is present.
#[test]
fn lld_entry_member_precedes_undefined_glob_matches_with_a_bitcode_input() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: clang/llvm-ar missing");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::write(dir.join("sys.h"), SAY).unwrap();
    cc(
        dir,
        "crt0",
        r#"#include "sys.h"
extern int main(void);
__attribute__((weak)) void board_init(void) { say("crt0 board_init\n", 16); }
void _start(void) {
  board_init();
  long code = main();
  __asm__ volatile("syscall" :: "a"(60), "D"(code));
  __builtin_unreachable();
}
"#,
        &[],
    );
    cc(
        dir,
        "uart",
        r#"#include "sys.h"
__attribute__((weak)) void board_init(void) { say("uart board_init\n", 16); }
void driver_uart_probe(void) {}
"#,
        &[],
    );
    cc(dir, "main", "int main(void) { return 0; }\n", &[]);
    cc(dir, "lto", "int lto_helper(int x) { return x + 1; }\n", &["-flto"]);
    ar(dir, "libcrt0.a", &["crt0.o"]);
    ar(dir, "libdrivers.a", &["uart.o"]);
    let bald_link = dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_link).unwrap();
    let native = ["main.o", "libcrt0.a", "libdrivers.a", "--undefined-glob=driver_*"];
    assert_eq!(link_and_run(dir, &reference, "native_ref", &native), "rc=Some(0) crt0 board_init\n");
    assert_eq!(
        link_and_run(dir, &bald_link, "native_bald", &native),
        "rc=Some(0) crt0 board_init\n",
        "native links agree (round-24 repair)"
    );
    let args = ["main.o", "lto.o", "libcrt0.a", "libdrivers.a", "--undefined-glob=driver_*"];
    let expected = link_and_run(dir, &reference, "prog_ref", &args);
    assert_eq!(expected, "rc=Some(0) crt0 board_init\n", "LLD 23 output changed");
    let actual = link_and_run(dir, &bald_link, "prog_bald", &args);
    assert_eq!(actual, expected, "with a bitcode input the entry member must still precede --undefined-glob matches");
}

/// A tiny CRT: runs the `.CRT$XCU` constructors, then exits with `pmain()`.
const RUNTIME: &str = r#"
#pragma section(".CRT$XCA",read)
#pragma section(".CRT$XCZ",read)
typedef void (*fp)(void);
__declspec(allocate(".CRT$XCA")) fp xc_a[1] = {0};
__declspec(allocate(".CRT$XCZ")) fp xc_z[1] = {0};
__declspec(dllimport) void* __stdcall GetStdHandle(unsigned long);
__declspec(dllimport) int __stdcall WriteFile(void*,const void*,unsigned long,unsigned long*,void*);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
void say(const char*s){unsigned long n=0,w;while(s[n])n++;WriteFile(GetStdHandle((unsigned long)-11),s,n,&w,0);WriteFile(GetStdHandle((unsigned long)-11),"\n",1,&w,0);}
int pmain(void);
void mainCRTStartup(void){char*volatile a=(char*)(xc_a+1);char*volatile z=(char*)xc_z;for(;a<z;a+=sizeof(fp)){fp f=*(fp*)a;if(f)f();}ExitProcess(pmain());}
"#;

/// Compile MSVC-target C `source` as `name` into `<stem>.obj`.
fn msvc_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-O1", "-c", "-fno-stack-protector"])
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// A library member defining `impl_<label>` with a `.CRT$XCU` constructor
/// printing `ctor <label>`.
fn member(t: &P, label: &str) -> PathBuf {
    msvc_cc(
        t,
        &format!("{label}.c"),
        &format!(
            "#pragma section(\".CRT$XCU\",read)\nvoid say(const char*);\n\
             static void ctor_{label}(void) {{ say(\"ctor {label}\"); }}\n\
             __declspec(allocate(\".CRT$XCU\")) __attribute__((used)) static void (*ctor_ptr_{label})(void) = ctor_{label};\n\
             int impl_{label}(void) {{ return 1; }}\n"
        ),
    )
}

/// Severity: runtime. Input: compiler-generated (clang C for Windows: a DLL-
/// style program whose `.def` file exports `impl_c` from a static library,
/// linked through the MinGW driver with `-u impl_g` as `clang
/// --target=x86_64-w64-mingw32 -fuse-ld=lld -Wl,-u,impl_g exports.def` does,
/// and the same with lld-link `/includeoptional:impl_g` plus an `/export`
/// directive, `/def:` or `/alternatename:`; PE member-order fuzzer seed 130,
/// reduced).
///
/// LLD 23 applies `/includeoptional` (and `/includeglob`, MinGW `-u` /
/// `--undefined-glob`) inside its final resolution loop *after* it has added
/// the exported symbols (command line, `.def`, `.drectve`) and the
/// `/alternatename` targets as undefined, so the exported `impl_c` member is
/// loaded before the optional `impl_g` one: constructors `ctor c`, `ctor g`.
/// 86c0f7230 moved the optional includes from the leading `<command line>`
/// object to a trailing `<optional includes>` object, which still runs
/// before bald resolves exports and alternate names: bald loads `g.obj` first
/// and runs `ctor g`, `ctor c`. Without the export (a plain object reference
/// to `impl_c`) bald agrees. Likely `crates/bald-pe-driver-load/src/lib.rs`
/// (`late_includes` must be applied after export and `/alternatename` roots).
#[test]
fn pe_optional_include_follows_export_and_alternatename_roots() {
    if !tools() || !has("llvm-lib") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-lib or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess", "GetStdHandle", "WriteFile"]).unwrap();
    let members = [member(&t, "c"), member(&t, "g")];
    let library = t.llvm_lib("lib.lib", &[&members[0], &members[1]]);
    let main = msvc_cc(&t, "p.c", "int pmain(void) { return 0; }\n");
    let directive = msvc_cc(&t, "d.c", "#pragma comment(linker, \"/export:impl_c\")\nint user(void) { return 0; }\n");
    let alternate = msvc_cc(
        &t,
        "a.c",
        "int alt_c(void);\n#pragma comment(linker, \"/alternatename:alt_c=impl_c\")\n\
         int user(void) { return alt_c(); }\n",
    );
    std::fs::write(t.path("exports.def"), "EXPORTS\n  impl_c\n").unwrap();
    let def = t.path("exports.def");
    let ld_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &ld_lld).unwrap();
    let lld_link = t.path("lld-link");
    std::os::unix::fs::symlink(bald_executable(), &lld_link).unwrap();
    let mingw = |extra: &[&Path]| {
        let mut args: Vec<std::ffi::OsString> =
            ["-m", "i386pep", "-e", "mainCRTStartup", "--subsystem", "console", "-u", "impl_g"]
                .map(Into::into)
                .to_vec();
        args.extend([runtime.as_path(), main.as_path()].iter().chain(extra).map(|p| p.as_os_str().to_owned()));
        args.extend([library.as_os_str().to_owned(), kernel32.as_os_str().to_owned()]);
        args
    };
    let msvc = |extra: &[&Path], flags: &[&str]| {
        let mut args: Vec<std::ffi::OsString> =
            ["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib", "/includeoptional:impl_g"]
                .iter()
                .chain(flags)
                .map(Into::into)
                .collect();
        args.extend([runtime.as_path(), main.as_path()].iter().chain(extra).map(|p| p.as_os_str().to_owned()));
        args.extend([library.as_os_str().to_owned(), kernel32.as_os_str().to_owned()]);
        args
    };
    let def_flag = format!("/def:{}", def.display());
    let cases: [(&str, Flavor, &Path, Vec<std::ffi::OsString>); 4] = [
        ("mingw-def", Flavor::LdLld, &ld_lld, mingw(&[&def])),
        ("msvc-drectve", Flavor::LldLink, &lld_link, msvc(&[&directive], &[])),
        ("msvc-def", Flavor::LldLink, &lld_link, msvc(&[], &[&def_flag])),
        ("msvc-alternatename", Flavor::LldLink, &lld_link, msvc(&[&alternate], &[])),
    ];
    let mut failures = Vec::new();
    for (label, flavor, bald, args) in cases {
        let mut images = Vec::new();
        for (who, mut command) in [("ref", reference_lld(flavor)), ("bald", Command::new(bald))] {
            let out = t.path(&format!("{label}.{who}.exe"));
            let mut output = std::ffi::OsString::from(if flavor == Flavor::LdLld { "-o" } else { "/out:" });
            if flavor == Flavor::LdLld {
                command.arg(&output).arg(&out);
            } else {
                output.push(&out);
                command.arg(&output);
            }
            command.arg(format!(
                "{}{}",
                if flavor == Flavor::LdLld { "-Map=" } else { "/map:" },
                out.with_extension("map").display()
            ));
            let result = command.env("BALD_CACHE", "0").current_dir(t.dir.path()).args(&args).output().unwrap();
            assert!(result.status.success(), "{label} {who}: {}", String::from_utf8_lossy(&result.stderr));
            images.push(out);
        }
        for image in &images {
            assert_eq!(
                constructor_order(image),
                ["c", "g"],
                "{label}: actual constructor pointers in {}",
                image.display()
            );
        }
        let Some(mut reference) = pe_command(&images[0]) else {
            eprintln!("skipping PE runtime check: no wine; constructor pointers were checked");
            continue;
        };
        let expected = String::from_utf8_lossy(&reference.output().unwrap().stdout).replace('\r', "");
        assert_eq!(expected, "ctor c\nctor g\n", "{label}: LLD 23 output changed");
        let actual =
            String::from_utf8_lossy(&pe_command(&images[1]).unwrap().output().unwrap().stdout).replace('\r', "");
        if actual != expected {
            failures.push(format!("{label}: {actual:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "an optional include must load after the exported/alternate-name members (LLD: ctor c, ctor g); bald: {failures:?}"
    );
}

/// Compiles hosted C `source` into `dir/name.o`.
fn hosted_cc(dir: &Path, name: &str, source: &str) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let out = Command::new("clang")
        .args(["-c", "-O1", "-fPIC"])
        .arg(format!("{name}.c"))
        .arg("-o")
        .arg(format!("{name}.o"))
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Links `args` through the clang driver with `linker` as ld.lld and runs the result.
fn clang_link_and_run(dir: &Path, linker: &Path, out: &str, args: &[&str]) -> String {
    let link = Command::new("clang")
        .env("BALD_CACHE", "0")
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
        .arg("-o")
        .arg(out)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    if !link.status.success() {
        return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
    }
    let run = Command::new(dir.join(out)).output().unwrap();
    format!("rc={:?} {}", run.status.code(), String::from_utf8_lossy(&run.stdout))
}

/// A scratch directory with bald behind an `ld.lld` symlink, when clang,
/// llvm-ar and the reference ld.lld exist.
fn lld_setup() -> Option<(tempfile::TempDir, PathBuf, PathBuf)> {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: clang/llvm-ar missing");
        return None;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return None;
    }
    let tmp = tempfile::tempdir().unwrap();
    let bald = tmp.path().join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald).unwrap();
    Some((tmp, reference, bald))
}

/// Severity: runtime. Input: compiler-generated (a program calling
/// `core_init` from `libcore.a`, whose `core.o` probes the optional zlib
/// plugin through a weak reference and whose later member `gzip.o` is a
/// self-registering plugin, plus `libzlib.a`, all plugins pulled in with
/// `--undefined-glob='plugin_*'`; ld.lld extraction-phase fuzzer seed 26278,
/// reduced).
///
/// LLD 23 reads an archive member by member: `core.o`'s lazy `core_init`
/// meets `main.o`'s undefined reference, so `core.o` is extracted at once,
/// inserting its weak undefined `plugin_zlib`, before the next member
/// `gzip.o` publishes its lazy `plugin_gzip`. The glob snapshot is
/// `plugin_zlib, plugin_gzip`: "register zlib" runs before "register gzip".
/// d1e5b7f67 (`expand_inputs_at_read` in
/// `crates/bald-resolve-extract-globs/src/lib.rs`) ranks every definition of
/// an archive at the archive's first member (`archive_start`) — its unit
/// test states "one archive publishes all lazy names before reading its
/// member" — so the extracted member's weak reference sorts after
/// `plugin_gzip`, `gzip.o` is extracted first and the constructors run in
/// the opposite order. With `--start-lib core.o gzip.o --end-lib`, or with
/// `core.o` in an earlier archive (the round-24 case), bald agrees.
#[test]
fn lld_undefined_glob_sees_weak_reference_of_an_earlier_member_of_the_same_archive() {
    let Some((tmp, reference, bald)) = lld_setup() else { return };
    let dir = tmp.path();
    hosted_cc(
        dir,
        "core",
        "#include <stdio.h>\nextern void plugin_zlib(void) __attribute__((weak));\n\
         void core_init(void) { puts(plugin_zlib ? \"core: zlib plugin present\" : \"core: no zlib\"); }\n",
    );
    for plugin in ["gzip", "zlib"] {
        hosted_cc(
            dir,
            plugin,
            &format!(
                "#include <stdio.h>\n__attribute__((constructor)) static void reg(void) {{ puts(\"register {plugin}\"); }}\n\
                 void plugin_{plugin}(void) {{}}\n"
            ),
        );
    }
    hosted_cc(dir, "main", "extern void core_init(void);\nint main(void) { core_init(); return 0; }\n");
    ar(dir, "libcore.a", &["core.o", "gzip.o"]);
    ar(dir, "libzlib.a", &["zlib.o"]);
    let args = ["-no-pie", "main.o", "libcore.a", "libzlib.a", "-Wl,--undefined-glob=plugin_*"];
    let expected = clang_link_and_run(dir, &reference, "prog_ref", &args);
    assert_eq!(
        expected, "rc=Some(0) register zlib\nregister gzip\ncore: zlib plugin present\n",
        "LLD 23 output changed"
    );
    let actual = clang_link_and_run(dir, &bald, "prog_bald", &args);
    assert_eq!(actual, expected, "an extracted member's weak reference precedes later members' lazy names");
}

/// Severity: runtime. Input: real-script idiom (a board-support linker
/// fragment `PROVIDE(hook_a = board_a_init); PROVIDE(hook_b =
/// board_b_init); PROVIDE(hook_c = board_c_init);` mapping optional weak
/// hooks to defaults in three board libraries whose members have
/// constructors; ld.lld extraction-phase fuzzer seed 26084, reduced).
///
/// LLD 23 adds the symbols referenced by the PROVIDEs that are needed (here
/// every hook, because `main.o` references them weakly) through a worklist
/// it pops from the back, so the archive members are extracted in reverse
/// statement order: `c.o`, `b.o`, `a.o`, and the constructors run "ctor c,
/// ctor b, ctor a" (also with the script before or after the archives, or as
/// `-T`); `.text` and `.init_array` follow. bald extracts them in statement
/// order ("ctor a, ctor b, ctor c"). Likely the PROVIDE-reference roots of
/// the ld.lld personality in `crates/bald-resolve-extract-expressions`.
#[test]
fn lld_provide_targets_are_extracted_in_reverse_statement_order() {
    let Some((tmp, reference, bald)) = lld_setup() else { return };
    let dir = tmp.path();
    for n in ["a", "b", "c"] {
        hosted_cc(
            dir,
            n,
            &format!(
                "#include <stdio.h>\n__attribute__((constructor)) static void ctor(void) {{ puts(\"ctor {n}\"); }}\n\
                 void board_{n}_init(void) {{ puts(\"init {n}\"); }}\n"
            ),
        );
        ar(dir, &format!("lib{n}.a"), &[&format!("{n}.o")]);
    }
    hosted_cc(
        dir,
        "main",
        "extern void hook_a(void) __attribute__((weak));\nextern void hook_b(void) __attribute__((weak));\n\
         extern void hook_c(void) __attribute__((weak));\n\
         int main(void) { if (hook_a) hook_a(); if (hook_b) hook_b(); if (hook_c) hook_c(); return 0; }\n",
    );
    std::fs::write(
        dir.join("hooks.ld"),
        "PROVIDE(hook_a = board_a_init);\nPROVIDE(hook_b = board_b_init);\nPROVIDE(hook_c = board_c_init);\n",
    )
    .unwrap();
    let args = ["main.o", "hooks.ld", "liba.a", "libb.a", "libc.a"];
    let expected = clang_link_and_run(dir, &reference, "prog_ref", &args);
    assert_eq!(expected, "rc=Some(0) ctor c\nctor b\nctor a\ninit a\ninit b\ninit c\n", "LLD 23 output changed");
    let actual = clang_link_and_run(dir, &bald, "prog_bald", &args);
    assert_eq!(actual, expected, "PROVIDE targets are extracted in LLD's worklist order");
}
