#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, pe_command, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A tiny MSVC-style CRT with thread_local support: a TLS directory, the
/// `.CRT$XD*` dynamic TLS initializer table run from a TLS callback
/// (`__dyn_tls_init`) and on demand (`__dyn_tls_on_demand_init`), the
/// `.CRT$XC*` initializer table, then `ExitProcess(pmain())`.
const RUNTIME: &str = r#"
typedef void (*fp)(void);
#pragma section(".CRT$XCA",read)
#pragma section(".CRT$XCZ",read)
#pragma section(".CRT$XDA",read)
#pragma section(".CRT$XDZ",read)
#pragma section(".CRT$XLA",read)
#pragma section(".CRT$XLC",read)
#pragma section(".CRT$XLZ",read)
#pragma section(".rdata$T",read)
__declspec(allocate(".CRT$XCA")) fp xc_a[1] = {0};
__declspec(allocate(".CRT$XCZ")) fp xc_z[1] = {0};
__declspec(allocate(".CRT$XDA")) fp xd_a[1] = {0};
__declspec(allocate(".CRT$XDZ")) fp xd_z[1] = {0};
__declspec(allocate(".CRT$XLA")) fp xl_a[1] = {0};
__declspec(allocate(".CRT$XLZ")) fp xl_z[1] = {0};
#pragma data_seg(".tls")
char _tls_start = 0;
#pragma data_seg(".tls$ZZZ")
char _tls_end = 0;
#pragma data_seg()
unsigned _tls_index = 0;
struct tls_directory { void *start, *end, *index, *callbacks; unsigned zero_fill, characteristics; };
__declspec(allocate(".rdata$T")) const struct tls_directory _tls_used = { &_tls_start, &_tls_end, &_tls_index, xl_a + 1, 0, 0 };
__declspec(thread) char __tls_guard = 0;
static void run(fp *first, fp *last) { char *volatile a = (char *)(first + 1); char *volatile z = (char *)last; for (; a < z; a += sizeof(fp)) { fp f = *(fp *)a; if (f) f(); } }
void __dyn_tls_on_demand_init(void) { if (!__tls_guard) { __tls_guard = 1; run(xd_a, xd_z); } }
void __dyn_tls_init(void *module, unsigned reason, void *reserved) { (void)module; (void)reserved; if (reason == 1 || reason == 2) __dyn_tls_on_demand_init(); }
__declspec(allocate(".CRT$XLC")) void (*xl_c)(void *, unsigned, void *) = __dyn_tls_init;
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
int pmain(void);
void mainCRTStartup(void) { run(xc_a, xc_z); ExitProcess(pmain()); }
"#;

/// Whether clang++ and llvm-dlltool can be launched.
fn super_tools() -> bool {
    tools() && ["clang++", "llvm-dlltool"].iter().all(|tool| Command::new(tool).arg("--version").output().is_ok())
}

/// Compile `source` (C, or C++17 when `name` ends in `.cpp`) for
/// `x86_64-pc-windows-msvc` into `<stem>.obj` with `flags`.
fn msvc_cc(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    let (compiler, language) =
        if name.ends_with(".cpp") { ("clang++", "-std=c++17") } else { ("clang", "-fms-extensions") };
    run(Command::new(compiler)
        .args(["--target=x86_64-pc-windows-msvc", "-O1", language, "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

fn link_both(t: &P, tag: &str, inputs: &[&Path], extra: &[&str]) -> [(std::process::Output, PathBuf); 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let image = t.path(&format!("{tag}.{who}.exe"));
        let output = command
            .current_dir(t.dir.path())
            .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .args(inputs)
            .args(extra)
            .output()
            .unwrap();
        (output, image)
    })
}

/// Exit status of `image` under Wine (or natively), if a runner exists.
fn exit_code(image: &Path) -> Option<i32> {
    pe_command(image).map(|mut command| command.output().unwrap().status.code().unwrap_or(-1))
}

/// clang emits the TLS initializer pointer `??__Ecounter@@YAXXZ$initializer$`
/// as an internal global in `.CRT$XDU`, in the variable's COMDAT and in
/// `llvm.used`. lld-link lets LLVM drop the non-prevailing bitcode copy of that
/// COMDAT together with its `llvm.used` entry: the link succeeds and the
/// program exits 42 (both copies bitcode, native then bitcode, either LTO
/// kind).
#[test]
fn lld_lto_discarded_inline_thread_local_initializer_is_not_kept_as_used() {
    if !super_tools() {
        eprintln!("skipping: clang, clang++ or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let header = "int next_value();\ninline thread_local int counter = next_value();\n";
    let main = msvc_cc(
        &t,
        "m.cpp",
        "int first(); int second();\nextern \"C\" int pmain() { return first() == second() ? first() : 1; }\n",
        &[],
    );
    for (label, first_flags, second_flags) in [
        ("full-full", &["-flto"][..], &["-flto"][..]),
        ("thin-thin", &["-flto=thin"][..], &["-flto=thin"][..]),
        ("native-full", &[][..], &["-flto"][..]),
        ("native-thin", &[][..], &["-flto=thin"][..]),
    ] {
        let first = msvc_cc(
            &t,
            &format!("a-{label}.cpp"),
            &format!("{header}int next_value() {{ return 42; }}\nint first() {{ return counter; }}\n"),
            first_flags,
        );
        let second = msvc_cc(
            &t,
            &format!("b-{label}.cpp"),
            &format!("{header}int second() {{ return counter; }}\n"),
            second_flags,
        );
        let inputs = [runtime.as_path(), main.as_path(), first.as_path(), second.as_path(), kernel32.as_path()];
        let [(reference, expected), (bald, actual)] = link_both(&t, label, &inputs, &[]);
        assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
        assert!(
            bald.status.success(),
            "{label}: bald keeps the discarded TLS initializer copy alive: {}",
            String::from_utf8_lossy(&bald.stderr)
        );
        if let Some(code) = exit_code(&expected) {
            assert_eq!(code, 42, "reference run");
            assert_eq!(exit_code(&actual), Some(42), "{label}: counter is initialized once");
        }
    }
}

/// clang names the weak default after a symbol of its module, here
/// `.weak.hook.default.?shared@@YAHXZ`. lld-link resolves `hook` to the strong
/// override, keeps one `shared` COMDAT (the first) and links: the program exits
/// 40 + 2 = 42, in every input order and with either LTO kind.
#[test]
fn lld_lto_weak_default_and_strong_override_next_to_a_native_inline_copy_link() {
    if !super_tools() {
        eprintln!("skipping: clang, clang++ or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let header = "inline int shared() { return 2; }\n";
    let main = msvc_cc(
        &t,
        "m.cpp",
        "extern int (*volatile native_ref)();\nextern \"C\" int hook();\n\
         extern \"C\" int pmain() { return hook() + native_ref(); }\n",
        &[],
    );
    let native = msvc_cc(&t, "n.cpp", &format!("{header}int (*volatile native_ref)() = shared;\n"), &[]);
    for mode in ["-flto", "-flto=thin"] {
        let label = mode.trim_start_matches('-');
        let default = msvc_cc(
            &t,
            &format!("d-{label}.cpp"),
            &format!(
                "{header}int (*volatile default_ref)() = shared;\n\
                 extern \"C\" __attribute__((weak)) int hook() {{ return 7; }}\n"
            ),
            &[mode],
        );
        let strong = msvc_cc(
            &t,
            &format!("o-{label}.cpp"),
            &format!("{header}int (*volatile override_ref)() = shared;\nextern \"C\" int hook() {{ return 40; }}\n"),
            &[mode],
        );
        let inputs = [
            runtime.as_path(),
            main.as_path(),
            native.as_path(),
            default.as_path(),
            strong.as_path(),
            kernel32.as_path(),
        ];
        let [(reference, expected), (bald, actual)] = link_both(&t, label, &inputs, &[]);
        assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
        assert!(
            bald.status.success(),
            "{mode}: bald refuses the weak default next to its strong override: {}",
            String::from_utf8_lossy(&bald.stderr)
        );
        if let Some(code) = exit_code(&expected) {
            assert_eq!(code, 42, "reference run");
            assert_eq!(exit_code(&actual), Some(42), "{mode}: the strong override prevails");
        }
    }
}
