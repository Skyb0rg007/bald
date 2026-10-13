//! Mach-O backend tests: runtime.

use bald_test_support_macho::image::{last_segment_end, le32};
use bald_test_support_macho::macho::{
    ARM64, Md, Sdk, assert_success, can_execute_macho, exit_code, fixups_text, have_tools,
    llvm_tool, native_sdk, objdump, objdump_d, run,
};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// The linker-optimization hints clang recorded in `object`.
fn link_opt_hints(object: &Path) -> String {
    let hints = llvm_tool("llvm-objdump")
        .args(["--macho", "--link-opt-hints"])
        .arg(object)
        .output()
        .unwrap();
    assert!(hints.status.success(), "llvm-objdump could not read LOHs");
    String::from_utf8_lossy(&hints.stdout).into_owned()
}

/// Link `objects` with and without `-ignore_optimization_hints`, and check
/// both programs return 42 where the host runs them. Returns (optimized, unoptimized).
fn link_with_and_without_hints(
    t: &Md,
    sdk: &Sdk,
    prefix: &str,
    objects: &[&Path],
) -> (PathBuf, PathBuf) {
    let optimized = t.link_to_ok(&format!("{prefix}optimized"), objects, &sdk.libs());
    let unoptimized = t.link_to_ok(
        &format!("{prefix}unoptimized"),
        objects,
        &sdk.with(&["-ignore_optimization_hints"]),
    );
    if can_execute_macho() {
        for executable in [&optimized, &unoptimized] {
            assert_eq!(exit_code(executable), Some(42));
        }
    }
    (optimized, unoptimized)
}

/// Compile C++ for arm64 at -O1, or print a skip notice when clang++ cannot.
fn cxx_or_skip(t: &Md, name: &str, src: &str) -> Option<PathBuf> {
    let source = t.path(name);
    std::fs::write(&source, src).unwrap();
    let object = source.with_extension("o");
    let cc = Command::new("clang++")
        .args(["-target", ARM64, "-O1", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    if !cc.status.success() {
        eprintln!("skipping: clang++ unavailable");
        return None;
    }
    Some(object)
}

/// Linking against a .tbd text stub records its install name in
/// LC_LOAD_DYLIB and binds the imports through it.
#[test]
fn executable_links_against_tbd_text_stub() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools not available");
        return;
    }
    let t = Md::new();
    std::fs::write(
        t.path("libfake.tbd"),
        r"--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos ]
install-name:    '/usr/lib/libfake.dylib'
current-version: 1
exports:
  - targets:  [ x86_64-macos, arm64-macos ]
    symbols:  [ _give_answer, _fake_state ]
...
",
    )
    .unwrap();
    let main_o = t.cc(
        "main.c",
        r"
extern int give_answer(void);
extern int fake_state;
int main(void) { return give_answer() + fake_state; }
",
    );
    let dir = t.dir.path().to_str().unwrap().to_string();
    let exe = t.link_ok(&[&main_o], &["-L", &dir, "-lfake"]);

    let text = objdump(&["--macho", "--all-headers"], &exe);
    assert!(
        text.contains("/usr/lib/libfake.dylib"),
        "LC_LOAD_DYLIB must carry the stub's install-name:\n{text}"
    );
    let btext = fixups_text(&exe);
    assert!(btext.contains("_give_answer"), "missing bind:\n{btext}");
    assert!(btext.contains("_fake_state"), "missing bind:\n{btext}");
}

/// A C program linked against libSystem runs and returns its exit code.
#[test]
fn arm64_executable_links_runs_and_returns_its_exit_code() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // Declared rather than #included: `cc` passes no -isysroot.
    let o = t.cc(
        "prog.c",
        r#"
extern int snprintf(char*, unsigned long, const char*, ...);
extern unsigned long strlen(const char*);
static int acc(int x){ return x * 3 + 1; }
int main(void){
    char buf[32];
    snprintf(buf, sizeof buf, "%d", acc(13));      // "40" -> 2 chars
    return (int)strlen(buf) + acc(1);              // 2 + 4 = 6
}
"#,
    );
    let exe = t.link_ok(&[&o], &sdk.libs());
    assert_eq!(
        exit_code(&exe),
        Some(6),
        "linked program returned the wrong value"
    );
}

#[test]
fn arm64_linker_optimization_hints_relax_and_can_be_disabled() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let sdk = Sdk::or_stand_in();
    let t = Md::new();
    let object = t.cc_with(
        "loh.c",
        r"
static int local_data = 41;
__attribute__((noinline)) int *addr(void) { return &local_data; }
__attribute__((noinline)) int load(void) { return local_data; }
int main(void) { return *addr() + load() - 40; }
",
        &["-O2"],
    );

    let hints = link_opt_hints(&object);
    if !hints.contains("AdrpAdd") || !hints.contains("AdrpLdr") {
        eprintln!("skipping: clang did not emit the expected ARM64 LOHs\n{hints}");
        return;
    }

    let (optimized, unoptimized) = link_with_and_without_hints(&t, &sdk, "", &[&object]);

    let optimized_disasm = objdump_d(&optimized);
    assert!(
        optimized_disasm.contains("\tadr\tx0"),
        "AdrpAdd was not relaxed to ADR:\n{optimized_disasm}"
    );
    assert_eq!(
        optimized_disasm.matches("\tadrp\t").count(),
        0,
        "AdrpLdr was not relaxed to a literal load:\n{optimized_disasm}"
    );
    assert!(
        optimized_disasm.matches("\tnop").count() >= 3,
        "relaxed instructions were not replaced by NOPs:\n{optimized_disasm}"
    );

    let unoptimized_disasm = objdump_d(&unoptimized);
    assert!(
        unoptimized_disasm.matches("\tadrp\t").count() >= 3,
        "-ignore_optimization_hints did not preserve ADRP instructions:\n{unoptimized_disasm}"
    );
    assert!(
        unoptimized_disasm.contains("\tadd\tx0, x0"),
        "-ignore_optimization_hints did not preserve the ADD:\n{unoptimized_disasm}"
    );
}

#[test]
fn arm64_local_got_hints_remove_indirection() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let sdk = Sdk::or_stand_in();
    let t = Md::new();
    let uses_object = t.cc_with(
        "got-uses.c",
        r"
int global_array[100];
extern int external_data;
__attribute__((noinline)) int local_index_load(int i) { return global_array[i]; }
__attribute__((noinline)) void local_index_store(int i, int x) { global_array[i] = x; }
__attribute__((noinline)) int external_load(void) { return external_data; }
__attribute__((noinline)) void external_store(int x) { external_data = x; }
__attribute__((noinline)) int *external_address(void) { return &external_data; }
",
        &["-O2"],
    );
    let main_object = t.cc_with(
        "got-main.c",
        r"
extern int local_index_load(int);
extern void local_index_store(int, int);
extern int external_load(void);
extern void external_store(int);
extern int *external_address(void);
int external_data = 7;
int main(void) {
    local_index_store(2, 9);
    external_store(11);
    return local_index_load(2) + external_load() + *external_address() + 11;
}
",
        &["-O2"],
    );

    let hints = link_opt_hints(&uses_object);
    if !hints.contains("AdrpLdrGotLdr")
        || !hints.contains("AdrpLdrGotStr")
        || !hints.contains("AdrpLdrGot")
    {
        eprintln!("skipping: clang did not emit the expected GOT LOHs\n{hints}");
        return;
    }

    let (optimized, unoptimized) =
        link_with_and_without_hints(&t, &sdk, "got-", &[&uses_object, &main_object]);

    let optimized_disasm = objdump_d(&optimized);
    assert_eq!(
        optimized_disasm.matches("\tadrp\t").count(),
        0,
        "local GOT references retained ADRPs:\n{optimized_disasm}"
    );
    assert!(
        optimized_disasm.matches("\tadr\t").count() >= 4,
        "local GOT references were not relaxed to direct ADRs:\n{optimized_disasm}"
    );
    assert!(
        optimized_disasm.matches("\tnop").count() >= 6,
        "local GOT loads were not removed:\n{optimized_disasm}"
    );

    let unoptimized_disasm = objdump_d(&unoptimized);
    assert!(
        unoptimized_disasm.matches("\tadrp\t").count() >= 5,
        "-ignore_optimization_hints did not preserve GOT sequences:\n{unoptimized_disasm}"
    );
}

/// An absolute symbol's GOT slot holds a value no slide moves, so a load
/// through it must stay a load: an `adr` or `adrp`/`add` would hand back
/// the slid image address instead.
#[test]
fn arm64_got_hints_keep_absolute_symbol_loads() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let sdk = Sdk::or_stand_in();
    let t = Md::new();
    let object = t.cc_with(
        "absolute.s",
        r"
.text
.globl _getabs
.p2align 2
_getabs:
L1: adrp x0, _absval@GOTPAGE
L2: ldr x0, [x0, _absval@GOTPAGEOFF]
  ret
.loh AdrpLdrGot L1, L2
.globl _main
_main: ret
.globl _absval
_absval = 0x1234
.subsections_via_symbols
",
        &[],
    );
    for (name, extra) in [
        ("absolute.out", &[][..]),
        ("absolute.dylib", &["-dylib"][..]),
    ] {
        let image = t.link_to_ok(name, &[&object], &sdk.with(extra));
        let disasm = objdump_d(&image);
        assert!(
            disasm.contains("ldr\tx0, [x0"),
            "{name}: the GOT load of an absolute symbol was relaxed away:\n{disasm}"
        );
    }
}

#[test]
fn arm64_remaining_linker_hints_relax() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let sdk = Sdk::or_stand_in();
    let t = Md::new();
    let object = t.cc_with(
        "remaining.s",
        r"
.text
.globl _load_add
.p2align 2
_load_add:
Lload_adrp:
    adrp x8, _load_value@PAGE
Lload_add:
    add x8, x8, _load_value@PAGEOFF
Lload_ldr:
    ldr w0, [x8]
    ret
.loh AdrpAddLdr Lload_adrp, Lload_add, Lload_ldr

.globl _store_add
.p2align 2
_store_add:
Lstore_adrp:
    adrp x8, _store_value@PAGE
Lstore_add:
    add x8, x8, _store_value@PAGEOFF
Lstore_str:
    str w0, [x8]
    ret
.loh AdrpAddStr Lstore_adrp, Lstore_add, Lstore_str

.globl _two_pages
.p2align 2
_two_pages:
Lfirst_adrp:
    adrp x8, _first_value@PAGE
    ldr w9, [x8, _first_value@PAGEOFF]
Lsecond_adrp:
    adrp x8, _second_value@PAGE
    ldr w8, [x8, _second_value@PAGEOFF]
    add w0, w8, w9
    ret
.loh AdrpAdrp Lfirst_adrp, Lsecond_adrp

.data
.globl _load_value
_load_value: .long 13
.globl _store_value
_store_value: .long 0
.globl _first_value
_first_value: .long 7
.globl _second_value
_second_value: .long 9
.subsections_via_symbols
",
        &[],
    );
    let main_object = t.cc_with(
        "remaining-main.c",
        r"
extern int load_add(void);
extern void store_add(int);
extern int two_pages(void);
int main(void) {
    store_add(13);
    return load_add() + two_pages() + 13;
}
",
        &["-O2"],
    );

    let hints = link_opt_hints(&object);
    for name in ["AdrpAddLdr", "AdrpAddStr", "AdrpAdrp"] {
        assert!(hints.contains(name), "missing {name} hint:\n{hints}");
    }

    let (optimized, unoptimized) =
        link_with_and_without_hints(&t, &sdk, "remaining-", &[&object, &main_object]);

    let optimized_disasm = objdump_d(&optimized);
    assert_eq!(
        optimized_disasm.matches("\tadrp\t").count(),
        2,
        "same-page ADRPs were not deduplicated:\n{optimized_disasm}"
    );
    assert!(
        optimized_disasm.contains("\tldr\tw0, 0x"),
        "AdrpAddLdr was not folded to a literal load:\n{optimized_disasm}"
    );
    assert!(
        optimized_disasm.contains("\tstr\tw0, [x8, #0x4]"),
        "AdrpAddStr did not fold PAGEOFF into the store:\n{optimized_disasm}"
    );
    assert!(
        optimized_disasm.matches("\tnop").count() >= 4,
        "remaining LOH instructions were not removed:\n{optimized_disasm}"
    );

    let unoptimized_disasm = objdump_d(&unoptimized);
    assert_eq!(
        unoptimized_disasm.matches("\tadrp\t").count(),
        4,
        "-ignore_optimization_hints did not preserve remaining LOHs:\n{unoptimized_disasm}"
    );
}

/// The output is executable as written, including when relinked over an
/// existing non-executable file.
#[test]
#[cfg(unix)]
fn macho_output_is_executable_without_chmod() {
    use std::os::unix::fs::PermissionsExt;
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("x.c", "int main(void){ return 3; }");

    let exe = t.link_ok(&[&o], &sdk.libs());
    let mode = std::fs::metadata(&exe).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o111,
        0o111,
        "output is not executable (mode {mode:o})"
    );
    assert_eq!(exit_code(&exe), Some(3));

    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o644)).unwrap();
    let exe2 = t.link_ok(&[&o], &sdk.libs());
    let mode2 = std::fs::metadata(&exe2).unwrap().permissions().mode();
    assert_eq!(
        mode2 & 0o111,
        0o111,
        "relink left it non-executable (mode {mode2:o})"
    );
    assert_eq!(exit_code(&exe2), Some(3));
}

/// The image ends exactly where the code signature does; trailing bytes
/// fail `codesign -v` strict validation.
#[test]
fn macho_image_ends_at_the_signature_and_codesign_validates() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("s.c", "int main(void){ return 0; }");
    let exe = t.link_ok(&[&o], &sdk.libs());

    let data = std::fs::read(&exe).unwrap();
    let end = last_segment_end(&data);
    assert_eq!(
        data.len() as u64,
        end,
        "{} trailing bytes past the last segment (file {}, segments end {end})",
        data.len() as u64 - end,
        data.len()
    );

    let cs = Command::new("codesign")
        .args(["-vvv"])
        .arg(&exe)
        .output()
        .unwrap();
    assert_success(&cs, "codesign rejected the image");
}

/// A C++ class exception unwinds at runtime: the LSDA type table reaches the
/// locally defined typeinfo through a GOT slot (`POINTER_TO_GOT`).
#[test]
fn cxx_exception_unwinds_through_a_bald_linked_binary() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let Some(obj) = cxx_or_skip(
        &t,
        "e.cpp",
        r"
struct Boom { int v; };
__attribute__((noinline)) static void deep(int n){ if (n == 0) throw Boom{7}; deep(n - 1); }
int main(){
    try { deep(4); } catch (const Boom& b) { return b.v + 1; }   // 8
    return 99;
}
",
    ) else {
        return;
    };
    let exe = t.link_ok(&[&obj], &["-lSystem", "-lc++", "-L", sdk.lib_dir()]);
    assert_eq!(
        exit_code(&exe),
        Some(8),
        "exception did not unwind correctly (99 = not caught, signal = bad tables)"
    );
}

/// A bald-linked dylib is loadable by dyld, and its symbols call.
#[test]
fn dylib_is_dlopenable_and_its_symbols_call() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let libo = t.cc(
        "lib.c",
        "int twice(int x){ return x * 2; }\nint base = 20;\n",
    );
    let dylib = t.link_to_ok(
        "libtwice.dylib",
        &[&libo],
        &sdk.with(&["-dylib", "-install_name", "@rpath/libtwice.dylib"]),
    );

    // Declared, not #included: `cc` passes no -isysroot.
    let host = t.cc(
        "host.c",
        r#"
extern void* dlopen(const char*, int);
extern void* dlsym(void*, const char*);
int main(int argc, char** argv){
    (void)argc;
    void* h = dlopen(argv[1], 2 /* RTLD_NOW */);
    if (!h) return 50;
    int (*twice)(int) = (int(*)(int))dlsym(h, "twice");
    int* base = (int*)dlsym(h, "base");
    if (!twice || !base) return 51;
    return twice(*base) == 40 ? 11 : 52;
}
"#,
    );
    let exe = t.link_ok(&[&host], &sdk.libs());

    let run = Command::new(&exe).arg(&dylib).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(11),
        "dyld could not use the dylib: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// dyld coalesces weak definitions across images: a dylib's own references
/// to its weak function and data (calls, GOT loads and data pointers) must
/// reach the executable's definition, weak or strong. That needs weak-bind
/// information for those locations, in both classic and chained fixups, and
/// GOT loads of them must not be relaxed into direct references.
#[test]
fn weak_definitions_coalesce_between_a_dylib_and_its_executable() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let libo = t.cc_with(
        "weaklib.c",
        "__attribute__((weak)) int w = 1;\n\
         __attribute__((weak)) int wf(void){ return 2; }\n\
         int *pw = &w;\n\
         int use(void){ return w + wf() + *pw; }\n",
        &["-O2"],
    );
    let dylib = t.link_to_ok(
        "libweak.dylib",
        &[&libo],
        &sdk.with(&["-dylib", "-install_name", "@rpath/libweak.dylib"]),
    );
    let dir = dylib.parent().unwrap().to_str().unwrap().to_owned();
    // Strong and weak executable definitions both win over the dylib's; the
    // default (1 + 2 + 1 = 4) means nothing was coalesced.
    for (attr, chained) in [("", true), ("", false), ("__attribute__((weak)) ", true)] {
        let exeo = t.cc(
            "weakmain.c",
            &format!(
                "extern int use(void);\n{attr}int w = 5;\n{attr}int wf(void){{ return 7; }}\n\
                 int main(void){{ return use(); }}\n"
            ),
        );
        let mut flags = sdk.with(&["-rpath", &dir]);
        if !chained {
            flags.push("-no_fixup_chains");
        }
        let exe = t.link_ok(&[&exeo, &dylib], &flags);
        assert_eq!(
            exit_code(&exe),
            Some(17),
            "weak definitions were not coalesced (attr {attr:?}, chained {chained}):\n{}",
            fixups_text(&dylib)
        );
    }
}

/// A name two dylibs export resolves to the strong definition, whatever the
/// link order: ld64 treats a weak export as a default, so an executable
/// linked against the weak one first still reaches the later strong one.
#[test]
fn a_strong_dylib_export_beats_an_earlier_weak_one() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let weak = t.cc(
        "weakdef.c",
        "__attribute__((weak)) int w = 1;\n__attribute__((weak)) int f(void){ return 10; }\n",
    );
    let strong = t.cc("strongdef.c", "int w = 3;\nint f(void){ return 30; }\n");
    let link_lib = |name: &str, object: &Path| {
        t.link_to_ok(
            name,
            &[object],
            &sdk.with(&["-dylib", "-install_name", &format!("@rpath/{name}")]),
        )
    };
    let libweak = link_lib("libweakdef.dylib", &weak);
    let libstrong = link_lib("libstrongdef.dylib", &strong);
    let dir = libweak.parent().unwrap().to_str().unwrap().to_owned();
    let main = t.cc(
        "usemain.c",
        "extern int w; int f(void);\nint main(void){ return w + f(); }\n",
    );
    // Weak dylib first, then strong, and the reverse: both reach 3 + 30.
    for order in [[&libweak, &libstrong], [&libstrong, &libweak]] {
        let mut inputs: Vec<&Path> = vec![&main];
        inputs.extend(order.iter().map(|lib| lib.as_path()));
        let exe = t.link_ok(&inputs, &sdk.with(&["-rpath", &dir]));
        assert_eq!(
            exit_code(&exe),
            Some(33),
            "executable did not resolve to the strong definition"
        );
    }
}

/// Vtables and catch-by-base need local GOT slots via `GOT_LOAD_PAGE21/
/// PAGEOFF12` as well as `POINTER_TO_GOT`; matching a derived class against
/// a base walks the hierarchy through the typeinfo's vtable.
#[test]
fn cxx_vtables_and_catch_by_base_unwind() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let Some(obj) = cxx_or_skip(
        &t,
        "v.cpp",
        r#"
struct Base { virtual ~Base() {} int a = 1; };
struct Derived : Base { int b = 2; };
struct Other { int c = 3; };
__attribute__((noinline)) static void t1(){ throw Derived{}; }
__attribute__((noinline)) static void t2(){ throw Other{5}; }
__attribute__((noinline)) static void t3(){ throw 42; }
int main(){
    int score = 0;
    try { t1(); } catch (const Base& b) { score += b.a; }            // 1, via hierarchy
    try { t2(); } catch (const Other& o) { score += o.c; }           // 5
    try { t3(); } catch (int v) { score += v; }                      // 42
    try { t1(); } catch (const Other&) { score += 100; }
      catch (const Derived& d) { score += d.b; }                     // 2, second clause
    try { throw "str"; } catch (const char* s) { score += s[0]=='s'; } // 1
    return score;                                                    // 51
}
"#,
    ) else {
        return;
    };
    let exe = t.link_ok(
        &[&obj],
        &["-lSystem", "-lc++", "-lc++abi", "-L", sdk.lib_dir()],
    );
    assert_eq!(
        exit_code(&exe),
        Some(51),
        "wrong result: a local vtable or typeinfo did not go through its GOT slot"
    );
}

/// Every local GOT slot is marked INDIRECT_SYMBOL_LOCAL and rebased; the
/// runtime tests would pass at a zero slide without the rebase.
#[test]
fn local_got_slots_are_marked_local_and_rebased() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let Some(obj) = cxx_or_skip(
        &t,
        "g.cpp",
        "struct B{int v;};\nint main(){ try { throw B{7}; } catch (const B& b) { return b.v; } }\n",
    ) else {
        return;
    };
    let exe = t.link_ok(
        &[&obj],
        &["-lSystem", "-lc++", "-lc++abi", "-L", sdk.lib_dir()],
    );

    let ind = objdump(&["--macho", "--indirect-symbols"], &exe);
    let locals: Vec<&str> = ind.lines().filter(|l| l.contains("LOCAL")).collect();
    assert!(!locals.is_empty(), "no INDIRECT_SYMBOL_LOCAL entry:\n{ind}");

    // The two dumps pad addresses differently, so compare numerically.
    let hex = |s: &str| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok();
    let rebases = fixups_text(&exe);
    let rebased: Vec<u64> = rebases
        .lines()
        .filter_map(|l| {
            l.split_whitespace()
                .find(|t| t.starts_with("0x"))
                .and_then(hex)
        })
        .collect();
    for l in &locals {
        let addr = hex(l.split_whitespace().next().unwrap()).expect("slot address");
        assert!(
            rebased.contains(&addr),
            "local GOT slot {addr:#x} is not rebased:\n{rebases}"
        );
    }
}

/// Thread-locals work per thread at runtime: the header advertises
/// MH_HAS_TLV_DESCRIPTORS and each descriptor holds an offset, not an
/// address.
#[test]
fn thread_locals_are_per_thread_at_runtime() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // Three variables so the offsets must differ; a second thread so the
    // copies are real.
    let o = t.cc(
        "tls.c",
        r"
extern int pthread_create(void**, void*, void*(*)(void*), void*);
extern int pthread_join(void*, void**);
__thread long a = 100;
__thread long b = 200;
__thread long c = 300;
static long seen;
static void* w(void* p){ (void)p; a += 1; b += 2; c += 3; seen = a + b + c; return 0; }
int main(void){
    void* th;
    pthread_create(&th, 0, w, 0);
    pthread_join(th, 0);
    // the worker saw its OWN copies (606) and main's are untouched
    return (seen == 606) + (a == 100) + (b == 200) + (c == 300);   // 4
}
",
    );
    let exe = t.link_ok(&[&o], &sdk.libs());
    let result = run(&exe);
    assert_eq!(
        result.status.code(),
        Some(4),
        "thread-locals wrong: {}",
        String::from_utf8_lossy(&result.stderr)
    );

    let flags = le32(&std::fs::read(&exe).unwrap(), 24);
    assert_ne!(
        flags & 0x0080_0000,
        0,
        "MH_HAS_TLV_DESCRIPTORS not set (flags {flags:#x})"
    );
}

/// The x86-64 backend's output runs, under Rosetta.
#[test]
fn x86_64_executable_runs() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let rosetta = Command::new("arch")
        .args(["-x86_64", "/usr/bin/true"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !rosetta {
        eprintln!("skipping: no Rosetta to execute x86-64");
        return;
    }
    let t = Md::new();
    let h = t.cc_for(
        "x86_64-apple-macos11",
        "h.c",
        "int helper(int x){ return x * 7; }",
    );
    let m = t.cc_for(
        "x86_64-apple-macos11",
        "m.c",
        "extern int helper(int); int main(void){ return helper(6); }",
    );
    let exe = t.link_ok(&[&m, &h], &sdk.libs());
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "x86-64 output computed the wrong value"
    );
}

/// An x86-64 store of an immediate to a RIP-relative symbol carries a
/// SIGNED_1/2/4 relocation, whose stored addend is already reduced by the
/// immediate's size. Applying it as a plain addend made the instruction
/// address the byte before the symbol, so `cmpl $64, n(%rip)` read garbage.
/// The local-label case (a section relocation) must agree.
#[test]
fn x86_64_rip_relative_stores_with_immediates_hit_their_symbols() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let rosetta = Command::new("arch")
        .args(["-x86_64", "/usr/bin/true"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !rosetta {
        eprintln!("skipping: no Rosetta to execute x86-64");
        return;
    }
    let t = Md::new();
    let target = "x86_64-apple-macos11";
    let c = t.cc_for(
        target,
        "s.c",
        "extern int bump(void);\n\
         static signed char sb; static short sw; static int sl; static int lim;\n\
         signed char gb; short gw; int gl;\n\
         int main(void){\n\
           sb = 3; sw = 5; sl = 7; gb = 11; gw = 13; gl = 17;\n\
           lim = 1;\n\
           if (lim < 64) lim += 1;\n\
           return sb + sw + sl + gb + gw + gl + lim + bump();\n\
         }",
    );
    let s = t.cc_for(
        target,
        "loc.S",
        ".section __DATA,__data\n\
         Lcell: .long 0\n\
         Lhalf: .short 0\n\
         Lbyte: .byte 0\n\
         .text\n\
         .globl _bump\n\
         _bump: movl $9, Lcell(%rip)\n\
         movw $4, Lhalf(%rip)\n\
         movb $2, Lbyte(%rip)\n\
         movzwl Lhalf(%rip), %eax\n\
         movzbl Lbyte(%rip), %ecx\n\
         addl Lcell(%rip), %eax\n\
         addl %ecx, %eax\n\
         ret\n",
    );
    let exe = t.link_ok(&[&c, &s], &sdk.libs());
    // 3 + 5 + 7 + 11 + 13 + 17 + 2 (lim) + (9 + 4 + 2)
    assert_eq!(
        exit_code(&exe),
        Some(73),
        "RIP-relative store with an immediate missed its symbol"
    );
}

/// Linking the same inputs twice produces the same bytes. Same file name in
/// different directories, since the signature's identifier is the name.
#[test]
fn macho_links_are_deterministic() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let t = Md::new();
    let a = t.cc(
        "da.c",
        "extern int q(int); int p(int x){ return q(x) + 1; } int v = 7;",
    );
    let b = t.cc(
        "db.c",
        "int q(int x){ return x * 3; } const char s[] = \"payload\";",
    );
    std::fs::create_dir_all(t.path("d1")).unwrap();
    std::fs::create_dir_all(t.path("d2")).unwrap();

    let link = |name: &str| {
        let out = t.link_to_ok(name, &[&a, &b], &["-e", "p", "-static"]);
        std::fs::read(out).unwrap()
    };
    assert_eq!(
        link("d1/out"),
        link("d2/out"),
        "two identical links produced different bytes"
    );
}
