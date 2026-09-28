//! Mach-O backend tests: runtime.

use bald_test_support_macho::image::*;
use bald_test_support_macho::macho::*;
use std::{path::Path, process::Command};

#[test]
fn executable_links_against_tbd_text_stub() {
    // macOS SDKs ship .tbd text stubs instead of dylib binaries; linking
    // against one must record its install-name in LC_LOAD_DYLIB and bind
    // the imported symbols through it.
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools not available");
        return;
    }
    let t = Md::new();
    std::fs::write(
        t.path("libfake.tbd"),
        r#"--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos ]
install-name:    '/usr/lib/libfake.dylib'
current-version: 1
exports:
  - targets:  [ x86_64-macos, arm64-macos ]
    symbols:  [ _give_answer, _fake_state ]
...
"#,
    )
    .unwrap();
    let main_o = t.cc(
        "main.c",
        r#"
extern int give_answer(void);
extern int fake_state;
int main(void) { return give_answer() + fake_state; }
"#,
    );
    let dir = t.dir.path().to_str().unwrap().to_string();
    let (exe, out) = t.link(&[&main_o], &["-L", &dir, "-lfake"]);
    assert!(
        out.status.success(),
        "link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let hdrs = llvm_tool("llvm-objdump")
        .args(["--macho", "--all-headers"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&hdrs.stdout);
    assert!(
        text.contains("/usr/lib/libfake.dylib"),
        "LC_LOAD_DYLIB must carry the stub's install-name:\n{text}"
    );
    let btext = fixups_text(&exe);
    assert!(btext.contains("_give_answer"), "missing bind:\n{btext}");
    assert!(btext.contains("_fake_state"), "missing bind:\n{btext}");
}

/// Link a C program against libSystem and run it. The exit code is the
/// oracle: it can only be right if symbol resolution, relocation, the stubs
/// and the entry point are all right at once.
#[test]
fn arm64_executable_links_runs_and_returns_its_exit_code() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    // Declared rather than #included: `-target arm64-apple-macos11` without an
    // -isysroot does not find the SDK headers, and the point here is the LINK,
    // not the headers. These still go through real libSystem stubs.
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
    let (exe, out) = t.link(&[&o], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must be runnable");
    assert_eq!(
        run.status.code(),
        Some(6),
        "linked program returned the wrong value"
    );
}

#[test]
fn arm64_linker_optimization_hints_relax_and_can_be_disabled() {
    if !can_execute_macho() || !have_tools() {
        eprintln!("skipping: not a macOS arm64 host with LLVM tools");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let source = t.path("loh.c");
    let object = t.path("loh.o");
    std::fs::write(
        &source,
        r#"
static int local_data = 41;
__attribute__((noinline)) int *addr(void) { return &local_data; }
__attribute__((noinline)) int load(void) { return local_data; }
int main(void) { return *addr() + load() - 40; }
"#,
    )
    .unwrap();
    let compile = Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-O2", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "clang: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let hints = llvm_tool("llvm-objdump")
        .args(["--macho", "--link-opt-hints"])
        .arg(&object)
        .output()
        .unwrap();
    assert!(hints.status.success(), "llvm-objdump could not read LOHs");
    let hints = String::from_utf8_lossy(&hints.stdout);
    if !hints.contains("AdrpAdd") || !hints.contains("AdrpLdr") {
        eprintln!("skipping: clang did not emit the expected ARM64 LOHs\n{hints}");
        return;
    }

    let library_dir = format!("{sdk}/usr/lib");
    let link_args = ["-lSystem", "-L", library_dir.as_str()];
    let (optimized, link) = t.link_to("optimized", &[&object], &link_args);
    assert!(
        link.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    let (unoptimized, link) = t.link_to(
        "unoptimized",
        &[&object],
        &[
            "-ignore_optimization_hints",
            "-lSystem",
            "-L",
            library_dir.as_str(),
        ],
    );
    assert!(
        link.status.success(),
        "bald -ignore_optimization_hints: {}",
        String::from_utf8_lossy(&link.stderr)
    );

    for executable in [&optimized, &unoptimized] {
        let run = Command::new(executable)
            .output()
            .expect("the linked binary must be runnable");
        assert_eq!(run.status.code(), Some(42));
    }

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
    if !can_execute_macho() || !have_tools() {
        eprintln!("skipping: not a macOS arm64 host with LLVM tools");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let uses_source = t.path("got-uses.c");
    let uses_object = t.path("got-uses.o");
    std::fs::write(
        &uses_source,
        r#"
int global_array[100];
extern int external_data;
__attribute__((noinline)) int local_index_load(int i) { return global_array[i]; }
__attribute__((noinline)) void local_index_store(int i, int x) { global_array[i] = x; }
__attribute__((noinline)) int external_load(void) { return external_data; }
__attribute__((noinline)) void external_store(int x) { external_data = x; }
__attribute__((noinline)) int *external_address(void) { return &external_data; }
"#,
    )
    .unwrap();
    let main_source = t.path("got-main.c");
    let main_object = t.path("got-main.o");
    std::fs::write(
        &main_source,
        r#"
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
"#,
    )
    .unwrap();
    for (source, object) in [(&uses_source, &uses_object), (&main_source, &main_object)] {
        let compile = Command::new("clang")
            .args(["-target", "arm64-apple-macos11", "-O2", "-c"])
            .arg(source)
            .arg("-o")
            .arg(object)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&compile.stderr)
        );
    }

    let hints = llvm_tool("llvm-objdump")
        .args(["--macho", "--link-opt-hints"])
        .arg(&uses_object)
        .output()
        .unwrap();
    assert!(hints.status.success(), "llvm-objdump could not read LOHs");
    let hints = String::from_utf8_lossy(&hints.stdout);
    if !hints.contains("AdrpLdrGotLdr")
        || !hints.contains("AdrpLdrGotStr")
        || !hints.contains("AdrpLdrGot")
    {
        eprintln!("skipping: clang did not emit the expected GOT LOHs\n{hints}");
        return;
    }

    let library_dir = format!("{sdk}/usr/lib");
    let objects = [uses_object.as_path(), main_object.as_path()];
    let (optimized, link) = t.link_to(
        "got-optimized",
        &objects,
        &["-lSystem", "-L", library_dir.as_str()],
    );
    assert!(
        link.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    let (unoptimized, link) = t.link_to(
        "got-unoptimized",
        &objects,
        &[
            "-ignore_optimization_hints",
            "-lSystem",
            "-L",
            library_dir.as_str(),
        ],
    );
    assert!(
        link.status.success(),
        "bald -ignore_optimization_hints: {}",
        String::from_utf8_lossy(&link.stderr)
    );

    for executable in [&optimized, &unoptimized] {
        let run = Command::new(executable)
            .output()
            .expect("the linked binary must be runnable");
        assert_eq!(run.status.code(), Some(42));
    }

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

#[test]
fn arm64_remaining_linker_hints_relax() {
    if !can_execute_macho() || !have_tools() {
        eprintln!("skipping: not a macOS arm64 host with LLVM tools");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let assembly = t.path("remaining.s");
    let object = t.path("remaining.o");
    std::fs::write(
        &assembly,
        r#"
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
"#,
    )
    .unwrap();
    let main_source = t.path("remaining-main.c");
    let main_object = t.path("remaining-main.o");
    std::fs::write(
        &main_source,
        r#"
extern int load_add(void);
extern void store_add(int);
extern int two_pages(void);
int main(void) {
    store_add(13);
    return load_add() + two_pages() + 13;
}
"#,
    )
    .unwrap();
    for (source, object, extra) in [
        (&assembly, &object, &[][..]),
        (&main_source, &main_object, &["-O2"][..]),
    ] {
        let compile = Command::new("clang")
            .args(["-target", "arm64-apple-macos11"])
            .args(extra)
            .arg("-c")
            .arg(source)
            .arg("-o")
            .arg(object)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&compile.stderr)
        );
    }

    let hints = llvm_tool("llvm-objdump")
        .args(["--macho", "--link-opt-hints"])
        .arg(&object)
        .output()
        .unwrap();
    assert!(hints.status.success(), "llvm-objdump could not read LOHs");
    let hints = String::from_utf8_lossy(&hints.stdout);
    for name in ["AdrpAddLdr", "AdrpAddStr", "AdrpAdrp"] {
        assert!(hints.contains(name), "missing {name} hint:\n{hints}");
    }

    let library_dir = format!("{sdk}/usr/lib");
    let objects = [object.as_path(), main_object.as_path()];
    let (optimized, link) = t.link_to(
        "remaining-optimized",
        &objects,
        &["-lSystem", "-L", library_dir.as_str()],
    );
    assert!(
        link.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    let (unoptimized, link) = t.link_to(
        "remaining-unoptimized",
        &objects,
        &[
            "-ignore_optimization_hints",
            "-lSystem",
            "-L",
            library_dir.as_str(),
        ],
    );
    assert!(
        link.status.success(),
        "bald -ignore_optimization_hints: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    for executable in [&optimized, &unoptimized] {
        let run = Command::new(executable)
            .output()
            .expect("the linked binary must be runnable");
        assert_eq!(run.status.code(), Some(42));
    }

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

/// Regression: the output must be executable as written.
///
/// bald wrote the image with fs::write, i.e. 0644, so every Mach-O binary it
/// produced failed with "permission denied". No structural test could see it.
/// Relinking over an existing output is checked too: OpenOptions::mode applies
/// only on CREATE, so a second link could otherwise inherit a stale mode.
#[test]
#[cfg(unix)]
fn macho_output_is_executable_without_chmod() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let t = Md::new();
    let o = t.cc("x.c", "int main(void){ return 3; }");
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    let (exe, out) = t.link(&[&o], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = std::fs::metadata(&exe).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o111,
        0o111,
        "output is not executable (mode {mode:o})"
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(3));

    // Second link over the same path, starting from a non-executable file.
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (exe2, out2) = t.link(&[&o], &libs);
    assert!(
        out2.status.success(),
        "relink: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let mode2 = std::fs::metadata(&exe2).unwrap().permissions().mode();
    assert_eq!(
        mode2 & 0o111,
        0o111,
        "relink left it non-executable (mode {mode2:o})"
    );
    assert_eq!(Command::new(&exe2).status().unwrap().code(), Some(3));
}

/// Regression: the image ends exactly where the code signature does.
///
/// bald padded the file to the next 16K page, leaving ~16KB past the last
/// segment that no load command accounts for. `codesign -v` rejects that with
/// "main executable failed strict validation" — and codesign is the oracle
/// that matters, because it is the same check the kernel applies.
#[test]
fn macho_image_ends_at_the_signature_and_codesign_validates() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let o = t.cc("s.c", "int main(void){ return 0; }");
    let (exe, out) = t.link(&[&o], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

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
    assert!(
        cs.status.success(),
        "codesign rejected the image:\n{}",
        String::from_utf8_lossy(&cs.stderr)
    );
}

/// C++ exceptions actually unwind at RUNTIME.
///
/// `__unwind_info` was only ever checked structurally — that the table exists
/// and the personality routine is bound — and those checks were RIGHT: bald's
/// tables decode byte-for-byte equivalent to ld64's. What was wrong was a
/// relocation *into* the table, which only a real throw could expose.
///
/// The LSDA's type table uses the DWARF `indirect|pcrel|sdata4` encoding, so
/// its entry must point at a GOT slot *holding* the typeinfo's address, and
/// the object asks for exactly that with `ARM64_RELOC_POINTER_TO_GOT` against
/// the locally-defined `__ZTI1B`. bald created GOT slots only for imports, so
/// it resolved the relocation to the typeinfo itself; the personality routine
/// then dereferenced it, read the vtable pointer AS the typeinfo, and called a
/// virtual function on garbage. `throw 7` worked; `throw Boom{}` segfaulted at
/// the same address every run.
///
/// Local GOT slots (Imports::local_got) fixed it. This test throws a class
/// across four frames; `throw int` would not exercise the type table the same
/// way, so the class type is load-bearing.
#[test]
fn cxx_exception_unwinds_through_a_bald_linked_binary() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let src = t.path("e.cpp");
    std::fs::write(
        &src,
        r#"
struct Boom { int v; };
__attribute__((noinline)) static void deep(int n){ if (n == 0) throw Boom{7}; deep(n - 1); }
int main(){
    try { deep(4); } catch (const Boom& b) { return b.v + 1; }   // 8
    return 99;
}
"#,
    )
    .unwrap();
    let obj = src.with_extension("o");
    let cc = Command::new("clang++")
        .args(["-target", "arm64-apple-macos11", "-O1", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    if !cc.status.success() {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    let (exe, out) = t.link(
        &[&obj],
        &["-lSystem", "-lc++", "-L", &format!("{sdk}/usr/lib")],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(8),
        "exception did not unwind correctly (99 = not caught, signal = bad tables)"
    );
}

/// A bald-linked dylib is loadable by the real dynamic loader.
///
/// dlopen/dlsym is dyld's own verdict on the export trie, the bind opcodes
/// and the segment layout — stricter than reading the tables back ourselves.
#[test]
fn dylib_is_dlopenable_and_its_symbols_call() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let libo = t.cc(
        "lib.c",
        "int twice(int x){ return x * 2; }\nint base = 20;\n",
    );
    let (dylib, out) = t.link_to(
        "libtwice.dylib",
        &[&libo],
        &[
            "-dylib",
            "-install_name",
            "@rpath/libtwice.dylib",
            "-lSystem",
            "-L",
            &format!("{sdk}/usr/lib"),
        ],
    );
    assert!(
        out.status.success(),
        "bald -dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Declared, not #included — see the note on the executable test above.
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
    let (exe, out) = t.link(&[&host], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald host: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let run = Command::new(&exe).arg(&dylib).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(11),
        "dyld could not use the dylib: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// C++ with vtables, inheritance and catch-by-base — the shape that needs GOT
/// slots for LOCAL definitions in two different ways at once.
///
/// The single-class fixture above only exercises `POINTER_TO_GOT` (the LSDA
/// type table). This one adds `GOT_LOAD_PAGE21/PAGEOFF12` against
/// `__ZTV7Derived` and the destructor — both defined in the very same object —
/// because C++ reaches vtables through the GOT so they stay interposable.
/// Narrowing the local-GOT fix to POINTER_TO_GOT alone passed every other test
/// and broke exactly this, which is why it is here.
///
/// Catch-by-base is load-bearing too: matching `Derived` against `catch (const
/// Base&)` makes libc++abi walk the class hierarchy through the typeinfo's
/// vtable, so a wrong vptr cannot pass by luck.
#[test]
fn cxx_vtables_and_catch_by_base_unwind() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let src = t.path("v.cpp");
    std::fs::write(
        &src,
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
    )
    .unwrap();
    let obj = src.with_extension("o");
    let cc = Command::new("clang++")
        .args(["-target", "arm64-apple-macos11", "-O1", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    if !cc.status.success() {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    let (exe, out) = t.link(
        &[&obj],
        &[
            "-lSystem",
            "-lc++",
            "-lc++abi",
            "-L",
            &format!("{sdk}/usr/lib"),
        ],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(51),
        "wrong result: a local vtable or typeinfo did not go through its GOT slot"
    );
}

/// Every local GOT slot must be structurally accounted for: inside __got, the
/// indirect symbol table entry marked INDIRECT_SYMBOL_LOCAL, and a rebase for
/// it (the slot holds an in-image pointer, so a slid image needs it fixed up).
/// The runtime tests above would still pass at a zero slide if the rebase were
/// missing.
#[test]
fn local_got_slots_are_marked_local_and_rebased() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let src = t.path("g.cpp");
    std::fs::write(
        &src,
        "struct B{int v;};\nint main(){ try { throw B{7}; } catch (const B& b) { return b.v; } }\n",
    )
    .unwrap();
    let obj = src.with_extension("o");
    let cc = Command::new("clang++")
        .args(["-target", "arm64-apple-macos11", "-O1", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    if !cc.status.success() {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    let (exe, out) = t.link(
        &[&obj],
        &[
            "-lSystem",
            "-lc++",
            "-lc++abi",
            "-L",
            &format!("{sdk}/usr/lib"),
        ],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let ind = llvm_tool("llvm-objdump")
        .args(["--macho", "--indirect-symbols"])
        .arg(&exe)
        .output()
        .unwrap();
    let ind = String::from_utf8_lossy(&ind.stdout);
    let locals: Vec<&str> = ind.lines().filter(|l| l.contains("LOCAL")).collect();
    assert!(!locals.is_empty(), "no INDIRECT_SYMBOL_LOCAL entry:\n{ind}");

    // Each local slot's address must also appear in the rebase table. Compare
    // NUMERICALLY: the two dumps pad differently ("0x0000000100004038" in the
    // indirect table, "0x100004038" in the rebase table), so a substring test
    // reports a missing rebase that is right there.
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

/// Thread-local variables actually work at RUNTIME, per-thread.
///
/// The structural test above checks the descriptor table, the __tlv_bootstrap
/// bind and the access sequence — and all of that was already right while the
/// program still aborted. Two things only a running thread can catch:
///
///   * `MH_HAS_TLV_DESCRIPTORS` in the header. dyld installs the real accessor
///     only for images that advertise descriptors; without the flag every
///     descriptor kept the placeholder and the first access died in
///     `_tlv_bootstrap_error`.
///   * the descriptor's third word is an OFFSET into the thread-local region,
///     not the variable's address. Relocated normally it held the linked
///     address, and dyld refused the image outright: "malformed thread-local,
///     offset=… is larger than total size=4".
///
/// Three variables, so the offsets must be distinct (0, 8, 16) rather than
/// accidentally all zero, and a second thread, so per-thread copies are real.
#[test]
fn thread_locals_are_per_thread_at_runtime() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "tls.c",
        r#"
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
"#,
    );
    let (exe, out) = t.link(&[&o], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(4),
        "thread-locals wrong: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    // The header must advertise descriptors, or dyld silently skips them.
    let data = std::fs::read(&exe).unwrap();
    let flags = u32::from_le_bytes(data[24..28].try_into().unwrap());
    assert_ne!(
        flags & 0x0080_0000,
        0,
        "MH_HAS_TLV_DESCRIPTORS not set (flags {flags:#x})"
    );
}

/// The x86-64 Mach-O backend produces binaries that RUN.
///
/// Every x86-64 test was structural, on a host that could not execute the
/// result. This one can, through Rosetta, and skips cleanly where that is
/// unavailable — the arm64 backend had two runtime-only bugs, so "it parses"
/// is not evidence for this one either.
#[test]
fn x86_64_executable_runs() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    // Rosetta is what runs the result; without it there is no oracle.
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
    let (exe, out) = t.link(&[&m, &h], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("x86-64 binary must run under Rosetta");
    assert_eq!(
        run.status.code(),
        Some(42),
        "x86-64 output computed the wrong value"
    );
}

/// Linking the same inputs twice produces the same bytes.
///
/// Determinism is load-bearing for every byte-identity claim made about this
/// backend — a hash-ordered table leaking into output would invalidate them
/// all at once, and nothing else here would notice. The two outputs use the
/// SAME file name in different directories, because the ad-hoc signature takes
/// its CodeDirectory identifier from that name.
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
    let (d1, d2) = (t.path("d1"), t.path("d2"));
    std::fs::create_dir_all(&d1).unwrap();
    std::fs::create_dir_all(&d2).unwrap();

    let link = |dir: &Path| {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(dir.join("out"))
            .args(["-e", "p", "-static"])
            .args([&a, &b])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read(dir.join("out")).unwrap()
    };
    assert_eq!(
        link(&d1),
        link(&d2),
        "two identical links produced different bytes"
    );
}
