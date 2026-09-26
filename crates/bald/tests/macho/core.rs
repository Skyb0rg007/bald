//! Mach-O backend tests: core.

use bald_test_support_macho::macho::*;
use std::{path::Path, process::Command};

#[test]
fn arm64_static_headers_and_symbols() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "p.c",
        "int g=5; static int sq(int x){return x*x;} int _start(void){return sq(6)+g;}",
    );
    let (exe, out) = t.link(&[&o], &["-static"]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Header parses as an arm64 PIE executable.
    // `-h` prints the SECTION table, whose names are unqualified (`__text`);
    // segment names live in the load commands, so `__TEXT` is asserted on
    // --all-headers below. Checking for `__TEXT` here matched no llvm-objdump
    // this test was ever run against.
    let hdr = llvm_tool("llvm-objdump")
        .args(["--macho", "-h"])
        .arg(&exe)
        .output()
        .unwrap();
    let h = String::from_utf8_lossy(&hdr.stdout);
    assert!(h.contains("__text"), "no __text section:\n{h}");
    let all = llvm_tool("llvm-objdump")
        .args(["--macho", "--all-headers"])
        .arg(&exe)
        .output()
        .unwrap();
    let a = String::from_utf8_lossy(&all.stdout);
    assert!(a.contains("__TEXT"), "no __TEXT segment:\n{a}");
    assert!(a.contains("EXECUTE"), "not MH_EXECUTE:\n{a}");
    assert!(
        a.contains("__PAGEZERO") && a.contains("__LINKEDIT"),
        "segments missing:\n{a}"
    );
    assert!(
        !a.to_lowercase().contains("error"),
        "objdump reported errors:\n{a}"
    );

    // Symbols present with sane addresses.
    let n = nm(&exe);
    assert!(n.contains("__start"), "no _start:\n{n}");
    assert!(n.contains("_g"), "no _g:\n{n}");
}

#[test]
fn arm64_branch_and_page_relocations_resolve() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "p.c",
        "int g=5; static int sq(int x){return x*x;} int _start(void){return sq(6)+g;}",
    );
    let (exe, out) = t.link(&[&o], &["-static"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let disasm = objdump_d(&exe);

    // The BL must target a 4-aligned address inside __text (the `sq` helper):
    // a resolved BRANCH26, not the unrelocated zero displacement.
    let bl = disasm
        .lines()
        .find(|l| l.contains("\tbl\t"))
        .expect("no bl instruction");
    let target = bl
        .rsplit("0x")
        .next()
        .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
        .expect("bl target parse");
    assert!(target >= 0x1_0000_0000, "bl target not relocated: {bl}");
    assert_eq!(target & 3, 0, "bl target not instruction-aligned: {bl}");
}

#[test]
fn arm64_adrp_targets_data_page() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc("p.c", "int g=5; int _start(void){return g;}");
    let (exe, out) = t.link(&[&o], &["-static"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let disasm = objdump_d(&exe);
    let g_addr = sym_addr(&exe, "_g");
    // llvm-objdump annotates the resolved adrp target as "; 0x...."; it must be
    // the page containing _g.
    let adrp = disasm
        .lines()
        .find(|l| l.contains("\tadrp\t"))
        .expect("no adrp");
    let annotated = adrp
        .rsplit("0x")
        .next()
        .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
        .expect("adrp annotation");
    assert_eq!(
        annotated,
        g_addr & !0xfff,
        "adrp page != _g's page ({adrp})"
    );
}

#[test]
fn dylib_exports_and_rebase() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "lib.c",
        "int libglobal=42; long *selfptr=(long*)&libglobal; \
         int libfunc(int x){return x+libglobal;} int libfunc2(int x){return libfunc(x)*2;}",
    );
    let (dylib, out) = t.link_to(
        "libfoo.dylib",
        &[&o],
        &["-dylib", "-install_name", "/usr/lib/libfoo.dylib"],
    );
    assert!(
        out.status.success(),
        "bald -dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Parses as a dynamic library.
    let headers = file_headers(&dylib);
    assert!(
        headers.contains("DynamicLibrary") || headers.contains("DYLIB"),
        "not a dylib:\n{headers}"
    );

    // Every defined external symbol appears in the export trie.
    let e = exports_text(&dylib);
    for sym in ["_libglobal", "_libfunc", "_libfunc2", "_selfptr"] {
        assert!(e.contains(sym), "export {sym} missing:\n{e}");
    }

    // The internal pointer `selfptr` must appear as a rebase.
    let r = fixups_text(&dylib);
    // "pointer" is how the classic dump spells a rebase row; dyld_info says
    // "rebase". Accept either, since the fact under test is that the internal
    // pointer is fixed up at all, not which encoder recorded it.
    assert!(
        r.contains("__DATA") && (r.contains("rebase") || r.contains("pointer")),
        "no rebase for selfptr:\n{r}"
    );
}

#[test]
fn dylib_is_consumable_by_ld64() {
    // The strongest check available without a macOS host: the real Apple
    // linker (ld64.lld) must accept bald's dylib — read its export trie to
    // resolve an imported symbol and record its install name as a dependency.
    if !have_tools() || !have_ld64() {
        eprintln!("skipping: arm64 toolchain or ld64.lld unavailable");
        return;
    }
    let t = Md::new();
    let lib = t.cc("lib.c", "int libfunc(int x){return x+1;}");
    let (dylib, out) = t.link_to(
        "libfoo.dylib",
        &[&lib],
        &["-dylib", "-install_name", "/usr/lib/libfoo.dylib"],
    );
    assert!(
        out.status.success(),
        "bald -dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let client = t.cc(
        "client.c",
        "extern int libfunc(int); int client(int x){return libfunc(x)+1;}",
    );
    let client_dylib = t.path("client.dylib");
    let out = Command::new(ld64())
        .args([
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-dylib",
        ])
        .arg("-o")
        .arg(&client_dylib)
        .arg(&client)
        .arg(&dylib)
        .args([
            "-install_name",
            "/usr/lib/client.dylib",
            "-undefined",
            "dynamic_lookup",
        ])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    // ld64 must not report our exported symbol as undefined.
    assert!(
        !err.contains("undefined symbol: _libfunc"),
        "ld64 could not resolve _libfunc from bald's dylib:\n{err}"
    );
    assert!(client_dylib.exists(), "ld64 produced no output:\n{err}");

    // And it must have recorded bald's install name as a load dependency.
    let p = llvm_tool("llvm-objdump")
        .args(["--macho", "-p"])
        .arg(&client_dylib)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&p.stdout);
    assert!(
        text.contains("/usr/lib/libfoo.dylib"),
        "bald's install_name not recorded by ld64:\n{text}"
    );
}

#[test]
fn dynamic_executable_imports_from_dylib() {
    // Build a dylib with bald, then link an executable against it that both
    // calls a function (→ stub → GOT slot → bind) and reads a data symbol
    // (→ GOT load → bind). Verify the whole import machinery structurally.
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let lib = t.cc("lib.c", "int libfunc(int x){return x+10;} int libdata=77;");
    let (dylib, out) = t.link_to(
        "libfoo.dylib",
        &[&lib],
        &["-dylib", "-install_name", "/usr/lib/libfoo.dylib"],
    );
    assert!(
        out.status.success(),
        "bald -dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let main = t.cc(
        "main.c",
        "extern int libfunc(int); extern int libdata; int main(void){return libfunc(5)+libdata;}",
    );
    let (exe, out) = t.link(&[&main, &dylib], &[]);
    assert!(
        out.status.success(),
        "bald exe: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // An LLVM Mach-O header reader must parse it cleanly.
    let _headers = file_headers(&exe);

    // Load commands: dyld, LC_MAIN, and the dylib dependency.
    let p = llvm_tool("llvm-objdump")
        .args(["--macho", "-p"])
        .arg(&exe)
        .output()
        .unwrap();
    let pt = String::from_utf8_lossy(&p.stdout);
    assert!(pt.contains("LC_MAIN"), "no LC_MAIN:\n{pt}");
    assert!(pt.contains("/usr/lib/dyld"), "no LC_LOAD_DYLINKER:\n{pt}");
    assert!(
        pt.contains("/usr/lib/libfoo.dylib"),
        "no LC_LOAD_DYLIB:\n{pt}"
    );

    // Bind table: both imports bound from libfoo.
    let bt = fixups_text(&exe);
    assert!(
        bt.contains("_libfunc") && bt.contains("_libdata"),
        "binds missing:\n{bt}"
    );
    assert!(
        bt.contains("libfoo"),
        "bind not attributed to libfoo:\n{bt}"
    );

    // The call must be routed through a stub (llvm-objdump annotates it).
    let d = llvm_tool("llvm-objdump")
        .args(["--macho", "-d"])
        .arg(&exe)
        .output()
        .unwrap();
    let dt = String::from_utf8_lossy(&d.stdout);
    assert!(
        dt.contains("symbol stub for: _libfunc"),
        "call not routed via stub:\n{dt}"
    );

    // The stub itself: adrp/ldr/br through the GOT (llvm-objdump resolves it).
    let ds = llvm_tool("llvm-objdump")
        .args(["--macho", "-d", "--section", "__TEXT,__stubs"])
        .arg(&exe)
        .output()
        .unwrap();
    let dst = String::from_utf8_lossy(&ds.stdout);
    assert!(
        dst.contains("adrp") && dst.contains("br\tx16"),
        "stub body wrong:\n{dst}"
    );
}

#[test]
fn unwind_info_generated_from_compact_unwind() {
    // The linker consumes __compact_unwind and emits __unwind_info; llvm's
    // unwind-info dumper validates the format.
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "u.c",
        "int a(int x){return x+1;} int b(int x){int s=0;for(int i=0;i<x;i++)s+=i;return s;} int c(int x){return x*x;}",
    );
    let (dylib, out) = t.link_to(
        "libu.dylib",
        &[&o],
        &["-dylib", "-install_name", "/usr/lib/libu.dylib"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let ui = llvm_tool("llvm-objdump")
        .args(["--macho", "--unwind-info"])
        .arg(&dylib)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&ui.stdout);
    assert!(
        text.contains("Contents of __unwind_info section"),
        "no __unwind_info:\n{text}"
    );
    assert!(
        text.contains("Version:") && text.contains("Second level index"),
        "malformed:\n{text}"
    );
    // Three functions ⇒ at least three second-level entries.
    let entries = text.matches("function offset=").count();
    assert!(
        entries >= 3,
        "expected ≥3 unwind entries, got {entries}:\n{text}"
    );
}

#[test]
fn platform_version_reaches_final_and_relocatable_load_commands() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let object = t.cc("platform.c", "int platform_symbol(void) { return 7; }");
    let requested = ["-platform_version", "ios-simulator", "17.2", "18.1.3"];

    let read_build_version = |path: &Path| -> Option<(u32, u32, u32)> {
        let data = std::fs::read(path).unwrap();
        let ncmds = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
        let mut at = 32usize;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
            let size = u32::from_le_bytes(data[at + 4..at + 8].try_into().unwrap()) as usize;
            if cmd == 0x32 {
                return Some((
                    u32::from_le_bytes(data[at + 8..at + 12].try_into().unwrap()),
                    u32::from_le_bytes(data[at + 12..at + 16].try_into().unwrap()),
                    u32::from_le_bytes(data[at + 16..at + 20].try_into().unwrap()),
                ));
            }
            at += size;
        }
        None
    };

    for (name, mode) in [
        ("platform.dylib", vec!["-dylib"]),
        ("platform.partial.o", vec!["-r"]),
    ] {
        let flags: Vec<&str> = mode.into_iter().chain(requested).collect();
        let (output, result) = t.link_to(name, &[&object], &flags);
        assert!(
            result.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            read_build_version(&output),
            Some((7, (17 << 16) | (2 << 8), (18 << 16) | (1 << 8) | 3))
        );
    }
}

#[test]
fn x86_64_dynamic_executable_imports_from_dylib() {
    // The same import machinery on x86-64: a call routes through a
    // jmpq-*GOT(%rip) stub and a data symbol through a RIP-relative GOT load.
    if !have_tools() {
        eprintln!("skipping: cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let lib = t.cc_for(
        "x86_64-apple-macos11",
        "impl.c",
        "int lib_add(int a,int b){return a+b;} int lib_val=30;",
    );
    let (dylib, out) = t.link_to(
        "libimpl.dylib",
        &[&lib],
        &["-dylib", "-install_name", "/usr/lib/libimpl.dylib"],
    );
    assert!(
        out.status.success(),
        "bald x86_64 -dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let main = t.cc_for(
        "x86_64-apple-macos11",
        "main.c",
        "extern int lib_add(int,int); extern int lib_val; int main(void){return lib_add(2,3)+lib_val;}",
    );
    let (exe, out) = t.link(&[&main, &dylib], &[]);
    assert!(
        out.status.success(),
        "bald x86_64 exe: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // It is an x86-64 Mach-O.
    let headers = file_headers(&exe);
    assert!(
        headers.contains("x86-64") || headers.contains("X86_64"),
        "not x86-64:\n{headers}",
    );

    // Binds attributed to the dylib; the call routes through a stub.
    let bt = fixups_text(&exe);
    assert!(
        bt.contains("_lib_add") && bt.contains("_lib_val") && bt.contains("libimpl"),
        "binds:\n{bt}"
    );
    let d = llvm_tool("llvm-objdump")
        .args(["--macho", "-d"])
        .arg(&exe)
        .output()
        .unwrap();
    let dt = String::from_utf8_lossy(&d.stdout);
    assert!(
        dt.contains("symbol stub for: _lib_add"),
        "call not via stub:\n{dt}"
    );
    assert!(dt.contains("_lib_val"), "data import not resolved:\n{dt}");
}

#[test]
fn dylib_imports_from_another_dylib() {
    // A dylib may reference symbols defined in another dylib: bald must emit
    // the LC_LOAD_DYLIB dependency and a bind for the imported symbol.
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let base = t.cc(
        "base.c",
        "int base_fn(int x){return x+100;} int base_val=7;",
    );
    let (basedylib, out) = t.link_to(
        "libbase.dylib",
        &[&base],
        &["-dylib", "-install_name", "/usr/lib/libbase.dylib"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mid = t.cc(
        "mid.c",
        "extern int base_fn(int); extern int base_val; \
         int mid_fn(int x){return base_fn(x)+base_val;}",
    );
    let (middylib, out) = t.link_to(
        "libmid.dylib",
        &[&mid, &basedylib],
        &["-dylib", "-install_name", "/usr/lib/libmid.dylib"],
    );
    assert!(
        out.status.success(),
        "dylib with imports: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The dependency is recorded and the import is bound to it.
    let p = llvm_tool("llvm-objdump")
        .args(["--macho", "-p"])
        .arg(&middylib)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&p.stdout).contains("/usr/lib/libbase.dylib"),
        "no LC_LOAD_DYLIB"
    );
    let bt = fixups_text(&middylib);
    assert!(
        bt.contains("_base_fn") && bt.contains("libbase"),
        "import not bound:\n{bt}"
    );
}

#[test]
fn cxx_dylib_with_exceptions_binds_personality() {
    // A C++ shared library with try/catch: the personality function must be
    // imported through the GOT and referenced by the unwind info.
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // A minimal C++ runtime stub dylib exporting the exact raw symbol names.
    let rt_s = t.path("rt.s");
    std::fs::write(
        &rt_s,
        ".text\n\
         .globl ___gxx_personality_v0\n___gxx_personality_v0:\n ret\n\
         .globl __Unwind_Resume\n__Unwind_Resume:\n ret\n\
         .globl ___cxa_allocate_exception\n___cxa_allocate_exception:\n ret\n\
         .globl ___cxa_begin_catch\n___cxa_begin_catch:\n ret\n\
         .globl ___cxa_end_catch\n___cxa_end_catch:\n ret\n\
         .globl ___cxa_throw\n___cxa_throw:\n ret\n\
         .data\n.globl __ZTVN10__cxxabiv117__class_type_infoE\n\
         __ZTVN10__cxxabiv117__class_type_infoE:\n .quad 0\n",
    )
    .unwrap();
    let rt_o = t.path("rt.o");
    let ok = Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-c"])
        .arg(&rt_s)
        .arg("-o")
        .arg(&rt_o)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let (rtdylib, out) = t.link_to(
        "librt.dylib",
        &[&rt_o],
        &["-dylib", "-install_name", "/usr/lib/librt.dylib"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The C++ object with a try/catch.
    let src = t.path("exc.cpp");
    std::fs::write(
        &src,
        "struct E{}; int risky(int x){if(x<0)throw E{};return x*2;} \
         int safe(int x){try{return risky(x);}catch(E&){return -1;}}",
    )
    .unwrap();
    let obj = src.with_extension("o");
    let ok = Command::new("clang++")
        .args(["-target", "arm64-apple-macos11", "-O0", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let (dylib, out) = t.link_to(
        "libexc.dylib",
        &[&obj, &rtdylib],
        &["-dylib", "-install_name", "/usr/lib/libexc.dylib"],
    );
    assert!(
        out.status.success(),
        "C++ dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Unwind info carries a personality; the bind ties it to the runtime.
    let ui = llvm_tool("llvm-objdump")
        .args(["--macho", "--unwind-info"])
        .arg(&dylib)
        .output()
        .unwrap();
    let uit = String::from_utf8_lossy(&ui.stdout);
    assert!(
        uit.contains("Number of personality functions in array:  0x1"),
        "no personality:\n{uit}"
    );
    let binds = fixups_text(&dylib);
    assert!(
        binds.contains("___gxx_personality_v0"),
        "personality not bound"
    );
}

#[test]
fn common_symbols_allocated_in_common() {
    // A tentative definition (-fcommon) must be allocated in __common and
    // exported as a real definition — not mistaken for an undefined import.
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let s = t.path("com.c");
    std::fs::write(
        &s,
        "int counter;\nint bump(void){return ++counter;}\nint read_c(void){return counter;}\n",
    )
    .unwrap();
    let o = s.with_extension("o");
    let ok = Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-fcommon", "-O1", "-c"])
        .arg(&s)
        .arg("-o")
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let (dylib, out) = t.link_to(
        "libcom.dylib",
        &[&o],
        &["-dylib", "-install_name", "/usr/lib/libcom.dylib"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Defined in __common and exported; never bound as an import.
    let h = llvm_tool("llvm-objdump")
        .args(["--macho", "-h"])
        .arg(&dylib)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&h.stdout).contains("__common"),
        "no __common section"
    );
    let exports = exports_text(&dylib);
    assert!(exports.contains("_counter"), "_counter not exported");
    let binds = fixups_text(&dylib);
    assert!(
        !binds.contains("_counter"),
        "_counter wrongly bound as import"
    );
}

#[test]
fn thread_local_variables() {
    // A _Thread_local variable: the linker must lay out __thread_data/_vars/
    // _bss, build a __thread_ptrs slot per TLV, bind __tlv_bootstrap, and
    // resolve TLVP relocations to the pointer table.
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // Stub dylib providing dyld's TLV bootstrap thunk.
    let stub = t.path("tlvstub.s");
    std::fs::write(
        &stub,
        ".text\n.globl __tlv_bootstrap\n__tlv_bootstrap:\n ret\n",
    )
    .unwrap();
    let stub_o = t.path("tlvstub.o");
    let ok = Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-c"])
        .arg(&stub)
        .arg("-o")
        .arg(&stub_o)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let (stubdylib, out) = t.link_to(
        "libtlv.dylib",
        &[&stub_o],
        &["-dylib", "-install_name", "/usr/lib/libtlv.dylib"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let o = t.cc(
        "tls.c",
        "_Thread_local int tv = 5; _Thread_local int tb; \
         int get(void){return tv;} void set(int x){tv=x; tb=x*2;}",
    );
    let (dylib, out) = t.link_to(
        "libtls.dylib",
        &[&o, &stubdylib],
        &["-dylib", "-install_name", "/usr/lib/libtls.dylib"],
    );
    assert!(
        out.status.success(),
        "TLS dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The thread-local sections and the pointer table are present.
    let h = llvm_tool("llvm-objdump")
        .args(["--macho", "-h"])
        .arg(&dylib)
        .output()
        .unwrap();
    let ht = String::from_utf8_lossy(&h.stdout);
    for s in [
        "__thread_data",
        "__thread_vars",
        "__thread_ptrs",
        "__thread_bss",
    ] {
        assert!(ht.contains(s), "missing {s}:\n{ht}");
    }
    // The descriptor thunk binds __tlv_bootstrap.
    let binds = fixups_text(&dylib);
    assert!(binds.contains("__tlv_bootstrap"), "thunk not bound");
    // Access goes through the pointer table then the descriptor thunk.
    let d = llvm_tool("llvm-objdump")
        .args(["--macho", "-d"])
        .arg(&dylib)
        .output()
        .unwrap();
    let dt = String::from_utf8_lossy(&d.stdout);
    assert!(dt.contains("blr"), "no thunk call in TLV access:\n{dt}");
}

#[test]
fn adhoc_code_signature_is_well_formed() {
    // The arm64 kernel requires a signature; verify bald embeds a structurally
    // valid ad-hoc LC_CODE_SIGNATURE (SuperBlob + CodeDirectory) whose
    // codeLimit and page-slot count are self-consistent.
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc("p.c", "int g=5; int _start(void){return g;}");
    let (exe, out) = t.link(&[&o], &["-static"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let data = std::fs::read(&exe).unwrap();

    // Walk load commands for LC_CODE_SIGNATURE (0x1d).
    let ncmds = le32(&data, 16);
    let mut off = 32usize;
    let mut sig: Option<(usize, usize)> = None;
    for _ in 0..ncmds {
        let cmd = le32(&data, off);
        let cmdsize = le32(&data, off + 4) as usize;
        if cmd == 0x1d {
            sig = Some((
                le32(&data, off + 8) as usize,
                le32(&data, off + 12) as usize,
            ));
        }
        off += cmdsize;
    }
    let (soff, ssize) = sig.expect("no LC_CODE_SIGNATURE");
    let sb = &data[soff..soff + ssize];
    assert_eq!(be32(sb, 0), 0xfade_0cc0, "SuperBlob magic");
    assert_eq!(be32(sb, 8), 1, "one sub-blob");
    // SuperBlob: magic(0) length(4) count(8), then count BlobIndex records of
    // { type, offset } from byte 12 — so index[0].offset is at 16. Reading 20
    // returned index[1]'s slot, which with one sub-blob is the CodeDirectory's
    // own magic (0xfade0c02 = 4208856066), used as an offset.
    let cd_off = be32(sb, 16) as usize; // blob index [0] offset
    let cd = &sb[cd_off..];
    assert_eq!(be32(cd, 0), 0xfade_0c02, "CodeDirectory magic");
    let flags = be32(cd, 12);
    assert_eq!(flags & 0x2, 0x2, "CS_ADHOC not set");
    let code_limit = be32(cd, 32);
    assert_eq!(code_limit as usize, soff, "codeLimit != signature offset");
    let n_code = be32(cd, 28);
    let expected = (soff as u64).div_ceil(4096) as u32;
    assert_eq!(n_code, expected, "nCodeSlots mismatch");
    // hashType SHA-256, hashSize 32, pageSize log2 12.
    assert_eq!(cd[36], 32, "hashSize");
    assert_eq!(cd[37], 2, "hashType SHA-256");
    assert_eq!(cd[39], 12, "pageSize log2");
}

#[test]
fn arm64_unsigned_pointer_and_cross_object() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let a = t.cc(
        "a.c",
        "extern long target; long *p=&target; extern int bf(int); int _start(void){return bf(3)+(int)*p;}",
    );
    let b = t.cc("b.c", "long target=99; int bf(int x){return x+1;}");
    let (exe, out) = t.link(&[&a, &b], &["-static"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Cross-object symbols resolved.
    let n = nm(&exe);
    assert!(
        n.contains("_bf") && n.contains("_target") && n.contains("_p"),
        "symbols:\n{n}"
    );

    // The pointer word `p` must hold the linked address of `target`.
    let p_addr = sym_addr(&exe, "_p");
    let target_addr = sym_addr(&exe, "_target");
    let dump = llvm_tool("llvm-objdump")
        .args(["--macho", "-s", "--section", "__DATA,__data"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&dump.stdout);
    // Find the row whose address is p_addr and read its first 8 bytes.
    //
    // Match the address NUMERICALLY: llvm-objdump zero-pads it to the
    // pointer width ("0000000100004000"), so a `starts_with` on the
    // unpadded "{p_addr:x}" never matched.
    let row = text
        .lines()
        .find(|l| {
            l.split_whitespace()
                .next()
                .and_then(|a| u64::from_str_radix(a.trim_end_matches(':'), 16).ok())
                == Some(p_addr)
        })
        .unwrap_or_else(|| panic!("no data row at {p_addr:x}:\n{text}"));
    // `--macho -s` prints 32-bit WORDS (each group is a u32 read from the
    // image and formatted), not a raw byte dump — so the groups are already
    // host-order values and must NOT be byte-swapped. The earlier
    // `.swap_bytes()` decoded the byte-dump format that plain `-s` uses.
    let words: Vec<u32> = row
        .split_whitespace()
        .skip(1)
        .take(2)
        .map(|w| u32::from_str_radix(w, 16).unwrap())
        .collect();
    let stored = words[0] as u64 | ((words[1] as u64) << 32);
    assert_eq!(stored, target_addr, "pointer p does not hold &target");
}

#[test]
fn macho_malformed_objects_are_rejected_without_crashing() {
    // The Mach-O parser must reject corrupt input with a clean error, never a
    // panic (exit 101), a signal (SIGSEGV / SIGABRT — including an abort from a
    // huge allocation driven by a bogus size), or a hang. Mutations target the
    // fields a fuzzer found could drive it out of bounds: the header ncmds /
    // sizeofcmds, load-command words, and section header size/offset/reloc/
    // alignment fields.
    if !have_tools() {
        eprintln!("skipping: no arm64-apple cross toolchain");
        return;
    }
    let m = Md::new();
    let obj = m.cc(
        "victim.c",
        "extern int ext(int);\nint data[4];\nint f(int x){ return ext(x) + data[x&3]; }\n",
    );
    let good = std::fs::read(&obj).unwrap();
    assert_eq!(&good[0..4], &[0xcf, 0xfa, 0xed, 0xfe]); // MH_MAGIC_64, little-endian

    let mut variants: Vec<Vec<u8>> = Vec::new();
    for cut in [
        32usize,
        48,
        96,
        good.len() / 2,
        good.len().saturating_sub(4),
    ] {
        if cut < good.len() {
            variants.push(good[..cut].to_vec());
        }
    }
    // Blow up ncmds (off 16), sizeofcmds (off 20), and a sweep of 4-byte words
    // through the load-command region with huge/edge values.
    let edges: [u32; 6] = [0, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_fff0, 0xffff_ffff];
    for &off in &[16usize, 20] {
        for &v in &edges {
            let mut b = good.clone();
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
            variants.push(b);
        }
    }
    for word in 0..40usize {
        let at = 32 + word * 4;
        if at + 4 > good.len() {
            break;
        }
        for &v in &[0xffff_ffffu32, 0x8000_0000, 1] {
            let mut b = good.clone();
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            variants.push(b);
        }
    }

    for (i, v) in variants.iter().enumerate() {
        let p = m.path(&format!("mm{i}.o"));
        std::fs::write(&p, v).unwrap();
        for mode in [&["-arch", "arm64", "-dylib"][..], &["-arch", "arm64"][..]] {
            let out = Command::new(env!("CARGO_BIN_EXE_bald"))
                .arg("--no-fork")
                .arg("-o")
                .arg(m.path(&format!("mm{i}.out")))
                .args(mode)
                .arg(&p)
                .output()
                .expect("run bald");
            let code = out.status.code();
            assert!(
                code.is_some() && code != Some(101),
                "bald crashed on malformed Mach-O variant {i} (mode {mode:?}): status={:?}\nstderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
