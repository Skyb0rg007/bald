//! Round-40 sweep of the non-ELF repairs (COFF/MinGW LTO, Mach-O incremental,
//! Wasm exports) against LLD 23: regressions and incomplete repairs.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, run};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory holding a symlink named `name` to bald.
fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Compile `source` (written to `name`) with clang/clang++ for `target`.
fn compile(t: &P, driver: &str, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new(driver)
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// `GuardCFFunctionCount` of an image's load configuration.
fn guard_function_count(image: &Path) -> String {
    let text = run(Command::new("llvm-readobj").arg("--coff-load-config").arg(image));
    text.lines()
        .find_map(|line| line.trim().strip_prefix("GuardCFFunctionCount: "))
        .unwrap_or_else(|| panic!("no GuardCFFunctionCount in {}:\n{text}", image.display()))
        .to_owned()
}

/// Severity: wrong-output. Input: compiler-generated (clang++ `-O1 -flto`
/// with `-Xclang -cfguard` (what `clang-cl /guard:cf` passes) for
/// `x86_64-pc-windows-msvc`: two translation units that include the same
/// header declaring `struct Base { virtual int area(); }` and
/// `struct Square : virtual Base { int area() override; }` and each use a
/// function-local `static Square`, linked by lld-link with `/debug
/// /guard:cf` (a debug build, so `/opt:noref`), a native `main` object and
/// a load-configuration object standing in for the CRT's; found by the
/// round-40 replay of the round-38 COFF mixing fuzzer, MSVC and ARM64 seed
/// 60193, which matched LLD in round 38 and now diverges, reduced by hand).
/// LLD 23 (and LLD 18) internalize the vftables, RTTI and virtual functions
/// the two bitcode modules share once LTO has merged them, so codegen drops
/// the unused `Base::area` and `Base`'s vftable: the image lists 4 CFG
/// valid call targets and the PDB publics hold only the program's own
/// functions. bald keeps every shared vftable/RTTI COMDAT symbol and both
/// virtual functions global through LTO: the image keeps the dead
/// `Base::area`, lists it as a fifth valid indirect-call target in
/// `__guard_fids_table` (so the loader's CFG bitmap admits it), and the PDB
/// publics name `??_7Base@@6B@`, `?area@Base@@UEAAHXZ` and the RTTI
/// descriptors. With one bitcode module, with `-flto=thin`, or for
/// `x86_64-w64-mingw32` (ld.lld), bald matches LLD; `aarch64-pc-windows-msvc`
/// diverges the same way. Likely the lld-link LTO visibility of IR COMDAT
/// symbols two modules define (`crates/bald-pe-driver-lto/src/lto.rs`,
/// `crates/bald-pe-lto-selection`).
#[test]
fn lld_link_full_lto_internalizes_vftables_two_bitcode_modules_share() {
    if !has("clang") || !has("clang++") || !has("llvm-dlltool") || !has("llvm-readobj") {
        eprintln!("skipping: clang, clang++, llvm-dlltool or llvm-readobj missing");
        return;
    }
    let lld_link = reference_lld_path(Flavor::LldLink);
    if !lld_link.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let target = "x86_64-pc-windows-msvc";
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    std::fs::write(
        t.path("shape.h"),
        "struct Base { virtual int area() { return 1; } int x = 1; };\n\
         struct Square : virtual Base { int area() override { return 4; } };\n",
    )
    .unwrap();
    let flags = ["-flto", "-fno-threadsafe-statics", "-Xclang", "-cfguard"];
    let first = compile(
        &t,
        "clang++",
        target,
        "first.cpp",
        "#include \"shape.h\"\nint first() { static Square s; Base *b = &s; return b->area(); }\n",
        &flags,
    );
    let second = compile(
        &t,
        "clang++",
        target,
        "second.cpp",
        "#include \"shape.h\"\nint second() { static Square s; Base *b = &s; return b->area(); }\n",
        &flags,
    );
    let main = compile(
        &t,
        "clang++",
        target,
        "main.cpp",
        "int first(); int second();\n\
         extern \"C\" __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         extern \"C\" void mainCRTStartup() { ExitProcess(first() + second()); }\n",
        &["-Xclang", "-cfguard"],
    );
    // Stand-ins for the C++ runtime's type_info vftable and the CRT's load
    // configuration with its control-flow-guard pointers.
    let runtime = compile(
        &t,
        "clang",
        target,
        "runtime.c",
        "__attribute__((naked)) void guard_dispatch(void) { __asm__(\"jmp *%rax\"); }\n\
         void guard_check(void) {}\n\
         void *__guard_check_icall_fptr = (void *)guard_check;\n\
         void *__guard_dispatch_icall_fptr = (void *)guard_dispatch;\n\
         __asm__(\".section .rdata,\\\"dr\\\"\\n.globl \\\"??_7type_info@@6B@\\\"\\n\\\"??_7type_info@@6B@\\\":\\n.quad 0\\n\");\n\
         __asm__(\".section .rdata$L,\\\"dr\\\"\\n.globl _load_config_used\\n.p2align 3\\n_load_config_used:\\n\"\n\
         \".long 0x100\\n.long 0\\n.short 0,0\\n.long 0,0,0\\n.quad 0,0,0,0,0,0\\n.long 0\\n.short 0,0\\n.quad 0,0,0,0\\n\"\n\
         \".quad __guard_check_icall_fptr\\n.quad __guard_dispatch_icall_fptr\\n.quad __guard_fids_table\\n\"\n\
         \".quad __guard_fids_count\\n.long __guard_flags\\n.short 0,0\\n.long 0,0\\n.quad __guard_iat_table\\n\"\n\
         \".quad __guard_iat_count\\n.quad __guard_longjmp_table\\n.quad __guard_longjmp_count\\n.zero 0x40\\n.text\\n\");\n",
        &[],
    );
    let bald = bald_as(&t, "lld-link");
    let mut counts = Vec::new();
    for (linker, who) in [(&lld_link, "ref"), (&bald, "bald")] {
        let image = t.path(&format!("{who}.exe"));
        let output = Command::new(linker)
            .args(["/nologo", "/nodefaultlib", "/debug", "/guard:cf", "/entry:mainCRTStartup", "/subsystem:console"])
            .arg(format!("/out:{}", image.display()))
            .args([&runtime, &main, &first, &second, &kernel32])
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        counts.push(guard_function_count(&image));
    }
    assert_eq!(counts[0], "4", "LLD lists the four live address-taken functions");
    assert_eq!(counts[1], counts[0], "bald lists the same control-flow-guard valid call targets as LLD");
}
