//! Round-41 broad lld-link (MSVC-target COFF) audit against LLD 23:
//! control-flow-guard tables, delay-load imports and PDB module names.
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

/// Compile C `source` (written to `name`) with clang for x86-64 MSVC.
fn compile(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("clang")
        .arg("--target=x86_64-pc-windows-msvc")
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// The CRT's load configuration with its control-flow-guard pointers.
const LOAD_CONFIG: &str = "__attribute__((naked)) void guard_dispatch(void) { __asm__(\"jmp *%rax\"); }\n\
     void guard_check(void) {}\n\
     void *__guard_check_icall_fptr = (void *)guard_check;\n\
     void *__guard_dispatch_icall_fptr = (void *)guard_dispatch;\n\
     __asm__(\".section .rdata$L,\\\"dr\\\"\\n.globl _load_config_used\\n.p2align 3\\n_load_config_used:\\n\"\n\
     \".long 0x100\\n.long 0\\n.short 0,0\\n.long 0,0,0\\n.quad 0,0,0,0,0,0\\n.long 0\\n.short 0,0\\n.quad 0,0,0,0\\n\"\n\
     \".quad __guard_check_icall_fptr\\n.quad __guard_dispatch_icall_fptr\\n.quad __guard_fids_table\\n\"\n\
     \".quad __guard_fids_count\\n.long __guard_flags\\n.short 0,0\\n.long 0,0\\n.quad __guard_iat_table\\n\"\n\
     \".quad __guard_iat_count\\n.quad __guard_longjmp_table\\n.quad __guard_longjmp_count\\n.zero 0x40\\n.text\\n\");\n";

/// The `GuardFidTable` addresses of an image's load configuration.
fn guard_fids(image: &Path) -> Vec<u64> {
    let text = run(Command::new("llvm-readobj").arg("--coff-load-config").arg(image));
    let table = text.split("GuardFidTable [").nth(1).unwrap_or_else(|| panic!("no GuardFidTable:\n{text}"));
    table
        .lines()
        .map(str::trim)
        .take_while(|line| !line.starts_with(']'))
        .filter_map(|line| line.split_whitespace().next())
        .filter_map(|word| u64::from_str_radix(word.trim_start_matches("0x"), 16).ok())
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (clang `-O1 -Xclang
/// -cfguard`, what `clang-cl /guard:cf` passes, for `x86_64-pc-windows-msvc`:
/// a program that stores the addresses of two `__declspec(dllimport)`
/// functions of a DLL it links with `/guard:cf /delayload:mylib.dll`, as
/// Chromium-style builds do; found by the round-41 lld-link option sweep).
/// LLD 23 (and LLD 18) give every chunk an address-taken function lives in
/// at least 16-byte alignment under `/guard:cf`, the delay-load thunks the
/// delay-import address slots initially point at included, so each
/// `__guard_fids_table` entry starts a 16-byte block and the loader's CFG
/// bitmap admits exactly those addresses. bald aligns object code that way
/// but packs the delay-load thunks back to back after the import thunks:
/// their GuardFidTable entries are not 16-byte aligned (e.g. `+0x6`,
/// `+0x12` past a block start), which Windows can only express by marking
/// the whole 16-byte blocks valid, so mid-instruction addresses there become
/// valid indirect-call targets. Likely the delay-load thunk chunks' alignment
/// (`crates/bald-pe-write-prepare`, the delay-import synthetics) missing the
/// guard alignment `crates/bald-pe-section-placement` gives object sections.
#[test]
fn lld_link_guard_cf_aligns_address_taken_delay_load_thunks() {
    if !has("clang") || !has("llvm-dlltool") || !has("llvm-readobj") {
        eprintln!("skipping: clang, llvm-dlltool or llvm-readobj missing");
        return;
    }
    let lld_link = reference_lld_path(Flavor::LldLink);
    if !lld_link.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let (Some(kernel32), Some(mylib)) = (
        t.import_lib("kernel32", &["ExitProcess", "LoadLibraryA", "GetProcAddress"]),
        t.import_lib("mylib", &["f1", "f2", "f3"]),
    ) else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    let main = compile(
        &t,
        "main.c",
        "__declspec(dllimport) int f1(void); __declspec(dllimport) int f2(void); int f3(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int (*volatile p1)(void) = f1;\n\
         int (*volatile p2)(void);\n\
         void mainCRTStartup(void) { p2 = f2; ExitProcess(p1() + p2() + f3()); }\n",
        &["-Xclang", "-cfguard"],
    );
    let runtime = compile(
        &t,
        "runtime.c",
        &format!("{LOAD_CONFIG}void *__delayLoadHelper2(const void *d, void **slot) {{ (void)d; return *slot; }}\n"),
        &[],
    );
    let bald = bald_as(&t, "lld-link");
    let mut tables = Vec::new();
    for (linker, who) in [(&lld_link, "ref"), (&bald, "bald")] {
        let image = t.path(&format!("{who}.exe"));
        let output = Command::new(linker)
            .args(["/nologo", "/nodefaultlib", "/guard:cf", "/delayload:mylib.dll"])
            .args(["/entry:mainCRTStartup", "/subsystem:console"])
            .arg(format!("/out:{}", image.display()))
            .args([&runtime, &main, &mylib, &kernel32])
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        tables.push(guard_fids(&image));
    }
    let misaligned =
        |table: &[u64]| table.iter().filter(|&&a| a % 16 != 0).map(|a| format!("{a:#x}")).collect::<Vec<_>>();
    assert_eq!(tables[0].len(), tables[1].len(), "both list the same number of valid call targets: {tables:x?}");
    assert!(misaligned(&tables[0]).is_empty(), "LLD aligns every valid call target: {:x?}", tables[0]);
    assert!(
        misaligned(&tables[1]).is_empty(),
        "bald's GuardFidTable lists delay-load thunks that are not 16-byte aligned: {:?} (all {:x?})",
        misaligned(&tables[1]),
        tables[1]
    );
}

/// Severity: wrong-output. Input: compiler-generated (clang `-g -gcodeview`
/// for `x86_64-pc-windows-msvc`; an object and an import library named
/// `../main.o` and `../lib/kernel32.lib` from a build directory, as a
/// hand-written makefile or a `/libpath:..\lib` search produces; found by
/// the round-41 lld-link PDB sweep with llvm-pdbutil).
/// LLD 23 (and LLD 18) make a relative input path absolute for the PDB with
/// pdbMakeAbsolute(): joined to the working directory and with `.` and `..`
/// removed (`remove_dots`), so the DBI module and object names read
/// `/work/main.o` and `/work/lib/kernel32.lib`. bald joins the working
/// directory with `std::path::absolute`, which keeps `..` on POSIX: the
/// modules are named `/work/build/../main.o` and the import modules'
/// objects `/work/build/../lib/kernel32.lib`, so debuggers and DIA name the
/// compilands differently from lld-link's PDB. With `/PDBSOURCEPATH` bald
/// already removes the dots. Likely `pdb_names` in `crates/bald-pe-map`
/// (and the `library` closure in `crates/bald-pe-image-metadata`).
#[test]
fn lld_link_pdb_module_names_resolve_parent_directory_components() {
    if !has("clang") || !has("llvm-dlltool") || !has("llvm-pdbutil") {
        eprintln!("skipping: clang, llvm-dlltool or llvm-pdbutil missing");
        return;
    }
    let lld_link = reference_lld_path(Flavor::LldLink);
    if !lld_link.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    std::fs::create_dir_all(t.path("lib")).unwrap();
    std::fs::rename(&kernel32, t.path("lib/kernel32.lib")).unwrap();
    compile(
        &t,
        "main.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(0); }\n",
        &["-g", "-gcodeview"],
    );
    let build = t.path("build");
    std::fs::create_dir_all(&build).unwrap();
    let bald = bald_as(&t, "lld-link");
    let mut names = Vec::new();
    for (linker, who) in [(&lld_link, "ref"), (&bald, "bald")] {
        let output = Command::new(linker)
            .current_dir(&build)
            .args(["/nologo", "/nodefaultlib", "/debug", "/entry:mainCRTStartup", "/subsystem:console"])
            .arg(format!("/out:{who}.exe"))
            .args(["../main.o", "../lib/kernel32.lib"])
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        let modules =
            run(Command::new("llvm-pdbutil").args(["dump", "--modules"]).arg(build.join(format!("{who}.pdb"))));
        let lines: Vec<String> = modules
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("Mod ") || line.starts_with("Obj: "))
            .map(|line| line.split_once('|').map_or(line, |(_, name)| name.trim()).to_owned())
            .collect();
        names.push(lines);
    }
    assert!(names[0].iter().all(|name| !name.contains("/../")), "LLD removes `..`: {:#?}", names[0]);
    assert!(names[0].iter().any(|name| name.ends_with("/lib/kernel32.lib`:")), "{:#?}", names[0]);
    assert_eq!(names[1], names[0], "bald names the PDB modules and objects as LLD does");
}

/// Severity: wrong-output. Input: compiler-generated (clang `-O1 -flto -g
/// -gcodeview` for `x86_64-pc-windows-msvc`, two bitcode translation units
/// and a native one, linked `/debug`; found by the round-41 lld-link PDB
/// sweep with llvm-pdbutil).
/// LLD 23 (and LLD 18) give the PDB one module per object LTO compiles and
/// none for the bitcode inputs themselves: full LTO adds a single module
/// named for the absolute path `<dir>/out.exe.lto.obj` (ThinLTO one per
/// input, `out.exe.lto.<input>.obj`). bald adds an extra, empty module (just
/// an `S_OBJNAME`) for every bitcode input and names the LTO object's module
/// `<dir>/<out.exe.lto.obj>`, angle brackets inside the path (ThinLTO
/// `<out.exe.lto.1.obj>` ...), so DIA and debuggers list compilands
/// lld-link's PDB does not have, under names no file has. Likely the PE PDB
/// module list for LTO inputs (`crates/bald-pe-map`'s `pdb_names`, the LTO
/// object's `<...lto.obj>` name from `crates/bald-pe-driver-load`).
#[test]
fn lld_link_lto_pdb_modules_are_the_lto_objects_lld_names() {
    if !has("clang") || !has("llvm-dlltool") || !has("llvm-pdbutil") {
        eprintln!("skipping: clang, llvm-dlltool or llvm-pdbutil missing");
        return;
    }
    let lld_link = reference_lld_path(Flavor::LldLink);
    if !lld_link.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    let flags = ["-g", "-gcodeview", "-flto"];
    let first = compile(&t, "first.c", "int first(int x) { return x * 3; }\n", &flags);
    let second = compile(&t, "second.c", "int second(int x) { return x + 7; }\n", &flags);
    let main = compile(
        &t,
        "main.c",
        "int first(int); int second(int);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(first(1) + second(2)); }\n",
        &["-g", "-gcodeview"],
    );
    let bald = bald_as(&t, "lld-link");
    let mut names = Vec::new();
    for (linker, who) in [(&lld_link, "ref"), (&bald, "bald")] {
        let dir = t.path(who);
        std::fs::create_dir_all(&dir).unwrap();
        let output = Command::new(linker)
            .current_dir(&dir)
            .args(["/nologo", "/nodefaultlib", "/debug", "/entry:mainCRTStartup", "/subsystem:console"])
            .arg("/out:out.exe")
            .args([&main, &first, &second, &kernel32])
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        let modules = run(Command::new("llvm-pdbutil").args(["dump", "--modules"]).arg(dir.join("out.pdb")));
        // Linkers may record the lexical TMPDIR path or resolve its symlinks.
        // Remove only these exact build roots, leaving every module name intact.
        let base = t.path("");
        let roots = [dir.clone(), dir.canonicalize().unwrap(), base.clone(), base.canonicalize().unwrap()];
        let prefixes: Vec<_> =
            roots.iter().map(|root| format!("{}/", root.display().to_string().trim_end_matches('/'))).collect();
        let lines: Vec<String> = modules
            .lines()
            .map(str::trim)
            .filter_map(|line| line.strip_prefix("Mod ").and_then(|rest| rest.split_once('|')))
            .map(|(_, name)| {
                let name = name.trim();
                let (quote, path) = name.strip_prefix('`').map_or(("", name), |path| ("`", path));
                let relative = prefixes.iter().find_map(|prefix| path.strip_prefix(prefix.as_str())).unwrap_or(path);
                format!("{quote}{relative}")
            })
            .collect();
        names.push(lines);
    }
    assert!(names[0].iter().any(|name| name == "`out.exe.lto.obj`:"), "LLD's LTO object module: {:#?}", names[0]);
    assert_eq!(names[1], names[0], "bald's PDB modules are the ones LLD writes");
}
