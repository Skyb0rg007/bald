//! Round-21 audit of the lld-link (MSVC-style COFF) personality around the
//! round-20 repairs of member weak defaults and PE export-root order: clang
//! `x86_64-pc-windows-msvc` objects and llvm-lib archives, linked by LLD 23's
//! lld-link and by bald, compared by run output under Wine.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, pe_command, run, tools};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGET: &str = "x86_64-pc-windows-msvc";

fn have(extra: &[&str]) -> bool {
    if !tools() {
        eprintln!("skipping: clang or llvm-readobj missing");
        return false;
    }
    for tool in extra {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// Write `source` as `name` and compile it with clang for x86-64 MSVC.
fn cc(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("clang")
        .arg(format!("--target={TARGET}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Link `args` with the reference lld-link (`ref`) and bald (`bald`) into
/// `<stem>.<who>.exe`, returning each image and the link's output.
fn link_both(t: &P, stem: &str, args: &[&Path]) -> [(PathBuf, Output); 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output =
            command.current_dir(t.dir.path()).arg("/map").arg(format!("/out:{}", out.display())).args(args).output();
        (out, output.unwrap())
    })
}

/// Exit status and standard output of `image` under Wine (or natively).
fn execute(image: &Path) -> Option<(i32, String)> {
    pe_command(image).map(|mut command| {
        let output = command.env("WINEDEBUG", "-all").output().unwrap();
        (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&output.stdout).replace('\r', ""))
    })
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Whether `image`'s code contains `needle` (an `llvm-objdump -d` line part).
fn disassembly_has(image: &Path, needle: &str) -> bool {
    run(Command::new("llvm-objdump").arg("-d").arg(image)).contains(needle)
}

const KERNEL32: &[&str] = &["ExitProcess", "GetStdHandle", "WriteFile"];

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

/// `impl.lib` with one member per letter (archived `f d b e a c`), each
/// defining `impl_<letter>` and a constructor printing `ctor <letter>`.
fn constructor_library(t: &P) -> PathBuf {
    let members: Vec<PathBuf> = ["f", "d", "b", "e", "a", "c"]
        .iter()
        .map(|letter| {
            let source = format!(
                "#pragma section(\".CRT$XCU\",read)\nvoid say(const char*);\n\
                 int impl_{letter}(void) {{ return 1; }}\n\
                 static void ctor(void) {{ say(\"ctor {letter}\"); }}\n\
                 __declspec(allocate(\".CRT$XCU\")) __attribute__((used)) static void (*ctor_ptr)(void) = ctor;\n"
            );
            cc(t, &format!("{letter}.c"), &source, &[])
        })
        .collect();
    let members: Vec<&Path> = members.iter().map(PathBuf::as_path).collect();
    t.llvm_lib("impl.lib", &members)
}

/// The weak-default scenario of round 20's
/// `archive_member_weak_default_keeps_an_earlier_library_out`: `m.obj`
/// calls `f2` and `f3`, `s.lib(s.obj)` defines `f0` returning 77, `w.lib`
/// holds `w.obj` (weak `f0` returning 2, plus `f2` returning 6) and `w2.obj`
/// (`f3` returning `f0() * 10`). Returns (reference, bald) images.
fn weak_default_link(t: &P, w_flags: &[&str], extra: &[&str]) -> [(PathBuf, Output); 2] {
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let m = cc(
        t,
        "m.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int f2(void);\nint f3(void);\n\
         void start(void) { ExitProcess(f2() + f3()); }\n",
        &[],
    );
    let s = cc(t, "s.c", "int f0(void) { return 77; }\n", &[]);
    let w = cc(t, "w.c", "__attribute__((weak)) int f0(void) { return 2; }\nint f2(void) { return 6; }\n", w_flags);
    let w2 = cc(t, "w2.c", "int f0(void);\nint f3(void) { return f0() * 10; }\n", &[]);
    let s_lib = t.llvm_lib("s.lib", &[&s]);
    let w_lib = t.llvm_lib("w.lib", &[&w, &w2]);
    let mut args: Vec<&Path> = vec![
        &m,
        &s_lib,
        &w_lib,
        &kernel32,
        Path::new("/entry:start"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
    ];
    args.extend(extra.iter().map(Path::new));
    link_both(t, "weak", &args)
}

fn assert_weak_default_wins(images: &[(PathBuf, Output); 2]) {
    let [(reference, ref_out), (bald, bald_out)] = images;
    assert!(ref_out.status.success(), "reference: {}", stderr(ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(bald_out));
    let library_f0 = "movl\t$0x4d, %eax";
    assert!(!disassembly_has(reference, library_f0), "the reference leaves s.lib(s.obj) out");
    assert!(!disassembly_has(bald, library_f0), "bald loads s.lib(s.obj) although w.obj's weak f0 shadows it");
    if let (Some(expected), Some(actual)) = (execute(reference), execute(bald)) {
        assert_eq!(expected.0, 26);
        assert_eq!(actual.0, expected.0, "which f0 runs");
    }
}

/// Severity: runtime. Input: compiler-generated (clang C, `-flto` for one
/// archive member: the round-20 weak-default scenario with the member that
/// holds the `__attribute__((weak))` default compiled to bitcode; the same
/// happens with `-flto=thin`, for `aarch64-pc-windows-msvc`, and with
/// clang's MinGW target through `ld.lld -m i386pep`).
/// lld-link adds a bitcode member's weak definition as a defined symbol
/// when the member is loaded, replacing the lazy archive symbol of the same
/// name, so a later native reference finds it and loads nothing:
/// `m.obj s.lib w.lib` with `w.obj` bitcode (weak `f0` = 2, `f2` = 6) and
/// `w2.obj` native (`f3` = `f0() * 10`) leaves `s.obj` out and exits 26.
/// The round-20 repair ("Honor member weak defaults", `weak_ids` of
/// `bald-pe-extract-traverse`) publishes only native COFF weak externals of
/// a loaded member: bald still loads `s.lib(s.obj)` for `w2.obj`'s `f0`, its
/// strong 77 overrides the bitcode default, and the program exits 776 & 255
/// = 8. With `w2.obj` bitcode too, or `w.obj` native, both linkers agree.
/// Likely `crates/bald-pe-extract-traverse/src/lib.rs` (bitcode members'
/// summaries have no `weak_indices`).
#[test]
fn bitcode_member_weak_default_keeps_an_earlier_library_out() {
    if !have(&["llvm-lib", "llvm-dlltool", "llvm-objdump"]) {
        return;
    }
    let t = P::new();
    assert_weak_default_wins(&weak_default_link(&t, &["-flto"], &[]));
}

/// Severity: rejection. Input: compiler-generated (clang C: an executable
/// exporting, by `/EXPORT:f0` or a `/DEF` file, a function of its own static
/// library while an earlier library also provides that name).
/// lld-link resolves `/EXPORT` and `/DEF` names after it has read the
/// inputs (and loaded the members their references need), so an export
/// binds to whatever definition the link already has: `m.obj a.lib b.lib
/// /export:f0`, where `m.obj` calls `g` and `b.lib(b.obj)` defines `g` and
/// `f0` (returning 5) while `a.lib(a.obj)` also defines `f0` (77), never
/// loads `a.obj`, exports `b.obj`'s `f0` and exits 5. bald queues
/// command-line export names as eager roots of the archive walk
/// (`eager.undefined.extend(export_roots)` in `bald-pe-extract-traverse`),
/// so `f0` loads `a.lib(a.obj)` first and the link fails with "duplicate
/// symbol `f0` defined in b.lib(b.obj) and a.lib(a.obj)" (a `/DEF` file
/// listing `f0` fails the same way). When `b.obj`'s `f0` is a
/// weak default (round 20's weak-default scenario plus `/export:f0`) bald
/// links but calls and exports `a.obj`'s 77 (exit 8 instead of 26). A
/// `.drectve` export behaves like lld-link here. With an import library as
/// the earlier provider and `/opt:noref`, bald fails with "duplicate symbol:
/// f0 is defined by an object and an import library" (round-21 lld-link
/// fuzzer seed 20131 reduces to that form; lld-link lets the member's
/// definition replace the import).
#[test]
fn command_line_export_binds_to_the_definition_the_inputs_loaded() {
    if !have(&["llvm-lib", "llvm-dlltool"]) {
        return;
    }
    let t = P::new();
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let m = cc(
        &t,
        "m.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int g(void);\nvoid start(void) { ExitProcess(g()); }\n",
        &[],
    );
    let a = cc(&t, "a.c", "int f0(void) { return 77; }\n", &[]);
    let b = cc(&t, "b.c", "int f0(void) { return 5; }\nint g(void) { return f0(); }\n", &[]);
    let a_lib = t.llvm_lib("a.lib", &[&a]);
    let b_lib = t.llvm_lib("b.lib", &[&b]);
    let args: [&Path; 8] = [
        &m,
        &a_lib,
        &b_lib,
        &kernel32,
        Path::new("/entry:start"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
        Path::new("/export:f0"),
    ];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "export", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald rejects what lld-link links: {}", stderr(&bald_out));
    if let (Some(expected), Some(actual)) = (execute(&reference), execute(&bald)) {
        assert_eq!(expected.0, 5);
        assert_eq!(actual.0, expected.0, "which f0 runs");
    }
}

/// Severity: runtime. Input: compiler-generated (clang C with
/// `#pragma comment(linker, "/alternatename:<name>=impl_<name>")` defaults
/// for six functions whose implementations live in a static library, each
/// member with a `.CRT$XCU` constructor; the command-line `/ALTERNATENAME`
/// spelling behaves the same).
/// lld-link resolves remaining undefined symbols through their alternate
/// names by walking its `alternateNames` map, which is ordered by source
/// name, so the alternate targets' members load (and their constructors run)
/// in that order: `m.obj rt.obj impl.lib` with directives for `c a f b e d`
/// prints `ctor a` ... `ctor f`. bald collects the alternate targets in a hash
/// set (`alternate_roots` in `bald-pe-extract-traverse`,
/// `eager.undefined.extend(alternate_roots.iter())`), so the members load in
/// hash order: f, b, a, c, e, d. Static initializers run in a different
/// order than with lld-link. Likely `crates/bald-pe-extract-traverse/src/lib.rs`.
#[test]
fn alternate_name_targets_load_archive_members_in_source_name_order() {
    if !have(&["llvm-lib", "llvm-dlltool"]) {
        return;
    }
    let t = P::new();
    let kernel32 = t.import_lib("kernel32", KERNEL32).unwrap();
    let rt = cc(&t, "rt.c", RUNTIME, &[]);
    let library = constructor_library(&t);
    let mut main = String::from("void say(const char*);\n");
    for letter in ["c", "a", "f", "b", "e", "d"] {
        main += &format!("int {letter}(void);\n#pragma comment(linker, \"/alternatename:{letter}=impl_{letter}\")\n");
    }
    main += "int pmain(void) { say(\"main\"); return a() + b() + c() + d() + e() + f(); }\n";
    let m = cc(&t, "m.c", &main, &[]);
    let args: [&Path; 7] = [
        &m,
        &rt,
        &library,
        &kernel32,
        Path::new("/entry:mainCRTStartup"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
    ];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "alternate", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    assert_eq!(constructor_order(&reference), "abcdef", "reference constructor pointers");
    assert_eq!(constructor_order(&bald), "abcdef", "bald constructor pointers");
    if let (Some(expected), Some(actual)) = (execute(&reference), execute(&bald)) {
        assert_eq!(expected, (6, "ctor a\nctor b\nctor c\nctor d\nctor e\nctor f\nmain\n".to_owned()));
        assert_eq!(actual, expected, "constructor order of the alternate targets' members");
    }
}

/// Severity: runtime. Input: compiler-generated (clang C: an object whose
/// `#pragma comment(linker, "/export:impl_<x>")` directives export six
/// functions of a static library, each member with a `.CRT$XCU`
/// constructor - the usual way MSVC code exports library functions from a
/// DLL or executable).
/// lld-link resolves exports, from the command line and from `.drectve`
/// sections alike, after the inputs are read, one at a time in the order
/// they were given, so each lazy member loads in export order: directives
/// for `c a f b e d` run the constructors c, a, f, b, e, d (bald agrees when
/// the same names are given as command-line `/EXPORT` options or in a
/// `/DEF` file). bald loads the members of directive exports during the
/// archive scan, in archive symbol-table (name) order, as if they were
/// `/INCLUDE` directives: the constructors run a, b, c, d, e, f. Mixing
/// `/include:` and `/export:` directives shows the same: lld-link loads the
/// includes in symbol order first, then the exports in directive order.
/// Likely `crates/bald-pe-extract-traverse` (directive exports treated as
/// object references instead of deferred export roots).
#[test]
fn directive_exports_load_archive_members_in_directive_order() {
    if !have(&["llvm-lib", "llvm-dlltool"]) {
        return;
    }
    let t = P::new();
    let kernel32 = t.import_lib("kernel32", KERNEL32).unwrap();
    let rt = cc(&t, "rt.c", RUNTIME, &[]);
    let library = constructor_library(&t);
    let mut main = String::from("void say(const char*);\n");
    for letter in ["c", "a", "f", "b", "e", "d"] {
        main += &format!("#pragma comment(linker, \"/export:impl_{letter}\")\n");
    }
    main += "int pmain(void) { say(\"main\"); return 0; }\n";
    let m = cc(&t, "m.c", &main, &[]);
    let args: [&Path; 7] = [
        &m,
        &rt,
        &library,
        &kernel32,
        Path::new("/entry:mainCRTStartup"),
        Path::new("/subsystem:console"),
        Path::new("/nodefaultlib"),
    ];
    let [(reference, ref_out), (bald, bald_out)] = link_both(&t, "directive", &args);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
    assert_eq!(constructor_order(&reference), "cafbed", "reference constructor pointers");
    assert_eq!(constructor_order(&bald), "cafbed", "bald constructor pointers");
    if let (Some(expected), Some(actual)) = (execute(&reference), execute(&bald)) {
        assert_eq!(expected, (0, "ctor c\nctor a\nctor f\nctor b\nctor e\nctor d\nmain\n".to_owned()));
        assert_eq!(actual, expected, "constructor order of the exported members");
    }
}

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(
        || PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"),
        PathBuf::from,
    )
}

/// Compile MinGW C `source` as `name` into `name.o`.
fn mingw_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// Link `args` with GNU ld 2.44 and with bald's GNU PE personality.
fn gnu_link_both(t: &P, stem: &str, args: &[&OsStr]) -> [(PathBuf, Output); 2] {
    let link = t.path("x86_64-w64-mingw32-ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    [(Command::new(gnu_ld()), "ref"), (Command::new(&link), "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output =
            command.env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).arg("-o").arg(&out).output().unwrap();
        (out, output)
    })
}

/// Severity: rejection. Input: compiler-generated (`x86_64-w64-mingw32-gcc
/// -O1`: `extern int counter; int start(void) { return counter; }` against
/// the `--out-implib` import library of a DLL exporting `counter`, the
/// MinGW default for DLL data declared without `__declspec(dllimport)`, as
/// in libtool-built libraries. Real-project form: the default dynamic
/// `x86_64-w64-mingw32-g++ hello.cpp` using `std::cout` fails with bald as
/// the linker, "undefined symbol `_ZSt4cout`", because `std::cout` is
/// auto-imported from `libstdc++-6.dll`'s import library).
/// GNU ld auto-imports the data: the undefined `counter` binds to the
/// import library member that defines `__imp_counter`, the image imports
/// `counter` from `d.dll`, and with `--disable-runtime-pseudo-reloc` the
/// `.refptr.counter` field becomes the import address slot itself, so the
/// program exits 42 under Wine. bald's GNU personality refuses both links:
/// "undefined symbol `counter`" by default, and "invalid auto-import
/// directory size" with `--disable-runtime-pseudo-reloc`. Given the import
/// library's members as plain objects, bald links and runs; `ld.lld -m
/// i386pep` finds the auto-import. The incremental lld-link-style tests in
/// `incremental_pe_auto_import.rs` (`--enable-auto-import` against an
/// archive) also fail with "undefined symbol" on this binary. Likely a
/// regression of "Schedule GNU PE archive members by their actual input
/// scans" (01c31a205): `command_line::roots` in
/// `crates/bald-pe-extract-traverse` now dates every reference of an object
/// after an archive past that archive's scan, and the generated
/// `<auto-import>` object (whose weak `counter` aliases `__imp_counter`) is
/// appended after all inputs, so `__imp_counter` never loads its member.
#[test]
fn gnu_auto_import_of_dll_data_loads_the_import_library_member() {
    for tool in ["x86_64-w64-mingw32-gcc", "llvm-readobj"] {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return;
        }
    }
    if !gnu_ld().exists() {
        eprintln!("skipping: {} missing", gnu_ld().display());
        return;
    }
    let t = P::new();
    let dll = mingw_cc(
        &t,
        "d.c",
        "__declspec(dllexport) int counter = 42;\n\
         int __stdcall DllMainCRTStartup(void *a, unsigned b, void *c) { return 1; }\n",
    );
    run(Command::new(gnu_ld())
        .current_dir(t.dir.path())
        .args(["-shared", "-e", "DllMainCRTStartup", "-o", "d.dll"])
        .arg(&dll)
        .args(["--out-implib", "libd.dll.a"]));
    let user = mingw_cc(&t, "u.c", "extern int counter;\nint start(void) { return counter; }\n");
    let relocator = mingw_cc(&t, "r.c", "void _pei386_runtime_relocator(void) {}\n");
    let common: [&OsStr; 5] = ["-e".as_ref(), "start".as_ref(), user.as_os_str(), "-L.".as_ref(), "-ld".as_ref()];
    let mut default = common.to_vec();
    default.push(relocator.as_os_str());
    let [(reference, ref_out), (bald, bald_out)] = gnu_link_both(&t, "auto", &default);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald rejects what GNU ld links: {}", stderr(&bald_out));
    let imports = |image: &Path| run(Command::new("llvm-readobj").arg("--coff-imports").arg(image));
    assert!(imports(&reference).contains("Symbol: counter"), "the reference auto-imports counter");
    assert!(imports(&bald).contains("Symbol: counter"), "bald's image does not import counter");
    let mut direct = common.to_vec();
    direct.insert(0, "--disable-runtime-pseudo-reloc".as_ref());
    let [(reference, ref_out), (bald, bald_out)] = gnu_link_both(&t, "direct", &direct);
    assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
    assert!(bald_out.status.success(), "bald rejects what GNU ld links: {}", stderr(&bald_out));
    if let (Some(expected), Some(actual)) = (execute(&reference), execute(&bald)) {
        assert_eq!(expected.0, 42);
        assert_eq!(actual.0, expected.0, "the auto-imported value");
    }
}

/// Read the actual `.CRT$XCU` pointer words; the map identifies their
/// functions and archive members without requiring a Windows runner.
fn constructor_order(image: &Path) -> String {
    let bytes = std::fs::read(image).unwrap();
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let coff = u32_at(0x3c) as usize + 4;
    let optional = coff + 20;
    assert_eq!(u16_at(optional), 0x20b, "the fixture is PE32+");
    let image_base = u64_at(optional + 24);
    let sections = optional + u16_at(coff + 16) as usize;
    let file_offset = |address: u64| {
        let rva = address.checked_sub(image_base).unwrap();
        for index in 0..u16_at(coff + 2) as usize {
            let section = sections + index * 40;
            let base = u32_at(section + 12) as u64;
            let length = u32_at(section + 16) as u64;
            if rva >= base && rva - base < length {
                return (u32_at(section + 20) as u64 + rva - base) as usize;
            }
        }
        panic!("constructor pointer address outside initialized PE sections");
    };
    let map = std::fs::read_to_string(image.with_extension("map")).unwrap();
    let rows: Vec<_> = map
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let symbol = *fields.get(1)?;
            if symbol != "ctor" && symbol != "ctor_ptr" {
                return None;
            }
            let address = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            let member = fields.get(3)?.rsplit([':', '/', '\\']).next()?;
            Some((symbol, address, member.chars().next()?))
        })
        .collect();
    let mut slots: Vec<_> = rows.iter().filter(|row| row.0 == "ctor_ptr").map(|row| row.1).collect();
    slots.sort_unstable();
    assert_eq!(slots.len(), 6, "six actual constructor pointer slots");
    slots
        .into_iter()
        .map(|slot| {
            let target = u64_at(file_offset(slot));
            rows.iter().find(|row| row.0 == "ctor" && row.1 == target).expect("pointer names a constructor").2
        })
        .collect()
}
