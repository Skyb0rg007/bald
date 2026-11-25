#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, readobj, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn linkers(t: &P) -> [(Command, &'static str); 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")]
}

/// Link `args` with both linkers into `<stem>.<linker>.exe`.
fn link_both(t: &P, stem: &str, args: &[&str]) -> [PathBuf; 2] {
    linkers(t).map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output = command.current_dir(t.dir.path()).arg(format!("/out:{}", out.display())).args(args).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        out
    })
}

/// Write `source` as `name` and compile it with clang for `target`.
fn cc(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    let driver = if name.ends_with(".cpp") { "clang++" } else { "clang" };
    run(Command::new(driver)
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// An x64 import library for `dll` with `exports`, from llvm-dlltool.
fn implib(t: &P, dll: &str, exports: &[&str]) -> PathBuf {
    let def = t.path(&format!("{dll}.def"));
    std::fs::write(&def, format!("LIBRARY {dll}\nEXPORTS\n{}\n", exports.join("\n"))).unwrap();
    let lib = t.path(&format!("{dll}.lib"));
    run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&def).arg("-l").arg(&lib));
    lib
}

/// The image's symbol-table names (`llvm-nm`), sorted.
fn symtab_names(image: &Path) -> Vec<String> {
    let mut names: Vec<String> = run(Command::new("llvm-nm").arg(image))
        .lines()
        .filter_map(|line| line.split_whitespace().last().map(str::to_owned))
        .collect();
    names.sort();
    names
}

/// lld-link numbers each DLL when the first import member naming it is loaded
/// (`config.dllOrder`, set in `ImportFile::parse`) and emits the import
/// descriptors in that order; archive members are loaded from a FIFO queue, so
/// a member an archive member pulls in is loaded after the members already
/// queued by later archives. `m.obj A.lib kernel32.lib`, where `m.obj` calls
/// `a_func` and `ExitProcess` and `A.lib`'s `a.obj` imports `ProcessPrng` from
/// an import member in `A.lib` itself (as every rustc rlib carries its
/// raw-dylib imports), loads kernel32's member before bcryptprimitives': LLD
/// lists kernel32.dll first. The import directory is the loader's DLL load and
/// initialisation order.
#[test]
fn import_descriptors_follow_lld_link_member_load_order() {
    if !have(&["llvm-dlltool", "llvm-lib"]) {
        return;
    }
    let t = P::new();
    let target = "x86_64-pc-windows-msvc";
    let bcrypt = implib(&t, "bcryptprimitives.dll", &["ProcessPrng"]);
    let kernel32 = implib(&t, "kernel32.dll", &["ExitProcess"]);
    let a = cc(
        &t,
        target,
        "a.c",
        "__declspec(dllimport) int __stdcall ProcessPrng(void *, unsigned long long);\n\
         int a_func(void) { char b[4]; return ProcessPrng(b, 4); }\n",
        &[],
    );
    let archive = t.path("A.lib");
    run(Command::new("llvm-lib").arg(format!("/out:{}", archive.display())).arg(&a).arg(&bcrypt));
    let m = cc(
        &t,
        target,
        "m.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int a_func(void);\n\
         void start(void) { ExitProcess(a_func()); }\n",
        &[],
    );
    let args = [
        m.to_str().unwrap(),
        archive.to_str().unwrap(),
        kernel32.to_str().unwrap(),
        "/entry:start",
        "/subsystem:console",
        "/nodefaultlib",
    ];
    let [reference, bald] = link_both(&t, "order", &args).map(|image| {
        readobj(&["--coff-imports"], &image)
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
            .collect::<Vec<_>>()
    });
    assert_eq!(reference, ["kernel32.dll", "bcryptprimitives.dll"]);
    assert_eq!(bald, reference, "import descriptor order");
}

#[test]
fn debug_symtab_names_the_slot_of_a_thunk_only_import() {
    if !have(&["llvm-dlltool", "llvm-nm"]) {
        return;
    }
    let t = P::new();
    let kernel32 = implib(&t, "kernel32.dll", &["ExitProcess", "GetStdHandle"]);
    let object = cc(
        &t,
        "x86_64-pc-windows-msvc",
        "c.c",
        "void __stdcall ExitProcess(unsigned);\n\
         __declspec(dllimport) void *__stdcall GetStdHandle(unsigned);\n\
         void start(void) { GetStdHandle(1); ExitProcess(0); }\n",
        &[],
    );
    let args = [
        object.to_str().unwrap(),
        kernel32.to_str().unwrap(),
        "/entry:start",
        "/subsystem:console",
        "/nodefaultlib",
        "/debug:symtab",
    ];
    let [reference, bald] = link_both(&t, "slots", &args).map(|image| symtab_names(&image));
    assert!(reference.iter().any(|name| name == "__imp_ExitProcess"), "{reference:?}");
    assert_eq!(bald, reference, "symbol table names");
}

/// lld-link's /DEBUG:SYMTAB writes every live defined symbol of each object
/// except section definitions and IMAGE_SYM_CLASS_LABEL symbols, whatever its
/// name.
#[test]
fn debug_symtab_keeps_dollar_and_dot_named_symbols() {
    if !have(&["llvm-mc", "llvm-nm"]) {
        return;
    }
    let t = P::new();
    let target = "x86_64-pc-windows-msvc";
    let eh = cc(
        &t,
        target,
        "e.cpp",
        "struct G { ~G(); };\n\
         void may_throw(int);\n\
         int f(int x) { G g; try { may_throw(x); } catch (int e) { return e; } return 0; }\n\
         extern \"C\" int start() { return f(3); }\n",
        &["-fexceptions", "-fcxx-exceptions"],
    );
    let stubs = t.assemble(
        "stubs",
        target,
        ".text\n\
         .globl \"??1G@@QEAA@XZ\"\n\"??1G@@QEAA@XZ\": ret\n\
         .globl \"?may_throw@@YAXH@Z\"\n\"?may_throw@@YAXH@Z\": ret\n\
         .globl __CxxFrameHandler3\n__CxxFrameHandler3: ret\n\
         .section .rdata,\"dr\"\n\
         .globl \"??_7type_info@@6B@\"\n\"??_7type_info@@6B@\": .quad 0\n",
    );
    let args = [
        eh.to_str().unwrap(),
        stubs.to_str().unwrap(),
        "/entry:start",
        "/subsystem:console",
        "/nodefaultlib",
        "/debug:symtab",
    ];
    let [reference, bald] = link_both(&t, "eh", &args).map(|image| symtab_names(&image));
    assert!(reference.iter().any(|name| name == "$cppxdata$?f@@YAHH@Z"), "{reference:?}");
    assert_eq!(bald, reference, "symbol table names");
}

/// An x64 `_load_config_used` with the CFG fields lld-link fills in.
const LOAD_CONFIG: &str = r#"
.data
.p2align 3
.globl __security_cookie
__security_cookie: .quad 0x2B992DDFA232
.globl __guard_check_icall_fptr
__guard_check_icall_fptr: .quad chk
.globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr: .quad dsp
.text
chk: ret
dsp: jmpq *%rax
.section .rdata,"dr"
.globl _load_config_used
.p2align 3
_load_config_used:
.long 0x140
.long 0
.short 0,0
.long 0,0,0
.quad 0,0,0,0,0,0
.long 0
.short 0,0
.quad 0
.quad __security_cookie
.quad 0,0
.quad __guard_check_icall_fptr
.quad __guard_dispatch_icall_fptr
.quad __guard_fids_table
.quad __guard_fids_count
.long __guard_flags
.short 0,0
.long 0,0
.quad __guard_iat_table, __guard_iat_count
.quad __guard_longjmp_table, __guard_longjmp_count
.quad 0,0
.long 0,0,0,0
.quad 0,0
.quad __guard_eh_cont_table, __guard_eh_cont_count
.fill 0x140-(.-_load_config_used),1,0
"#;

/// For an object without `.gfids$y` (no `@feat.00` CFG bit) lld-link takes the
/// targets of the relocations in its live section chunks as address taken
/// (`markSymbolsWithRelocations`); a section ICF folded into another is no
/// longer live, so its relocations add nothing.
#[test]
fn guard_cf_ignores_icf_folded_sections_of_uninstrumented_objects() {
    if !have(&["llvm-mc"]) {
        return;
    }
    let t = P::new();
    let target = "x86_64-pc-windows-msvc";
    let library = cc(
        &t,
        target,
        "lib.c",
        "__declspec(noinline) int helper(int x) { return x * 7 + 3; }\n\
         __declspec(noinline) int wrap2(int x) { return helper(x) + 1; }\n",
        &["-ffunction-sections"],
    );
    let main = cc(
        &t,
        target,
        "main.c",
        "int helper(int);\nint wrap2(int);\n\
         __declspec(noinline) int wrap(int x) { return helper(x) + 1; }\n\
         int start(void) { return wrap(5) + wrap2(6); }\n",
        &["-ffunction-sections", "-Xclang", "-cfguard"],
    );
    let config = t.assemble("lc", target, LOAD_CONFIG);
    let args = [
        main.to_str().unwrap(),
        library.to_str().unwrap(),
        config.to_str().unwrap(),
        "/entry:start",
        "/subsystem:console",
        "/nodefaultlib",
        "/guard:cf",
        "/opt:ref,icf",
    ];
    let [reference, bald] = link_both(&t, "cfg", &args).map(|image| {
        let dump = readobj(&["--coff-load-config"], &image);
        let table = dump.split("GuardFidTable [").nth(1).unwrap_or_default();
        let table = table.split(']').next().unwrap_or_default();
        table.split_whitespace().map(str::to_owned).collect::<Vec<_>>()
    });
    // Only the entry point: `helper` is called directly everywhere.
    assert_eq!(reference.len(), 1, "{reference:?}");
    assert_eq!(bald.len(), reference.len(), "GuardCFFunctionTable: bald {bald:?}, LLD {reference:?}");
}
