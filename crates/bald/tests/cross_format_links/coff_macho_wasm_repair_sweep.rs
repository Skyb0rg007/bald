//! Round-8 repair sweep over the PE, Mach-O and wasm findings repaired since
//! round 7: the COFF symbol-table rules of the round-7 lld-link repairs
//! (`$`/`.` named symbols, `__imp_` slots of thunk-only imports) checked on
//! the GNU and ld.lld (MinGW) personalities and on neighbouring symbol kinds.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, has, run};
use std::path::{Path, PathBuf};
use std::process::Command;

/// GNU ld 2.44 for x86_64 MinGW, the GNU personality's reference.
const GNU_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// bald run under `name` (a symlink in the test directory).
fn bald_as(t: &P, name: &str) -> Command {
    let link = t.path(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0");
    command
}

/// Write `source` as `name` and compile it with `compiler` (`-O1 -c`).
fn compile(t: &P, compiler: &[&str], name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new(compiler[0]).args(&compiler[1..]).args(["-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// `llvm-nm` rows of `image` as `(type letter, name)`, sorted.
fn symbols(image: &Path) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = run(Command::new("llvm-nm").arg(image))
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 2).then(|| (fields[fields.len() - 2].to_owned(), fields[fields.len() - 1].to_owned()))
        })
        .collect();
    rows.sort();
    rows
}

fn names(image: &Path) -> Vec<String> {
    symbols(image).into_iter().map(|(_, name)| name).collect()
}

/// Link with the reference LLD (`reference`) or bald under the same name.
fn lld(t: &P, flavor: Flavor, reference: bool) -> Command {
    if reference { reference_lld(flavor) } else { bald_as(t, flavor.name()) }
}

/// Severity: wrong-output. Input: compiler-generated (`x86_64-w64-mingw32-gcc
/// -O1` for any C file that reads an `extern` variable, which gcc addresses
/// through a `.refptr.<name>` pointer, and that defines a
/// `__attribute__((weak))` function, which gcc emits as `.weak.<name>.<other>`
/// behind a weak external).
/// GNU ld 2.44 writes every named symbol of its inputs into the image's COFF
/// symbol table whatever its spelling: `nm` lists `R .refptr.dv` and
/// `T .weak.hook.get` (the only name GNU gives the weak function's code; the
/// weak external itself is written as `U hook`). The round-7 repair
/// (`audit7_lldlink::debug_symtab_keeps_dollar_and_dot_named_symbols`) stopped
/// the lld-link personality from dropping names that start with `.` or `$`,
/// but bald's GNU personality still drops them
/// (`crates/bald-pe-coff-symtab/src/lib.rs`, `symbols`: the `.`/`$` filter now
/// applies exactly when `!referenced_only`, i.e. in GNU mode), so in bald's
/// image the weak function's code at `.text`+0 has no name at all: nm, gdb's
/// `info symbol`/backtraces and addr2line on a build without DWARF show `??`
/// where GNU ld's image says `.weak.hook.get`, and the `.refptr.dv` pointer
/// gdb shows for `x/a` is unnamed. Same on i686 (`.weak._hook._get`).
#[test]
fn gnu_symbol_table_keeps_dot_named_compiler_symbols() {
    if !have(&["x86_64-w64-mingw32-gcc", "llvm-nm"]) {
        return;
    }
    let t = P::new();
    let gcc = ["x86_64-w64-mingw32-gcc"];
    let user = compile(
        &t,
        &gcc,
        "a.c",
        "extern int dv;\n\
         __attribute__((weak)) int hook(int x) { return x + 1; }\n\
         int get(void) { return dv + hook(2); }\n\
         int start(void) { return get(); }\n",
    );
    let data = compile(&t, &gcc, "b.c", "int dv = 4;\n");
    let mut linkers: Vec<(&str, Command)> = vec![("bald", bald_as(&t, "x86_64-w64-mingw32-ld"))];
    if Path::new(GNU_LD).exists() {
        linkers.insert(0, ("gnu", Command::new(GNU_LD)));
    }
    for (linker, mut command) in linkers {
        let image = t.path(&format!("{linker}.exe"));
        run(command.args(["-e", "start", "-o"]).arg(&image).arg(&user).arg(&data));
        let rows = symbols(&image);
        for wanted in [("R", ".refptr.dv"), ("T", ".weak.hook.get")] {
            assert!(
                rows.iter().any(|(kind, name)| kind == wanted.0 && name == wanted.1),
                "{linker}: GNU ld 2.44 lists {wanted:?} in the COFF symbol table: {rows:?}"
            );
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated (clang
/// `__attribute__((weak))` function definitions for `x86_64-w64-mingw32`,
/// `i686-w64-mingw32` and `x86_64-pc-windows-msvc`; gcc's output for MinGW is
/// the same shape).
/// A COFF weak definition is a weak external `hook` (no section) aliasing the
/// defined `.weak.hook.default.start`. LLD 23 resolves the weak external to
/// that definition and its symbol table (ld.lld MinGW mode by default,
/// lld-link with `/DEBUG:SYMTAB`) lists both names at the function: `T hook`
/// and `T .weak.hook.default.start`. bald lists only
/// `.weak.hook.default.start`: the weak external is skipped because its own
/// record has no section, and the resolved definition is never written under
/// the external name (`crates/bald-pe-coff-symtab/src/lib.rs`, `symbols`).
/// So `nm` cannot find `hook`, gdb's `break hook` on an image without DWARF
/// fails, and a backtrace through it names the compiler alias rather than the
/// function.
#[test]
fn lld_symbol_table_names_resolved_weak_externals() {
    if !have(&["clang", "llvm-nm"]) {
        return;
    }
    let t = P::new();
    let source = "__attribute__((weak)) int hook(int x) { return x + 1; }\nint start(void) { return hook(2); }\n";
    for (target, args) in [
        ("x86_64-w64-mingw32", &["-m", "i386pep", "-e", "start"][..]),
        ("i686-w64-mingw32", &["-m", "i386pe", "-e", "_start"][..]),
        ("x86_64-pc-windows-msvc", &["/entry:start", "/subsystem:console", "/nodefaultlib", "/debug:symtab"][..]),
    ] {
        let flag = format!("--target={target}");
        let object = compile(&t, &["clang", &flag], &format!("{target}.c"), source);
        let flavor = if target.ends_with("msvc") { Flavor::LldLink } else { Flavor::LdLld };
        let [reference, bald] = [true, false].map(|reference| {
            let image = t.path(&format!("{target}.{reference}.exe"));
            let mut command = lld(&t, flavor, reference);
            if flavor == Flavor::LldLink {
                command.arg(format!("/out:{}", image.display()));
            } else {
                command.arg("-o").arg(&image);
            }
            run(command.args(args).arg(&object));
            names(&image)
        });
        let weak = if target.starts_with("i686") { "_hook" } else { "hook" };
        assert!(reference.iter().any(|name| name == weak), "{target}: LLD lists {weak}: {reference:?}");
        assert_eq!(bald, reference, "{target}: symbol table names");
    }
}

/// Severity: wrong-output. Input: compiler-generated (clang for
/// `x86_64-w64-mingw32` reading an `extern int dv;` that an import library
/// supplies: MinGW auto-import, the default for DLL data declared without
/// `__declspec(dllimport)`, e.g. in libtool-built libraries).
/// clang reads `dv` through a `.refptr.dv` pointer. LLD 23 (ld.lld MinGW
/// mode, and lld-link `-lldmingw`) replaces that pointer by the import's
/// address-table slot keeping the `.refptr.dv` name, so its symbol table
/// names the slot `R .refptr.dv` and has no `__imp_dv`: LLD writes `__imp_`
/// names only for slots an input names, or for imports with a live jump
/// thunk. bald names the slot `__imp_dv` and drops `.refptr.dv`, so the table
/// differs from LLD's (`nm`: `__imp_dv` instead of `.refptr.dv`; a debugger
/// labels the slot differently). The round-7 repair that adds `__imp_X` for
/// thunk-only imports (`audit7_lldlink::debug_symtab_names_the_slot_of_a_
/// thunk_only_import`) is right for code imports; a data import has no thunk.
/// Same on i686 (`.refptr._dv`) and with lld-link `-lldmingw /debug:symtab`.
/// Likely `crates/bald-pe-coff-symtab/src/lib.rs` (`import_slots` rows) and
/// the auto-import `.refptr` replacement.
#[test]
fn lld_mingw_auto_imported_slot_keeps_the_refptr_name() {
    if !have(&["clang", "llvm-nm", "llvm-dlltool"]) {
        return;
    }
    let t = P::new();
    let def = t.path("foo.def");
    std::fs::write(&def, "LIBRARY foo.dll\nEXPORTS\ndv DATA\n").unwrap();
    let implib = t.path("libfoo.a");
    run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&def).arg("-l").arg(&implib));
    let object = compile(
        &t,
        &["clang", "--target=x86_64-w64-mingw32"],
        "e.c",
        "extern int dv;\nint start(void) { return dv; }\n",
    );
    let [reference, bald] = [true, false].map(|reference| {
        let image = t.path(&format!("e.{reference}.exe"));
        run(lld(&t, Flavor::LdLld, reference)
            .args(["-m", "i386pep", "-e", "start", "-o"])
            .arg(&image)
            .arg(&object)
            .arg(&implib));
        names(&image)
    });
    assert_eq!(reference, [".refptr.dv", "start"], "LLD symbol table");
    assert_eq!(bald, reference, "symbol table names");
}
