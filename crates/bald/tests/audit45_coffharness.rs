//! Round-45 COFF differential harness (bald's lld-link and MinGW ld.lld
//! personalities against LLD 23, scratchpad harness/coff, round-45
//! vocabulary: TLS, SEH/C++ EH, GCC objects, compiler COMDATs, root options,
//! resources, PDB): regression tests for the new buckets, each reduced to the
//! bucket's minimal configuration.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, readobj};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

/// Link with `linker` (lld-link) as a console program entered at `mainCRTStartup`.
fn lld_link(linker: &Path, out: &Path, args: &[&str], inputs: &[&Path]) -> Output {
    Command::new(linker)
        .args(["/nologo", "/nodefaultlib", "/subsystem:console", "/entry:mainCRTStartup"])
        .arg(format!("/out:{}", out.display()))
        .args(args)
        .args(inputs)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The `DLL!symbol` rows of an image's import table.
fn imports(image: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut dll = String::new();
    for line in readobj(&["--coff-imports"], image).lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("Name: ") {
            dll = name.to_ascii_lowercase();
        } else if let Some(symbol) = line.strip_prefix("Symbol: ") {
            let symbol = symbol.split(" (").next().unwrap_or(symbol);
            out.push(format!("{dll}!{symbol}"));
        }
    }
    out.sort();
    out
}

/// Severity: wrong-output. Input: compiler-generated (clang `-O1` for
/// `x86_64-pc-windows-msvc`; the program links a plugin DLL's import library
/// and forces the DLL dependency with `/includeoptional:plugin_init`, as
/// MinGW builds do with `-Wl,-u,plugin_init`, which LLD's MinGW driver passes
/// on as `-includeoptional:`; found by the round-45 COFF harness, bucket
/// `IMPORT bald- Import dl_x_D_1!t [mingw.exe ut]` (and `[link.exe incot]`),
/// minimal config `mingw.exe|ut|Mo_x_x_0|dl_x_D_1`).
/// LLD 23 resolves an optional include that is lazy after all inputs are read
/// by loading the archive member that defines it, an import library member
/// included, and makes it a GC root: the image imports `plug.dll!plugin_init`
/// exactly as with `/include:`, so the loader maps the DLL. bald writes the
/// import for `/include:` but drops it for `/includeoptional:` (and MinGW
/// `-u`): the image has no `plug.dll` import, so the DLL the program depends
/// on for its side effects is never loaded (in the harness a DLL whose TLS
/// callback prints at process attach stays silent). `/opt:noref` does not
/// change bald's result, so this is resolution, not GC. Likely the optional-root
/// handling in `crates/bald-pe-extract-types` / the PE resolver not loading
/// import-library members for optional includes.
#[test]
fn lld_optional_include_imports_a_name_only_an_import_library_defines() {
    if !has("clang") || !has("llvm-dlltool") {
        eprintln!("skipping: clang or llvm-dlltool missing");
        return;
    }
    let lld = reference_lld_path(Flavor::LldLink);
    if !lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let (Some(plug), Some(kernel32)) =
        (t.import_lib("plug", &["plugin_init"]), t.import_lib("kernel32", &["ExitProcess"]))
    else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    let main = t.cc(
        "main.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nvoid mainCRTStartup(void) { ExitProcess(0); }\n",
    );
    let bald = bald_as(&t, "lld-link");
    for option in ["/include:plugin_init", "/includeoptional:plugin_init"] {
        let mut tables = Vec::new();
        for (linker, who) in [(&lld, "LLD"), (&bald, "bald")] {
            let image = t.path(&format!("{who}{}.exe", option.len()));
            let output = lld_link(linker, &image, &[option], &[&main, &plug, &kernel32]);
            assert!(output.status.success(), "{option}: {who} links: {}", stderr(&output));
            tables.push(imports(&image));
        }
        assert!(
            tables[0].contains(&"plug.dll!plugin_init".to_string()),
            "{option}: LLD imports plugin_init: {:?}",
            tables[0]
        );
        assert_eq!(tables[1], tables[0], "{option}: bald imports what LLD imports");
    }
}

/// The module names of a PDB (`llvm-pdbutil dump --modules`), the directory
/// prefix `dir` stripped.
fn pdb_modules(pdb: &Path, dir: &Path) -> Vec<String> {
    let output = Command::new("llvm-pdbutil").args(["dump", "--modules"]).arg(pdb).output().unwrap();
    assert!(output.status.success(), "llvm-pdbutil: {}", stderr(&output));
    let prefix = format!("{}/", dir.display());
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_once("| `").map(|(_, rest)| rest.split('`').next().unwrap_or("").to_string()))
        .map(|name| name.replace(&prefix, ""))
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (clang `-O1` for
/// `x86_64-w64-mingw32`, one `-flto` object and a native one, linked by
/// MinGW `ld.lld -m i386pep --pdb=out.pdb`, i.e. `clang -fuse-ld=lld
/// -Wl,--pdb=`; found by the round-45 COFF harness, bucket `PDB bald+ mod
/// b:Vx [mingw.exe pdb]` (every bitcode atom), minimal config
/// `mingw.exe|pdb|Mo_U_w_0|f_V_x_1`).
/// LLD 23 gives the PDB one module per object LTO compiles and none for the
/// bitcode inputs: the native object and `<dir>/out.exe.lto.obj`. bald's MinGW
/// personality still adds an empty module for the bitcode input `a.o` and
/// names the LTO module `<cwd>/<out.exe.lto.obj>`: angle brackets inside the
/// path, which is the current directory's rather than the output's. This is audit41_lldlink's
/// `lld_link_lto_pdb_modules_are_the_lto_objects_lld_names`, repaired for
/// lld-link (the same link through bald's lld-link now matches LLD) but not
/// for the MinGW driver's `--pdb` path. Likely the MinGW driver's PDB
/// request (`crates/bald-pe-driver-load` / `crates/bald-pe-map` `pdb_names`)
/// not taking the repaired lld-link LTO module naming.
#[test]
fn lld_mingw_lto_pdb_modules_are_the_lto_objects_lld_names() {
    if !has("clang") || !has("llvm-pdbutil") {
        eprintln!("skipping: clang or llvm-pdbutil missing");
        return;
    }
    let lld = reference_lld_path(Flavor::LdLld);
    if !lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let mingw = "x86_64-w64-mingw32";
    let bitcode = t.cc_flags(mingw, "a.c", "int f(void) { return 3; }\n", &["-flto"]);
    let native = t.cc_target(mingw, "m.c", "int f(void);\nint start(void) { return f(); }\n");
    let bald = bald_as(&t, "ld.lld");
    let mut lists = Vec::new();
    for (linker, who) in [(&lld, "LLD"), (&bald, "bald")] {
        let dir = t.path(who);
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("out.exe");
        let pdb = dir.join("out.pdb");
        let output = Command::new(linker)
            .args(["-m", "i386pep", "--entry=start", "--subsystem=console", "-o"])
            .arg(&image)
            .arg(format!("--pdb={}", pdb.display()))
            .args([&native, &bitcode])
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(output.status.success(), "{who} links: {}", stderr(&output));
        let modules: Vec<String> = pdb_modules(&pdb, &dir)
            .into_iter()
            .map(|m| m.replace(&format!("{}/", t.dir.path().display()), ""))
            .collect();
        lists.push(modules);
    }
    assert!(
        lists[0].contains(&"out.exe.lto.obj".to_string()) && !lists[0].iter().any(|m| m.ends_with("a.obj")),
        "LLD names the LTO object's module and none for the bitcode input: {:?}",
        lists[0]
    );
    assert_eq!(lists[1], lists[0], "bald's MinGW PDB lists the modules LLD lists");
}
