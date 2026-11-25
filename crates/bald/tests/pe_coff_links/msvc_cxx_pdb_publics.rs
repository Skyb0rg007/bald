//! Round-11 lld-link audit: MSVC-ABI C++ (clang `*-pc-windows-msvc` objects
//! with vftables, RTTI, EH, thread-safe statics, CFG, PDBs) linked by the
//! lld-link personality and compared with LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, run, tools};
use std::path::PathBuf;
use std::process::Command;

/// Link `args` with the reference lld-link and with bald as lld-link into
/// `<stem>.ref.dll` and `<stem>.bald.dll` (PDBs next to them).
fn link_both(t: &P, stem: &str, args: &[&str]) -> [PathBuf; 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.dll"));
        let output = command.current_dir(t.dir.path()).arg(format!("/out:{}", out.display())).args(args).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        out
    })
}

/// The names of the PDB's `S_PUB32` records.
fn pdb_publics(pdb: &std::path::Path) -> Vec<String> {
    let dump = run(Command::new("llvm-pdbutil").args(["dump", "--publics"]).arg(pdb));
    let mut names: Vec<String> = dump
        .lines()
        .filter(|line| line.contains("S_PUB32"))
        .filter_map(|line| line.split('`').nth(1).map(str::to_owned))
        .collect();
    names.sort();
    names
}

/// Severity: wrong-output. Input: compiler-generated (the weak-default
/// pattern of compiler-rt's Windows sanitizer runtimes and MSVC's CRT:
/// `#pragma comment(linker, "/alternatename:hook=hook_default")`).
/// lld-link resolves an undefined symbol through its `/ALTERNATENAME` by
/// turning it into a defined symbol of its own name at the target's address
/// (`Undefined::resolveWeakAlias` copies the `Defined`), so the alias name is
/// a public of the PDB (and an entry of `/DEBUG:SYMTAB`'s symbol table) next
/// to the target's. bald resolves the references but never materialises the
/// alias name: the PDB has `hook_default` and no `hook` public (the COFF
/// symbol table likewise lacks it), so a debugger or symbol server lookup by
/// the name the program uses (`bp mod!hook`, `SymFromName("hook")`) finds
/// nothing, although the same image exports `hook`.
#[test]
fn alternatename_alias_is_a_pdb_public() {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: clang, llvm-readobj or llvm-pdbutil missing");
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "weak.c",
        r#"
int hook_default(void) { return 5; }
#pragma comment(linker, "/alternatename:hook=hook_default")
int hook(void);
__declspec(dllexport) int call_hook(void) { return hook() + 1; }
"#,
        &["-O1"],
    );
    let object = object.to_str().unwrap().to_owned();
    let images = link_both(&t, "weak", &["/dll", "/noentry", "/debug", &object]);
    let [reference, bald] = images.map(|image| pdb_publics(&image.with_extension("pdb")));
    assert!(reference.iter().any(|name| name == "hook"), "reference publics: {reference:?}");
    assert!(
        bald.iter().any(|name| name == "hook"),
        "bald's PDB has no public for the /ALTERNATENAME alias `hook` (lld-link's has): {bald:?}"
    );
}
