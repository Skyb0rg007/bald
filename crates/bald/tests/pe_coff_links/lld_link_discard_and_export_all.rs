//! `/discard-section` and `/export-all-symbols` in lld-link mode, against the
//! reference lld-link.

use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use std::path::PathBuf;
use std::process::Output;

const CONSOLE: [&str; 3] = ["/nodefaultlib", "/entry:mainCRTStartup", "/subsystem:console"];

/// Compile C `text` for `target` at -O1 into `<name>.o`.
pub(crate) fn compile(f: &Fixture, name: &str, text: &str, target: &str, flags: &[&str]) -> PathBuf {
    std::fs::write(f.path(&format!("{name}.c")), text).unwrap();
    let object = format!("{name}.o");
    let source = format!("{name}.c");
    let target = format!("--target={target}");
    f.tool("clang", &[&[target.as_str(), "-O1", "-c", &source, "-o", &object][..], flags].concat());
    f.path(&object)
}

/// `linker /out:out.exe <flags> <inputs>`.
pub(crate) fn lld_link(f: &Fixture, linker: Linker, inputs: &[&PathBuf], flags: &[&str]) -> Output {
    f.command(linker).arg(format!("/out:{}", f.path("out.exe").display())).args(flags).args(inputs).output().unwrap()
}

fn ok(f: &Fixture, linker: Linker, inputs: &[&PathBuf], flags: &[&str]) -> Image {
    let output = lld_link(f, linker, inputs, flags);
    assert!(output.status.success(), "{linker:?} {flags:?}: {}", String::from_utf8_lossy(&output.stderr));
    Image::read(&f.path("out.exe"))
}

fn fails(f: &Fixture, linker: Linker, inputs: &[&PathBuf], flags: &[&str], symbol: &str) {
    let output = lld_link(f, linker, inputs, flags);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{linker:?} {flags:?} linked");
    assert!(stderr.contains(symbol), "{linker:?} {flags:?}: {stderr}");
}

/// LLD 23 crashes when a live relocation targets its discarded COMDAT, so
/// only bald links that reference; it must diagnose it.
#[test]
fn discarded_comdat_has_no_leader() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let object = compile(
        &f,
        "discard",
        "const char tbl[]=\"abc\"; int mainCRTStartup(void){return 7;}",
        "x86_64-pc-windows-msvc",
        &["-fdata-sections"],
    );
    let flags = [&CONSOLE[..], &["/discard-section:.rdata"]].concat();
    for linker in LINKERS {
        assert!(ok(&f, linker, &[&object], &flags).find(b".rdata").is_none(), "{linker:?}");
    }
    let user = f.cc("reference", ".data\n.quad tbl\n", Arch::X64);
    fails(&f, Linker::Bald, &[&object, &user], &flags, "tbl");
}

#[test]
fn plain_discard_keeps_the_undefined_global_policy() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let object = compile(
        &f,
        "plain-discard",
        "#pragma section(\".abc\",read)\n__declspec(allocate(\".abc\")) const int unused=4;\
         int mainCRTStartup(void){return 3;}",
        "x86_64-pc-windows-msvc",
        &[],
    );
    for linker in LINKERS {
        fails(&f, linker, &[&object], &[&CONSOLE[..], &["/discard-section:.abc"]].concat(), "unused");
    }
}

#[test]
fn export_all_symbols_requires_mingw_in_either_option_order() {
    if !available(&["llvm-readobj"]) {
        return;
    }
    let f = Fixture::new();
    let object = compile(
        &f,
        "exports",
        "__declspec(dllexport) int api(void){return 3;} int helper(void){return 4;} \
         int mainCRTStartup(void){return 0;}",
        "x86_64-pc-windows-msvc",
        &[],
    );
    for extra in
        [&["/export-all-symbols"][..], &["/export-all-symbols", "/lldmingw"], &["/lldmingw", "/export-all-symbols"]]
    {
        for linker in LINKERS {
            ok(&f, linker, &[&object], &[&CONSOLE[..], extra].concat());
            let out = f.path("out.exe");
            let exports = f.tool("llvm-readobj", &["--coff-exports".as_ref(), out.as_os_str()]);
            let exports = String::from_utf8_lossy(&exports.stdout);
            assert_eq!(exports.contains("Name: helper"), extra.contains(&"/lldmingw"), "{linker:?} {extra:?}");
        }
    }
}
