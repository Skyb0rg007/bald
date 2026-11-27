//! A patch that appends a module's types again leaves each type with one
//! declaration line in the PDB: its old `LF_UDT_SRC_LINE` names no type.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, tools};
use std::process::Command;

#[test]
fn a_patched_pdb_gives_each_type_one_declaration_line() {
    if !tools() || Command::new("llvm-pdbutil").arg("--version").output().is_err() {
        return;
    }
    let t = P::new();
    let source = |first: &str| {
        format!(
            "__declspec(noinline) int first(int x) {{\n{first}  return x + 1;\n}}\nstruct Cfg {{ int a; int b; }};\n\
             __declspec(noinline) int use(Cfg *c) {{ return c->a + c->b; }}\n\
             extern \"C\" int mainCRTStartup() {{ Cfg c{{1,2}}; return use(&c) + first(3); }}\n"
        )
    };
    let link = || {
        let object = t.path("m.obj");
        let out = Command::new(bald_executable())
            .args(["--no-fork", "--stats", "/incremental", "/debug", "/nodefaultlib", "/entry:mainCRTStartup"])
            .arg("/subsystem:console")
            .arg(&object)
            .arg(format!("/out:{}", t.path("app.exe").display()))
            .arg(format!("/pdb:{}", t.path("app.pdb").display()))
            .env("BALD_CACHE", t.path("cache"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let compile = |text: &str| {
        t.cc_flags("x86_64-pc-windows-msvc", "m.cpp", text, &["-g", "-gcodeview", "-O0"]);
    };
    compile(&source(""));
    link();
    compile(&source("  x = x * 3;\n  x = x ^ 5;\n"));
    let log = link();
    let ids = Command::new("llvm-pdbutil").args(["dump", "-ids"]).arg(t.path("app.pdb")).output().unwrap();
    let ids = String::from_utf8_lossy(&ids.stdout);
    let lines: Vec<&str> = ids.lines().filter(|l| l.contains("udt = 0x")).collect();
    assert_eq!(lines.len(), 1, "{log}\n{ids}");
    assert!(lines[0].contains("line = 6"), "{ids}");
}
