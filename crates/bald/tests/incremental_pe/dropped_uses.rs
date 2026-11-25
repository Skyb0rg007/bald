//! Edits that stop using an import or a name.
use crate::support::{assemble, link_incremental};
use bald_test_support_pe::pe::{P, has, run, tools};
use std::process::Command;

/// The image's imports, as llvm-readobj lists them.
fn imports(t: &P) -> String {
    let output = Command::new("llvm-readobj").arg("--coff-imports").arg(t.path("app.exe")).output().unwrap();
    String::from_utf8(output.stdout).unwrap()
}

/// A patch keeps an import nothing calls any more while its DLL has other
/// imports in use: the loader loads the same DLLs either way. The last
/// import from a DLL goes with a full link, which no longer loads the DLL.
#[test]
fn unused_imports_stay_while_their_dll_does() {
    if !tools() || !has("llvm-dlltool") || !has("llvm-readobj") {
        return;
    }
    let t = P::new();
    for (dll, exports) in [("provider", "one\ntwo\n"), ("other", "three\n")] {
        std::fs::write(t.path(&format!("{dll}.def")), format!("LIBRARY {dll}.dll\nEXPORTS\n{exports}")).unwrap();
        run(Command::new("llvm-dlltool")
            .args(["-m", "i386:x86-64", "-d"])
            .arg(t.path(&format!("{dll}.def")))
            .arg("-l")
            .arg(t.path(&format!("{dll}.lib"))));
    }
    let entry = |calls: &[&str]| {
        let calls: String = calls.iter().map(|name| format!("call *__imp_{name}(%rip)\n")).collect();
        assemble(&t, "entry", &format!(".text\n.globl entry\nentry: {calls}ret\n"));
    };
    let inputs = ["entry.obj", "provider.lib", "other.lib"];
    entry(&["one", "two", "three"]);
    link_incremental(&t, &inputs);
    entry(&["one", "three"]);
    let log = link_incremental(&t, &inputs);
    assert!(log.contains("patch-link"), "{log}");
    let listed = imports(&t);
    assert!(listed.contains("Symbol: two"), "{listed}");
    entry(&["one"]);
    let log = link_incremental(&t, &inputs);
    assert!(log.contains("the last import from a DLL would no longer be referenced"), "{log}");
    let listed = imports(&t);
    assert!(!listed.contains("other.dll"), "{listed}");
}

/// An archive member that stops using a name only it used, as an edit that
/// deletes a string literal does, is still needed: its own use of the name
/// never pulled it in.
#[test]
fn a_member_dropping_its_own_name_still_patches() {
    if !tools() || !has("llvm-ar") {
        return;
    }
    let t = P::new();
    assemble(&t, "entry", ".text\n.globl entry\nentry: call work\nret\n");
    // As a compiler's /DEFAULTLIB does, a directive gives the member an
    // effect a full link without it would lack.
    let member = |body: &str| {
        let directive = ".section .drectve,\"yn\"\n.ascii \" /DEFAULTLIB:runtime\"\n";
        let table = ".section .rdata,\"dr\"\n.globl table\ntable: .long 5\n";
        assemble(&t, "work", &format!("{directive}{table}.text\n.globl work\nwork: {body}\nret\n"));
        let _ = std::fs::remove_file(t.path("members.lib"));
        run(Command::new("llvm-ar").current_dir(t.path("")).args(["crsD", "members.lib", "work.obj"]));
    };
    let literal = ".section .rdata$literal,\"dr\",discard,literal\n.globl literal\nliteral: .byte 1\n.text\n";
    member(&format!("lea literal(%rip), %rax\n{literal}"));
    let inputs = ["entry.obj", "members.lib"];
    link_incremental(&t, &inputs);
    // A first patch records the member's layout in detail.
    member(&format!("nop\nlea literal(%rip), %rax\n{literal}"));
    let log = link_incremental(&t, &inputs);
    assert!(log.contains("patch-link"), "{log}");
    member("nop");
    let log = link_incremental(&t, &inputs);
    assert!(log.contains("patch-link"), "{log}");
}
