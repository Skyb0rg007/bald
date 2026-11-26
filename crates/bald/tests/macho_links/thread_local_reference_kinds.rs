//! Mach-O thread-local variables are reachable only through TLVP
//! references, as in ld64.lld: a plain, GOT or data reference to one is
//! refused, a TLVP reference to a non-thread-local import too, and text
//! stubs and binary dylibs keep the export's kind. Incremental relinks
//! cannot bypass the check.

use crate::support::macho_tools;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;

const DESCRIPTOR: &str = ".section __DATA,__thread_vars,thread_local_variables\n.globl _tv\n_tv: .quad 0,0,_init\n\
                          .section __DATA,__thread_data,thread_local_regular\n_init: .quad 1\n";

fn platform(arch: &str) -> [&str; 6] {
    ["-arch", arch, "-platform_version", "macos", "11.0", "11.0"]
}

fn refused(t: &AsmLinks, linker: &Path, args: &[&str]) {
    let output = t.link(linker, args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{linker:?} {args:?} linked");
    assert!(stderr.to_lowercase().contains("thread"), "{linker:?} {args:?}: {stderr}");
}

#[test]
fn only_tlvp_references_reach_thread_local_variables() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    for (target, arch, forms, tlvp) in [
        (
            "x86_64-apple-macos",
            "x86_64",
            ["leaq _tv(%rip),%rax\nret", "movq _tv@GOTPCREL(%rip),%rax\nret", "ret\n.data\n.quad _tv"],
            "movq _tv@TLVP(%rip),%rax\nret",
        ),
        (
            "arm64-apple-macos",
            "arm64",
            [
                "adrp x0,_tv@PAGE\nadd x0,x0,_tv@PAGEOFF\nret",
                "adrp x0,_tv@GOTPAGE\nldr x0,[x0,_tv@GOTPAGEOFF]\nret",
                "ret\n.data\n.quad _tv",
            ],
            "adrp x0,_tv@TLVPPAGE\nldr x0,[x0,_tv@TLVPPAGEOFF]\nret",
        ),
    ] {
        let test = |code: &str| format!(".text\n.globl _test\n_test: {code}\n");
        let args = [&platform(arch)[..], &["-dylib", "tls.o"]].concat();
        for linker in [reference_lld_path(Flavor::Ld64Lld), t.bald("bald")] {
            for form in forms {
                t.obj_for("tls", target, &[], &format!("{DESCRIPTOR}{}", test(form)));
                refused(&t, &linker, &args);
            }
            t.obj_for("tls", target, &[], &format!("{DESCRIPTOR}{}", test(tlvp)));
            t.link_ok(&linker, &args);
            t.obj_for("tls", target, &[], DESCRIPTOR);
            t.link_to_ok(&linker, "libtls.dylib", &[&platform(arch)[..], &["-dylib", "tls.o"]].concat(), false);
            t.write(
                "libtls.tbd",
                &format!(
                    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /usr/lib/libtls.dylib\n\
                     exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _regular ]\n    \
                     thread-local-symbols: [ _tv ]\n...\n"
                ),
            );
            for library in ["libtls.tbd", "libtls.dylib"] {
                t.obj_for("tls", target, &[], &test(tlvp));
                t.link_ok(&linker, &[&args[..], &[library]].concat());
            }
            t.obj_for("tls", target, &[], &test(&tlvp.replace("_tv", "_regular")));
            refused(&t, &linker, &[&args[..], &["libtls.tbd"]].concat());
        }
    }
}

#[test]
fn incremental_edits_cannot_bypass_thread_local_validation() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let target = "x86_64-apple-macos";
    let stub = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: /usr/lib/libtls.dylib\n\
                exports:\n  - targets: [ x86_64-macos ]\n    thread-local-symbols: [ _tv ]\n...\n";
    let tlvp = ".text\n.globl _test\n_test: movq _tv@TLVP(%rip),%rax\nret\n";
    let got = ".text\n.globl _test\n_test: movq _tv@GOTPCREL(%rip),%rax\nret\n";
    let bald = t.bald("bald");
    let args = [&platform("x86_64")[..], &["-dylib", "--incremental", "tls.o", "lib.tbd"]].concat();
    let link = |success: bool| {
        let output = t.link_to(&bald, "out", &args, true);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), success, "{stderr}");
        stderr.to_lowercase()
    };
    t.write("lib.tbd", stub);
    t.obj_for("tls", target, &[], tlvp);
    link(true);
    link(true);
    t.write("lib.tbd", &stub.replace("thread-local-symbols", "symbols"));
    assert!(link(false).contains("thread"));
    t.obj_for("tls", target, &[], got);
    link(true);
    t.obj_for("tls", target, &[], tlvp);
    link(false);
    t.write("lib.tbd", stub);
    link(true);
    t.obj_for("tls", target, &[], got);
    link(false);
}
