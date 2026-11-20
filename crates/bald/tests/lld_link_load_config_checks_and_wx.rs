//! lld-link's checks of `_load_config_used` under `/guard:cf`: a field
//! that differs from the linker's table or count is "not set correctly",
//! and a structure the section aligns below the word is misaligned. A
//! correct structure gets no warning. `/WX` makes each warning an error,
//! with nothing more, whichever side of the warning it is given on.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, tools};
use std::process::{Command, Output};

const GOOD: &str = r#".text
.globl __guard_check_icall
__guard_check_icall: ret
.data
.globl __guard_check_icall_fptr
__guard_check_icall_fptr: .quad __guard_check_icall
.globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr: .quad __guard_check_icall
.section .rdata,"dr"
.globl _load_config_used
.p2align 3
_load_config_used:
.long 320, 0
.short 0,0
.long 0,0,0
.quad 0,0,0,0,0,0
.long 0
.short 0,0
.quad 0,0,0,0
.quad __guard_check_icall_fptr, __guard_dispatch_icall_fptr, __guard_fids_table, __guard_fids_count
.long __guard_flags
.short 0
.short 0
.long 0,0,0
.quad __guard_iat_table, __guard_iat_count, __guard_longjmp_table, __guard_longjmp_count
.quad 0,0
.long 0,0,0,0
.long 0,0,0
.quad 0,0,__guard_eh_cont_table,__guard_eh_cont_count
.fill 320-(.-_load_config_used),1,0
"#;
// The same structure with CodeIntegrity a word short, moving the fields after it.
const SHIFTED: &str = r#".text
.globl __guard_check_icall
__guard_check_icall: ret
.data
.globl __guard_check_icall_fptr
__guard_check_icall_fptr: .quad __guard_check_icall
.globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr: .quad __guard_check_icall
.section .rdata,"dr"
.globl _load_config_used
.p2align 3
_load_config_used:
.long 320, 0
.short 0,0
.long 0,0
.quad 0,0,0,0,0,0
.long 0
.short 0,0
.quad 0,0,0,0
.quad __guard_check_icall_fptr, __guard_dispatch_icall_fptr, __guard_fids_table, __guard_fids_count
.long __guard_flags
.short 0
.short 0
.long 0,0
.quad __guard_iat_table, __guard_iat_count, __guard_longjmp_table, __guard_longjmp_count
.quad 0,0
.long 0,0,0,0
.long 0,0
.quad 0,0,__guard_eh_cont_table,__guard_eh_cont_count
.fill 320-(.-_load_config_used),1,0
"#;
// Preceded by one byte in an unaligned section.
const MISALIGNED: &str = r#".text
.globl __guard_check_icall
__guard_check_icall: ret
.data
.globl __guard_check_icall_fptr
__guard_check_icall_fptr: .quad __guard_check_icall
.globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr: .quad __guard_check_icall
.section .rdata,"dr"
.globl _load_config_used
.byte 0
_load_config_used:
.long 320, 0
.short 0,0
.long 0,0,0
.quad 0,0,0,0,0,0
.long 0
.short 0,0
.quad 0,0,0,0
.quad __guard_check_icall_fptr, __guard_dispatch_icall_fptr, __guard_fids_table, __guard_fids_count
.long __guard_flags
.short 0
.short 0
.long 0,0,0
.quad __guard_iat_table, __guard_iat_count, __guard_longjmp_table, __guard_longjmp_count
.quad 0,0
.long 0,0,0,0
.long 0,0,0
.quad 0,0,__guard_eh_cont_table,__guard_eh_cont_count
.fill 320-(.-_load_config_used),1,0
"#;

fn assemble(t: &P, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    let output = Command::new("llvm-mc")
        .current_dir(t.dir.path())
        .args(["-filetype=obj", "-triple", "x86_64-pc-windows-msvc", &format!("{name}.s")])
        .args(["-o", &format!("{name}.obj")])
        .output()
        .unwrap();
    assert!(output.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&output.stderr));
}

fn lld_link(t: &P, args: &[&str]) -> Output {
    Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["-flavor", "link", "--no-fork", "/entry:start", "/subsystem:console", "/nodefaultlib", "s.obj"])
        .args(args)
        .args(["/out:out.exe"])
        .output()
        .unwrap()
}

#[test]
fn lld_link_checks_load_config_fields_and_alignment() {
    if !tools() {
        return;
    }
    let t = P::new();
    assemble(&t, "s", ".text\n.globl start\nstart: ret\n");
    assemble(&t, "good", GOOD);
    assemble(&t, "shifted", SHIFTED);
    assemble(&t, "misaligned", MISALIGNED);
    let stderr = |object: &str| {
        let output = lld_link(&t, &[object, "/guard:cf"]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stderr).unwrap()
    };
    assert_eq!(stderr("good.obj"), "");
    // ld.lld 23 for the same inputs.
    assert_eq!(
        stderr("shifted.obj"),
        "bald: warning: GuardCFFunctionCount not set correctly in '_load_config_used'\n\
         bald: warning: GuardFlags not set correctly in '_load_config_used'\n"
    );
    assert!(
        stderr("misaligned.obj")
            .contains("'_load_config_used' is misaligned (expected alignment to be 8 bytes, got 1 instead)")
    );
}

#[test]
fn lld_link_wx_reports_warnings_as_errors_without_a_summary() {
    if !tools() {
        return;
    }
    let t = P::new();
    assemble(&t, "s", ".text\n.globl start\nstart: ret\n");
    for args in [&["/align:0x1000", "/wx"][..], &["-foo", "/wx"][..]] {
        let output = lld_link(&t, args);
        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(stderr.lines().count(), 1, "{args:?}: {stderr}");
        assert!(stderr.starts_with("bald: error: "), "{args:?}: {stderr}");
    }
    // A later /WX:NO keeps them warnings.
    let output = lld_link(&t, &["-foo", "/wx", "/wx:no"]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stderr).unwrap().starts_with("bald: warning: "));
}
