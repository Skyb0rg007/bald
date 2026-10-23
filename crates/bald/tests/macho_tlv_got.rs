//! A GOT load cannot address a thread-local variable's descriptor.
use bald_test_support_macho::macho::{Md, assert_success, have_tools};

const TLV: &str = ".section __DATA,__thread_vars,thread_local_variables\n\
    .globl _tv\n_tv: .quad __tlv_bootstrap, 0, _tv$tlv$init\n\
    .section __DATA,__thread_data,thread_local_regular\n\
    _tv$tlv$init: .quad 1\n\
    .text\n.globl __tlv_bootstrap\n__tlv_bootstrap: ret\n";

/// lld: "GOT_LOAD relocation requires that symbol _tv not be thread-local".
/// A TLVP load of the same definition links.
#[test]
fn got_load_of_thread_local_definition_is_refused() {
    if !have_tools() {
        eprintln!("skipping: arm64 Mach-O tools unavailable");
        return;
    }
    let t = Md::new();
    let got = t.cc(
        "got.s",
        &format!(
            "{TLV}.globl _main\n.p2align 2\n_main: adrp x0, _tv@GOTPAGE\n\
             ldr x0, [x0, _tv@GOTPAGEOFF]\nret\n"
        ),
    );
    let (_, out) = t.link_to("got.out", &[&got], &["--no-fork", "-static", "-e", "_main"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a GOT load of a TLV linked");
    assert!(
        stderr.contains("GOT relocation requires that symbol _tv not be thread-local"),
        "{stderr}"
    );
    let tlvp = t.cc(
        "tlvp.s",
        &format!(
            "{TLV}.globl _main\n.p2align 2\n_main: adrp x0, _tv@TLVPPAGE\n\
             ldr x0, [x0, _tv@TLVPPAGEOFF]\nret\n"
        ),
    );
    let (_, out) = t.link_to(
        "tlvp.out",
        &[&tlvp],
        &["--no-fork", "-static", "-e", "_main"],
    );
    assert_success(&out, "TLVP load of a TLV");
}
