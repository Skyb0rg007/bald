#![cfg(target_os = "linux")]
//! Round-11 audit of thread-local storage across bald's ELF targets
//! (PT_TLS layout, static TLS, TLS descriptors and their relaxations,
//! weak undefined thread-locals) against GNU ld and LLD.

use bald_test_support_base::cross::Cross;

/// An optional per-thread hook: a weak undefined thread-local whose address
/// the program tests before use.
const WEAK_TLS_HOOK: &str = r#"#include <stdio.h>
extern __thread int tls_hook __attribute__((weak));
__thread int own = 5;
int main(void) {
  if (&tls_hook) printf("hook present %d\n", tls_hook);
  else printf("hook absent %d\n", own);
  return 0;
}
"#;

/// Severity: runtime. Input: compiler-generated (arm-linux-gnueabihf gcc 13
/// `-fPIC -mtls-dialect=gnu2` object, e.g. from a project's PIC convenience
/// library, linked into a PIE).
/// Rule (GNU ld, `elf32_arm_tls_transition`): in an executable a TLS
/// descriptor sequence (`R_ARM_TLS_GOTDESC` + `R_ARM_THM_TLS_CALL` /
/// `R_ARM_TLS_CALL`) against an *undefined weak* thread-local is not
/// relaxed: the descriptor stays with an `R_ARM_TLS_DESC tls_hook` record,
/// glibc's undefweak resolver makes the computed address NULL, and
/// `if (&tls_hook)` sees the hook as absent (`hook absent 5`). bald already
/// keeps such descriptors on AArch64 (`bald-reloc-scan-aarch64`
/// `tls_descriptor`), but its ARM scan relaxes them to initial-exec with an
/// `R_ARM_TLS_TPOFF32` slot that the loader leaves 0, so `&tls_hook` is the
/// thread pointer itself: the program takes the "present" branch and reads
/// TCB contents as the hook's value (`hook present 1082271760`). Same in
/// ARM (`-marm`) and Thumb code, PIE and non-PIE.
#[test]
fn arm_gnu_tls_descriptor_for_undefined_weak_stays_a_descriptor() {
    let Some(mut c) = Cross::glibc(
        "arm-linux-gnueabihf-",
        &["qemu-arm-static", "qemu-arm"],
        "/usr/arm-linux-gnueabihf",
        false,
        "skipping: no arm-linux-gnueabihf gcc / qemu-arm / sysroot",
    ) else {
        return;
    };
    c.env.push(("BALD_CACHE", "0".to_string()));
    c.write("hook.c", WEAK_TLS_HOOK);
    c.cc(&["-O2", "-fPIC", "-mtls-dialect=gnu2", "-c", "hook.c", "-o", "hook.o"]);
    c.cc(&["-pie", "hook.o", "-o", "hook"]);
    let relocs = c.dynamic_relocations("hook", "R_ARM_TLS");
    let (out, code) = c.run("hook", &[]);
    assert_eq!(
        (out.as_str(), code, relocs.iter().any(|r| r == "R_ARM_TLS_DESC tls_hook")),
        ("hook absent 5\n", Some(0), true),
        "GNU ld keeps the descriptor (R_ARM_TLS_DESC tls_hook) so the weak hook's address is NULL; bald's relocations: {relocs:?}"
    );
}
