#![cfg(target_os = "linux")]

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
