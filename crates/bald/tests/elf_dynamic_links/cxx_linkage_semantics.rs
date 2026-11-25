#![cfg(target_os = "linux")]

use bald_test_support_base::cross::Cross;

/// A gcc `inline thread_local` (an STB_GNU_UNIQUE TLS object in a COMDAT
/// `.tdata` group) defined both by a `-Bsymbolic` library and by the program.
const UNIQUE_TLS_LIB: &str = "inline thread_local int tl0 = 500;\nint libget() { return tl0++; }\n";
const UNIQUE_TLS_MAIN: &str = r#"#include <cstdio>
inline thread_local int tl0 = 500;
int libget();
int main() { int a = libget(); int b = tl0++; int c = libget(); std::printf("%d %d %d\n", a, b, c); }
"#;

#[test]
fn s390x_gnu_exported_executable_tls_keeps_symbolic_tpoff() {
    let Some(mut c) = Cross::glibc(
        "s390x-linux-gnu-",
        &["qemu-s390x-static", "qemu-s390x"],
        "/usr/s390x-linux-gnu",
        true,
        "skipping: no s390x-linux-gnu g++ / qemu-s390x / sysroot",
    ) else {
        return;
    };
    c.env.push(("BALD_CACHE", "0".to_string()));
    c.write("lu.cc", UNIQUE_TLS_LIB);
    c.write("mu.cc", UNIQUE_TLS_MAIN);
    c.cxx(&["-O1", "-fPIC", "-shared", "-Wl,-Bsymbolic", "lu.cc", "-o", "liblu.so"]);
    c.cxx(&["-O1", "-fPIC", "mu.cc", "-L.", "-llu", "-o", "m"]);
    let tpoff = c.dynamic_relocations("m", "R_390_TLS");
    let (out, code) = c.run("m", &[]);
    assert_eq!(
        (out.as_str(), code, tpoff.iter().any(|r| r == "R_390_TLS_TPOFF tl0")),
        ("500 501 502\n", Some(0), true),
        "GNU ld 2.42 keeps an IE slot with R_390_TLS_TPOFF tl0 so the unique TLS object is shared; bald's relocations: {tpoff:?}"
    );
}
