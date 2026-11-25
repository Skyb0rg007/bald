#![cfg(target_os = "linux")]
//! Round-10 audit of C++ linkage semantics (STB_GNU_UNIQUE, vague linkage,
//! TLS wrappers, libstdc++ versioning) across bald's GNU and ld.lld
//! personalities and targets.

use bald_test_support_base::cross::Cross;

/// A gcc `inline thread_local` (an STB_GNU_UNIQUE TLS object in a COMDAT
/// `.tdata` group) defined both by a `-Bsymbolic` library and by the program.
const UNIQUE_TLS_LIB: &str = "inline thread_local int tl0 = 500;\nint libget() { return tl0++; }\n";
const UNIQUE_TLS_MAIN: &str = r#"#include <cstdio>
inline thread_local int tl0 = 500;
int libget();
int main() { int a = libget(); int b = tl0++; int c = libget(); std::printf("%d %d %d\n", a, b, c); }
"#;

/// Severity: wrong-output. Input: compiler-generated (s390x g++ 13 `-fPIC`
/// objects linked into an executable — e.g. a project's `-fPIC` convenience
/// library — sharing a header's `inline thread_local` with a `-Bsymbolic`
/// shared library).
/// The F1828/F1853 rule on s390x: a general-dynamic access (`tl0@TLSGD`,
/// `__tls_get_offset@PLT:tls_gdcall:tl0`) in an executable to its own
/// thread-local that is dynamically exported (here because the needed
/// library also defines the unique symbol) is relaxed by GNU ld 2.42 only to
/// initial-exec, with a symbolic `R_390_TLS_TPOFF tl0` GOT slot, so the
/// loader binds it to the one unique instance (the library's) and the
/// program prints `500 501 502`. bald's s390x backend relaxes it to
/// local-exec with no dynamic relocation, so the program keeps a second
/// copy of the variable and prints `500 500 501` (the x86-64 and i386 repairs
/// were not carried over to s390x).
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
