#![cfg(target_os = "linux")]
//! GNU ld builds PT_TLS from thread-local inputs. `.tdata : { QUAD(7) }`
//! takes SHF_TLS from its name alone and gets no PT_TLS; bald added one,
//! so SIZEOF_HEADERS grew by a header and every address moved.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn a_data_only_tdata_description_makes_no_tls_header() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n", &[]);
    let script = t.path("t.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n . = 0x400000 + SIZEOF_HEADERS;\n .text : { *(.text) }\n .tdata : { QUAD(7) }\n .data : { *(.data) }\n}\n",
    )
    .unwrap();
    let exe = t.link_ok(&["--personality=gnu", "-static", "-T", script.to_str().unwrap()]);
    let headers = readelf_stdout(&["-lW"], &exe);
    assert!(!headers.lines().any(|line| line.trim_start().starts_with("TLS")), "{headers}");
}
