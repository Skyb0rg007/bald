#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::sym_addr;
use bald_test_support_host_tools::host_ld;
use std::path::Path;
use std::process::Command;

const SCRIPT: &str = "SECTIONS { PROVIDE(s1 = 0x2000); \
    .data0 0x1000 : { BYTE(1); PROVIDE_HIDDEN(s2 = s1); } \
    .data2 s2 : { BYTE(2); } /DISCARD/ : { *(*) } }\n";

/// Exact-script seed 517621: address-only demand arrives in GNU's marking
/// sizing pass, too late for the nested provider to resolve at allocation.
/// Genuine GNU ld 2.44 rejects both VMA and AT forms. Earlier external or
/// ordinary expression demand, or either unconditional assignment, resolves it.
#[test]
fn gnu_early_headers_preserve_ordered_provide_readiness() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("input.s", ".section .note.GNU-stack,\"\",@progbits\n", &[]);
    let native_reference = t.obj("reference.s", ".section .refs,\"a\",@progbits\n.quad s2\n", &[]);
    let reference = std::env::var_os("BALD_REFERENCE_GNU_LD").unwrap_or_else(|| host_ld().into_os_string());
    let have_reference = Command::new(&reference).arg("--version").output().is_ok_and(|o| o.status.success());
    let candidate = bald_bfd_executable();
    let variants = [
        ("nested", SCRIPT.to_owned(), false, "address expression"),
        (
            "top",
            SCRIPT.replace(" PROVIDE_HIDDEN(s2 = s1);", "").replace(".data2 s2", "PROVIDE_HIDDEN(s2 = s1); .data2 s2"),
            false,
            "address expression",
        ),
        ("at", SCRIPT.replace(".data2 s2 :", ".data2 0x4000 : AT(s2)"), false, "load base"),
        ("object_head", SCRIPT.to_owned(), true, ""),
        ("forced_head", SCRIPT.to_owned(), true, ""),
        ("forced_tail", SCRIPT.to_owned(), true, ""),
        ("extern_head", format!("EXTERN(s2)\n{SCRIPT}"), true, ""),
        ("extern_tail", format!("EXTERN(s1)\n{SCRIPT}"), true, ""),
        ("ordinary_head", SCRIPT.replace("PROVIDE_HIDDEN(s2 = s1);", "s2 = s1;"), true, ""),
        ("ordinary_tail", SCRIPT.replace("PROVIDE(s1 = 0x2000);", "s1 = 0x2000;"), true, ""),
        ("ordinary_read", SCRIPT.replace("PROVIDE(s1 = 0x2000);", "PROVIDE(s1 = 0x2000); read = s2;"), true, ""),
        (
            "branch_fallback",
            SCRIPT.replace("PROVIDE_HIDDEN(s2 = s1);", "PROVIDE_HIDDEN(s2 = 0 ? absent : 0x2000);"),
            true,
            "",
        ),
        ("literal_head", SCRIPT.replace("PROVIDE_HIDDEN(s2 = s1);", "PROVIDE_HIDDEN(s2 = 0x2000);"), true, ""),
    ];
    for (name, script, success, diagnostic) in variants {
        let script_path = t.path(&format!("{name}.ld"));
        std::fs::write(&script_path, script).unwrap();
        for linker in
            if have_reference { vec![Path::new(&reference), candidate.as_path()] } else { vec![candidate.as_path()] }
        {
            let image = t.path(&format!("{name}-{}", if linker == Path::new(&reference) { "gnu" } else { "bald" }));
            let mut command = Command::new(linker);
            if linker != Path::new(&reference) {
                command.args(["-flavor", "ld.bfd", "--no-fork"]);
            }
            if name.starts_with("forced_") {
                command.args(["-u", if name == "forced_head" { "s2" } else { "s1" }]);
            }
            if name == "object_head" {
                command.arg(&native_reference);
            }
            let result = command
                .env("BALD_CACHE", "0")
                .arg("-T")
                .arg(&script_path)
                .args(["-e", "0"])
                .arg(&object)
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert_eq!(result.status.success(), success, "{name} {linker:?}: {stderr}");
            if success {
                assert_eq!(sym_addr(&image, "s2"), 0x3000, "{name} {linker:?}");
            } else {
                assert!(stderr.contains(diagnostic), "{name} {linker:?}: {stderr}");
            }
        }
    }
}
