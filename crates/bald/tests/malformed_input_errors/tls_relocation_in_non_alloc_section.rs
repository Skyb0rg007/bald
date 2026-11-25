#![cfg(target_os = "linux")]
//! A TLS general/local-dynamic or descriptor relocation in a non-allocated
//! section has no code sequence to relax: malformed input, reported with
//! the file and relocation, not an internal error.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn tls_relocation_in_non_alloc_section_is_malformed_input() {
    let dir = std::env::temp_dir().join(format!("bald-tls-nonalloc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, rtype) in [("ld", "R_X86_64_TLSLD"), ("gd", "R_X86_64_TLSGD"), ("desc", "R_X86_64_GOTPC32_TLSDESC")] {
        let source = format!(
            ".globl _start\n.text\n_start: ret\n.section .tdata,\"awT\",@progbits\ntv: .long 1\n\
             .section .debug_info,\"\",@progbits\n.reloc ., {rtype}, tv\n.long 0\n"
        );
        std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
        let object = format!("{name}.o");
        assert!(
            Command::new("as")
                .current_dir(&dir)
                .args([&format!("{name}.s"), "-o", &object])
                .status()
                .unwrap()
                .success()
        );
        for personality in ["--personality=gnu", "--personality=lld"] {
            let out = Command::new(bald_executable())
                .current_dir(&dir)
                .env("BALD_CACHE", "0")
                .args([personality, "-static", &object, "-o", "out"])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{rtype} {personality}");
            assert!(
                stderr.contains("malformed-input") && stderr.contains(&format!("{object}: relocation {rtype}")),
                "{stderr}"
            );
        }
    }
}
