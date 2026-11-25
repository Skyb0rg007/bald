//! Persist and reopen ordered TLS/callback owner blocks across shape changes.
use bald_pe_incr_state::state::State;
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, pe_section_bytes, tools};
use std::process::Command;

#[test]
fn ordered_owner_blocks_survive_repeated_tls_and_callback_edits() {
    if !tools() {
        return;
    }
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
        let t = P::new();
        let fixed = t.cc_target(target, "fixed.s", ".text\n.globl entry\nentry: ret\n.section .tls$A,\"dw\"\n.fill 16,1,0xa1\n.section .tls$Z,\"dw\"\n.fill 512,1,0xc3\n.section .CRT$XLA,\"dr\"\n.quad 0\n.section .CRT$XLZ,\"dr\"\n.quad 0\n");
        let mut seed = None;
        for (generation, (size, callbacks)) in [(16, 3), (4, 1), (8, 2), (12, 1)].into_iter().enumerate() {
            let changed = t.cc_target(target, "changed.s", &format!(".section .tls$M,\"dw\"\n.p2align 2\n.globl tls_values\ntls_values:\n.fill {size},1,0xb2\n.section .CRT$XLM,\"dr\"\n{}", ".quad entry\n".repeat(callbacks)));
            let link = |fresh: bool| {
                let prefix = if fresh { "fresh" } else { "warm" };
                let output = Command::new(bald_executable())
                    .args([
                        "--no-fork",
                        "--threads=1",
                        "--stats",
                        "/incremental",
                        "/opt:noref",
                        "/nodefaultlib",
                        "/entry:entry",
                        "/subsystem:console",
                    ])
                    .arg(format!("/out:{}", t.path(&format!("{prefix}.exe")).display()))
                    .arg(&fixed)
                    .arg(&changed)
                    .env("BALD_CACHE", if fresh { "0".into() } else { t.path("warm.cache").into_os_string() })
                    .output()
                    .unwrap();
                let log = String::from_utf8(output.stderr).unwrap();
                assert!(output.status.success(), "{target} generation {generation}: {log}");
                log
            };
            let log = link(false);
            if generation > 0 {
                assert!(log.contains("patch-link"), "{target}: {log}");
            }
            link(true);
            let image = t.path("warm.exe");
            let tls = pe_section_bytes(&image, b".tls");
            let expected = [vec![0xa1; 16], vec![0xb2; size], vec![0xc3; 512]].concat();
            assert_eq!(&tls[..expected.len()], expected);
            let fresh_tls = pe_section_bytes(&t.path("fresh.exe"), b".tls");
            assert_eq!(&tls[..expected.len()], &fresh_tls[..expected.len()]);
            let crt = pe_section_bytes(&image, b".CRT");
            let fresh_crt = pe_section_bytes(&t.path("fresh.exe"), b".CRT");
            let used = (callbacks + 2) * 8;
            assert_eq!(&crt[..used], &fresh_crt[..used]);
            assert_eq!(&crt[..8], &[0; 8]);
            assert_eq!(&crt[used - 8..used], &[0; 8]);
            assert!(crt[8..16].iter().any(|&b| b != 0));
            let bytes = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
            let state = State::decode(&bytes).unwrap();
            let groups = state.ordered.as_ref().expect("ordered proof was recorded");
            if let Some(seed) = &seed {
                assert_eq!(groups.proof.bytes(), seed);
                assert!(!groups.updates.is_empty(), "owner shape delta was persisted");
                assert!(!groups.changed_rows.is_empty());
            } else {
                seed = Some(groups.proof.bytes().to_vec());
            }
            assert!(link(false).contains("null-link"), "reopened ordered delta should support a null link");
        }
    }
}

#[test]
fn merged_registries_reflow_independently_across_repeated_edits() {
    if !tools() {
        return;
    }
    let t = P::new();
    let fixed = t.cc_target("x86_64-pc-windows-msvc", "fixed.s", ".text\n.globl entry\nentry: ret\n.section .rdata,\"dr\"\n.quad 0x123456789abcdef0\n.section alpha$a,\"dr\"\n.long 0xaaaaaaaa\n.section alpha$z,\"dr\"\n.long 0xcccccccc\n.section beta$a,\"dr\"\n.long 0xdddddddd\n.section beta$m,\"dr\"\n.long 0xeeeeeeee\n.section beta$z,\"dr\"\n.long 0xffffffff\n");
    for (generation, count) in [3, 1, 4, 2].into_iter().enumerate() {
        let changed = t.cc_target(
            "x86_64-pc-windows-msvc",
            "changed.s",
            &format!(".section alpha$m,\"dr\"\n{}", ".long 0xbbbbbbbb\n".repeat(count)),
        );
        let log = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "/incremental",
                "/opt:noref",
                "/nodefaultlib",
                "/entry:entry",
                "/subsystem:console",
                "/merge:alpha=.rdata",
                "/merge:beta=.rdata",
            ])
            .arg(format!("/out:{}", t.path("warm.exe").display()))
            .arg(&fixed)
            .arg(&changed)
            .env("BALD_CACHE", t.path("warm.cache"))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&log.stderr);
        assert!(log.status.success(), "generation {generation}: {text}");
        if generation > 0 {
            assert!(text.contains("patch-link"), "generation {generation}: {text}");
        }
        let data = pe_section_bytes(&t.path("warm.exe"), b".rdata");
        let alpha = [vec![0xaa; 4], vec![0xbb; count * 4], vec![0xcc; 4]].concat();
        assert!(data.windows(alpha.len()).any(|w| w == alpha), "alpha generation {generation}");
        let beta = [vec![0xdd; 4], vec![0xee; 4], vec![0xff; 4]].concat();
        assert!(data.windows(beta.len()).any(|w| w == beta), "beta generation {generation}");
        assert!(
            data.windows(8).any(|w| w == 0x123456789abcdef0u64.to_le_bytes()),
            "foreign data generation {generation}"
        );
    }
}
