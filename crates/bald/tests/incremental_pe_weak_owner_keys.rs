//! Object-local section identities are shared by all private weak defaults.
use bald_pe_incr_state::state::State;
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, bald_as_lld_link, pe_section_bytes, read_at_rva, tools};
use std::process::Command;

fn object(machine: u16, delta: u32) -> Vec<u8> {
    let sections = 24usize;
    let aliases = 16usize;
    let symbols = 20 + sections * 104;
    let mut bytes = vec![0; symbols];
    bytes[..2].copy_from_slice(&machine.to_le_bytes());
    bytes[2..4].copy_from_slice(&(sections as u16).to_le_bytes());
    bytes[8..12].copy_from_slice(&(symbols as u32).to_le_bytes());
    bytes[12..16].copy_from_slice(&((aliases * 3) as u32).to_le_bytes());
    for si in 0..sections {
        let at = 20 + si * 40;
        let name = if si % 3 == 0 { b".rdata".as_slice() } else { b".data" };
        bytes[at..at + name.len()].copy_from_slice(name);
        bytes[at + 16..at + 20].copy_from_slice(&64u32.to_le_bytes());
        let data = 20 + sections * 40 + si * 64;
        bytes[at + 20..at + 24].copy_from_slice(&(data as u32).to_le_bytes());
        bytes[at + 36..at + 40].copy_from_slice(&0xc0300040u32.to_le_bytes());
        for i in 0..64 {
            bytes[data + i] = ((si * 3 + i) % 251) as u8;
        }
    }
    for i in 0..aliases {
        let mut target = [0u8; 18];
        target[..7].copy_from_slice(format!("t{i:06}").as_bytes());
        target[8..12].copy_from_slice(&((i as u32 + delta) % 64).to_le_bytes());
        target[12..14].copy_from_slice(&((1 + i * 7 % sections) as i16).to_le_bytes());
        target[16] = 3;
        bytes.extend_from_slice(&target);
        let mut weak = [0u8; 18];
        weak[..7].copy_from_slice(format!("w{i:06}").as_bytes());
        weak[16] = 105;
        weak[17] = 1;
        bytes.extend_from_slice(&weak);
        let mut aux = [0u8; 18];
        aux[..4].copy_from_slice(&((i * 3) as u32).to_le_bytes());
        aux[4..8].copy_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&aux);
    }
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes
}

#[test]
fn many_private_defaults_keep_duplicate_section_identities_across_edits() {
    if !tools() {
        return;
    }
    for (target, machine) in [("x86_64-pc-windows-msvc", 0x8664), ("aarch64-pc-windows-msvc", 0xaa64)] {
        let t = P::new();
        let mut source = String::from("int entry(void){return 42;}\n");
        for i in 0..16 {
            source.push_str(&format!("extern char w{i:06};\n"));
        }
        source.push_str("void *pointers[]={");
        for i in 0..16 {
            source.push_str(&format!("&w{i:06},"));
        }
        source.push_str("};\n");
        let entry = t.cc_target(target, "entry.c", &source);
        let owner = t.path("owner.obj");
        for (generation, delta) in [0, 1, 5, 2].into_iter().enumerate() {
            std::fs::write(&owner, object(machine, delta)).unwrap();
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
                    .arg(&entry)
                    .arg(&owner)
                    .env("BALD_CACHE", if fresh { "0".into() } else { t.path("warm.cache").into_os_string() })
                    .output()
                    .unwrap();
                let log = String::from_utf8(output.stderr).unwrap();
                assert!(output.status.success(), "{target}: {log}");
                log
            };
            let log = link(false);
            if generation > 0 {
                assert!(log.contains("patch-link"), "{target}: {log}");
            }
            link(true);
            let image = t.path("warm.exe");
            let bytes = std::fs::read(t.path("warm.cache.pe-incr")).unwrap();
            let state = State::decode(&bytes).unwrap();
            assert_ne!(state.binding_root, [0; 16], "weak forest is active");
            let pointers = pe_section_bytes(&image, b".data");
            let fresh = pe_section_bytes(&t.path("fresh.exe"), b".data");
            assert_eq!(&pointers[..128], &fresh[..128]);
            for i in 0..16 {
                let value = u64::from_le_bytes(pointers[i * 8..i * 8 + 8].try_into().unwrap());
                let expected = ((i * 7 % 24) * 3 + (i + delta as usize) % 64) % 251;
                assert_eq!(read_at_rva(&image, value - state.image_base, 1), [expected as u8]);
            }
            assert!(link(false).contains("null-link"));
        }
    }
}

#[test]
fn strict_lld_last_weak_owner_matches_fresh_after_both_owners_change() {
    if !tools() {
        return;
    }
    for (target, machine) in [("x86_64-pc-windows-msvc", 0x8664), ("aarch64-pc-windows-msvc", 0xaa64)] {
        for reverse in [false, true] {
            let t = P::new();
            let mut source = String::from("int entry(void){return 42;}\n");
            for i in 0..16 {
                source.push_str(&format!("extern char w{i:06};\n"));
            }
            source.push_str("void *pointers[]={");
            for i in 0..16 {
                source.push_str(&format!("&w{i:06},"));
            }
            source.push_str("};\n");
            let entry = t.cc_target(target, "entry.c", &source);
            let owners = [t.path("a.obj"), t.path("b.obj")];
            let mut deltas = [0, 5];
            std::fs::write(&owners[1], object(machine, deltas[1])).unwrap();
            for (generation, (owner, delta)) in [(0, 0), (1, 9), (0, 3), (1, 2), (0, 6)].into_iter().enumerate() {
                deltas[owner] = delta;
                std::fs::write(&owners[owner], object(machine, delta)).unwrap();
                let link = |fresh: bool| {
                    let prefix = if fresh { "fresh" } else { "warm" };
                    let output = bald_as_lld_link(t.dir.path())
                        .args([
                            "--threads=1",
                            "--stats",
                            "/incremental",
                            "/opt:noref",
                            "/force:multiple",
                            "/nodefaultlib",
                            "/entry:entry",
                            "/subsystem:console",
                        ])
                        .arg(format!("/out:{}", t.path(&format!("{prefix}.exe")).display()))
                        .arg(&entry)
                        .arg(&owners[usize::from(reverse)])
                        .arg(&owners[usize::from(!reverse)])
                        .env("BALD_CACHE", if fresh { "0".into() } else { t.path("strict.cache").into_os_string() })
                        .output()
                        .unwrap();
                    let log = String::from_utf8(output.stderr).unwrap();
                    assert!(output.status.success(), "{target} reverse={reverse}: {log}");
                    log
                };
                let log = link(false);
                if generation > 0 {
                    assert!(log.contains("patch-link"), "{target} reverse={reverse}: {log}");
                }
                let fresh_log = link(true);
                let warning_lines = |log: &str| {
                    log.lines()
                        .filter(|line| {
                            line.starts_with("bald: warning: duplicate symbol:") || line.starts_with(">>> defined at ")
                        })
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                };
                let warnings = warning_lines(&log);
                assert_eq!(warnings.len(), 32, "all 16 duplicate diagnostics remain visible");
                assert_eq!(warnings, warning_lines(&fresh_log), "warm diagnostics retain exact full-link text/order");
                let bytes = std::fs::read(t.path("strict.cache.pe-incr")).unwrap();
                let state = State::decode(&bytes).unwrap();
                assert_ne!(state.binding_root, [0; 16], "strict last-wins retains the weak forest");
                let image = t.path("warm.exe");
                let pointers = pe_section_bytes(&image, b".data");
                assert_eq!(&pointers[..128], &pe_section_bytes(&t.path("fresh.exe"), b".data")[..128]);
                let selected_delta = deltas[usize::from(!reverse)] as usize;
                for i in 0..16 {
                    let value = u64::from_le_bytes(pointers[i * 8..i * 8 + 8].try_into().unwrap());
                    let expected = ((i * 7 % 24) * 3 + (i + selected_delta) % 64) % 251;
                    assert_eq!(read_at_rva(&image, value - state.image_base, 1), [expected as u8]);
                }
                assert!(link(false).contains("null-link"));
            }
        }
    }
}

#[test]
fn strict_lld_new_private_target_conflict_is_diagnosed_after_warm_edit() {
    if !tools() {
        return;
    }
    for (target, machine) in [("x86_64-pc-windows-msvc", 0x8664), ("aarch64-pc-windows-msvc", 0xaa64)] {
        let t = P::new();
        let entry =
            t.cc_target(target, "entry.c", "extern char w000000; void *p=&w000000; int entry(void){return 42;}");
        let mut bytes = object(machine, 0);
        let symbols = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let first = bytes[symbols..symbols + 18].to_vec();
        bytes[symbols + 3 * 18..symbols + 4 * 18].copy_from_slice(&first);
        bytes[symbols + 4 * 18..symbols + 4 * 18 + 7].copy_from_slice(b"w000000");
        bytes[symbols + 5 * 18..symbols + 5 * 18 + 4].copy_from_slice(&0u32.to_le_bytes());
        let owner = t.path("owner.obj");
        std::fs::write(&owner, &bytes).unwrap();
        let link = |fresh: bool| {
            bald_as_lld_link(t.dir.path())
                .args([
                    "--threads=1",
                    "--stats",
                    "/incremental",
                    "/opt:noref",
                    "/nodefaultlib",
                    "/entry:entry",
                    "/subsystem:console",
                ])
                .arg(format!("/out:{}", t.path(if fresh { "fresh.exe" } else { "warm.exe" }).display()))
                .arg(&entry)
                .arg(&owner)
                .env("BALD_CACHE", if fresh { "0".into() } else { t.path("fatal.cache").into_os_string() })
                .output()
                .unwrap()
        };
        let cold = link(false);
        assert!(cold.status.success(), "{}", String::from_utf8_lossy(&cold.stderr));
        let state_bytes = std::fs::read(t.path("fatal.cache.pe-incr")).unwrap();
        assert_ne!(State::decode(&state_bytes).unwrap().binding_root, [0; 16]);
        // Both targets still have identical spelling, value and section; only
        // identity changes, introducing a fatal duplicate without /force.
        bytes[symbols + 5 * 18..symbols + 5 * 18 + 4].copy_from_slice(&3u32.to_le_bytes());
        std::fs::write(&owner, &bytes).unwrap();
        for fresh in [false, true] {
            let output = link(fresh);
            let log = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{target} fresh={fresh}: {log}");
            assert!(log.contains("duplicate symbol: w000000"), "{target} fresh={fresh}: {log}");
            assert!(!log.contains("patch-link"), "a fatal cold diagnostic must not commit a patch: {log}");
        }
    }
}
