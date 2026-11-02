//! Re-placing a contribution must preserve bindings and image permissions.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, assert_ok, pe_section, pe_section_bytes, read_at_rva, stderr, tools};
use std::path::Path;
use std::process::{Command, Output};

fn compile(t: &P, arm: bool, name: &str, source: &str) -> std::path::PathBuf {
    t.cc_flags(if arm { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }, name, source, &[])
}
fn try_link(t: &P, objects: &[&Path], fresh: bool) -> Output {
    if fresh {
        std::fs::create_dir_all(t.path("fresh")).unwrap();
    }
    Command::new(bald_executable())
        .args(["--no-fork", "--stats", "/incremental", "/entry:entry", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", t.path(if fresh { "fresh/app.exe" } else { "app.exe" }).display()))
        .args(objects)
        .env("BALD_CACHE", if fresh { "0".into() } else { t.path("cache").into_os_string() })
        .output()
        .unwrap()
}
fn link(t: &P, objects: &[&Path], fresh: bool) -> Output {
    let out = try_link(t, objects, fresh);
    assert_ok(&out);
    out
}
fn equal(t: &P, objects: &[&Path]) -> Output {
    let out = link(t, objects, false);
    link(t, objects, true);
    assert!(
        std::fs::read(t.path("app.exe")).unwrap() == std::fs::read(t.path("fresh/app.exe")).unwrap(),
        "cached output differs from scratch: {}",
        stderr(&out)
    );
    let null = link(t, objects, false);
    assert!(stderr(&null).contains("null-link"), "{}", stderr(&null));
    out
}

#[test]
fn absolute_symbol_edits_refresh_unchanged_callers() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let entry = compile(
            &t,
            arm,
            "entry.s",
            if arm {
                ".text\n.globl entry\nentry: adrp x1,pointer; ldr w0,[x1,:lo12:pointer]; ret\n.section .rdata,\"dr\"\npointer: .long value\n"
            } else {
                ".text\n.globl entry\nentry: mov $value,%eax; ret\n"
            },
        );
        for value in [42, 43, 42, 43] {
            let defs = compile(&t, arm, "defs.s", &format!(".globl value\n.set value,{value}\n"));
            equal(&t, &[&entry, &defs]);
        }
    }
}

#[test]
fn weak_alias_edits_refresh_unchanged_callers() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let entry = compile(
            &t,
            arm,
            "entry.s",
            if arm {
                ".text\n.globl entry,foo,bar\nentry: b alias\nfoo: mov w0,#42;ret\nbar: mov w0,#43;ret\n"
            } else {
                ".text\n.globl entry,foo,bar\nentry: jmp alias\nfoo: mov $42,%eax;ret\nbar: mov $43,%eax;ret\n"
            },
        );
        for target in ["foo", "bar", "foo", "bar"] {
            let defs = compile(&t, arm, "defs.s", &format!(".weak alias\n.set alias,{target}\n"));
            equal(&t, &[&entry, &defs]);
        }
    }
}

#[test]
fn common_symbol_growth_refreshes_storage() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let entry = compile(
            &t,
            arm,
            "entry.s",
            if arm {
                ".text\n.globl entry\nentry: adrp x0,value;add x0,x0,:lo12:value;ret\n"
            } else {
                ".text\n.globl entry\nentry: lea value(%rip),%rax;ret\n"
            },
        );
        for size in [4, 8192, 4, 8192] {
            let defs = compile(&t, arm, "defs.s", &format!(".comm value,{size},2\n"));
            let objects = [&*entry, &*defs];
            let out = link(&t, &objects, false);
            link(&t, &objects, true);
            // Growing COMMONs can move into an owned reserve rather than
            // reproducing cold layout. Check each consumer and its complete
            // zero-filled allocation, including after shrinking again.
            let state = std::fs::read(t.path("cache.pe-incr")).unwrap();
            let state = bald_pe_incr_state::state::State::decode(&state).unwrap();
            for fresh in [false, true] {
                let image = t.path(if fresh { "fresh/app.exe" } else { "app.exe" });
                let (text, code) = pe_section(&image, b".text");
                let target = if arm {
                    let page = u32::from_le_bytes(code[..4].try_into().unwrap());
                    let add = u32::from_le_bytes(code[4..8].try_into().unwrap());
                    assert_eq!(page & 0x9f00001f, 0x90000000);
                    assert_eq!(add & 0xffc003ff, 0x91000000);
                    let immediate = ((page >> 29) & 3) | ((page >> 3) & 0x1ffffc);
                    let displacement = i64::from((immediate << 11) as i32 >> 11) << 12;
                    (text & !4095).wrapping_add_signed(displacement) + u64::from((add >> 10) & 4095)
                } else {
                    assert_eq!(&code[..3], &[0x48, 0x8d, 0x05]);
                    (text + 7).wrapping_add_signed(i32::from_le_bytes(code[3..7].try_into().unwrap()).into())
                };
                assert!(target >= pe_section(&image, b".data").0);
                assert_eq!(read_at_rva(&image, target, size), vec![0; size]);
                if !fresh {
                    let Some(bald_pe_incr_model::Resolved::Defined { rva, .. }) = state.resolve(b"value") else {
                        panic!("COMMON storage missing: {}", stderr(&out));
                    };
                    assert_eq!(target, rva, "stale COMMON consumer: {}", stderr(&out));
                }
            }
            let before = std::fs::read(t.path("app.exe")).unwrap();
            assert!(stderr(&link(&t, &objects, false)).contains("null-link"));
            assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), before);
        }
    }
}

#[test]
fn section_permission_edits_refresh_image_headers() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let entry = compile(&t, arm, "entry.s", ".text\n.globl entry\nentry: ret\n");
        for flags in ["dr", "dw", "dr", "dw"] {
            let defs = compile(&t, arm, "defs.s", &format!(".section .custom,\"{flags}\"\n.long 1\n"));
            equal(&t, &[&entry, &defs]);
        }
    }
}

#[test]
fn unchanged_special_bindings_keep_body_patches() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = compile(&t, false, "entry.s", ".text\n.globl entry\nentry: jmp alias\n");
    for (step, value) in [42, 43, 44].into_iter().enumerate() {
        let defs = compile(
            &t,
            false,
            "defs.s",
            &format!(
                ".text\n.globl foo\nfoo: mov ${value},%eax;ret\n.weak alias\n.set alias,foo\n.globl constant\n.set constant,7\n.comm buffer,4,2\n"
            ),
        );
        let out = equal(&t, &[&entry, &defs]);
        if step > 0 {
            assert!(stderr(&out).contains("patch-link"), "{}", stderr(&out));
        }
        assert_eq!(pe_section_bytes(&t.path("app.exe"), b".text")[0], 0xe9);
    }
}

#[test]
fn removing_a_permission_donor_refreshes_surviving_contributions() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = compile(&t, false, "entry.s", ".text\n.globl entry\nentry: ret\n");
    let kept = compile(&t, false, "kept.s", ".section .custom,\"dr\"\n.long 7\n");
    for present in [true, false, true, false] {
        let donor =
            compile(&t, false, "donor.s", if present { ".section .custom,\"dw\"\n.long 1\n" } else { ".text\n" });
        equal(&t, &[&entry, &kept, &donor]);
    }
}

#[test]
fn permission_edits_rebuild_same_named_physical_sections() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = compile(&t, false, "entry.s", ".text\n.globl entry\nentry: ret\n");
    let donor = compile(&t, false, "donor.s", ".section .custom,\"dw\"\n.long 7\n");
    for (step, flags) in ["dr", "dw", "dr"].into_iter().enumerate() {
        let edited = compile(&t, false, "edited.s", &format!(".section .custom,\"{flags}\"\n.long 1\n"));
        let out = equal(&t, &[&entry, &edited, &donor]);
        if step > 0 {
            assert!(!stderr(&out).contains("patch-link"), "{}", stderr(&out));
        }
    }
}

fn returned_constant(image: &Path) -> u32 {
    let code = pe_section_bytes(image, b".text");
    let mut at = 0usize;
    for _ in 0..8 {
        if code[at] == 0xb8 {
            return u32::from_le_bytes(code[at + 1..at + 5].try_into().unwrap());
        }
        assert_eq!(code[at], 0xe9);
        let delta = i32::from_le_bytes(code[at + 1..at + 5].try_into().unwrap());
        at = usize::try_from(at as i64 + 5 + i64::from(delta)).unwrap();
    }
    panic!("function thunk chain did not end");
}

#[test]
fn unchanged_special_bindings_keep_growing_code_patchable() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = compile(&t, false, "entry.s", ".text\n.globl entry\nentry: jmp alias\n");
    // More than four outputs exercises the spilled flag summary too; other
    // tests cover the inline form used by ordinary objects.
    let metadata: String = (0..6).map(|i| format!(".section .meta{i},\"dr\"\n.long 7\n")).collect();
    for (step, padding) in [0, 300, 600].into_iter().enumerate() {
        let defs = compile(
            &t,
            false,
            "defs.s",
            &format!(
                ".text\n.globl foo\nfoo: mov ${},%eax;ret\n.space {padding}\n.weak alias\n.set alias,foo\n.globl constant\n.set constant,7\n.comm buffer,4,2\n{metadata}",
                42 + step
            ),
        );
        let objects = [&entry as &Path, &defs];
        let out = link(&t, &objects, false);
        if step > 0 {
            assert!(stderr(&out).contains("patch-link"), "{}", stderr(&out));
            assert!(stderr(&out).contains("pe-replace-emit"), "{}", stderr(&out));
        }
        link(&t, &objects, true);
        assert_eq!(returned_constant(&t.path("app.exe")), 42 + step as u32);
        assert_eq!(returned_constant(&t.path("fresh/app.exe")), 42 + step as u32);
        let null = link(&t, &objects, false);
        assert!(stderr(&null).contains("null-link"), "{}", stderr(&null));
    }
}

#[test]
fn replacement_machine_changes_report_current_errors() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let entry = compile(&t, arm, "entry.s", ".text\n.globl entry\nentry: ret\n");
        let source = ".text\n.globl helper\nhelper: ret\n";
        let defs = compile(&t, arm, "defs.s", source);
        equal(&t, &[&entry, &defs]);
        compile(&t, !arm, "defs.s", source);
        for fresh in [false, true] {
            let out = try_link(&t, &[&entry, &defs], fresh);
            assert!(!out.status.success(), "wrong-machine object was accepted: {}", stderr(&out));
            assert!(stderr(&out).contains("COFF machine"), "{}", stderr(&out));
        }
        compile(&t, arm, "defs.s", source);
        equal(&t, &[&entry, &defs]);
    }
}
