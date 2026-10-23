//! A function-entry thunk cannot stand in for an interior code address.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::export_rva as export;
use bald_test_support_pe::pe::{
    P, assert_ok, header_field, pe_section_bytes, read_at_rva, stderr, tools,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn helper(t: &P, arm: bool, padding: usize, pointer: bool) -> PathBuf {
    let code = if arm {
        "nop; nop; mov w0,#42; ret"
    } else {
        ".fill 8,1,0x90; mov $42,%eax; ret"
    };
    let pointer = if pointer {
        ".section .rdata,\"dr\"\n.globl pointer\npointer: .quad helper+8\n"
    } else {
        ""
    };
    t.cc_flags(
        if arm {
            "aarch64-pc-windows-msvc"
        } else {
            "x86_64-pc-windows-msvc"
        },
        "helper.s",
        &format!(".text\n.globl helper\nhelper: {code}\n.fill {padding},1,0\n{pointer}"),
        &[],
    )
}

fn entry(t: &P, arm: bool, offset: u32) -> PathBuf {
    let path = t.cc_flags(
        if arm {
            "aarch64-pc-windows-msvc"
        } else {
            "x86_64-pc-windows-msvc"
        },
        "entry.s",
        &format!(
            ".text\n.globl entry\nentry: {} helper+{}\n",
            if arm { "b" } else { "jmp" },
            if arm { 0 } else { offset }
        ),
        &[],
    );
    if arm && offset != 0 {
        // LLVM's assembler rejects nonzero BRANCH26 expressions. The valid
        // COFF relocation carries its byte addend in the branch immediate.
        let mut bytes = std::fs::read(&path).unwrap();
        let object = bald_coff::CoffObject::parse("entry", &bytes).unwrap();
        let at = object.sections[0].pointer_to_raw_data as usize;
        bytes[at..at + 4].copy_from_slice(&(0x1400_0000 | (offset / 4)).to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
    }
    path
}

fn command(t: &P, objects: &[&Path], fresh: bool) -> Command {
    if fresh {
        std::fs::create_dir_all(t.path("fresh")).unwrap();
    }
    let mut command = Command::new(bald_executable());
    command
        .args([
            "--no-fork",
            "--stats",
            "/incremental",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            "/export:helper",
        ])
        .arg(format!(
            "/out:{}",
            t.path(if fresh { "fresh/app.exe" } else { "app.exe" })
                .display()
        ))
        .args(objects)
        .env_remove("BALD_CACHE")
        .envs(fresh.then_some(("BALD_CACHE", "0")));
    command
}

fn link(t: &P, objects: &[&Path], fresh: bool) -> Output {
    let out = command(t, objects, fresh).output().unwrap();
    assert_ok(&out);
    out
}

fn check_code(image: &Path, arm: bool, at: u64, value: u32) {
    let expected = if arm {
        (0x5280_0000 | (value << 5)).to_le_bytes().to_vec()
    } else {
        [vec![0xb8], value.to_le_bytes().to_vec()].concat()
    };
    assert_eq!(read_at_rva(image, at, expected.len()), expected);
}

fn check_target(t: &P, arm: bool) {
    let image = t.path("app.exe");
    check_code(&image, arm, export(&image, "helper") + 8, 42);
}

#[test]
fn unchanged_interior_references_prevent_function_entry_thunks() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        for pointer in [false, true] {
            let t = P::new();
            let caller = entry(&t, arm, if pointer { 0 } else { 8 });
            let reference = t.cc_flags(
                if arm {
                    "aarch64-pc-windows-msvc"
                } else {
                    "x86_64-pc-windows-msvc"
                },
                "pointer.s",
                if pointer {
                    ".section .rdata,\"dr\"\n.quad helper+8\n"
                } else {
                    ".data\n.long 0\n"
                },
                &[],
            );
            let callee = helper(&t, arm, 0, false);
            link(&t, &[&caller, &reference, &callee], false);
            check_target(&t, arm);
            helper(&t, arm, 300, false);
            let out = link(&t, &[&caller, &reference, &callee], false);
            check_target(&t, arm);
            assert!(!stderr(&out).contains("patch-link"), "{}", stderr(&out));
            link(&t, &[&caller, &reference, &callee], true);
            assert!(
                std::fs::read(t.path("app.exe")).unwrap()
                    == std::fs::read(t.path("fresh/app.exe")).unwrap(),
                "cached image differs from scratch: arm={arm}, pointer={pointer}"
            );
            // The presence of an interior reference must still allow a
            // same-size body edit through the ordinary in-place patch.
            let mut bytes = std::fs::read(&callee).unwrap();
            let object = bald_coff::CoffObject::parse("callee", &bytes).unwrap();
            let at = object.sections[0].pointer_to_raw_data as usize + 8;
            if arm {
                bytes[at..at + 4].copy_from_slice(&0x5280_0560u32.to_le_bytes());
            } else {
                bytes[at + 1] = 43;
            }
            std::fs::write(&callee, bytes).unwrap();
            let out = link(&t, &[&caller, &reference, &callee], false);
            assert!(stderr(&out).contains("patch-link"), "{}", stderr(&out));
            let image = t.path("app.exe");
            check_code(&image, arm, export(&image, "helper") + 8, 43);
        }
    }
}

#[test]
fn adding_an_interior_reference_after_a_function_moved_relinks() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let caller = entry(&t, arm, 0);
        let callee = helper(&t, arm, 0, false);
        link(&t, &[&caller, &callee], false);
        helper(&t, arm, 300, false);
        let out = link(&t, &[&caller, &callee], false);
        assert!(stderr(&out).contains("patch-link"), "{}", stderr(&out));
        entry(&t, arm, 8);
        let out = link(&t, &[&caller, &callee], false);
        check_target(&t, arm);
        assert!(!stderr(&out).contains("patch-link"), "{}", stderr(&out));
    }
}

#[test]
fn a_moved_objects_own_interior_reference_keeps_the_body_address() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let caller = entry(&t, arm, 0);
        let callee = helper(&t, arm, 0, true);
        link(&t, &[&caller, &callee], false);
        helper(&t, arm, 8192, true);
        let source = std::fs::read_to_string(t.path("helper.s"))
            .unwrap()
            .replace("42", "43");
        let callee = t.cc_flags(
            if arm {
                "aarch64-pc-windows-msvc"
            } else {
                "x86_64-pc-windows-msvc"
            },
            "helper.s",
            &source,
            &[],
        );
        link(&t, &[&caller, &callee], false);
        let image = t.path("app.exe");
        let body = export(&image, "helper") + 8;
        check_code(&image, arm, body, 43);
        let base = u64::from_str_radix(
            header_field(&image, "ImageBase").trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let pointer =
            u64::from_le_bytes(pe_section_bytes(&image, b".rdata")[..8].try_into().unwrap());
        assert_eq!(
            pointer,
            base + body,
            "own interior pointer must address the current body"
        );
    }
}

#[test]
fn retained_comdat_references_to_a_section_keep_the_function_body() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let caller = entry(&t, arm, 0);
        let target = if arm {
            "aarch64-pc-windows-msvc"
        } else {
            "x86_64-pc-windows-msvc"
        };
        let standin = t.cc_flags(
            target,
            "standin.s",
            ".section .rdata,\"dr\",discard,pointer\n.globl pointer\npointer: .quad helper+8\n",
            &[],
        );
        let callee = |padding, pointer| {
            let code = if arm {
                "nop; nop; mov w0,#42; ret"
            } else {
                ".fill 8,1,0x90; mov $42,%eax; ret"
            };
            let pointer = if pointer {
                ".section .rdata,\"dr\",discard,pointer\n.globl pointer\npointer: .quad base+16\n"
            } else {
                ""
            };
            t.cc_flags(target, "callee.s", &format!(".text\nbase: .space 8\n.globl helper\nhelper: {code}\n.fill {padding},1,0\n{pointer}"), &[])
        };
        let object = callee(0, true);
        let link = |fresh| {
            let out = command(&t, &[&caller, &object, &standin], fresh)
                .arg("/export:pointer,DATA")
                .output()
                .unwrap();
            assert_ok(&out);
            out
        };
        link(false);
        callee(300, false);
        let out = link(false);
        let image = t.path("app.exe");
        let data = read_at_rva(&image, export(&image, "pointer"), 8);
        let pointer = u64::from_le_bytes(data.try_into().unwrap());
        check_code(&image, arm, pointer - 0x1_4000_0000, 42);
        assert!(!stderr(&out).contains("patch-link"), "{}", stderr(&out));
        link(true);
        assert!(std::fs::read(image).unwrap() == std::fs::read(t.path("fresh/app.exe")).unwrap());
    }
}

#[test]
fn private_section_addresses_relocate_with_their_object() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let caller = entry(&t, arm, 0);
        let callee = |padding| {
            let code = if arm {
                "nop; nop; mov w0,#42; ret"
            } else {
                ".fill 8,1,0x90; mov $42,%eax; ret"
            };
            t.cc_flags(if arm { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" },
                "private.s", &format!(".text\nbase: .space 8\n.globl helper\nhelper: {code}\n.fill {padding},1,0\n.section .rdata,\"dr\"\n.quad base+16\n"), &[])
        };
        let object = callee(0);
        link(&t, &[&caller, &object], false);
        callee(300);
        let out = link(&t, &[&caller, &object], false);
        assert!(stderr(&out).contains("pe-replace:"), "{}", stderr(&out));
        let image = t.path("app.exe");
        let bytes = pe_section_bytes(&image, b".rdata");
        let pointer = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        check_code(&image, arm, pointer - 0x1_4000_0000, 42);
    }
}

#[test]
fn retained_private_code_dependencies_survive_an_earlier_move() {
    if !tools() {
        return;
    }
    for arm in [false, true] {
        let t = P::new();
        let caller = entry(&t, arm, 0);
        let target = if arm {
            "aarch64-pc-windows-msvc"
        } else {
            "x86_64-pc-windows-msvc"
        };
        let code = if arm {
            "mov w0,#42; ret"
        } else {
            "mov $42,%eax; ret"
        };
        let standin = t.cc_flags(target, "standin.s", &format!(".section .text$private,\"xr\"\nother_private: {code}\n.section .rdata,\"dr\",discard,pointer\n.globl pointer\npointer: .quad other_private\n"), &[]);
        let callee = |stage| {
            let private = if stage == 2 {
                String::new()
            } else {
                format!(
                    ".section .text$private,\"xr\"\nprivate: {code}\n.fill {},1,0\n.section .rdata,\"dr\",discard,pointer\n.globl pointer\npointer: .quad private\n",
                    if stage == 1 { 300 } else { 0 }
                )
            };
            t.cc_flags(
                target,
                "callee.s",
                &format!(".section .text$helper,\"xr\"\n.globl helper\nhelper: {code}\n{private}"),
                &[],
            )
        };
        let object = callee(0);
        let link = |fresh| {
            let out = command(&t, &[&caller, &object, &standin], fresh)
                .arg("/export:pointer,DATA")
                .output()
                .unwrap();
            assert_ok(&out);
            out
        };
        link(false);
        callee(1);
        let out = link(false);
        assert!(stderr(&out).contains("pe-replace:"), "{}", stderr(&out));
        callee(2);
        let out = link(false);
        let image = t.path("app.exe");
        let bytes = read_at_rva(&image, export(&image, "pointer"), 8);
        let pointer = u64::from_le_bytes(bytes.try_into().unwrap());
        check_code(&image, arm, pointer - 0x1_4000_0000, 42);
        assert!(!stderr(&out).contains("patch-link"), "{}", stderr(&out));
        link(true);
        assert!(std::fs::read(image).unwrap() == std::fs::read(t.path("fresh/app.exe")).unwrap());
    }
}
