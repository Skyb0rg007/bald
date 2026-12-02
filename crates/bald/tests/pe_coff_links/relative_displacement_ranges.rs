//! PE relative relocations preserve the final displacement.

use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::le;
use crate::lld_link_fixture::u32_at;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;

const FLAVORS: [&str; 3] = ["bald", "ld.lld", "lld-link"];

fn ready() -> Option<AsmLinks> {
    have(&["clang"]).then(AsmLinks::new)
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn pe32_rel32_wraps_in_the_native_address_domain() {
    let Some(t) = ready() else { return };
    let user = t.obj_for("call", "i686-windows-msvc", &[], ".text\n.globl _entry\n_entry:call _target-1\nret\n");
    let target = t.obj_for("target", "i686-windows-msvc", &[], ".globl _target\n.set _target,0x80401005\n");
    for flavor in FLAVORS {
        let flags: &[&str] = match flavor {
            "lld-link" => &["/entry:entry", "/subsystem:console", "/safeseh:no", "/base:0x400000"],
            "bald" => &["-flavor", "ld.bfd", "-m", "i386pe", "-e", "_entry", "--image-base=0x400000"],
            _ => &["-m", "i386pe", "-e", "_entry", "--image-base=0x400000"],
        };
        let output = t.link_to(&t.bald(flavor), "out", &[flags, &[&user, &target]].concat(), false);
        if flavor == "bald" {
            assert!(
                !output.status.success() && stderr(&output).contains("relocation truncated to fit"),
                "{}",
                stderr(&output)
            );
            continue;
        }
        assert!(output.status.success(), "{flavor}: {}", stderr(&output));
        let image = Image::read(&t.path("out"));
        let text = image.find(b".text").unwrap().rva;
        let code = image.section(b".text");
        assert_eq!(code[0], 0xe8, "{flavor}");
        let delta = i64::from(u32_at(code, 1) as i32);
        assert_eq!((0x40_0000 + i64::from(text) + 5 + delta) & 0xffff_ffff, 0x8040_1004, "{flavor}");
    }
}

/// Clang emits a standard AMD64 address relocation. Replace it with GNU COFF
/// PC8, keeping the low byte of its in-place addend.
#[test]
fn narrow_gnu_pc_relative_relocations_check_the_sum() {
    let Some(t) = ready() else { return };
    let user = t.obj_for(
        "short",
        "x86_64-windows-msvc",
        &[],
        ".text\n.globl entry\nentry:.byte 0xeb\n.long target-100\n.space 92,0x90\nret\n.space 102,0x90\n",
    );
    let target = t.obj_for("end", "x86_64-windows-msvc", &[], ".text\n.globl target\ntarget:ret\n");
    let original = std::fs::read(t.path(&user)).unwrap();
    assert_eq!(&original[20..28], b".text\0\0\0");
    let (raw, relocation) = (u32_at(&original, 40) as usize, u32_at(&original, 44) as usize);
    assert_eq!(u32_at(&original, raw + 1) as i32, -100);
    for (addend, success) in [(-100i32, true), (0, false), (-99, true)] {
        let mut data = original.clone();
        data[relocation + 8..relocation + 10].copy_from_slice(&0x12u16.to_le_bytes());
        data[raw + 1..raw + 5].copy_from_slice(&[addend as u8, 0x90, 0x90, 0x90]);
        std::fs::write(t.path(&user), data).unwrap();
        let flags = ["-flavor", "ld.bfd", "-m", "i386pep", "-e", "entry", &user, &target];
        let output = t.link_to(&t.bald("bald"), "out", &flags, false);
        assert_eq!(output.status.success(), success, "{addend}: {}", stderr(&output));
        if success {
            assert_eq!(i32::from(Image::read(&t.path("out")).section(b".text")[1]), 195 + addend, "{addend}");
        } else {
            assert!(stderr(&output).contains("truncated to fit 8 bits"), "{}", stderr(&output));
        }
    }
}

/// The virtual `.bss` is larger than 2 GiB; the file stays small.
#[test]
fn far_symbol_plus_addend_reaches_the_nearby_object() {
    let Some(t) = ready() else { return };
    for flavor in FLAVORS {
        let flags: &[&str] = match flavor {
            "lld-link" => &["/entry:entry", "/subsystem:console", "/opt:noref"],
            "bald" => &["-flavor", "ld.bfd", "-m", "i386pep", "-e", "entry"],
            _ => &["-m", "i386pep", "-e", "entry"],
        };
        for padding in [0x8000_2000u64, 0x8000_4000, 0x8000_2000] {
            let object = t.obj_for(
                "relative",
                "x86_64-windows-msvc",
                &[],
                &format!(
                    ".text\n.globl entry\nentry:lea end-0x80000000(%rip),%rax\nmovabs $end-0x80000000,%rcx\nret\n\
                     .bss\n.space {padding}\nend:\n.byte 0\n"
                ),
            );
            let incremental = if flavor == "lld-link" { "/incremental" } else { "--incremental" };
            std::fs::create_dir_all(t.path("fresh")).unwrap();
            for (output, warm, extra) in
                [("out", true, ["--stats", incremental]), ("fresh/out", false, [incremental; 2])]
            {
                t.link_to_ok(&t.bald(flavor), output, &[flags, &extra, &[&object]].concat(), warm);
                let image = Image::read(&t.path(output));
                let code = image.bytes(image.entry, 17);
                let displacement = i64::from(u32_at(code, 3) as i32);
                let target = (image.base + u64::from(image.entry) + 7).wrapping_add_signed(displacement);
                assert_eq!(target, le(&code[9..17]), "{flavor} {padding:#x} {output}");
                assert!(image.data.len() < 4 << 20, "{flavor} {padding:#x} {output}");
            }
        }
    }
}
