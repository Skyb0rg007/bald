#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 2): output that differs from what ld64 writes.

use bald_test_support_macho::image::{le32, read_at_vmaddr, section};
use bald_test_support_macho::macho::{Md, Sdk, have_tools, sym_addr};

/// An x86_64 `X86_64_RELOC_GOT_LOAD` (`movq _x@GOTPCREL(%rip), %reg`)
/// only asks for the address of `_x`; turning the load into
/// `leaq _x(%rip)` is an optional optimisation that ld64 applies only when
/// the target lies within the instruction's signed 32-bit reach. A target
/// behind a zero-fill section larger than 2 GiB is out of that reach, but
/// its GOT slot (in `__DATA_CONST`, next to `__TEXT`) is not, so ld64 keeps
/// the GOT load. bald relaxes unconditionally and then rejects its own
/// rewritten displacement with "pc-relative relocation out of range",
/// refusing to link a valid program.
#[test]
fn x86_64_got_load_to_far_target_keeps_the_got_slot() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    let target = "x86_64-apple-macos11";
    for incremental in [false, true] {
        let t = Md::new();
        let pad = t.cc_for(target, "pad.s", ".globl _pad\n.zerofill __DATA,__bss,_pad,0x90000000,4\n");
        let far = t.cc_for(
            target,
            "far.s",
            ".globl _far_var,_far_var2\n.zerofill __DATA,__zz,_far_var,8,4\n.zerofill __DATA,__zz,_far_var2,8,4\n",
        );
        let sdk = Sdk::or_stand_in();
        let mut flags = sdk.libs().to_vec();
        if incremental {
            flags.push("--incremental");
        }
        // The retained output's changed main gains a previously unused far
        // target. Its GOT slot must be allocated by the patch or fresh fallback.
        for target_symbol in ["_far_var", "_far_var2"] {
            let main = t.cc_for(
                target,
                "main.s",
                &format!(
                    ".text\n.globl _main\n_main:\n movq {target_symbol}@GOTPCREL(%rip), %rax\n movb (%rax), %al\n ret\n"
                ),
            );
            let (exe, out) = t.link(&[&pad, &main, &far], &flags);
            assert!(
                out.status.success(),
                "a GOT load of a far symbol must link through its GOT slot: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let d = std::fs::read(&exe).unwrap();
            let main_addr = sym_addr(&exe, "_main");
            let far_addr = sym_addr(&exe, target_symbol);
            assert!(far_addr - main_addr > 0x8000_0000, "test layout must put _far_var out of rel32 reach");
            // `movq disp(%rip), %rax` is 48 8b 05 <disp32>.
            let insn = read_at_vmaddr(&d, main_addr, 7).expect("_main bytes");
            assert_eq!(&insn[..3], &[0x48, 0x8b, 0x05], "the load must stay a GOT load: {insn:02x?}");
            let slot = (main_addr + 7).wrapping_add(le32(&insn, 3) as i32 as i64 as u64);
            let got = section(&d, "__got").expect("no __got");
            assert!(got.address <= slot && slot < got.address + got.size, "movq must read a __got slot, not {slot:#x}");
            if !incremental {
                break;
            }
        }
    }
}

/// The caller remains unchanged while an edited zero-fill input moves its
/// target out of, then back into, rel32 reach. Retained links must choose the
/// same instruction and slot contents as a fresh link at every step.
#[test]
fn x86_64_got_load_rechecks_reach_after_incremental_layout_changes() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    use bald_test_support_incremental::{compile_asm, fixture, fresh_equal, link};
    let tmp = fixture();
    let dir = tmp.path();
    let triple = "x86_64-apple-macos11";
    compile_asm(dir, triple, "main", ".text\n.globl _main\n_main: movq _far_var@GOTPCREL(%rip), %rax\nret\n");
    compile_asm(dir, triple, "far", ".globl _far_var\n.zerofill __DATA,__zz,_far_var,8,4\n");
    let args = [
        "--no-fork",
        "--threads=1",
        "--incremental",
        "-arch",
        "x86_64",
        "-platform_version",
        "macos",
        "11",
        "11",
        "-static",
        "-e",
        "_main",
        "-no_uuid",
        "-no_adhoc_codesign",
        "pad.o",
        "main.o",
        "far.o",
    ];
    for size in [0x1000, 0x9000_0000, 0x1000] {
        compile_asm(dir, triple, "pad", &format!(".globl _pad\n.zerofill __DATA,__bss,_pad,{size},4\n"));
        link(dir, &args, false);
        fresh_equal(dir, &args);
        let exe = dir.join("out");
        let d = std::fs::read(&exe).unwrap();
        let main = sym_addr(&exe, "_main");
        let target = sym_addr(&exe, "_far_var");
        let insn = read_at_vmaddr(&d, main, 7).unwrap();
        let address = (main + 7).wrapping_add_signed(le32(&insn, 3) as i32 as i64);
        if size == 0x1000 {
            assert_eq!(&insn[..3], &[0x48, 0x8d, 0x05], "near target should relax to LEA");
            assert_eq!(address, target);
        } else {
            assert!(target - main > 0x8000_0000);
            assert_eq!(&insn[..3], &[0x48, 0x8b, 0x05], "far target must retain MOV");
            let slot = read_at_vmaddr(&d, address, 8).expect("GOT slot bytes");
            assert_eq!(u64::from_le_bytes(slot.try_into().unwrap()), target);
        }
    }
}

#[test]
fn arm64_small_selector_stub_loads_the_selector_and_branches_to_dispatcher() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    let t = Md::new();
    let obj = t.cc_for(
        "arm64-apple-macos11",
        "objc.s",
        ".text\n.globl _main\n_main: bl \"_objc_msgSend$foo\"\nret\n.globl _objc_msgSend\n_objc_msgSend: ret\n.subsections_via_symbols\n",
    );
    // Exercise both option orders; the final selector-stub policy wins.
    for (options, width) in
        [(&["-objc_stubs_fast", "-objc_stubs_small"][..], 12), (&["-objc_stubs_small", "-objc_stubs_fast"][..], 32)]
    {
        let mut args = vec!["-static", "-e", "_main"];
        args.extend_from_slice(options);
        let (exe, result) = t.link(&[&obj], &args);
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let bytes = std::fs::read(&exe).unwrap();
        let stubs = section(&bytes, "__objc_stubs").unwrap();
        assert_eq!(stubs.size, width);
        if width == 12 {
            let stub = read_at_vmaddr(&bytes, stubs.address, 12).unwrap();
            assert_eq!(le32(&stub, 0) & 0x9f00_001f, 0x9000_0001, "ADRP x1");
            assert_eq!(le32(&stub, 4) & 0xffc0_03ff, 0xf940_0021, "LDR x1, [x1]");
            let adrp = le32(&stub, 0);
            let pages = i64::from(((adrp >> 5) & 0x7ffff) << 2 | ((adrp >> 29) & 3));
            let page_delta = (pages << 43) >> 31;
            let selector = (stubs.address & !0xfff).wrapping_add_signed(page_delta)
                + u64::from((le32(&stub, 4) >> 10) & 0xfff) * 8;
            assert_eq!(selector, section(&bytes, "__objc_selrefs").unwrap().address);
            let branch = le32(&stub, 8);
            assert_eq!(branch & 0xfc00_0000, 0x1400_0000, "B dispatcher");
            let delta = ((branch << 6) as i32 >> 4) as i64;
            assert_eq!((stubs.address + 8).wrapping_add_signed(delta), sym_addr(&exe, "_objc_msgSend"));
        }
    }
}

#[test]
fn retained_weak_exports_keep_both_weak_header_flags_without_references() {
    if !have_tools() {
        eprintln!("skipping: Mach-O toolchain unavailable");
        return;
    }
    use bald_test_support_incremental::{compile_asm, fixture, link};
    for arch in ["arm64", "x86_64"] {
        for fixups in ["-fixup_chains", "-no_fixup_chains"] {
            let tmp = fixture();
            let dir = tmp.path();
            let triple = format!("{arch}-apple-macos13");
            compile_asm(dir, &triple, "weak", ".text\n.globl _weak\n.weak_definition _weak\n_weak: ret\n");
            let args = [
                "--no-fork",
                "--stats",
                "--incremental",
                "-dylib",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "13",
                "13",
                "-no_uuid",
                "-no_adhoc_codesign",
                fixups,
                "weak.o",
                "edit.o",
            ];
            for value in [0, 1] {
                compile_asm(dir, &triple, "edit", &format!(".data\n.globl _value\n_value: .quad {value}\n"));
                let log = link(dir, &args, false);
                if value == 1 {
                    assert!(log.contains("patch-link:"), "{arch} {fixups}: {log}");
                }
                link(dir, &args, true);
                for output in ["out", "scratch/out"] {
                    let bytes = std::fs::read(dir.join(output)).unwrap();
                    assert_eq!(le32(&bytes, 24) & 0x1_8000, 0x1_8000, "{arch} {fixups} {output} edit={value}");
                }
            }
        }
    }
}
