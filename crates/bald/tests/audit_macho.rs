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
