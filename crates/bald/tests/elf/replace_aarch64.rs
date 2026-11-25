#![cfg(not(windows))]

//! qemu-user enforces branch target identification.

mod replace_cross;

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout};
use replace_cross::{
    compile, cross, exceptions_unwind_through_re_placed_code, link, re_place_a_pie, relink, replaced, run,
    shared_library_code_reads_thread_locals_through_the_slots_its_link_made, symbol, unit,
};

const GCC: &str = "aarch64-linux-gnu-gcc";
const GXX: &str = "aarch64-linux-gnu-g++";
const QEMU: &str = "qemu-aarch64-static";
const SYSROOT: &str = "/usr/aarch64-linux-gnu";

#[test]
fn an_aarch64_pie_is_re_placed_as_a_full_link_lays_it_out() {
    if !cross() {
        return;
    }
    for (lld, pic) in [(false, "-fPIE"), (true, "-fPIE"), (false, "-fPIC")] {
        // A descriptor's access to a library's thread-local is a full link's.
        let source = |first: bool| if pic == "-fPIC" { unit(first).replace(" + lib_tls", "") } else { unit(first) };
        re_place_a_pie(lld, &[pic, "-O2", "-g", "-ffunction-sections"], &["-pie"], source);
    }
}

/// `_start` with a note that marks the object for branch target
/// identification, as the compiler marks the others.
const START: &str = "\t.text\n\t.globl _start\n\t.type _start, %function\n_start:\n\tbti c\n\tbl main\n\
    \tmov x8, #93\n\tsvc #0\n\t.size _start, .-_start\n\t.section .note.gnu.property,\"a\"\n\t.p2align 3\n\
    \t.long 4\n\t.long 16\n\t.long 5\n\t.asciz \"GNU\"\n\t.long 0xc0000000\n\t.long 4\n\t.long 1\n\t.long 0\n";

#[test]
fn a_moved_aarch64_function_leaves_a_landing_pad_and_a_branch() {
    if !cross() {
        return;
    }
    for protection in ["-mbranch-protection=bti", "-mbranch-protection=none"] {
        let t = TestDir::new();
        let flags = [protection, "-O2", "-ffreestanding", "-fno-pic", "-ffunction-sections"];
        // Another object holds the function's address, and calls through it.
        let main = "typedef int (*fn)(int);\nint f(int), g(int);\nvolatile fn fp = f;\nvolatile fn gp = g;\n\
            int main(void) { return fp(4) + gp(5) + (fp == f); }\n";
        let small = "int ga = 3;\nint f(int x) { return x + ga; }\nint g(int x) { return x * 2; }\n";
        let large = "int ga = 3;\nint gb = 100;\nint f(int x) { if (x > 100) return x * ga + gb;\n\
            if (x < -5) return x - gb * ga; return x + ga + gb / 50 + (x & 1) * gb; }\n\
            int g(int x) { return x * 2; }\n";
        let inputs = [compile(&t, "start.S", START, &flags), t.path("unit.o"), compile(&t, "main.c", main, &flags)];
        let link_flags = ["-nostdlib", "-static", "-Wl,--eh-frame-hdr"];
        compile(&t, "unit.c", small, &flags);
        assert!(!replaced(&link(&t, false, "out", &link_flags, &inputs)));
        assert_eq!(run(&t, "out").0, Some(18));
        let guarded = readelf_stdout(&["-n"], &t.path("out")).contains("BTI");
        assert_eq!(guarded, protection.ends_with("bti"));
        let was = symbol(&t.path("out"), "f");
        compile(&t, "unit.c", large, &flags);
        // The pointer the other object holds is the function's still, and
        // an indirect call through it lands where it may.
        assert_eq!(relink(&t, false, &link_flags, &inputs).0, Some(20), "{protection}");
        let body = symbol(&t.path("out"), "f");
        assert_ne!(body, was);
        let jump = read_at_va(&t.path("out"), was, 8);
        let words: Vec<u32> = jump.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect();
        let branch = |from: u64| 0x1400_0000 | (((body - from) >> 2) as u32 & 0x03ff_ffff);
        if guarded {
            // bti c; b body
            assert_eq!(words, [0xd503_245f, branch(was + 4)]);
        } else {
            assert_eq!(words[0], branch(was));
        }
    }
}

/// Exceptions unwind through re-placed code: its new frame descriptions,
/// landing pads and tables, which a static image's start-up code also
/// registers by the address of the section the patch moves.
#[test]
fn exceptions_unwind_through_re_placed_aarch64_code() {
    exceptions_unwind_through_re_placed_code(&[("-fno-pic", "-static"), ("-fPIE", "-static-pie"), ("-fPIE", "-pie")]);
}

/// A shared library's code reaches a thread-local through what the loader
/// fills: a descriptor's two words, or a slot
/// that holds its offset from the thread pointer. An edit that reads the ones the link made
/// slots for is re-placed; one that needs another, or leaves one unread,
/// links in full.
#[test]
fn an_aarch64_shared_library_code_reads_thread_locals_through_the_slots_its_link_made() {
    shared_library_code_reads_thread_locals_through_the_slots_its_link_made();
}
