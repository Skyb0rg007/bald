//! AArch64 Cortex-A53 erratum 843419 and 835769 fixes.
//!
//! Each program places its erratum sequences with `.org` inside page-aligned
//! code, so the page offsets are known without looking at the image. A
//! moved instruction becomes a `b` to an 8-byte stub holding the relocated
//! instruction and a `b` back; running the program under QEMU proves the
//! moved loads still compute the right value.

use bald_test_support_base::elf_tools::{clang_object, read_at_va, sym_addr};
use bald_test_support_elf::aarch64::{A, tools, without_segment};
use std::path::{Path, PathBuf};
use std::process::Command;

fn word(exe: &Path, va: u64) -> u32 {
    u32::from_le_bytes(read_at_va(exe, va, 4).try_into().unwrap())
}

/// The target of the `b` at `va`.
fn branch_target(exe: &Path, va: u64) -> u64 {
    let insn = word(exe, va);
    assert_eq!(insn & 0xfc00_0000, 0x1400_0000, "no b at {va:#x}: {insn:#010x}");
    let offset = ((insn & 0x03ff_ffff) << 6) as i32 >> 4;
    va.wrapping_add_signed(offset as i64)
}

/// Assert `site` moved `moved` into a stub that branches back, returning the
/// stub's address.
fn assert_patched(exe: &Path, site: u64, moved: u32) -> u64 {
    let stub = branch_target(exe, site);
    assert_eq!(word(exe, stub), moved, "stub {stub:#x} for {site:#x}");
    assert_eq!(branch_target(exe, stub + 4), site + 4);
    stub
}

fn assemble(t: &A, name: &str, src: &str) -> PathBuf {
    clang_object(&t.path(name), src, &["-target", "aarch64-linux-gnu"])
}

fn link(t: &A, out: &str, objs: &[&Path], args: &[&str], range: Option<u64>) -> PathBuf {
    let exe = t.path(out);
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command.args(["--no-fork", "-static", "-e", "_start", "-o"]).arg(&exe).args(args).args(objs);
    if let Some(range) = range {
        command.env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", range.to_string());
    }
    let result = command.output().unwrap();
    assert!(result.status.success(), "link failed:\n{}", String::from_utf8_lossy(&result.stderr));
    exe
}

/// Run a static program under QEMU and return its exit status, when QEMU is
/// installed.
fn run(exe: &Path) -> Option<i32> {
    let qemu = ["qemu-aarch64-static", "qemu-aarch64"]
        .into_iter()
        .find(|qemu| Command::new(qemu).arg("--version").output().is_ok())?;
    Some(Command::new(qemu).arg(exe).status().unwrap().code().unwrap())
}

/// `ldr xt, [xn, #imm]` for the eight-byte slot at `address`.
fn ldr64(rt: u32, rn: u32, address: u64) -> u32 {
    0xf940_0000 | (((address & 0xfff) >> 3) as u32) << 10 | rn << 5 | rt
}

/// A three-instruction sequence with its ADRP at page offset 0xff8, a
/// four-instruction one at 0xffc, and the same bytes as data (`$d`), which
/// must stay as they are. The program exits with 40 + 2.
const SEQUENCES: &str = r"
    .text
    .balign 4096
    .globl _start
    .type _start, %function
_start:
    mov x0, #0
    b 1f
    .org 0xff8
1:  adrp x1, value
    ldr x2, [sp]
    .globl site3
site3:
    ldr x3, [x1, :lo12:value]
    add x0, x0, x3
    b 2f
    .org 0x1ffc
2:  adrp x1, value2
    str x2, [sp, #-16]!
    add x4, x4, #1
    .globl site4
site4:
    ldr x5, [x1, :lo12:value2]
    add sp, sp, #16
    add x0, x0, x5
    b 3f
    .org 0x2ff8
    .globl data
data:
    .word 0x90000001
    .word 0xf94003e2
    .word 0xf9400023
3:  mov x8, #93
    svc #0

    .data
    .balign 8
    .globl value, value2
value: .quad 40
value2: .quad 2
";

#[test]
fn erratum_843419_moves_relocated_loads_to_stubs() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let o = assemble(&t, "e843419.s", SEQUENCES);
    let plain = link(&t, "plain", &[&o], &[], None);
    let fixed = link(&t, "fixed", &[&o], &["--fix-cortex-a53-843419=adrp"], None);
    for exe in [&plain, &fixed] {
        assert_eq!(sym_addr(exe, "site3") & 0xfff, 0x000);
        assert_eq!(sym_addr(exe, "site4") & 0xfff, 0x008);
    }
    let (site3, site4) = (sym_addr(&fixed, "site3"), sym_addr(&fixed, "site4"));
    let load3 = ldr64(3, 1, sym_addr(&fixed, "value"));
    let load4 = ldr64(5, 1, sym_addr(&fixed, "value2"));
    // Without the option nothing moves. (The data's address is plain's own:
    // without page separation, the default here as in GNU ld, the stubs
    // push the data along.)
    assert_eq!(word(&plain, sym_addr(&plain, "site3")), ldr64(3, 1, sym_addr(&plain, "value")));
    // The relocated loads moved into consecutive stubs after the code, as
    // lld places them.
    let stub3 = assert_patched(&fixed, site3, load3);
    let stub4 = assert_patched(&fixed, site4, load4);
    assert_eq!(stub4, stub3 + 8);
    assert!(stub3 > sym_addr(&fixed, "data"));
    // Data that decodes as the sequence is not code.
    let data = sym_addr(&fixed, "data");
    assert_eq!(word(&fixed, data + 8), 0xf940_0023);
    if let Some(status) = run(&fixed) {
        assert_eq!(status, 42);
    }
}

#[test]
fn erratum_843419_stubs_precede_linker_script_data() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // The stubs follow the last input section, ahead of what the script
    // places after it, as GNU ld's stub section and lld's patch section do:
    // `tail` is assigned past them and its data keeps its bytes.
    let t = A::new();
    let o = assemble(&t, "e843419.s", SEQUENCES);
    let script = t.path("tail.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x400000;\n  .text : { *(.text) tail = .; LONG(0x12345678) }\n  \
         . = ALIGN(0x10000);\n  .data : { *(.data) }\n}\n",
    )
    .unwrap();
    let script = script.to_str().unwrap();
    let fixed = link(&t, "fixed", &[&o], &["--fix-cortex-a53-843419=adrp", "-T", script], None);
    let tail = sym_addr(&fixed, "tail");
    assert_eq!(word(&fixed, tail), 0x1234_5678);
    let stub = assert_patched(&fixed, sym_addr(&fixed, "site3"), ldr64(3, 1, sym_addr(&fixed, "value")));
    // Two stubs, site3's then site4's.
    assert_eq!(stub + 16, tail);
    if let Some(status) = run(&fixed) {
        assert_eq!(status, 42);
    }
}

#[test]
fn erratum_843419_relays_out_until_no_new_sequence_appears() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // .mytext follows .text. Its sequence sits at page offset 0xff0 until
    // the stub for .text moves it eight bytes to 0xff8, so only a second
    // scan of the new layout finds it.
    let src = r#"
    .text
    .balign 4096
    .globl _start
    .type _start, %function
_start:
    mov x0, #0
    b 1f
    .org 0xff8
1:  adrp x1, value
    ldr x2, [sp]
    .globl site_a
site_a:
    ldr x3, [x1, :lo12:value]
    add x0, x0, x3
    bl later
    mov x8, #93
    svc #0

    .section .mytext, "ax", %progbits
    .balign 4
later:
    b 1f
    .org 0xfdc
1:  adrp x1, value2
    ldr x2, [sp]
    .globl site_b
site_b:
    ldr x5, [x1, :lo12:value2]
    add x0, x0, x5
    ret

    .data
    .balign 8
    .globl value, value2
value: .quad 40
value2: .quad 2
"#;
    let t = A::new();
    let o = assemble(&t, "relayout.s", src);
    let plain = link(&t, "plain", &[&o], &[], None);
    assert_eq!(sym_addr(&plain, "site_b") & 0xfff, 0xff8);
    let fixed = link(&t, "fixed", &[&o], &["--fix-cortex-a53-843419=adrp"], None);
    assert_eq!(sym_addr(&fixed, "site_b") & 0xfff, 0x000);
    assert_patched(&fixed, sym_addr(&fixed, "site_a"), ldr64(3, 1, sym_addr(&fixed, "value")));
    assert_patched(&fixed, sym_addr(&fixed, "site_b"), ldr64(5, 1, sym_addr(&fixed, "value2")));
    if let Some(status) = run(&fixed) {
        assert_eq!(status, 42);
    }
}

#[test]
fn erratum_843419_stubs_follow_their_section_beyond_branch_reach() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // With the branch range narrowed below the code size (test-only knob),
    // the stub cannot wait for the end of .text: it follows .text.a, and
    // the branch across the rest of .text needs a veneer.
    let src = ERRATUM_REACH;
    let t = A::new();
    let o = assemble(&t, "reach.s", src);
    let fixed = link(&t, "fixed", &[&o], &["--fix-cortex-a53-843419=adrp"], Some(8192));
    let site = sym_addr(&fixed, "site");
    let stub = branch_target(&fixed, site);
    assert!(stub > site && stub < sym_addr(&fixed, "far"), "stub at {stub:#x}");
    assert_patched(&fixed, site, ldr64(3, 1, sym_addr(&fixed, "value")));
    if let Some(status) = run(&fixed) {
        assert_eq!(status, 42);
    }
}

#[test]
fn erratum_835769_moves_multiply_accumulate_after_memory_access() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = r"
    .text
    .globl _start
    .type _start, %function
_start:
    adrp x1, value
    add x1, x1, :lo12:value
    mov x3, #5
    mov x4, #6
    mov x5, #12
    ldr x2, [x1]
    .globl mac
mac:
    madd x0, x3, x4, x5
    ldr x6, [x1]
    .globl dependent
dependent:
    madd x7, x6, x4, x5
    add x0, x0, x2
    mov x8, #93
    svc #0
    .globl data
data:
    .word 0xf9400041
    .word 0x9b051883

    .data
    .balign 8
value: .quad 0
";
    let t = A::new();
    let o = assemble(&t, "e835769.s", src);
    let fixed = link(&t, "fixed", &[&o], &["--fix-cortex-a53-835769"], None);
    // madd x0, x3, x4, x5 follows a load it does not read: moved.
    assert_patched(&fixed, sym_addr(&fixed, "mac"), 0x9b04_1460);
    // A multiply reading the loaded register, and data, stay.
    assert_eq!(word(&fixed, sym_addr(&fixed, "dependent")), 0x9b04_14c7);
    assert_eq!(word(&fixed, sym_addr(&fixed, "data") + 4), 0x9b05_1883);
    if let Some(status) = run(&fixed) {
        assert_eq!(status, 42);
    }
}

#[test]
fn erratum_843419_turns_a_reachable_adrp_into_adr_by_default() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // GNU ld's `full` (its default) and `adr` forms: the ADRP of a sequence
    // whose page an ADR reaches becomes that ADR, and nothing moves.
    let t = A::new();
    let o = assemble(&t, "e843419.s", SEQUENCES);
    for flag in ["--fix-cortex-a53-843419", "--fix-cortex-a53-843419=full", "--fix-cortex-a53-843419=adr"] {
        let exe = link(&t, "adr", &[&o], &[flag], None);
        for (site, adrp_back) in [("site3", 8), ("site4", 12)] {
            let site = sym_addr(&exe, site);
            assert_eq!(word(&exe, site) & 0xffc0_0000, 0xf940_0000, "{flag}: the load stays");
            let adr = word(&exe, site - adrp_back);
            assert_eq!(adr & 0x9f00_0000, 0x1000_0000, "{flag}: {adr:#010x} is no ADR");
            assert_eq!(adr & 0x1f, 1);
        }
        if let Some(status) = run(&exe) {
            assert_eq!(status, 42, "{flag}");
        }
    }
}

#[test]
fn unused_843419_stubs_read_the_same_over_a_reused_output() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // The ADR fix leaves its reserved stub unused: zero in a fresh file, and
    // once kept a reused file's bytes (or the reused path's no-op padding).
    let t = A::new();
    let o = assemble(&t, "e843419.s", SEQUENCES);
    let args = ["--fix-cortex-a53-843419", "--fix-cortex-a53-835769"];
    let fresh = std::fs::read(link(&t, "reused", &[&o], &args, None)).unwrap();
    let garbage: Vec<u8> = (0..fresh.len() + 4096).map(|i| ((i * 167) ^ (i >> 8)) as u8).collect();
    std::fs::write(t.path("reused"), garbage).unwrap();
    // Without the input cache the relink writes the whole reused file.
    let relink = Command::new(env!("CARGO_BIN_EXE_bald"))
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-static", "-e", "_start", "-o"])
        .arg(t.path("reused"))
        .args(args)
        .arg(&o)
        .output()
        .unwrap();
    assert!(relink.status.success());
    let relinked = std::fs::read(t.path("reused")).unwrap();
    assert!(relinked == fresh, "relinking over an existing file changed the output");
}

/// Under a linker script a stub group between two input sections keeps its
/// room: replaying the script body put `.text.b` back on the stubs, so the
/// stub overwrote `far`'s first instruction and the program looped.
#[test]
fn erratum_843419_stubs_between_scripted_inputs_keep_their_room() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = ERRATUM_REACH;
    let t = A::new();
    let o = assemble(&t, "reach.s", src);
    let script = t.path("reach.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x400000; .text : { *(.text.a) *(.text.b) _etext = .; }\n\
         . = ALIGN(0x10000); .data : { *(.data) } }\n",
    )
    .unwrap();
    let args = ["--fix-cortex-a53-843419=adrp", "-T", script.to_str().unwrap()];
    let fixed = link(&t, "fixed", &[&o], &args, Some(8192));
    let (site, far) = (sym_addr(&fixed, "site"), sym_addr(&fixed, "far"));
    let stub = branch_target(&fixed, site);
    assert!(stub > site && stub < far, "stub at {stub:#x}");
    assert_patched(&fixed, site, ldr64(3, 1, sym_addr(&fixed, "value")));
    // `far` still opens with its own branch over the padding.
    assert_eq!(branch_target(&fixed, far), far + 0x6000);
    if let Some(status) = run(&fixed) {
        assert_eq!(status, 42);
    }
}

/// A stub group after the last input section of a scripted section keeps
/// its room when a BTI pad (or thunk group) also goes into the section: the
/// pad's bytes were taken out of the stubs' room, so the stubs were dropped
/// and the site left unpatched. The program reads its own site back.
#[test]
fn erratum_843419_end_stubs_survive_a_landing_pad_in_a_scripted_section() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = r#"
    .section .text.a, "ax", %progbits
    .globl site
    .type site, %function
site:
    bti c
    b 1f
    .org 0xff8
1:  adrp x0, sym
    ldr x1, [sp]
    .globl moved
moved:
    ldr x0, [x0, :lo12:sym]
    ret

    .section .text.g, "ax", %progbits
    .globl g
    .type g, %function
g:  mov x0, #37
    ret

    .section .farcode, "ax", %progbits
    .globl _start
    .type _start, %function
_start:
    bl site
    mov x19, x0
    bl g
    add x19, x19, x0
    adrp x1, moved
    ldr w1, [x1, :lo12:moved]
    lsr w1, w1, #26
    cmp w1, #5
    mov x0, #1
    csel x0, x19, x0, eq
    mov x8, #93
    svc #0

    .data
    .balign 8
    .globl sym
sym: .quad 5
"#;
    let t = A::new();
    let o = assemble(&t, "pad.s", src);
    let script = t.path("pad.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  .text 0x400000 : { *(.text.a) *(.text.g) }\n  \
         .rodata : { LONG(0xdeadbeef) }\n  .data 0x10000000 : { *(.data) }\n  \
         .farcode 0x20000000 : { *(.farcode) }\n}\n",
    )
    .unwrap();
    let args = ["-z", "force-bti", "--fix-cortex-a53-843419=adrp", "-T", script.to_str().unwrap()];
    let fixed = link(&t, "fixed", &[&o], &args, None);
    if let Some(status) = run(&fixed) {
        assert_eq!(status, 42);
    }
    let (moved, g) = (sym_addr(&fixed, "moved"), sym_addr(&fixed, "g"));
    let stub = assert_patched(&fixed, moved, ldr64(0, 0, sym_addr(&fixed, "sym")));
    // The stubs follow `.text.g`, as lld places its patch section.
    assert_eq!(stub, g + 8);
}

/// Erratum stubs and a range-extension thunk group after the same last
/// input section do not overlap: the thunk group follows the stubs, with
/// or without a linker script. The group was placed on the stubs, so `bl
/// far` entered the moved load and the program crashed; lld exits 42.
#[test]
fn erratum_843419_end_stubs_and_thunks_do_not_overlap() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = r#"
    .section .text.a, "ax", %progbits
    .globl _start
    .type _start, %function
_start:
    bl far
    mov x8, #93
    svc #0
    .org 0xff8
    adrp x0, sym
    ldr x1, [x1, #0]
    .globl moved
moved:
    ldr x0, [x0, :lo12:sym]
    ret

    .section .farcode, "ax", %progbits
    .globl far
    .type far, %function
far:
    mov x0, #42
    ret

    .data
    .balign 8
    .globl sym
sym: .quad 5
"#;
    let t = A::new();
    let o = assemble(&t, "end.s", src);
    let script = t.path("end.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x400000; .text : { *(.text.a) _etext = .; }\n\
         .data 0x10000000 : { *(.data) }\n.farcode 0x20000000 : { *(.farcode) } }\n",
    )
    .unwrap();
    let plain = ["-Ttext=0x400000", "-Tdata=0x10000000", "--section-start=.farcode=0x20000000"];
    let scripted = ["-T", script.to_str().unwrap()];
    for (name, layout) in [("plain", &plain[..]), ("scripted", &scripted[..])] {
        let args = [&["--fix-cortex-a53-843419=adrp"][..], layout].concat();
        let exe = link(&t, name, &[&o], &args, None);
        if let Some(status) = run(&exe) {
            assert_eq!(status, 42, "{name}");
        }
        let moved = sym_addr(&exe, "moved");
        let stub = assert_patched(&exe, moved, ldr64(0, 0, sym_addr(&exe, "sym")));
        // `bl far` goes through a veneer past the stub.
        let veneer = branch_target_bl(&exe, sym_addr(&exe, "_start"));
        assert_eq!(veneer, stub + 8, "{name}");
    }
}

/// The target of the `bl` at `va`.
fn branch_target_bl(exe: &Path, va: u64) -> u64 {
    let insn = word(exe, va);
    assert_eq!(insn & 0xfc00_0000, 0x9400_0000, "no bl at {va:#x}");
    let offset = ((insn & 0x03ff_ffff) << 6) as i32 >> 4;
    va.wrapping_add_signed(offset as i64)
}

/// Erratum 843419 sites in OVERLAY members, which share addresses, are
/// each patched in their own member with their own stub: patches were
/// found by address, so both were written into the first member and the
/// second kept its unpatched load. Each member runs on its own (the other's
/// segment dropped, as an overlay manager leaves it unloaded) and reads its
/// own site back.
#[test]
fn erratum_843419_stubs_stay_in_their_overlay_member() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let member = |name: &str, add: u32| {
        format!(
            r#"
    .section .{name}.a, "ax", %progbits
    .globl {name}
{name}:
    b 1f
    .org 0xff8
1:  adrp x1, value
    ldr x2, [sp]
{name}_moved:
    ldr x3, [x1, :lo12:value]
    add x0, x3, #{add}
    adr x4, {name}_moved
    ldr w4, [x4]
    lsr w4, w4, #26
    cmp w4, #5
    mov x5, #1
    csel x0, x0, x5, eq
    ret
"#
        )
    };
    let src = format!(
        r#"
    .text
    .globl _start
_start:
    bl o1
    mov x8, #93
    svc #0
{}{}
    .data
    .balign 8
value: .quad 40
"#,
        member("o1", 2),
        member("o2", 4)
    );
    let t = A::new();
    let o = assemble(&t, "ov.s", &src);
    let script = t.path("ov.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  .text 0x100000 : { *(.text) }\n  \
         OVERLAY 0x200000 : AT(0x300000) {\n    .ov1 { *(.o1.a) }\n    .ov2 { *(.o2.a) }\n  }\n  \
         .data 0x400000 : { *(.data) }\n}\n",
    )
    .unwrap();
    let args = ["--fix-cortex-a53-843419=adrp", "-T", script.to_str().unwrap()];
    let exe = link(&t, "ov", &[&o], &args, None);
    // `.ov1` computes 40 + 2, `.ov2` 40 + 4.
    for (loaded, dropped, status) in [(".ov1", ".ov2", 42), (".ov2", ".ov1", 44)] {
        let image = t.path(&format!("ov{loaded}"));
        // A copy keeps the executable's mode.
        std::fs::copy(&exe, &image).unwrap();
        let bytes = without_segment(&std::fs::read(&exe).unwrap(), dropped);
        std::fs::write(&image, bytes).unwrap();
        if let Some(code) = run(&image) {
            assert_eq!(code, status, "{loaded} alone");
        }
    }
}

const ERRATUM_REACH: &str = r#"
    .section .text.a, "ax", %progbits
    .balign 4096
    .globl _start
    .type _start, %function
_start:
    mov x0, #0
    b 1f
    .org 0xff8
1:  adrp x1, value
    ldr x2, [sp]
    .globl site
site:
    ldr x3, [x1, :lo12:value]
    add x0, x0, x3
    b far

    .section .text.b, "ax", %progbits
    .balign 4
    .globl far
far:
    b 1f
    .org 0x6000
1:  add x0, x0, #2
    mov x8, #93
    svc #0

    .data
    .balign 8
    .globl value
value: .quad 40
"#;

/// An `--incremental` patch keeps a full link's stub layout: an edit beside
/// a still-present 835769 site leaves its stub at the end of `.text` (not in
/// the site's own slot), and a new site, which a full link gives stub room,
/// relinks in full. Either way the output equals a scratch link.
#[test]
fn incremental_erratum_patches_match_scratch_links() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = |dependent: bool, value: u32| {
        let load = if dependent { "x1" } else { "x5" };
        format!(
            ".section .text.a,\"ax\"\n.globl _start\n_start:\n bl f\n mov x8, #93\n svc #0\n\
             .section .text.f,\"ax\"\n.globl f\nf:\n ldr {load}, [sp]\n madd x0, x1, x3, x4\n\
             .rept 8\n nop\n .endr\n mov x0, #{value}\n ret\n\
             .section .text.z,\"ax\"\n.globl z\nz:\n .rept 8\n nop\n .endr\n ret\n"
        )
    };
    let t = A::new();
    let args = ["--incremental", "--fix-cortex-a53-835769"];
    for (dependent, value) in [(false, 1), (false, 2), (true, 2), (false, 2)] {
        let o = assemble(&t, "e835769.s", &src(dependent, value));
        let out = std::fs::read(link(&t, "out", &[&o], &args, None)).unwrap();
        let scratch = Command::new(env!("CARGO_BIN_EXE_bald"))
            .env("BALD_CACHE", "0")
            .args(["--no-fork", "-static", "-e", "_start", "-o"])
            .arg(t.path("scratch"))
            .args(args)
            .arg(&o)
            .output()
            .unwrap();
        assert!(scratch.status.success());
        assert!(
            out == std::fs::read(t.path("scratch")).unwrap(),
            "relink differs from a scratch link ({dependent}, {value})"
        );
    }
}

/// A cached link without `--incremental` records where its erratum fixes
/// went too (Ubuntu's AArch64 GCC asks for both by default), so an edit
/// that keeps every body's size is patched in place, as a scratch link has it.
#[test]
fn cached_links_with_erratum_fixes_patch_in_place() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = |value: u32| {
        format!(
            ".section .text.a,\"ax\"\n.globl _start\n_start:\n bl f\n mov x8, #93\n svc #0\n\
             .section .text.f,\"ax\"\n.globl f\nf:\n ldr x5, [sp]\n madd x0, x1, x3, x4\n\
             .rept 8\n nop\n .endr\n mov x0, #{value}\n ret\n"
        )
    };
    let t = A::new();
    let args = ["--fix-cortex-a53-843419", "--fix-cortex-a53-835769"];
    for (value, patched) in [(1, false), (2, true), (3, true)] {
        let o = assemble(&t, "fixed.s", &src(value));
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command.args(["--no-fork", "--stats", "-static", "-e", "_start", "-o"]).arg(t.path("out"));
        let linked = command.args(args).arg(&o).output().unwrap();
        let log = String::from_utf8_lossy(&linked.stderr);
        assert!(linked.status.success(), "{log}");
        assert_eq!(log.contains("patch-link"), patched, "{value}: {log}");
        let scratch = Command::new(env!("CARGO_BIN_EXE_bald"))
            .env("BALD_CACHE", "0")
            .args(["--no-fork", "-static", "-e", "_start", "-o"])
            .arg(t.path("scratch"))
            .args(args)
            .arg(&o)
            .output()
            .unwrap();
        assert!(scratch.status.success());
        assert!(std::fs::read(t.path("out")).unwrap() == std::fs::read(t.path("scratch")).unwrap(), "{value}");
    }
}
