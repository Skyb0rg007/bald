//! AArch64 ELF branch veneer tests.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{
    AARCH64_PIC, bald_ok, clang_object, readelf_stdout, sym_addr,
};
use bald_test_support_elf::aarch64::{A, objdump, tools, without_segment};
use std::{path::Path, process::Command};

/// Decode every veneer stub (`adrp x16, page; add x16, x16, #lo12; br x16`)
/// anywhere in the image, returning a map of stub address → target address.
/// Veneers live in gaps between functions inside `.text`.
fn veneers(exe: &Path) -> std::collections::HashMap<u64, u64> {
    let out = Command::new("llvm-objdump")
        // `-D` also decodes a trailing thunk group after the last function
        // symbol in a custom executable section.
        .arg("-D")
        .arg(exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    // addr -> (mnemonic-ish text)
    let mut ins: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    for l in text.lines() {
        if let Some((a, rest)) = l.trim_start().split_once(':')
            && let Ok(addr) = u64::from_str_radix(a.trim(), 16)
        {
            ins.insert(addr, rest.to_string());
        }
    }
    let mut out = std::collections::HashMap::new();
    for (&a, t) in &ins {
        if !(t.contains("\tbr\t") && t.contains("x16")) {
            continue;
        }
        let (Some(adrp), Some(add)) = (ins.get(&(a - 8)), ins.get(&(a - 4))) else {
            continue;
        };
        if !adrp.contains("adrp") || !add.contains("add") {
            continue;
        }
        let page = u64::from_str_radix(
            adrp.split("0x")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap(),
            16,
        )
        .unwrap();
        let lo = add
            .split("#0x")
            .nth(1)
            .map(|s| u64::from_str_radix(s.split_whitespace().next().unwrap(), 16).unwrap())
            .unwrap_or(0);
        out.insert(a - 8, page + lo);
    }
    out
}

fn link_with_range(exe: &Path, objs: &[&Path], range: u64) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "_start", "-o"])
        .arg(exe)
        .args(objs)
        .env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", range.to_string())
        .output()
        .unwrap()
}

#[test]
fn veneer_extends_out_of_range_branch() {
    // A CALL26 beyond the branch range is redirected to a veneer within reach,
    // which branches the rest of the way. Narrow the range (test-only knob) so
    // _start's call to first_fn overflows it. Verify: a veneer stub appears
    // inside .text, _start's `bl` targets it (not first_fn directly), and the
    // veneer decodes to first_fn.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = r#"
#define P10 asm volatile("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop")
#define P50 P10;P10;P10;P10;P10
__attribute__((noinline,used)) int first_fn(int x){ P50; return x+1; }
__attribute__((noinline,used)) int mid_fn(int x){ P50; return x+2; }
int _start(void){ int r = first_fn(10) + mid_fn(3);
    register long x8 asm("x8")=93; register long x0 asm("x0")=r;
    asm volatile("svc #0"::"r"(x8),"r"(x0)); return r; }
"#;
    let t = A::new();
    let o = t.cc("vn.c", src);

    // Distance _start → first_fn in an ordinary link; narrowing the range just
    // below it forces exactly this branch out of range.
    let (base, out) = t.link_bald("vn.base", "_start", &[&o]);
    assert!(
        out.status.success(),
        "baseline link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let range = sym_addr(&base, "_start") - sym_addr(&base, "first_fn");

    let exe = t.path("vn.elf");
    let out = link_with_range(&exe, &[&o], range);
    assert!(
        out.status.success(),
        "veneered link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Exactly one veneer, decoding to first_fn.
    let vs = veneers(&exe);
    let first = sym_addr(&exe, "first_fn");
    assert!(
        vs.values().any(|&t| t == first),
        "no veneer targets first_fn: {vs:?}"
    );

    // _start's first bl targets that veneer stub, not first_fn directly.
    let start_dis = objdump(&exe, "_start");
    let bl_target = start_dis
        .lines()
        .find_map(|l| {
            (l.contains("\tbl\t"))
                .then(|| {
                    u64::from_str_radix(
                        l.rsplit("\tbl\t")
                            .next()
                            .unwrap()
                            .split_whitespace()
                            .next()
                            .unwrap()
                            .trim_start_matches("0x"),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("bl in _start");
    assert_ne!(
        bl_target, first,
        "_start still branches directly to first_fn"
    );
    assert_eq!(
        vs.get(&bl_target),
        Some(&first),
        "_start bl target is not a veneer to first_fn"
    );
}

#[test]
fn veneer_distributed_islands_beyond_two_ranges() {
    // Many small functions with cross-calls make .text far larger than the
    // branch range, so thunk islands must be distributed through .text (a
    // veneer at one spot could not reach every site). Verify every redirected
    // branch reaches a veneer within range and every veneer targets a real
    // function.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let mut src = String::from("#define P asm volatile(\"nop;nop;nop;nop\")\n");
    let n = 40;
    for i in 0..n {
        src += &format!("__attribute__((noinline,used)) int a{i}(int);\n");
    }
    for i in 0..n {
        src += &format!(
            "__attribute__((noinline,used)) int a{i}(int x){{P;return a{}(x)+1;}}\n",
            (i + n / 2) % n
        );
    }
    let calls: Vec<String> = (0..n).step_by(7).map(|i| format!("a{i}(1)")).collect();
    src += &format!(
        "int _start(void){{int r={};register long x8 asm(\"x8\")=93,x0 asm(\"x0\")=r;asm volatile(\"svc #0\"::\"r\"(x8),\"r\"(x0));return r;}}\n",
        calls.join("+")
    );

    let t = A::new();
    let o = clang_object(
        &t.path("many.c"),
        &src,
        &[
            "-target",
            "aarch64-linux-gnu",
            "-O1",
            "-fno-inline",
            "-ffunction-sections",
            "-ffreestanding",
            "-fno-asynchronous-unwind-tables",
        ],
    );

    let exe = t.path("many.elf");
    let range = 400u64;
    let out = link_with_range(&exe, &[&o], range);
    assert!(
        out.status.success(),
        "distributed-veneer link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let vs = veneers(&exe);
    assert!(
        vs.len() >= 3,
        "expected several distributed islands, got {}",
        vs.len()
    );
    // Every veneer targets a real function symbol.
    let funcs: std::collections::HashSet<u64> =
        (0..n).map(|i| sym_addr(&exe, &format!("a{i}"))).collect();
    for (&va, &tgt) in &vs {
        assert!(
            funcs.contains(&tgt),
            "veneer@{va:#x} targets {tgt:#x}, not a function"
        );
    }
    // Every branch that targets a veneer is within range of it.
    let full = Command::new("llvm-objdump")
        .arg("-d")
        .arg(&exe)
        .output()
        .unwrap();
    let ftext = String::from_utf8_lossy(&full.stdout);
    for l in ftext.lines() {
        let Some((a, rest)) = l.trim_start().split_once(':') else {
            continue;
        };
        let Ok(site) = u64::from_str_radix(a.trim(), 16) else {
            continue;
        };
        for kw in ["\tbl\t", "\tb\t"] {
            if let Some(rhs) = rest.split_once(kw).map(|x| x.1)
                && let Some(hx) = rhs.trim().strip_prefix("0x")
                && let Ok(dst) = u64::from_str_radix(hx.split_whitespace().next().unwrap(), 16)
                && vs.contains_key(&dst)
            {
                let d = dst as i64 - site as i64;
                assert!(
                    (-(range as i64)..range as i64).contains(&d),
                    "branch@{site:#x} to veneer@{dst:#x} out of range ({d})"
                );
            }
        }
    }
}

#[test]
fn veneer_unreachable_is_diagnosed() {
    // If a single input section is larger than the branch range, no boundary
    // near an interior branch lies within reach; that is diagnosed, not
    // mislinked. A tiny range makes _start (several calls in one section)
    // exceed it.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = r#"
__attribute__((noinline,used)) int first_fn(int x){ return x+1; }
int _start(void){ int r = first_fn(10);
    register long x8 asm("x8")=93; register long x0 asm("x0")=r;
    asm volatile("svc #0"::"r"(x8),"r"(x0)); return r; }
"#;
    let t = A::new();
    let o = t.cc("vu.c", src);
    let exe = t.path("vu.elf");
    let out = link_with_range(&exe, &[&o], 16);
    assert!(!out.status.success(), "expected an out-of-range diagnostic");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("out of range"),
        "diagnostic missing:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn veneer_lives_in_custom_executable_output_section() {
    // Thunk planning is per executable output section, not hard-wired to
    // `.text`. Keep every function in a script-defined `.code` section and
    // force the backwards call beyond the synthetic test range.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = r#"
#define P10 asm volatile("nop;nop;nop;nop;nop;nop;nop;nop;nop;nop")
#define P50 P10;P10;P10;P10;P10
__attribute__((section(".code.target"),noinline,used)) int target(int x){ return x+1; }
__attribute__((section(".code.padding"),noinline,used)) int padding(int x){ P50; return x+2; }
__attribute__((section(".code.start"),used)) int _start(void){ int r=target(10);
    register long x8 asm("x8")=93; register long x0 asm("x0")=r;
    asm volatile("svc #0"::"r"(x8),"r"(x0)); return r; }
"#;
    let t = A::new();
    let o = t.cc("custom.c", src);
    let script = t.path("custom.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x400000; .code : { *(.code.target) *(.code.padding) *(.code.start) } }\n",
    )
    .unwrap();

    let base = t.path("custom.base");
    let script = script.to_str().unwrap();
    bald_ok(&base, &["-e", "_start", "-T", script], &[&o]);
    let range = sym_addr(&base, "_start") - sym_addr(&base, "target") - 4;

    let exe = t.path("custom.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "_start", "-T", script, "-o"])
        .arg(&exe)
        .arg(&o)
        .env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", range.to_string())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "custom-section veneer link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let vs = veneers(&exe);
    let target = sym_addr(&exe, "target");
    assert!(
        vs.values().any(|&value| value == target),
        "no veneer in the custom executable section targets target(): {vs:?}\n{}\n{}",
        objdump(&exe, "_start"),
        readelf_stdout(&["-S", "-W"], &exe),
    );
}

#[test]
fn shared_lib_call26_routes_through_plt() {
    // A bl to a preemptible export of the same shared library must land in
    // that symbol's PLT entry, not the local definition, so the loader can
    // bind (and interpose) it. Decode the bl target and check it falls
    // inside .plt, and that the callee got a JUMP_SLOT record.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let o = clang_object(
        &t.path("plib.c"),
        "__attribute__((noinline)) int callee(int x){ return x + 1; }\nint caller(int x){ return callee(x) * 2; }\n",
        AARCH64_PIC,
    );
    let so = t.path("plib.so");
    bald_ok(&so, &["-shared"], &[&o]);

    let rtext = readelf_stdout(&["-r", "-W"], &so);
    assert!(
        rtext
            .lines()
            .any(|l| l.contains("JUMP_SLOT") && l.contains("callee")),
        "no JUMP_SLOT for callee:\n{rtext}"
    );

    // .plt bounds from the section table.
    let stext = readelf_stdout(&["-S", "-W"], &so);
    let plt = stext
        .lines()
        .find(|l| l.contains(" .plt "))
        .expect("no .plt section");
    let cols: Vec<&str> = plt.split_whitespace().collect();
    let i = cols.iter().position(|c| *c == ".plt").unwrap();
    let plt_addr = u64::from_str_radix(cols[i + 2], 16).unwrap();
    let plt_size = u64::from_str_radix(cols[i + 4], 16).unwrap();

    let dis = objdump(&so, "caller");
    let bl_target = dis
        .lines()
        .find_map(|l| {
            l.contains("\tbl\t").then(|| {
                let t = l.split("\tbl\t").nth(1).unwrap();
                let t = t.split_whitespace().next().unwrap();
                u64::from_str_radix(t.trim_start_matches("0x"), 16).ok()
            })
        })
        .flatten()
        .expect("no bl in caller");
    assert!(
        bl_target >= plt_addr && bl_target < plt_addr + plt_size,
        "bl target {bl_target:#x} not in .plt [{plt_addr:#x}, +{plt_size:#x}): call is not interposable\n{dis}"
    );
    assert_ne!(
        bl_target,
        sym_addr(&so, "callee"),
        "bl bound directly to the local definition"
    );
}

#[test]
fn shared_branch_veneers_keep_plt_addends() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    for instruction in ["bl", "b"] {
        let object = clang_object(
            &t.path("addend.s"),
            &format!(
                ".text\n.globl func\n.type func,@function\nfunc: nop\nnop\nret\n\
                 .space 256\n.globl caller\ncaller: {instruction} func+4\nret\n"
            ),
            AARCH64_PIC,
        );
        let image = t.path("addend.so");
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-shared", "-o"])
            .arg(&image)
            .arg(&object)
            .env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", "64")
            .output()
            .unwrap();
        assert!(out.status.success(), "{instruction}: {out:?}");
        let sections = readelf_stdout(&["-SW"], &image);
        let plt = sections
            .lines()
            .find_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                let name = fields.iter().position(|field| *field == ".plt")?;
                Some(u64::from_str_radix(fields[name + 2], 16).unwrap())
            })
            .expect("PLT");
        let targets = veneers(&image);
        assert!(
            targets.values().any(|&target| target == plt + 36),
            "{targets:?}"
        );
    }
}

#[test]
fn weak_executable_branch_veneers_target_the_plt() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    for arch in ["aarch64-linux-gnu", "aarch64_be-linux-gnu"] {
        for instruction in ["bl", "b"] {
            for padding in [0, 512] {
                for addend in [0, 4] {
                    let object = clang_object(
                        &t.path("weak-call.s"),
                        &format!(
                            ".text\n.space {padding}\n.globl _start\n.type _start,@function\n\
                             .weak optional\n_start: {instruction} optional+{addend}\nret\n"
                        ),
                        &["-target", arch, "-fPIC"],
                    );
                    for workers in [1, 4] {
                        let image = t.path("weak-call");
                        let out = Command::new(bald_executable())
                            .args([
                                "--no-fork",
                                "-pie",
                                "--dynamic-linker=/lib/ld-linux-aarch64.so.1",
                                "-e",
                                "_start",
                                "-o",
                            ])
                            .arg(&image)
                            .arg(&object)
                            .arg(format!("--threads={workers}"))
                            .env("BALD_CACHE", "0")
                            .env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", "256")
                            .output()
                            .unwrap();
                        assert!(out.status.success(), "{arch} {instruction}: {out:?}");
                        let sections = readelf_stdout(&["-SW"], &image);
                        let plt = sections
                            .lines()
                            .find_map(|line| {
                                let fields: Vec<_> = line.split_whitespace().collect();
                                let name = fields.iter().position(|field| *field == ".plt")?;
                                Some(u64::from_str_radix(fields[name + 2], 16).unwrap())
                            })
                            .expect("undefined weak call has a PLT entry");
                        // This image has one entry, after the ordinary 32-byte header.
                        let expected = plt + 32 + addend;
                        let dis = objdump(&image, "_start");
                        let mnemonic = format!("\t{instruction}\t");
                        let target = dis
                            .lines()
                            .find_map(|line| {
                                let (_, operand) = line.split_once(&mnemonic)?;
                                u64::from_str_radix(
                                    operand.split_whitespace().next()?.trim_start_matches("0x"),
                                    16,
                                )
                                .ok()
                            })
                            .expect("branch in _start");
                        if padding == 0 {
                            assert_eq!(target, expected, "near weak call missed its PLT: {dis}");
                        } else {
                            let routes = veneers(&image);
                            assert_eq!(
                                routes.get(&target),
                                Some(&expected),
                                "far weak veneer missed its PLT: {routes:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn dense_branch_batches_split_before_exhausting_thunk_space() {
    if !tools() {
        return;
    }
    let t = A::new();
    let mut source = String::new();
    for i in 0..100 {
        source.push_str(&format!(
            ".section .text.caller{i},\"ax\"\n.globl caller{i}\ncaller{i}: b target{i}\n"
        ));
    }
    for i in 0..100 {
        source.push_str(&format!(
            ".section .text.target{i},\"ax\"\n.globl target{i}\ntarget{i}: mov x0,#7; ret\n"
        ));
    }
    source.push_str(
        ".section .text.start,\"ax\"\n.globl _start\n_start: bl caller0; mov x8,#93; svc #0\n",
    );
    let object = t.cc("dense.s", &source);
    let exe = t.path("dense");
    let result = link_with_range(&exe, &[&object], 256);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(veneers(&exe).len() > 10);
    if Command::new("qemu-aarch64")
        .arg("--version")
        .output()
        .is_ok()
    {
        assert_eq!(
            Command::new("qemu-aarch64")
                .arg(&exe)
                .status()
                .unwrap()
                .code(),
            Some(7)
        );
    }
}

/// Firmware scripts end the text with `. = ALIGN(8); _etext = .;` and copy
/// what follows from `_etext`: a veneer after the last input section goes
/// before those trailing assignments, as GNU ld places its stubs, where it
/// sat past `_etext`, outside what startup code and memory-region reports
/// count as text.
#[test]
fn veneer_after_the_last_input_ends_before_etext() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let o = clang_object(
        &t.path("far.c"),
        "__attribute__((section(\".ramfunc\"),noinline)) int fast(int x){ return x*3; }\n\
         int _start(void){ return fast(2); }\n",
        &[
            "--target=aarch64-none-elf",
            "-O2",
            "-ffreestanding",
            "-mgeneral-regs-only",
        ],
    );
    let script = t.path("far.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text 0x10000 : { *(.text*) . = ALIGN(8); _etext = .; }\n\
         .ramfunc 0x40000000 : { *(.ramfunc) } }\n",
    )
    .unwrap();
    let exe = t.path("far.elf");
    bald_ok(
        &exe,
        &["-e", "_start", "-T", script.to_str().unwrap()],
        &[&o],
    );
    let fast = sym_addr(&exe, "fast");
    let veneer = (veneers(&exe).into_iter())
        .find_map(|(at, target)| (target == fast).then_some(at))
        .unwrap_or_else(|| panic!("no veneer to fast:\n{}", objdump(&exe, "_start")));
    let etext = sym_addr(&exe, "_etext");
    assert!(
        veneer + 12 <= etext,
        "veneer {veneer:#x} past _etext {etext:#x}"
    );
}

/// A trailing `. = ALIGN(0x1000)` absorbs the veneers before it, and the
/// section then ends where the script does, as in GNU ld: `.text` was still
/// grown by the veneers' size past `_etext`, so `.rodata` began 0x30 bytes
/// late and SIZEOF(.text) overstated the code.
#[test]
fn trailing_alignment_absorbs_veneers() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let o = clang_object(
        &t.path("nb.s"),
        ".section .text.start,\"ax\"\n.globl _start\n_start:\n bl far1\n bl far2\n bl far3\n\
         mov x8, #93\n svc #0\n.section .text.fill,\"ax\"\n .space 0x200000\n\
         .section .text.far,\"ax\"\nfar1: mov x0, #40\n ret\nfar2: mov x0, #41\n ret\n\
         far3: mov x0, #42\n ret\n",
        &["--target=aarch64-linux-gnu"],
    );
    let script = t.path("nb.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text 0x400000 : { *(.text.start) *(.text.fill) *(.text.far)\n\
         . = ALIGN(0x1000); _etext = .; } .rodata : { LONG(0xabcdabcd) } }\n",
    )
    .unwrap();
    let exe = t.path("nb.elf");
    let script = script.to_str().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-static", "-e", "_start", "-T", script, "-o"])
        .arg(&exe)
        .arg(&o)
        .env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", "1048576")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(veneers(&exe).len(), 3, "{}", objdump(&exe, "_start"));
    let etext = sym_addr(&exe, "_etext");
    assert_eq!(etext, 0x60_1000);
    let sections = readelf_stdout(&["-S", "-W"], &exe);
    let line = |name: &str| {
        let line = sections.lines().find(|line| line.contains(name)).unwrap();
        let columns: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
        let field = |at: usize| u64::from_str_radix(columns[at], 16).unwrap();
        (field(2), field(4))
    };
    assert_eq!(line(" .text "), (0x40_0000, 0x20_1000), "{sections}");
    assert_eq!(line(" .rodata ").0, etext, "{sections}");
}

/// OVERLAY members share their addresses, and each gets its own veneers,
/// as in GNU ld: a member's branches were routed by address, so `.ov2`
/// called into `.ov1`'s veneer slot and `.ov1`'s veneer overwrote `o1b`'s
/// code. Each member runs on its own, with the other's segment dropped as
/// an overlay manager would leave it unloaded.
#[test]
fn overlay_members_have_their_own_veneers() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let src = r#"
    .section .text.start, "ax", %progbits
    .globl _start
_start:
    bl o1
    mov x8, #93
    svc #0
    .section .ov1.a, "ax", %progbits
    .globl o1
o1: stp x29, x30, [sp, #-16]!
    bl far
    bl o1b
    ldp x29, x30, [sp], #16
    ret
    .section .ov1.b, "ax", %progbits
o1b: stp x29, x30, [sp, #-16]!
    mov x9, x0
    bl far
    add x0, x0, x9
    ldp x29, x30, [sp], #16
    ret
    .section .ov2.a, "ax", %progbits
    .globl o2
o2: stp x29, x30, [sp, #-16]!
    bl far
    bl far2
    ldp x29, x30, [sp], #16
    ret
    .section .text.far, "ax", %progbits
    .globl far, far2
far: mov x0, #10
    ret
far2: add x0, x0, #12
    ret
"#;
    let o = clang_object(&t.path("ov.s"), src, &["-target", "aarch64-linux-gnu"]);
    let script = t.path("ov.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  .text 0x100000 : { *(.text.start) }\n  \
         OVERLAY 0x200000 : AT(0x300000) {\n    .ov1 { *(.ov1.a) *(.ov1.b) }\n    \
         .ov2 { *(.ov2.a) }\n  }\n  .far 0x40000000 : { *(.text.far) }\n}\n",
    )
    .unwrap();
    let exe = t.path("ov.elf");
    bald_ok(
        &exe,
        &["-e", "_start", "-T", script.to_str().unwrap()],
        &[&o],
    );
    let Some(qemu) = ["qemu-aarch64-static", "qemu-aarch64"]
        .into_iter()
        .find(|qemu| Command::new(qemu).arg("--version").output().is_ok())
    else {
        eprintln!("skipping the run: qemu unavailable");
        return;
    };
    // `.ov1` computes 10 + 10, `.ov2` 10 + 12.
    for (loaded, dropped, status) in [(".ov1", ".ov2", 20), (".ov2", ".ov1", 22)] {
        let image = t.path(&format!("ov{loaded}.elf"));
        // A copy keeps the executable's mode.
        std::fs::copy(&exe, &image).unwrap();
        std::fs::write(
            &image,
            without_segment(&std::fs::read(&exe).unwrap(), dropped),
        )
        .unwrap();
        let run = Command::new(qemu).arg(&image).status().unwrap();
        assert_eq!(run.code(), Some(status), "{loaded} alone: {run}");
    }
}
