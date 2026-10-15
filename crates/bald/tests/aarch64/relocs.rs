//! AArch64 relocations against GNU ld: GOT loads out of a relaxed ADRP's
//! reach, and the less common relocation forms compilers and hand-written
//! assembly use. The programs run under qemu against the cross glibc; every
//! test skips cleanly without the toolchain or emulator.

use bald_test_support_base::cross::Cross;

fn setup() -> Option<Cross> {
    Cross::glibc(
        "aarch64-linux-gnu-",
        &["qemu-aarch64-static", "qemu-aarch64"],
        "/usr/aarch64-linux-gnu",
        false,
        "skipping: no aarch64 cross toolchain, sysroot or qemu",
    )
}

/// The instruction mnemonics of `func` in `exe`.
fn mnemonics(t: &Cross, exe: &str, func: &str) -> Vec<String> {
    let dis = t.view("objdump", &["-d", &format!("--disassemble={func}")], exe);
    dis.lines()
        .filter_map(|line| Some(line.split('\t').nth(2)?.trim().to_string()))
        .collect()
}

/// A GOT load whose target lies more than 4 GiB of pages from the code keeps
/// its slot, as in lld (GNU ld never relaxes it): relaxed to `adrp`/`add`,
/// the ADRP could not reach. `--no-relax` keeps every GOT load.
#[test]
fn got_load_out_of_adrp_reach_keeps_its_slot() {
    let Some(t) = setup() else {
        return;
    };
    t.write("big.c", "char big[5UL << 30];\n");
    t.write(
        "var.c",
        "int var __attribute__((section(\".bss.zzz\")));\nint near = 5;\n",
    );
    t.write(
        "main.c",
        r#"
#include <stdio.h>
extern int var, near;
extern char big[];
__attribute__((noinline)) int *get(void) { return &var; }
__attribute__((noinline)) int *get_near(void) { return &near; }
int main(void) {
    var = 42;
    big[0] = 1;
    printf("%d %d %d\n", *get(), *get_near(), get() == &var);
    return 0;
}
"#,
    );
    t.cc(&["-O2", "-fPIC", "-c", "big.c", "var.c", "main.c"]);
    let objects = ["big.o", "var.o", "main.o"];
    for (exe, extra) in [("pie", &["-pie"][..]), ("no-relax", &["-Wl,--no-relax"])] {
        t.cc(&[&objects[..], extra, &["-o", exe]].concat());
        t.gnu(&[&objects[..], extra, &["-o", &format!("{exe}-gnu")]].concat());
        t.expect(exe, "42 5 1\n");
        t.expect(&format!("{exe}-gnu"), "42 5 1\n");
        // The far target keeps its load; the near one relaxes unless
        // relaxation is off.
        assert_eq!(mnemonics(&t, exe, "get")[..2], ["adrp", "ldr"], "{exe}");
        let near = if exe == "no-relax" { "ldr" } else { "add" };
        assert_eq!(mnemonics(&t, exe, "get_near")[1], near, "{exe}");
    }
}

/// An undefined weak thread-local in a static image sits at TP offset 0, as
/// GNU ld and lld resolve it, through local-exec and through the TLSDESC and
/// traditional general-dynamic sequences relaxed to it: its address is the
/// thread pointer, not an offset out of range.
#[test]
fn undefined_weak_thread_local_is_at_the_thread_pointer() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "wt.c",
        r#"
#include <stdio.h>
extern __thread int wtls __attribute__((weak));
int main(void) {
    char *tp;
    __asm__("mrs %0, tpidr_el0" : "=r"(tp));
    printf("%d %d\n", &wtls != 0, (char *)&wtls == tp);
    return 0;
}
"#,
    );
    for (model, flags) in [
        ("desc", &["-fPIC"][..]),
        ("trad", &["-fPIC", "-mtls-dialect=trad"]),
        ("le", &["-ftls-model=local-exec"]),
    ] {
        let obj = format!("wt-{model}.o");
        t.cc(&[flags, &["-O2", "-c", "wt.c", "-o", &obj]].concat());
        for mode in ["-static", "-static-pie"] {
            if model == "le" && mode == "-static-pie" {
                continue;
            }
            let exe = format!("wt-{model}{mode}");
            t.cc(&[mode, &obj, "-o", &exe]);
            t.expect(&exe, "1 1\n");
        }
    }
    // Local-exec adds GNU ld's zero offset to the thread pointer, in both
    // halves.
    t.gnu(&["-static", "wt-le.o", "-o", "wt-le-gnu"]);
    let zero_adds = |exe: &str| {
        let dis = t.view("objdump", &["-d", "--disassemble=main"], exe);
        dis.lines()
            .filter_map(|line| line.split_once("\tadd\t"))
            .filter(|(_, operands)| {
                let fields: Vec<&str> = operands.split(", ").collect();
                fields.len() >= 3 && fields[0] == fields[1] && fields[2] == "#0x0"
            })
            .count()
    };
    assert_eq!(zero_adds("wt-le-static"), 2);
    assert_eq!(zero_adds("wt-le-gnu"), 2);
}
