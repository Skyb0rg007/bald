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
