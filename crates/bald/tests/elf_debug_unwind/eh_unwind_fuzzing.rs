#![cfg(target_os = "linux")]
use bald_test_support_base::elf_core::output_ok;
use std::process::Command;

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;

/// A non-PIC C object's CIE names `__gcc_personality_v0` directly (augmentation
/// `zPLR`, personality encoding `udata4`, an `R_X86_64_32` against the
/// undefined symbol), not through a `DW.ref.*` pointer. Under `--gc-sections`
/// GNU ld keeps the section that defines a personality any live CIE names, here
/// libgcc_eh.a's `unwind-c.o` `.text`, so the CIE holds its address and the
/// cleanup runs while the exception passes. Same on i386 (`-m32`) and in the
/// ld.lld personality (LLD 23 keeps the routine); AArch64/RISC-V objects use an
/// indirect pc-relative encoding and are unaffected.
#[test]
fn gnu_gc_keeps_direct_personality_of_non_pic_cie() {
    if !available("g++") || !available("gcc") {
        eprintln!("skipping: gcc/g++ missing");
        return;
    }
    let tmp = TestDir::new();
    let dir = tmp.dir.path().to_path_buf();
    std::fs::write(
        dir.join("a.cc"),
        "#include <cstdio>\n\
         struct G { int i; ~G() { std::printf(\"~G %d\\n\", i); } };\n\
         extern \"C\" int c_apply(int (*fp)(int), int x);\n\
         extern \"C\" int thrower(int x) { throw x; }\n\
         __attribute__((noinline)) int f0(int x) { G g{x}; return c_apply(thrower, x) + 1; }\n\
         int main() { try { f0(7); } catch (int v) { std::printf(\"caught %d\\n\", v); } }\n",
    )
    .expect("write a.cc");
    std::fs::write(
        dir.join("c.c"),
        "#include <stdio.h>\n\
         static void cl(int *p) { printf(\"c-cleanup %d\\n\", *p); }\n\
         int c_apply(int (*fp)(int), int x) { int g __attribute__((cleanup(cl))) = x; return fp(x) + 1; }\n",
    )
    .expect("write c.c");
    output_ok(Command::new("g++").current_dir(&dir).args(["-O1", "-fno-pie", "-c", "a.cc"]), "g++ -c");
    output_ok(Command::new("gcc").current_dir(&dir).args(["-O1", "-fno-pie", "-fexceptions", "-c", "c.c"]), "gcc -c");
    bald_as(&dir, "ld");
    let link = Command::new("g++")
        .env("BALD_CACHE", "0")
        .current_dir(&dir)
        .arg(format!("-B{}", dir.display()))
        .args(["-no-pie", "a.o", "c.o", "-static-libstdc++", "-static-libgcc", "-Wl,--gc-sections", "-o", "x"])
        .output()
        .expect("run g++");
    if !link.status.success() {
        let stderr = String::from_utf8_lossy(&link.stderr);
        if stderr.contains("cannot find -lstdc++") || stderr.contains("libstdc++.a") {
            eprintln!("skipping: no static libstdc++");
            return;
        }
        panic!("g++ + bald ld failed: {stderr}");
    }
    let out = Command::new(dir.join("x")).output().expect("run program");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout, "c-cleanup 7\n~G 7\ncaught 7\n",
        "the C frame's cleanup must run while the exception passes (GNU ld keeps __gcc_personality_v0)"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
