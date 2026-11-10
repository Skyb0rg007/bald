#![cfg(target_os = "linux")]
//! Round-34 audit (round 16, strict criteria) of RELRO extents and segment
//! permissions across every GNU back end and LLD target (RELROALL): each
//! output kind x `-z relro`/`norelro` x lazy/`-z now` x
//! `-z separate-code`/`noseparate-code` x layout source (built-in, `-T` of
//! `ld --verbose`, `INSERT` fragments, hand-written full scripts), with each
//! section's run-time writability compared with GNU ld 2.44 / LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-relroall-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `ld` and `ld.lld` symlinks to bald, for `gcc -B<dir>`.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["ld", "ld.lld"] {
        let link = bin.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        }
    }
    bin
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Severity: valid link refused (category D), A34-RELROALL-01.
/// Reference: GNU ld 2.44 selects its `.got.plt`-less `-z now` scripts on
/// x86-64 and i386 (as on AArch64, RISC-V and LoongArch) only for
/// `-z relro` or `-z separate-code`: `ld -z norelro -z now
/// -z noseparate-code --verbose` keeps `.got.plt` (every output kind), so
/// `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got.plt;` links and
/// the glibc program below prints `13` for `-pie` and `-no-pie`. (With x86's
/// default `-z separate-code` the statement is absent and GNU refuses too.)
/// Repro: `gcc w.c -Wl,-z,norelro,-z,now,-z,noseparate-code,-T,ins.ld`:
/// bald as `ld` fails ".got.plt not found for insert".
/// Offender: `crates/bald-layout-script-order/src/lib.rs` `insert_order`
/// (x86 refused the anchor under `-z now` whatever `-z norelro` and
/// `-z separate-code` said; the A34-INSERTRUN-05 repair only looked at
/// `-z norelro` on AArch64/RISC-V/LoongArch and ignored `-z separate-code`).
#[test]
fn a34_relroall_01_gnu_x86_norelro_now_noseparate_code_insert_at_got_plt_links() {
    if !have("gcc") {
        println!("skipping: gcc not found");
        return;
    }
    let dir = scratch("01");
    let bin = bald_bin(&dir);
    std::fs::write(dir.join("ins.ld"), "SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got.plt;\n").unwrap();
    std::fs::write(
        dir.join("w.c"),
        "#include <stdio.h>\n\
         __attribute__((section(\".wtab\"), used)) int wtab[4] = {1, 2, 3, 4};\n\
         int main(void) { wtab[3] += 9; printf(\"%d\\n\", wtab[3]); return 0; }\n",
    )
    .unwrap();
    for mode in ["-pie", "-no-pie"] {
        let out = dir.join(format!("w{mode}"));
        let link = Command::new("gcc")
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}", bin.display()))
            .args([mode, "w.c", "-Wl,-z,norelro,-z,now,-z,noseparate-code,-T,ins.ld", "-o"])
            .arg(&out)
            .output()
            .unwrap();
        assert!(link.status.success(), "{mode}: {}", String::from_utf8_lossy(&link.stderr));
        let run = Command::new(&out).output().unwrap();
        assert_eq!(
            (run.status.code(), String::from_utf8_lossy(&run.stdout).into_owned()),
            (Some(0), "13\n".to_owned()),
            "{mode}"
        );
    }
}
