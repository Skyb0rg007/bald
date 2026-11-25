#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-34 audit (round 16, strict criteria): regressions after
//! FIXREGRESS12's base `bee2597e37`, and an incremental-relink sanity check
//! of the paths those commits changed (FIXREGRESS13). Every test below links
//! a program and runs it.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-fixregress13-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding an `ld` symlink to bald, for `gcc -B`.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("gcc").args(flags).arg("-c").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "gcc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Links `objects` with gcc driving bald; returns bald's `--stats` log.
fn link(dir: &Path, flags: &[&str], objects: &[&Path], out: &Path, cache: bool) -> String {
    let mut cmd = Command::new("gcc");
    cmd.current_dir(dir).arg("-B").arg(bald_bin(dir)).args(flags).args(objects).arg("-o").arg(out);
    if cache {
        cmd.args(["-Wl,--incremental", "-Wl,--no-fork", "-Wl,--stats"]);
    } else {
        cmd.env("BALD_CACHE", "0");
    }
    let o = cmd.output().unwrap();
    let log = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "link: {log}");
    log
}

fn exit_code(exe: &Path) -> Option<i32> {
    Command::new(exe).output().unwrap().status.code()
}

const MAIN: &str =
    "#include <stdio.h>\nint check(void);\nint main(void) { int r = check(); printf(\"%d\\n\", r); return r; }\n";

const BEFORE: &str = "static char dat[8] = {1};\nint check(void) { return dat[0] + 40; }\n";

/// A Boehm-GC-style root scan: is this object's storage inside the image's
/// data (`[__data_start, _edata)`) and bss (`[__bss_start, _end)`) ranges?
const AFTER: &str = r#"#include <stdint.h>
extern char __data_start[], _edata[], __bss_start[], _end[];
static char dat[300] = {1};
static char zero[3000];
static int inside(const void *o, uintptr_t n, char *a, char *b) {
    uintptr_t p = (uintptr_t)o, lo = (uintptr_t)a, hi = (uintptr_t)b;
    __asm__("" : "+r"(p), "+r"(lo), "+r"(hi));
    return p >= lo && p + n <= hi;
}
int check(void) {
    zero[1] = dat[0];
    return (inside(dat, sizeof dat, __data_start, _edata) ? 40 : 0)
        + (inside(zero, sizeof zero, __bss_start, _end) ? 2 : 0);
}
"#;

/// Severity: wrong-output (category A: the relinked program behaves
/// differently from a full link of the same inputs).
///
/// Reference rule: `__data_start`/`_edata` bound the image's initialized data
/// and `__bss_start`/`_end` its zero-filled data, so every `.data`/`.bss`
/// object of the program lies between them. GNU ld 2.42 and a full bald link
/// both put `lib.c`'s `dat` and `zero` inside those ranges: the program
/// exits 42. Run-time consumers rely on this: Boehm GC scans
/// `[__data_start, _end)` for roots on Linux, so an object outside is never
/// scanned and what it points to is freed while live.
///
/// Repro: x86-64, `-pie` and `-no-pie`. Link `main.o lib.o` with
/// `--incremental` (lib.c = `BEFORE`), then edit only lib.c so that its data
/// grows and it reads the boundary symbols (`AFTER`), and relink. The relink
/// is a re-placing patch (`replace-link`): `dat` and `zero` move to the
/// patch's writable segment above the image, while the boundary symbols keep
/// the full link's values, so the program exits 0 instead of 42.
///
/// Offending function: `bald-elf-replace-relink/src/complete.rs`
/// `transitions`. It declines ("is bound in unchanged code") only when an
/// unchanged input refers to a boundary symbol whose value a patch does not
/// move. A changed object's own reference is accepted, although the patch
/// always moves that object's data out of the ranges. (Not a regression of
/// `2ebb341ea9`'s `bounds_unused` shortcut: the changed objects were never
/// checked.)
#[test]
fn a34_fixregress13_01_replaced_object_reading_data_bounds_sees_its_own_data() {
    let mut wrong = Vec::new();
    for (kind, flags) in [("pie", ["-pie", "-fPIE"]), ("nopie", ["-no-pie", "-fno-pie"])] {
        let dir = scratch(kind);
        let cflags = ["-O1", flags[1]];
        let main = compile(&dir, "main", MAIN, &cflags);
        let lib = compile(&dir, "lib", BEFORE, &cflags);
        let exe = dir.join("out");
        link(&dir, &[flags[0]], &[&main, &lib], &exe, true);
        assert_eq!(exit_code(&exe), Some(41), "{kind}: first link");

        compile(&dir, "lib", AFTER, &cflags);
        let log = link(&dir, &[flags[0]], &[&main, &lib], &exe, true);
        assert!(log.contains("cannot describe re-placed data outside the original data/BSS ranges"), "{kind}: {log}");
        assert!(!log.contains("replace-link:"), "{kind}: {log}");
        let fresh = dir.join("fresh");
        link(&dir, &[flags[0]], &[&main, &lib], &fresh, false);
        assert_eq!(exit_code(&fresh), Some(42), "{kind}: a full bald link keeps the data inside its bounds");
        let gnu = dir.join("gnu");
        if Command::new("gcc")
            .current_dir(&dir)
            .arg(flags[0])
            .args([&main, &lib])
            .arg("-o")
            .arg(&gnu)
            .status()
            .unwrap()
            .success()
        {
            assert_eq!(exit_code(&gnu), Some(42), "{kind}: GNU ld");
        }
        let code = exit_code(&exe);
        if code != Some(42) {
            wrong.push(format!("{kind}: exit {code:?}; relink log:\n{log}"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    // 42 = both objects inside their ranges, as in every full link.
    assert!(
        wrong.is_empty(),
        "the relinked program's data lies outside [__data_start, _edata) / [__bss_start, _end):\n{}",
        wrong.join("\n")
    );
}

const PAYLOAD_ASM: &str =
    ".section .note.GNU-stack,\"\",@progbits\n.section .eh_frame_hdr,\"a\"\n.globl payload\npayload: .fill 64,1,0x5a\n";

const PAYLOAD_MAIN: &str = "#include <stdio.h>\nextern unsigned char payload[64];\n\
int main(void) { int n = 0; for (int i = 0; i < 64; i++) n += payload[i] == 0x5a; printf(\"%d\\n\", n); return n == 64 ? 0 : 1; }\n";

/// Severity: wrong-output (category A: the program reads different bytes
/// than the same program linked by GNU ld or LLD).
///
/// Reference rule: an input section named `.eh_frame_hdr` is ordinary
/// allocated data to the linker: GNU ld 2.42 and LLD 23.1.1 place its bytes
/// in the output `.eh_frame_hdr` after the header they build, and code that
/// refers to a symbol in it reads them. Both programs below print 64 and
/// exit 0.
///
/// Repro: x86-64, GNU mode (`gcc -B<dir with ld -> bald>`) and ld.lld mode
/// (`clang -fuse-ld=<bald as ld.lld>`), dynamic links (`--eh-frame-hdr`):
/// an assembler object with `.section .eh_frame_hdr,"a"` holding 64 bytes of
/// 0x5a under the global `payload`, and a C `main` that counts them. bald's
/// `-pie` programs (gcc's default) in both modes read 64 zero bytes (print 0,
/// exit 1). GNU-mode `-no-pie` (checked here as a control) and `-static`
/// links (no header) keep the bytes.
///
/// Offending function: `bald-output-apply-eh/src/lib.rs` `write_eh_frame`.
/// Since `e80881e8e8` ("Reserve an .eh_frame_hdr row per FDE") it zero-fills
/// from the end of the written table to `hdr.offset + hdr.size`; in these
/// links that range also covers the input section's contents placed right
/// after the table (`payload` is at header + 12 + 8 * rows). It should clear
/// only reserved rows that were not written.
/// `elf_eh_frame::inputs_named_like_linker_sections_follow_its_contents`
/// fails for the same reason.
#[test]
fn a34_fixregress13_02_eh_frame_hdr_input_payload_survives_the_header_writer() {
    let dir = scratch("ehhdr");
    let src = dir.join("payload.s");
    std::fs::write(&src, PAYLOAD_ASM).unwrap();
    let payload = dir.join("payload.o");
    assert!(Command::new("as").arg(&src).arg("-o").arg(&payload).status().unwrap().success());
    let main = compile(&dir, "main", PAYLOAD_MAIN, &["-O1"]);
    let lld_dir = dir.join("lld");
    std::fs::create_dir_all(&lld_dir).unwrap();
    let lld = lld_dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    let mut wrong = Vec::new();
    for (kind, driver, flags) in [
        ("gnu-pie", "gcc", vec!["-B".to_string(), bald_bin(&dir).display().to_string(), "-pie".into()]),
        ("gnu-nopie", "gcc", vec!["-B".to_string(), bald_bin(&dir).display().to_string(), "-no-pie".into()]),
        ("lld-pie", "clang", vec![format!("-fuse-ld={}", lld.display()), "-pie".into()]),
    ] {
        let exe = dir.join(kind);
        let out = Command::new(driver)
            .env("BALD_CACHE", "0")
            .args(&flags)
            .arg(&main)
            .arg(&payload)
            .arg("-o")
            .arg(&exe)
            .output()
            .unwrap();
        assert!(out.status.success(), "{kind}: {}", String::from_utf8_lossy(&out.stderr));
        let run = Command::new(&exe).output().unwrap();
        let printed = String::from_utf8_lossy(&run.stdout).into_owned();
        if run.status.code() != Some(0) || printed != "64\n" {
            wrong.push(format!("{kind}: printed {printed:?}, exit {:?}", run.status.code()));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "payload bytes in .eh_frame_hdr were overwritten:\n{}", wrong.join("\n"));
}

#[test]
fn code_only_new_data_bound_readers_and_bound_free_data_edits_remain_patchable() {
    let code_bounds = r#"#include <stdint.h>
extern char __data_start[], _edata[], __bss_start[], _end[];
int check(void) {
    uintptr_t a = (uintptr_t)__data_start, b = (uintptr_t)_edata;
    uintptr_t c = (uintptr_t)__bss_start, d = (uintptr_t)_end;
    __asm__("" : "+r"(a), "+r"(b), "+r"(c), "+r"(d));
    return a <= b && b <= c && c <= d ? 42 : 0;
}
"#;
    let moved_data = r#"static volatile char dat[300] = {1};
static volatile char zero[3000];
int check(void) { zero[1] = dat[0]; return 41 + zero[1]; }
"#;
    for (name, source) in [("code-bounds", code_bounds), ("unobserved-bounds", moved_data)] {
        let dir = scratch(name);
        let main = compile(&dir, "main", MAIN, &["-O1", "-fPIE"]);
        let lib = compile(&dir, "lib", BEFORE, &["-O1", "-fPIE"]);
        let exe = dir.join("out");
        link(&dir, &["-pie"], &[&main, &lib], &exe, true);
        compile(&dir, "lib", source, &["-O1", "-fPIE"]);
        let log = link(&dir, &["-pie"], &[&main, &lib], &exe, true);
        assert!(log.contains("replace-link:"), "{name}: {log}");
        assert_eq!(exit_code(&exe), Some(42), "{name}: {log}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
