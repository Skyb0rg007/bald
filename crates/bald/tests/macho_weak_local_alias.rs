//! A local label on a losing weak copy's body reaches the selected copy, as
//! in ld64 and ld64.lld: calls and pointers through it bind to the winner.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::read_at_vmaddr;
use bald_test_support_macho::macho::{Md, assert_success, have_tools, sym_addr};
use std::path::{Path, PathBuf};
use std::process::Command;

const LIBSYSTEM: &str = concat!(
    "--- !tapi-tbd-v3\narchs: [ arm64, x86_64 ]\nplatform: macosx\n",
    "install-name: '/usr/lib/libSystem.B.dylib'\nexports:\n",
    "  - archs: [ arm64, x86_64 ]\n    symbols: [ dyld_stub_binder ]\n...\n",
);

fn objects(t: &Md, arch: &str, label: &str, strong: bool) -> (PathBuf, PathBuf) {
    let target = format!("{arch}-apple-macos11");
    let arm = arch == "arm64";
    let body = |value: u32| if arm { format!("mov w0,#{value}\n ret") } else { format!("movl ${value},%eax\n retq") };
    let call = if arm { format!("bl {label}\n b _w") } else { format!("call {label}\n jmp _w") };
    let losing = t.cc_for(
        &target,
        &format!("losing-{arch}-{label}.s"),
        &format!(
            ".text\n.globl _w\n.weak_definition _w\n_w:\n{label}: {}\n.globl _main\n_main: {call}\n\
             .data\n.globl _ptr\n_ptr: .quad {label}\n.subsections_via_symbols\n",
            body(1)
        ),
    );
    let weak = if strong { "" } else { ".weak_definition _w\n" };
    let winning = t.cc_for(
        &target,
        &format!("winning-{arch}-{label}-{strong}.s"),
        &format!(".text\n.globl _w\n{weak}_w: {}\n.subsections_via_symbols\n", body(2)),
    );
    (winning, losing)
}

fn link(t: &Md, arch: &str, inputs: &[&Path], dead_strip: bool, out: &Path) {
    let mut command = Command::new(bald_executable());
    command.args(["--no-fork", "-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-u", "_ptr"]);
    if dead_strip {
        command.arg("-dead_strip");
    }
    let result = command.args(inputs).arg(t.path("libSystem.tbd")).arg("-o").arg(out).env("BALD_CACHE", "0").output();
    assert_success(&result.unwrap(), "weak local alias link");
}

#[test]
fn local_aliases_of_a_losing_weak_copy_reach_the_selected_body() {
    if !have_tools() {
        eprintln!("skipping: Mach-O compiler or LLVM tools unavailable");
        return;
    }
    let t = Md::new();
    std::fs::write(t.path("libSystem.tbd"), LIBSYSTEM).unwrap();
    for arch in ["arm64", "x86_64"] {
        for label in ["_wloc", "l_wloc"] {
            for strong in [false, true] {
                let (winning, losing) = objects(&t, arch, label, strong);
                for dead_strip in [false, true] {
                    let out = t.path(&format!("out-{arch}-{label}-{strong}-{dead_strip}"));
                    link(&t, arch, &[&winning, &losing], dead_strip, &out);
                    let image = std::fs::read(&out).unwrap();
                    let (winner, main, ptr) = (sym_addr(&out, "_w"), sym_addr(&out, "_main"), sym_addr(&out, "_ptr"));
                    let case = format!("{arch} {label} strong={strong} dead_strip={dead_strip}");
                    let pointer = u64::from_le_bytes(read_at_vmaddr(&image, ptr, 8).unwrap().try_into().unwrap());
                    // Unbound pointers carry their target in the low bits.
                    assert_eq!(pointer & 0xf_ffff_ffff, winner & 0xf_ffff_ffff, "{case}: _ptr");
                    let branch = if arch == "arm64" {
                        let word = u32::from_le_bytes(read_at_vmaddr(&image, main, 4).unwrap().try_into().unwrap());
                        let displacement = i64::from(((word & 0x03ff_ffff) << 6) as i32 >> 4);
                        main.wrapping_add_signed(displacement)
                    } else {
                        let rel = i32::from_le_bytes(read_at_vmaddr(&image, main + 1, 4).unwrap().try_into().unwrap());
                        (main + 5).wrapping_add_signed(i64::from(rel))
                    };
                    assert_eq!(branch, winner, "{case}: call through the alias");
                }
            }
        }
    }
}
