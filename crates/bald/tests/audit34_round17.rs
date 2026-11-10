#![cfg(target_os = "linux")]
//! Regression coverage for the post-round-16 AArch64 GOT reach shortcut.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn run(command: &mut Command, context: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(output.status.success(), "{context}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

#[test]
fn aarch64_far_script_got_targets_are_not_local_to_large_constant_files() {
    for tool in ["aarch64-linux-gnu-as", "aarch64-linux-gnu-ld", "qemu-aarch64"] {
        if !Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success()) {
            eprintln!("skipping: {tool} is not available");
            return;
        }
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    std::fs::write(
        dir.join("start.s"),
        ".text\n.globl _start\n.type _start,%function\n_start:\n\
         adrp x0, :got:far\nldr x0, [x0, :got_lo12:far]\n\
         movz x1, #:abs_g3:far\nmovk x1, #:abs_g2_nc:far\n\
         movk x1, #:abs_g1_nc:far\nmovk x1, #:abs_g0_nc:far\n\
         cmp x0, x1\ncset x0, ne\nmov x8, #93\nsvc #0\n",
    )
    .unwrap();
    std::fs::write(dir.join("local.s"), ".local huge\nhuge = 0x200000000\n.text\nnop\n").unwrap();
    std::fs::write(dir.join("native.s"), ".globl far\nfar = 0x100000\n").unwrap();
    for name in ["start", "local", "native"] {
        run(
            Command::new("aarch64-linux-gnu-as")
                .current_dir(dir)
                .arg(format!("{name}.s"))
                .arg("-o")
                .arg(format!("{name}.o")),
            "assemble",
        );
    }
    for (name, script) in [
        ("absolute.ld", "far = 0x200000000;\n"),
        ("expression.ld", "half = 0x100000000; far = half * 2;\n"),
        ("relative.ld", "SECTIONS { .extra : { far = . + 0x200000000; } } INSERT AFTER .text;\n"),
        (
            "high.ld",
            "SECTIONS { . = 0x200000000; .text : { *(.text) } . = ALIGN(0x10000); .got : { *(.got*) } .data : { *(.data) } .bss : { *(.bss) } }\n",
        ),
        ("low.ld", "far = 0x100000;\n"),
    ] {
        std::fs::write(dir.join(name), script).unwrap();
    }
    for personality in ["ld", "ld.lld"] {
        std::os::unix::fs::symlink(bald_executable(), dir.join(personality)).unwrap();
    }
    let cases: [(&str, &[&str]); 6] = [
        ("numeric", &["--defsym=far=0x200000000"]),
        ("absolute", &["absolute.ld"]),
        ("expression", &["expression.ld"]),
        ("relative", &["-T", "relative.ld"]),
        ("high-script", &["-T", "high.ld", "low.ld"]),
        ("high-native", &["-T", "high.ld", "native.o"]),
    ];
    for (name, arguments) in cases {
        for with_local in [true, false] {
            for side in ["GNU", "ld", "ld.lld"] {
                let output = dir.join(format!("{name}-{with_local}-{side}.out"));
                let linker = if side == "GNU" { PathBuf::from("aarch64-linux-gnu-ld") } else { dir.join(side) };
                let mut command = Command::new(linker);
                command.current_dir(dir).args(["-static", "-e", "_start", "start.o"]);
                if with_local {
                    command.arg("local.o");
                }
                run(command.args(arguments).arg("-o").arg(&output), &format!("{name}/{with_local}/{side} link"));
                let result = run(Command::new("qemu-aarch64").arg(&output), &format!("{name}/{with_local}/{side} run"));
                assert!(result.stdout.is_empty());
            }
        }
    }
}
