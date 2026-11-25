//! TLS relaxation must preserve the load's destination and full value.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object};
use std::path::Path;
use std::process::{Command, Output};

fn link(input: &Path, output: &Path, flags: &[&str]) -> Output {
    Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .arg(input)
        .arg("-o")
        .arg(output)
        .output()
        .unwrap()
}

#[test]
fn initial_exec_loads_preserve_register_data_flow() {
    for (target, qemu) in
        [("aarch64-linux-gnu", "qemu-aarch64-static"), ("aarch64_be-linux-gnu", "qemu-aarch64_be-static")]
    {
        if !available("clang") || !available(qemu) {
            eprintln!("skip: clang or {qemu} unavailable");
            continue;
        }
        let t = TestDir::new();
        for padding in [0, 0x10000] {
            for (base, dest) in [("x0", "x0"), ("x1", "x0"), ("x20", "x21")] {
                for gap in ["", "nop\n"] {
                    let preserve_base = if base != dest {
                        format!("adrp x5,_GLOBAL_OFFSET_TABLE_\ncmp {base},x5\nb.ne bad\n")
                    } else {
                        String::new()
                    };
                    let object = clang_object(
                        &t.path("input.s"),
                        &format!(
                            ".text\n.globl _start\n_start:\nmov {dest},#0x20000\n\
                             adrp {base},:gottprel:v\n{gap}ldr {dest},[{base},:gottprel_lo12:v]\n\
                             {preserve_base}mov x3,#16\nmovk x3,#{},lsl #16\ncmp {dest},x3\n\
                             mov x0,#37\nmov x1,#99\ncsel x0,x0,x1,eq\nb exit\nbad:mov x0,#99\nexit:mov x8,#93\nsvc #0\n\
                             .section .tdata,\"awT\",@progbits\n.p2align 3\n.space {padding}\nv:.quad 37\n\
                             .section .note.GNU-stack,\"\",@progbits\n",
                            padding >> 16
                        ),
                        &["-target", target],
                    );
                    for mode in ["--personality=gnu", "--personality=lld"] {
                        for partial in [false, true] {
                            let combined = t.path("combined.o");
                            let input = if partial {
                                let out = link(&object, &combined, &[mode, "-r"]);
                                assert!(out.status.success(), "{out:?}");
                                &combined
                            } else {
                                &object
                            };
                            let image = t.path("image");
                            let out = link(input, &image, &[mode, "-static"]);
                            assert!(out.status.success(), "{out:?}");
                            let out = Command::new(qemu).arg(image).output().unwrap();
                            assert_eq!(
                                out.status.code(),
                                Some(37),
                                "{target} {mode} {base}/{dest} padding={padding} gap={gap:?} partial={partial}: {out:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
