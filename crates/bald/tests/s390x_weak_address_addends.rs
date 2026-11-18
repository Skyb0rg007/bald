//! An unbound weak symbol's address arithmetic still includes its addend.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf, sym_addr};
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
fn weak_larl_retains_positive_and_negative_addends() {
    let qemu = "qemu-s390x-static";
    if !available("clang") || !available(readelf()) || !available(qemu) {
        eprintln!("skip: clang, readelf or {qemu} unavailable");
        return;
    }
    let t = TestDir::new();
    for defined in [false, true] {
        for addend in [-0x8000_0000i64, -0x80000, -16, 0, 16, 0x80000, 0x8000_0000, 0xffff_fffe, 0x1_0000_0000] {
            if defined && addend > 16 {
                continue;
            }
            let definition = if defined { ".set missing,32\n" } else { "" };
            let expected = addend + if defined { 32 } else { 0 };
            let address = if addend > i64::from(u32::MAX) {
                // The assembler shorthand limits the addend before P is known.
                format!(".reloc .+2,R_390_PC32DBL,missing+{}\nlarl %r2,0\n", addend + 2)
            } else {
                format!("larl %r2,missing+({addend})\n")
            };
            let object = clang_object(
                &t.path("input.s"),
                &format!(
                    ".text\n.globl _start\n_start:\n{address}\
                     lgrl %r3,expected\ncgr %r2,%r3\nje good\nlghi %r2,99\nj exit\n\
                     good:lghi %r2,37\nexit:lghi %r1,1\nsvc 0\n\
                     .data\n.p2align 3\nexpected:.quad {expected}\n.weak missing\n{definition}\
                     .section .note.GNU-stack,\"\",@progbits\n"
                ),
                &["-target", "s390x-linux-gnu"],
            );
            for mode in ["--personality=gnu", "--personality=lld"] {
                for pie in [false, true] {
                    if pie && (defined || mode == "--personality=lld") {
                        continue;
                    }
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
                        let mut flags = vec![mode, "-static"];
                        if pie {
                            flags.extend(["-pie", "--no-dynamic-linker"]);
                        }
                        let out = link(input, &image, &flags);
                        if pie && addend > i64::from(u32::MAX) {
                            assert!(!out.status.success(), "unrepresentable absolute address accepted");
                            let error = String::from_utf8_lossy(&out.stderr);
                            assert!(error.contains("cannot materialize"), "{error}");
                        } else {
                            assert!(out.status.success(), "{out:?}");
                            let start = sym_addr(&image, "_start");
                            let code = read_at_va(&image, start, 6);
                            if code[0] == 0xc0 && code[1] & 15 == 0 {
                                let distance = i64::from(i32::from_be_bytes(code[2..6].try_into().unwrap())) * 2;
                                assert_eq!(start.wrapping_add_signed(distance), expected as u64);
                                // QEMU 7.2 truncates large LARL byte displacements to 32 bits.
                                // Verify the architectural field without that emulator limitation.
                                if i32::try_from(distance).is_err() {
                                    continue;
                                }
                            }
                            let out = Command::new(qemu).arg(image).output().unwrap();
                            assert_eq!(
                                out.status.code(),
                                Some(37),
                                "{mode} A={addend} defined={defined} pie={pie} partial={partial}: {out:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
