//! Zero-target call rewrites depend on resolution, not a weak declaration.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf, sym_addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture {
    dir: tempfile::TempDir,
    bits: u32,
}

impl Fixture {
    fn new(bits: u32) -> Option<Self> {
        if !available("clang") || !available(readelf()) {
            eprintln!("skip: clang or readelf unavailable");
            return None;
        }
        let t = Self {
            dir: tempfile::tempdir().unwrap(),
            bits,
        };
        if !t.compiler("probe", ".text\nret\n").status.success() {
            eprintln!("skip: clang RV{bits} assembler unavailable");
            return None;
        }
        Some(t)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn compiler(&self, name: &str, source: &str) -> Output {
        let file = self.path(&format!("{name}.s"));
        std::fs::write(&file, source).unwrap();
        Command::new("clang")
            .args([
                format!("--target=riscv{}-linux-gnu", self.bits),
                "-c".into(),
            ])
            .arg(file)
            .arg("-o")
            .arg(self.path(&format!("{name}.o")))
            .output()
            .unwrap()
    }

    fn assembly(&self, name: &str, source: &str) -> PathBuf {
        let out = self.compiler(name, source);
        assert!(out.status.success(), "{out:?}");
        self.path(&format!("{name}.o"))
    }

    fn caller(&self, relocation: &str, weak: bool, addend: i64) -> PathBuf {
        self.assembly("caller", &format!(
            ".text\n.option norvc\n.globl _start\n{} func\n_start:\n.reloc .,{relocation},func+({addend})\n.word 0x00000297\n.word 0x000280e7\n",
            if weak { ".weak" } else { ".globl" }))
    }

    fn link(&self, name: &str, objects: &[&Path], flags: &[&str]) -> Output {
        Command::new(bald_executable())
            .args(["--no-fork", "--threads=1", "-static"])
            .env("BALD_CACHE", "0")
            .args(flags)
            .args(objects)
            .arg("-o")
            .arg(self.path(name))
            .output()
            .unwrap()
    }

    fn pair(&self, image: &str) -> [u32; 2] {
        let image = self.path(image);
        let code = read_at_va(&image, sym_addr(&image, "_start"), 8);
        [
            u32::from_le_bytes(code[..4].try_into().unwrap()),
            u32::from_le_bytes(code[4..].try_into().unwrap()),
        ]
    }
}

#[test]
fn bound_weak_zero_calls_enforce_the_rv64_range_limit() {
    let Some(t) = Fixture::new(64) else { return };
    for relocation in ["R_RISCV_CALL", "R_RISCV_CALL_PLT"] {
        for definition in [".globl", ".weak"] {
            for (value, addend) in [(0, 0), (65536, -65536)] {
                let provider = t.assembly(
                    "provider",
                    &format!("{definition} func\n.type func,@function\n.set func,{value}\n"),
                );
                for weak in [false, true] {
                    let caller = t.caller(relocation, weak, addend);
                    for partial in [false, true] {
                        let inputs = if partial {
                            let out = t.link("partial.o", &[&caller, &provider], &["-r"]);
                            assert!(out.status.success(), "{out:?}");
                            vec![t.path("partial.o")]
                        } else {
                            vec![caller.clone(), provider.clone()]
                        };
                        for relaxation in ["--relax", "--no-relax"] {
                            let out = t.link(
                                "exe",
                                &inputs.iter().map(PathBuf::as_path).collect::<Vec<_>>(),
                                &["-Ttext=0x90000000", relaxation],
                            );
                            assert!(
                                !out.status.success(),
                                "{relocation} {definition} weak={weak} partial={partial}: {out:?}"
                            );
                            assert!(
                                String::from_utf8_lossy(&out.stderr).contains("range"),
                                "{out:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn resolved_zero_calls_keep_normal_pairs_in_rv32_and_within_rv64_reach() {
    for bits in [32, 64] {
        let Some(t) = Fixture::new(bits) else {
            continue;
        };
        for relocation in ["R_RISCV_CALL", "R_RISCV_CALL_PLT"] {
            let provider = t.assembly(
                "provider",
                ".globl func\n.type func,@function\n.set func,0\n",
            );
            for start in if bits == 32 {
                &["-Ttext=0x10000", "-Ttext=0x90000000"][..]
            } else {
                &["-Ttext=0x10000"][..]
            } {
                let mut pairs = Vec::new();
                for weak in [false, true] {
                    let caller = t.caller(relocation, weak, 0);
                    let out = t.link("exe", &[&caller, &provider], &[start, "--no-relax"]);
                    assert!(out.status.success(), "{out:?}");
                    pairs.push(t.pair("exe"));
                }
                assert_eq!(pairs[0], pairs[1], "RV{bits} {relocation} {start}");
                assert_eq!(
                    pairs[1][1] >> 15 & 31,
                    5,
                    "resolved call must retain its base register"
                );
                assert_eq!(pairs[1][0] & 4095, 0x297);
                assert_eq!(pairs[1][1] & 4095, 0xe7);
            }
        }
    }
}

#[test]
fn truly_unresolved_weak_calls_still_rewrite_to_the_zero_register() {
    for bits in [32, 64] {
        let Some(t) = Fixture::new(bits) else {
            continue;
        };
        for relocation in ["R_RISCV_CALL", "R_RISCV_CALL_PLT"] {
            let caller = t.caller(relocation, true, 0);
            for relaxation in ["--relax", "--no-relax"] {
                let out = t.link("exe", &[&caller], &["-Ttext=0x90000000", relaxation]);
                assert!(out.status.success(), "{out:?}");
                assert_eq!(
                    t.pair("exe"),
                    [0x297, 0xe7],
                    "RV{bits} {relocation} {relaxation}"
                );
            }
        }
    }
}
