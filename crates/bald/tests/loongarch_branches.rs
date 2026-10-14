use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};

struct Fixture {
    dir: tempfile::TempDir,
    bits: u32,
}

const SHORT: &[(&str, &str)] = &[
    ("R_LARCH_B16", "beq $zero,$zero,func\n"),
    ("R_LARCH_B21", "beqz $zero,func\n"),
];
const LONG: &[(&str, &str)] = &[
    ("R_LARCH_B26", "b func\n"),
    (
        "R_LARCH_CALL36",
        ".reloc .,R_LARCH_CALL36,func\npcaddu18i $t0,0\njirl $zero,$t0,0\n",
    ),
];

impl Fixture {
    fn new(bits: u32) -> Option<Self> {
        let t = Self {
            dir: tempfile::tempdir().unwrap(),
            bits,
        };
        let source = t.path("probe.s");
        std::fs::write(&source, ".text\njr $ra\n").unwrap();
        if Command::new("clang")
            .args([format!("--target=loongarch{bits}-linux-gnu"), "-c".into()])
            .arg(source)
            .arg("-o")
            .arg(t.path("probe.o"))
            .output()
            .is_ok_and(|out| out.status.success())
        {
            Some(t)
        } else {
            eprintln!("skip: clang LoongArch{bits} assembler unavailable");
            None
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn compile(&self, name: &str, source: &str) -> PathBuf {
        let file = self.path(&format!("{name}.s"));
        let object = file.with_extension("o");
        std::fs::write(&file, source).unwrap();
        let out = Command::new("clang")
            .args([
                format!("--target=loongarch{}-linux-gnu", self.bits),
                "-c".into(),
            ])
            .arg(file)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        object
    }

    fn link(&self, name: &str, objects: &[&Path], flags: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--threads=1", "-o"])
            .arg(self.path(name))
            .args(flags)
            .args(objects)
            .output()
            .unwrap()
    }

    fn library(&self, name: &str, source: &str) -> PathBuf {
        let object = self.compile(name, source);
        let library = self.path(name);
        let out = reference_lld(Flavor::LdLld)
            .args(["-shared", "-soname", name])
            .arg(object)
            .arg("-o")
            .arg(&library)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        library
    }

    fn runtime(&self) -> Option<PathBuf> {
        let root = std::env::var_os("BALD_TEST_LOONGARCH_SYSROOT").map_or_else(
            || PathBuf::from("/usr/loongarch64-linux-gnu"),
            PathBuf::from,
        );
        if root.join("lib/ld-linux-loongarch-lp64d.so.1").exists()
            && Command::new("qemu-loongarch64-static")
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        {
            Some(root)
        } else {
            eprintln!("skip: LoongArch64 loader/QEMU unavailable");
            None
        }
    }

    fn run(&self, root: &Path, image: &str, preload: Option<&Path>, expected: i32) {
        let mut command = Command::new("qemu-loongarch64-static");
        command.arg("-L").arg(root);
        if let Some(library) = preload {
            command
                .arg("-E")
                .arg(format!("LD_PRELOAD={}", library.display()));
        }
        let out = command.arg(self.path(image)).output().unwrap();
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
    }
}

fn section_addr(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["-SW"], image)
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields
                .iter()
                .position(|field| *field == name)
                .map(|i| u64::from_str_radix(fields[i + 2], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("missing {name}"))
}

fn target(image: &Path, symbol: &str, rtype: &str) -> u64 {
    let place = sym_addr(image, symbol);
    let bytes = read_at_va(image, place, if rtype == "R_LARCH_CALL36" { 8 } else { 4 });
    let word = u32::from_le_bytes(bytes[..4].try_into().unwrap());
    let signed = |v: u32, bits: u32| ((v << (32 - bits)) as i32 >> (32 - bits)) as i64;
    let displacement = match rtype {
        "R_LARCH_B16" => signed(word >> 10 & 65535, 16) * 4,
        "R_LARCH_B21" => signed((word & 31) << 16 | (word >> 10 & 65535), 21) * 4,
        "R_LARCH_B26" => signed((word & 1023) << 16 | (word >> 10 & 65535), 26) * 4,
        "R_LARCH_CALL36" => {
            let low = u32::from_le_bytes(bytes[4..].try_into().unwrap());
            signed(word >> 5 & 1048575, 20) * (1 << 18) + signed(low >> 10 & 65535, 16) * 4
        }
        _ => unreachable!(),
    };
    place.wrapping_add_signed(displacement)
}

fn forms(bits: u32) -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    SHORT
        .iter()
        .chain(LONG.iter().take(if bits == 64 { 2 } else { 1 }))
}

#[test]
fn conditional_exports_use_plt_and_local_bindings_stay_direct() {
    for bits in [32, 64] {
        let Some(t) = Fixture::new(bits) else {
            continue;
        };
        for (rtype, body) in SHORT {
            for (visibility, flags, plt) in [
                ("", &["-shared"][..], true),
                ("", &["-shared", "-Bsymbolic"][..], false),
                (".protected func\n", &["-shared"][..], false),
                (".hidden func\n", &["-shared"][..], false),
            ] {
                let object = t.compile(
                    "input",
                    &format!(
                        ".text\n.globl func\n.type func,@function\n{visibility}\nfunc:jr $ra\n\
                     .globl caller\n.type caller,@function\ncaller:{body}"
                    ),
                );
                // Exercise both direct input and relocatable-output parsing.
                for partial in [false, true] {
                    let combined = t.path("combined.o");
                    let input = if partial {
                        let out = t.link("combined.o", &[&object], &["-r"]);
                        assert!(out.status.success(), "{out:?}");
                        &combined
                    } else {
                        &object
                    };
                    let out = t.link("out.so", &[input], flags);
                    assert!(out.status.success(), "{rtype} {flags:?}: {out:?}");
                    let image = t.path("out.so");
                    let address = if plt {
                        section_addr(&image, ".plt") + 32
                    } else {
                        sym_addr(&image, "func")
                    };
                    assert_eq!(target(&image, "caller", rtype), address);
                    assert_eq!(
                        readelf_stdout(&["-rW"], &image).contains("R_LARCH_JUMP_SLOT"),
                        plt
                    );
                }
            }
        }
    }
}

#[test]
fn executable_imports_and_weak_calls_reach_their_plt_entries() {
    for bits in [32, 64] {
        let Some(t) = Fixture::new(bits) else {
            continue;
        };
        for (rtype, body) in forms(bits) {
            for protected in [false, true] {
                let library = t.library(
                    "libfunc.so",
                    &format!(
                        ".text\n.globl func\n.type func,@function\n{}func:jr $ra\n",
                        if protected { ".protected func\n" } else { "" }
                    ),
                );
                for mode in ["--no-pie", "-pie"] {
                    let object =
                        t.compile("input", &format!(".text\n.globl caller\ncaller:{body}"));
                    let out = t.link("out.elf", &[&object, &library], &[mode, "-e", "caller"]);
                    assert!(out.status.success(), "{bits} {rtype} {mode}: {out:?}");
                    let image = t.path("out.elf");
                    assert_eq!(
                        target(&image, "caller", rtype),
                        section_addr(&image, ".plt") + 32
                    );
                    assert!(readelf_stdout(&["-rW"], &image).contains("R_LARCH_JUMP_SLOT"));
                }
            }
            let anchor = t.library("libanchor.so", ".text\n.globl anchor\nanchor:jr $ra\n");
            let object = t.compile(
                "weak",
                &format!(".text\n.weak func\n.globl caller\ncaller:{body}"),
            );
            for mode in ["--no-pie", "-pie"] {
                let out = t.link("weak.elf", &[&object, &anchor], &[mode, "-e", "caller"]);
                assert!(out.status.success(), "{out:?}");
                let image = t.path("weak.elf");
                assert_eq!(
                    target(&image, "caller", rtype),
                    section_addr(&image, ".plt") + 32
                );
                let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                let value = symbols
                    .lines()
                    .find_map(|line| {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        (fields.len() >= 8 && fields[7] == "func")
                            .then(|| u64::from_str_radix(fields[1], 16).unwrap())
                    })
                    .unwrap();
                assert_eq!(value, 0, "weak addresses must remain zero");
            }
        }
    }
}

#[test]
fn call36_refuses_misaligned_targets_before_truncating() {
    let Some(t) = Fixture::new(64) else { return };
    for addend in [0, 1, 2, 3, 4] {
        let object = t.compile(
            "call",
            &format!(
                ".text\n.globl _start\n_start:\n.reloc .,R_LARCH_CALL36,.+{addend}\n\
             pcaddu18i $t0,0\njirl $ra,$t0,0\n"
            ),
        );
        let out = t.link("out.elf", &[&object], &[]);
        if addend % 4 == 0 {
            assert!(out.status.success(), "{out:?}");
            let image = t.path("out.elf");
            assert_eq!(
                target(&image, "_start", "R_LARCH_CALL36"),
                sym_addr(&image, "_start") + addend
            );
        } else {
            assert!(!out.status.success());
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(
                error.contains("R_LARCH_CALL36") && error.contains("misaligned"),
                "{error}"
            );
        }
    }
}

#[test]
fn loader_interposes_conditional_exports_and_binds_weak_calls() {
    let Some(t) = Fixture::new(64) else { return };
    let Some(root) = t.runtime() else { return };
    let replacement = t.library(
        "libreplacement.so",
        ".text\n.globl func\n.type func,@function\nfunc:ori $a0,$zero,99\njr $ra\n",
    );
    let client = t.compile(
        "client",
        ".text\n.globl _start\n_start:bl caller\nori $a7,$zero,93\nsyscall 0\n",
    );
    let rpath = t.dir.path().to_str().unwrap();
    for (_, body) in SHORT {
        let object = t.compile(
            "shared",
            &format!(
                ".text\n.globl func\n.type func,@function\nfunc:ori $a0,$zero,42\njr $ra\n\
             .globl caller\n.type caller,@function\ncaller:{body}"
            ),
        );
        let out = t.link(
            "libbranch.so",
            &[&object],
            &["-shared", "-soname", "libbranch.so"],
        );
        assert!(out.status.success(), "{out:?}");
        let out = t.link(
            "client.elf",
            &[&client, &t.path("libbranch.so")],
            &[
                "--dynamic-linker=/lib64/ld-linux-loongarch-lp64d.so.1",
                "-rpath",
                rpath,
            ],
        );
        assert!(out.status.success(), "{out:?}");
        t.run(&root, "client.elf", None, 42);
        t.run(&root, "client.elf", Some(&replacement), 99);
    }
    let anchor = t.library("libanchor.so", ".text\n.globl anchor\nanchor:jr $ra\n");
    for (_, body) in forms(64) {
        let object = t.compile(
            "weak",
            &format!(".text\n.weak func\n.globl caller\ncaller:{body}"),
        );
        for mode in ["--no-pie", "-pie"] {
            let out = t.link(
                "weak.elf",
                &[&client, &object, &anchor],
                &[
                    mode,
                    "--dynamic-linker=/lib64/ld-linux-loongarch-lp64d.so.1",
                    "-rpath",
                    rpath,
                ],
            );
            assert!(out.status.success(), "{out:?}");
            t.run(&root, "weak.elf", Some(&replacement), 99);
        }
    }
}

#[test]
fn branch_target_caches_follow_symbol_changes_and_collect_ifuncs() {
    for bits in [32, 64] {
        let Some(t) = Fixture::new(bits) else {
            continue;
        };
        let mut source = ".text\n.globl func\n.type func,@function\nfunc:jr $ra\n\
            .globl other\n.type other,@function\nother:jr $ra\n\
            .globl internal\n.hidden internal\ninternal:jr $ra\n"
            .to_owned();
        let mut sites = Vec::new();
        for (index, symbol) in [
            "func", "func", "internal", "other", "other", "func", "internal",
        ]
        .iter()
        .enumerate()
        {
            let (rtype, body) = SHORT[index % 2];
            let label = format!("site{index}");
            source += &format!(".globl {label}\n{label}:{}", body.replace("func", symbol));
            sites.push((label, rtype, *symbol));
        }
        let object = t.compile("cache", &source);
        let out = t.link("cache.so", &[&object], &["-shared"]);
        assert!(out.status.success(), "{out:?}");
        let image = t.path("cache.so");
        let plt = section_addr(&image, ".plt") + 32;
        for (site, rtype, symbol) in sites {
            let expected = match symbol {
                "func" => plt,
                "other" => plt + 16,
                _ => sym_addr(&image, "internal"),
            };
            assert_eq!(target(&image, &site, rtype), expected, "{site}");
        }
        let object = t.compile(
            "ifunc",
            ".text\n.globl impl\n.hidden impl\nimpl:jr $ra\n\
            .globl func\n.type func,@gnu_indirect_function\nfunc:jr $ra\n\
            .globl short16\nshort16:beq $zero,$zero,func\n\
            .globl short21\nshort21:beqz $zero,func\n",
        );
        let out = t.link("ifunc.elf", &[&object], &["-static", "-e", "short16"]);
        assert!(out.status.success(), "{out:?}");
        let image = t.path("ifunc.elf");
        let stub = section_addr(&image, ".iplt");
        assert_eq!(target(&image, "short16", "R_LARCH_B16"), stub);
        assert_eq!(target(&image, "short21", "R_LARCH_B21"), stub);
        assert!(readelf_stdout(&["-rW"], &image).contains("R_LARCH_IRELATIVE"));
    }
}

#[test]
fn instruction_patches_keep_absolute_relative_and_got_addresses_equal() {
    let Some(t) = Fixture::new(64) else { return };
    if !Command::new("qemu-loongarch64-static")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        eprintln!("skip: qemu-loongarch64-static unavailable");
        return;
    }
    let object = t.compile(
        "addresses",
        ".text\n.globl _start\n_start:\n\
        la.pcrel $a0,data\nla.got $a1,data\nla.abs $a2,data\n\
        bne $a0,$a1,fail\nbne $a0,$a2,fail\nld.w $a0,$a0,0\n\
        ori $a7,$zero,93\nsyscall 0\nfail:ori $a0,$zero,1\n\
        ori $a7,$zero,93\nsyscall 0\n.data\n.globl data\ndata:.word 42\n",
    );
    let out = t.link("addresses.elf", &[&object], &[]);
    assert!(out.status.success(), "{out:?}");
    let out = Command::new("qemu-loongarch64-static")
        .arg(t.path("addresses.elf"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(42), "{out:?}");
}

#[test]
fn branch_fields_keep_register_bits_and_obey_their_exact_ranges() {
    for bits in [32, 64] {
        let Some(t) = Fixture::new(bits) else {
            continue;
        };
        for (rtype, word, mask, min, max) in [
            (
                "R_LARCH_B16",
                0x58000285u32,
                0x03fffc00u32,
                -(1i64 << 17),
                (1i64 << 17) - 4,
            ),
            (
                "R_LARCH_B21",
                0x400002a0,
                0x03fffc1f,
                -(1i64 << 22),
                (1i64 << 22) - 4,
            ),
            (
                "R_LARCH_B26",
                0x54000000,
                0x03ffffff,
                -(1i64 << 27),
                (1i64 << 27) - 4,
            ),
            (
                "R_LARCH_CALL36",
                0x1e00000c,
                0x01ffffe0,
                -(1i64 << 37) - 0x20000,
                (1i64 << 37) - 0x20004,
            ),
        ] {
            if bits == 32 && rtype == "R_LARCH_CALL36" {
                continue;
            }
            for delta in [min - 4, min, -4, 0, 4, max, max + 4, 1, 2, 3] {
                let second = if rtype == "R_LARCH_CALL36" {
                    ".word 0x4c000181\n"
                } else {
                    ""
                };
                let object=t.compile("field",&format!(
                    ".text\n.globl _start\n_start:\n.reloc .,{rtype},.{delta:+}\n.word {word}\n{second}"
                ));
                let out = t.link("field.elf", &[&object], &[]);
                if (min..=max).contains(&delta) && delta % 4 == 0 {
                    assert!(out.status.success(), "{bits} {rtype} {delta}: {out:?}");
                    let image = t.path("field.elf");
                    let place = sym_addr(&image, "_start");
                    assert_eq!(
                        target(&image, "_start", rtype),
                        place.wrapping_add_signed(delta)
                    );
                    let patched =
                        u32::from_le_bytes(read_at_va(&image, place, 4).try_into().unwrap());
                    assert_eq!(patched & !mask, word & !mask);
                    if rtype == "R_LARCH_CALL36" {
                        let patched = u32::from_le_bytes(
                            read_at_va(&image, place + 4, 4).try_into().unwrap(),
                        );
                        assert_eq!(patched & !0x03fffc00, 0x4c000181 & !0x03fffc00);
                    }
                } else {
                    assert!(!out.status.success(), "{bits} {rtype} accepted {delta}");
                    let error = String::from_utf8_lossy(&out.stderr);
                    assert!(
                        error.contains(rtype) && !error.contains("panicked"),
                        "{error}"
                    );
                }
            }
        }
    }
}
