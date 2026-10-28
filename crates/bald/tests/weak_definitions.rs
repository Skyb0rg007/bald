//! Weak declarations must use the definition selected by resolution.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf, readelf_stdout};
use bald_test_support_elf_rewrite::retype_relocations;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture {
    dir: tempfile::TempDir,
    target: &'static str,
}

impl Fixture {
    fn new(target: &'static str) -> Option<Self> {
        let t = Self {
            dir: tempfile::tempdir().unwrap(),
            target,
        };
        if !available("clang") || !available(readelf()) {
            eprintln!("skip: clang or readelf unavailable");
            return None;
        }
        std::fs::write(t.path("probe.s"), ".text\n.long 0\n").unwrap();
        if !t.compiler("probe.s", "probe.o", &[]).status.success() {
            eprintln!("skip: clang {target} assembler unavailable");
            return None;
        }
        Some(t)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn compiler(&self, source: &str, output: &str, flags: &[&str]) -> Output {
        Command::new("clang")
            .arg(format!("--target={}-linux-gnu", self.target))
            .args(flags)
            .arg("-c")
            .arg(self.path(source))
            .arg("-o")
            .arg(self.path(output))
            .output()
            .unwrap()
    }

    fn assembly(&self, name: &str, source: &str) -> PathBuf {
        let file = format!("{name}.s");
        let object = format!("{name}.o");
        std::fs::write(self.path(&file), source).unwrap();
        let out = self.compiler(&file, &object, &[]);
        assert!(out.status.success(), "{out:?}");
        self.path(&object)
    }

    fn link(&self, name: &str, objects: &[&Path], flags: &[&str]) -> Output {
        Command::new(bald_executable())
            .args(["--no-fork", "--threads=1"])
            .env("BALD_CACHE", "0")
            .args(flags)
            .args(objects)
            .arg("-o")
            .arg(self.path(name))
            .output()
            .unwrap()
    }

    fn function(&self, image: &str, name: &str) -> Vec<u8> {
        let path = self.path(image);
        let symbols = readelf_stdout(&["-sW"], &path);
        let row = symbols
            .lines()
            .find(|row| {
                let cols: Vec<_> = row.split_whitespace().collect();
                cols.last() == Some(&name) && cols.get(3) == Some(&"FUNC")
            })
            .unwrap_or_else(|| panic!("missing {name} in {symbols}"));
        let cols: Vec<_> = row.split_whitespace().collect();
        read_at_va(
            &path,
            u64::from_str_radix(cols[1], 16).unwrap(),
            cols[2].parse().unwrap(),
        )
    }
}

fn tls(target: &'static str) {
    let Some(t) = Fixture::new(target) else {
        return;
    };
    let provider = t.assembly("provider", ".section .tdata,\"awT\",@progbits\n.p2align 3\n.space 64\n.globl val\n.type val,@tls_object\n.size val,4\nval:.long 42\n");
    std::fs::write(
        t.path("helpers.c"),
        "void keep(void) {}\nvoid *__tls_get_addr(void *p) { return p; }\n",
    )
    .unwrap();
    let out = t.compiler("helpers.c", "helpers.o", &["-fPIC"]);
    assert!(out.status.success(), "{out:?}");
    for shared_provider in [false, true] {
        let library = t.path("libprovider.so");
        let mut linker = reference_lld(Flavor::LdLld);
        linker
            .args(["-shared", "-soname", "libprovider.so"])
            .arg(t.path("helpers.o"));
        if shared_provider {
            linker.arg(&provider);
        }
        let out = linker.arg("-o").arg(&library).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        for model in [
            "local-exec",
            "initial-exec",
            "local-dynamic",
            "global-dynamic",
        ] {
            if shared_provider && matches!(model, "local-exec" | "local-dynamic") {
                continue;
            }
            for weak in [false, true] {
                std::fs::write(t.path("get.c"), format!(
                    "extern __thread int val{};\nextern void keep(void);\nint get(void) {{ keep(); return val; }}\n",
                    if weak { " __attribute__((weak))" } else { "" })).unwrap();
                let object = if weak { "weak.o" } else { "strong.o" };
                let out = t.compiler(
                    "get.c",
                    object,
                    &["-fPIC", "-O1", &format!("-ftls-model={model}")],
                );
                assert!(out.status.success(), "{out:?}");
            }
            for mode in ["--no-pie", "-pie"] {
                for kind in ["strong", "weak"] {
                    let object = t.path(&format!("{kind}.o"));
                    let mut inputs = vec![object.as_path(), library.as_path()];
                    if !shared_provider {
                        inputs.push(&provider);
                    }
                    let out = t.link(kind, &inputs, &[mode, "-e", "get", "--no-dynamic-linker"]);
                    assert!(
                        out.status.success(),
                        "{target} {model} shared={shared_provider} {mode}: {out:?}"
                    );
                }
                assert_eq!(
                    t.function("weak", "get"),
                    t.function("strong", "get"),
                    "{target} {model} shared={shared_provider} {mode}"
                );
            }
        }
    }
}

#[test]
fn ppc32_bound_weak_tls_matches_strong_references() {
    tls("powerpc");
}
#[test]
fn sparc64_bound_weak_tls_matches_strong_references() {
    tls("sparc64");
}
#[test]
fn loongarch32_bound_weak_tls_matches_strong_references() {
    tls("loongarch32");
}
#[test]
fn loongarch64_bound_weak_tls_matches_strong_references() {
    tls("loongarch64");
}

// LLVM before 22 and binutils before 2.46 cannot name the psABI v2.40 PCADD
// relocations (128..=137), and neither takes a numeric `.reloc` type, so the
// fixtures emit PCALA_HI20/LO12 (71/72) and retype them to each flavor.
const PCADD_HI_STANDIN: &str = "R_LARCH_PCALA_HI20";
const PCADD_LO_STANDIN: &str = "R_LARCH_PCALA_LO12";

// Decode PCADDU12I plus a signed low immediate. Unlike PCALA, the high
// instruction adds to its own PC without clearing the page offset.
fn pcadd_target(t: &Fixture, image: &str) -> u64 {
    let symbols = readelf_stdout(&["-sW"], &t.path(image));
    let row = symbols
        .lines()
        .find(|r| r.split_whitespace().last() == Some("get"))
        .unwrap();
    let pc = u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap();
    let bytes = t.function(image, "get");
    let high = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let low = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let delta = (((high >> 5) << 12) as i32 as i64) + (((low >> 10) << 20) as i32 >> 20) as i64;
    pc.wrapping_add_signed(delta)
}

#[test]
fn loongarch_pcadd_pairs_reach_the_right_address_and_tls_slots() {
    for target in ["loongarch32", "loongarch64"] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let word = if target == "loongarch32" { 4 } else { 8 };
        // psABI v2.40 numbers each flavor's HI20 here and its LO12 one above.
        for (kind, high) in [
            ("", 128),
            ("GOT_", 130),
            ("TLS_IE_", 132),
            ("TLS_LD_", 134),
            ("TLS_GD_", 136),
        ] {
            let tls = kind.starts_with("TLS_");
            let provider = t.assembly("pcadd-provider", &format!(
                ".section {},\"{}\",@progbits\n.space 64\n.globl val\n.type val,@{}\nval:.long 42\n",
                if tls { ".tdata" } else { ".data" },
                if tls { "awT" } else { "aw" }, if tls { "tls_object" } else { "object" }));
            // Keep the LA32 TLS reference untyped, as LLVM 22 emits it.
            let ty = if tls && word == 8 {
                ".type val,@tls_object"
            } else {
                ""
            };
            // A +4 addend checks that the high relocation adds A. The psABI
            // gives TLS_IE_PCADD_HI20 no A (GOT+IE-PC); `%ie_pcadd_hi20(val)`
            // emits A = 0 and Bald refuses any other (F336), so IE uses 0.
            let bias = if kind == "TLS_IE_" { 0 } else { 4 };
            let text = format!(
                ".text\n.globl get\n.type get,@function\n{ty}\n.Lanchor:\nnop\nget:\n.reloc ., {PCADD_HI_STANDIN}, val+{bias}\npcaddu12i $a0, 0\nnop\n.reloc ., {PCADD_LO_STANDIN}, .Lanchor+4\naddi.w $a0, $a0, 0\n.size get,.-get\n"
            );
            let object = t.assembly("pcadd", &text);
            retype_relocations(&object, &[(71, high), (72, high + 1)]);
            let flags = ["--no-pie", "-e", "get"];
            let out = t.link("pcadd-bald", &[&object, &provider], &flags);
            assert!(out.status.success(), "{target} {kind}: {out:?}");
            let out = reference_lld(Flavor::LdLld)
                .args(flags)
                .arg(&object)
                .arg(&provider)
                .arg("-o")
                .arg(t.path("pcadd-lld"))
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            for image in ["pcadd-bald", "pcadd-lld"] {
                let slot = pcadd_target(&t, image).wrapping_sub(bias);
                let data = read_at_va(&t.path(image), slot, if kind.is_empty() { 4 } else { word });
                let value = if data.len() == 4 {
                    u32::from_le_bytes(data.try_into().unwrap()) as u64
                } else {
                    u64::from_le_bytes(data.try_into().unwrap())
                };
                match kind {
                    "" => assert_eq!(value, 42, "{image} direct"),
                    "GOT_" => assert_eq!(
                        read_at_va(&t.path(image), value, 4),
                        42u32.to_le_bytes(),
                        "{image} GOT"
                    ),
                    "TLS_IE_" => assert_eq!(value, 64, "{image} IE"),
                    _ => {
                        assert_eq!(value, 1, "{image} TLS module");
                        let data = read_at_va(&t.path(image), slot + word as u64, word);
                        let offset = if word == 4 {
                            u32::from_le_bytes(data.try_into().unwrap()) as u64
                        } else {
                            u64::from_le_bytes(data.try_into().unwrap())
                        };
                        assert_eq!(
                            offset,
                            if kind == "TLS_LD_" { 0 } else { 64 },
                            "{image} {target} {kind} TLS offset"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn loongarch32_pcadd_preserves_tls_type_errors_and_refuses_orphan_lows() {
    let Some(t) = Fixture::new("loongarch32") else {
        return;
    };
    // R_LARCH_TLS_IE_PCADD_HI20/LO12 are 132/133.
    let object = t.assembly("pcadd", &format!(".text\n.globl get\nget:\n.Lanchor:\n.reloc ., {PCADD_HI_STANDIN}, val\npcaddu12i $a0,0\n.reloc ., {PCADD_LO_STANDIN}, .Lanchor\nld.w $a0,$a0,0\n"));
    retype_relocations(&object, &[(71, 132), (72, 133)]);
    let plain = t.assembly(
        "plain",
        ".data\n.globl val\n.type val,@object\nval:.long 42\n",
    );
    let tls = t.assembly(
        "tls",
        ".section .tdata,\"awT\",@progbits\n.globl val\n.type val,@tls_object\nval:.long 42\n",
    );
    let ordinary = t.assembly("ordinary", ".data\n.long val\n");
    for inputs in [
        vec![object.as_path(), plain.as_path()],
        vec![object.as_path(), tls.as_path(), ordinary.as_path()],
    ] {
        let out = t.link("bad", &inputs, &["--no-pie", "-e", "get"]);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("mismatches non-TLS"),
            "{out:?}"
        );
    }
    // A TLS_IE low (133) alone, then after a GOT high (130).
    let got_high = format!(".reloc ., {PCADD_HI_STANDIN}, val\n");
    for (high, map) in [
        ("", &[(72, 133)][..]),
        (got_high.as_str(), &[(71, 130), (72, 133)]),
    ] {
        let orphan = t.assembly("orphan", &format!(".text\n.globl get\nget:\n.Lanchor:\n{high}pcaddu12i $a0,0\n.reloc ., {PCADD_LO_STANDIN}, .Lanchor\nld.w $a0,$a0,0\n"));
        retype_relocations(&orphan, map);
        let out = t.link("bad", &[&orphan, &plain], &["--no-pie", "-e", "get"]);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("no matching PCADD high"),
            "{out:?}"
        );
    }
}

const BRANCHES: &[(&str, &str, &str)] = &[
    ("powerpc", "R_PPC_REL14", "0x41820001"),
    ("powerpc", "R_PPC_REL14_BRTAKEN", "0x41820001"),
    ("powerpc", "R_PPC_REL14_BRNTAKEN", "0x41820001"),
    ("sparc64", "R_SPARC_WDISP30", "0x40000000"),
    ("sparc64", "R_SPARC_WPLT30", "0x40000000"),
    ("loongarch32", "R_LARCH_B16", "0x58000000"),
    ("loongarch32", "R_LARCH_B21", "0x40000000"),
    ("loongarch32", "R_LARCH_B26", "0x50000000"),
    ("loongarch64", "R_LARCH_B16", "0x58000000"),
    ("loongarch64", "R_LARCH_B21", "0x40000000"),
    ("loongarch64", "R_LARCH_B26", "0x50000000"),
    ("loongarch64", "R_LARCH_CALL36", "0x1e00000c"),
];

#[test]
fn bound_weak_branches_do_not_bypass_range_checks() {
    for &(target, relocation, opcode) in BRANCHES {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let provider = t.assembly(
            "provider",
            ".globl func\n.type func,@function\n.set func,0\n",
        );
        let far = if target == "sparc64" || relocation == "R_LARCH_CALL36" {
            "--image-base=0x800000000000"
        } else {
            "--image-base=0x10000000"
        };
        for weak in [false, true] {
            let object = t.assembly("caller", &format!(
                ".text\n.globl _start\n{} func\n_start:\n.reloc .,{relocation},func\n.long {opcode}\n.long 0\n",
                if weak { ".weak" } else { ".globl" }));
            let out = t.link("exe", &[&object, &provider], &[far]);
            assert!(
                !out.status.success(),
                "{target} {relocation} weak={weak}: {out:?}"
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("range"),
                "{out:?}"
            );
        }
    }
}

#[test]
fn ppc32_weak_conditional_branches_check_alignment_and_signed_endpoints() {
    for relocation in ["R_PPC_REL14", "R_PPC_REL14_BRTAKEN", "R_PPC_REL14_BRNTAKEN"] {
        for distance in [-32772i32, -32768, 32764, 32768, 5] {
            let Some(t) = Fixture::new("powerpc") else {
                continue;
            };
            let padding = distance.unsigned_abs().saturating_sub(4);
            let provider = if distance < 0 {
                format!(".text\n.globl func\n.type func,@function\nfunc:blr\n.space {padding}\n")
            } else {
                format!(".text\n.space {padding}\n.globl func\n.type func,@function\nfunc:blr\n")
            };
            let provider = t.assembly("provider", &provider);
            let object = t.assembly("caller", &format!(
                ".text\n.globl _start\n.weak func\n_start:\n.reloc .,{relocation},func\n.long 0x41820001\n"));
            let inputs = if distance < 0 {
                [&provider, &object]
            } else {
                [&object, &provider]
            };
            let out = t.link("exe", &inputs.map(PathBuf::as_path), &[]);
            let fits = (-32768..32768).contains(&distance) && distance % 4 == 0;
            assert_eq!(
                out.status.success(),
                fits,
                "{relocation} distance={distance}: {out:?}"
            );
            if fits {
                let symbols = readelf_stdout(&["-sW"], &t.path("exe"));
                let address = symbols
                    .lines()
                    .find(|row| row.split_whitespace().last() == Some("_start"))
                    .map(|row| {
                        u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap()
                    })
                    .unwrap();
                let word =
                    u32::from_be_bytes(read_at_va(&t.path("exe"), address, 4).try_into().unwrap());
                // The prediction hints set the BO "y" bit when the hinted
                // direction is not the default (backward taken), as GNU ld does.
                let predict = match relocation {
                    "R_PPC_REL14_BRTAKEN" => distance >= 0,
                    "R_PPC_REL14_BRNTAKEN" => distance < 0,
                    _ => false,
                };
                let y = if predict { 0x0020_0000 } else { 0 };
                assert_eq!(
                    word,
                    0x41820001 | y | (distance as u32 & 0xfffc),
                    "{relocation} distance={distance}"
                );
            }
        }
    }
}

#[test]
fn actually_undefined_weak_tls_fields_follow_the_frontend() {
    for (target, relocation, opcode) in [
        ("powerpc", "R_PPC_DTPREL32", "0x12345678"),
        ("sparc64", "R_SPARC_TLS_LE_HIX22", "0x12345678"),
        ("loongarch32", "R_LARCH_TLS_LE_HI20", "0x12345678"),
        ("loongarch64", "R_LARCH_TLS_LE_HI20", "0x12345678"),
    ] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let object = t.assembly("caller", &format!(
            ".text\n.globl _start\n.weak val\n.type val,@tls_object\n_start:\n.reloc .,{relocation},val\n.long {opcode}\n"));
        let out = t.link("exe", &[&object], &[]);
        assert!(out.status.success(), "{out:?}");
        let symbols = readelf_stdout(&["-sW"], &t.path("exe"));
        let address = symbols
            .lines()
            .find(|row| row.split_whitespace().last() == Some("_start"))
            .map(|row| u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap())
            .unwrap();
        let expected = if target == "powerpc" {
            0u32.to_be_bytes()
        } else if target.starts_with("loongarch") {
            0x12345678u32.to_le_bytes()
        } else {
            0x12345678u32.to_be_bytes()
        };
        assert_eq!(read_at_va(&t.path("exe"), address, 4), expected);
        if target == "powerpc" {
            let lld = t.path("ld.lld");
            bald_test_support_base::fs::make_file_link(bald_executable(), &lld).unwrap();
            for (name, mut linker) in [
                ("lld", Command::new(&lld)),
                ("reference", reference_lld(Flavor::LdLld)),
            ] {
                let output = linker
                    .arg(&object)
                    .arg("-o")
                    .arg(t.path(name))
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                let start = bald_test_support_base::elf_tools::sym_addr(&t.path(name), "_start");
                assert_eq!(
                    read_at_va(&t.path(name), start, 4),
                    0xffff_8000u32.to_be_bytes()
                );
            }
        }
    }
}

#[test]
fn weak_definition_cache_tracks_symbol_changes_and_negative_results() {
    for (target, relocation, opcode) in [
        ("powerpc", "R_PPC_DTPREL32", "0x12345678"),
        ("sparc64", "R_SPARC_TLS_LE_LOX10", "0x84000000"),
        ("loongarch32", "R_LARCH_TLS_LE_LO12", "0x0380018c"),
        ("loongarch64", "R_LARCH_TLS_LE_LO12", "0x0380018c"),
    ] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let provider = t.assembly("provider", ".section .tdata,\"awT\",@progbits\n.p2align 3\n.space 64\n.globl val\n.type val,@tls_object\n.size val,4\nval:.long 42\n");
        for weak in [false, true] {
            let source = format!(
                ".text\n.globl _start\n.type _start,@function\n{} val\n.type val,@tls_object\n.weak missing\n.type missing,@tls_object\n_start:\n.reloc .,{relocation},val\n.long {opcode}\n.reloc .,{relocation},missing\n.long {opcode}\n.reloc .,{relocation},val\n.long {opcode}\n.size _start,.-_start\n",
                if weak { ".weak" } else { ".globl" }
            );
            let object = t.assembly("caller", &source);
            let name = if weak { "weak" } else { "strong" };
            let out = t.link(name, &[&object, &provider], &[]);
            assert!(out.status.success(), "{target}: {out:?}");
        }
        let body = t.function("weak", "_start");
        assert_eq!(body, t.function("strong", "_start"), "{target}");
        assert_eq!(&body[..4], &body[8..]);
        let original: u32 = u32::from_str_radix(opcode.trim_start_matches("0x"), 16).unwrap();
        let original = if target.starts_with("loongarch") {
            original.to_le_bytes()
        } else {
            original.to_be_bytes()
        };
        let missing = if target == "powerpc" {
            [0; 4]
        } else {
            original
        };
        assert_eq!(&body[4..8], &missing);
        assert_ne!(&body[..4], &original);
    }
}

#[test]
fn an_unresolved_weak_branch_does_not_exempt_the_next_bound_symbol() {
    for &(target, relocation, opcode) in BRANCHES {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let provider = t.assembly(
            "provider",
            ".globl func\n.type func,@function\n.set func,0\n",
        );
        let object = t.assembly("caller", &format!(
            ".text\n.globl _start\n.weak missing\n.weak func\n_start:\n.reloc .,{relocation},missing\n.long {opcode}\n.long 0x4c000181\n.reloc .,{relocation},func\n.long {opcode}\n.long 0x4c000181\n"));
        let far = if target == "sparc64" || relocation == "R_LARCH_CALL36" {
            "--image-base=0x800000000000"
        } else {
            "--image-base=0x10000000"
        };
        let out = t.link("exe", &[&object, &provider], &[far]);
        assert!(!out.status.success(), "{target} {relocation}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("range"),
            "{out:?}"
        );
    }
}

#[test]
fn an_unresolved_weak_branch_does_not_exempt_a_local_zero_symbol() {
    for &(target, relocation, opcode) in BRANCHES {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let object = t.assembly("caller", &format!(
            ".text\n.globl _start\n.weak missing\n.local localzero\n.type localzero,@function\n.set localzero,0\n_start:\n.reloc .,{relocation},missing\n.long {opcode}\n.long 0x4c000181\n.reloc .,{relocation},localzero\n.long {opcode}\n.long 0x4c000181\n"));
        let far = if target == "sparc64" || relocation == "R_LARCH_CALL36" {
            "--image-base=0x800000000000"
        } else {
            "--image-base=0x10000000"
        };
        let out = t.link("exe", &[&object], &[far]);
        assert!(!out.status.success(), "{target} {relocation}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("range"),
            "{out:?}"
        );
    }
}

/// AArch64 `ldr` (literal), `adr` and a relative word against an undefined
/// weak symbol nothing binds reach the place plus the addend, as GNU ld and
/// lld write them, where bald refused the literal load as out of range. A
/// PIE whose loader may bind the symbol refuses them, as both do.
#[test]
fn aarch64_pc_relative_references_to_an_unbound_weak_symbol() {
    let Some(t) = Fixture::new("aarch64") else {
        return;
    };
    let object = t.assembly(
        "literal",
        ".weak w\n.text\n.globl f\n.type f,@function\nf:\nldr x0, w\nadr x1, w+4\n\
         ldr x2, w+8\nret\n.size f, .-f\n.data\n.word w-.\n",
    );
    for mode in [&[][..], &["-static"], &["-pie", "--no-dynamic-linker"]] {
        let out = t.link("exe", &[&object], &[&["-e", "f"], mode].concat());
        assert!(out.status.success(), "{mode:?}: {out:?}");
        let words: Vec<u32> = t
            .function("exe", "f")
            .chunks(4)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
            .collect();
        assert_eq!(
            words[..3],
            [0x5800_0000, 0x1000_0021, 0x5800_0042],
            "{mode:?}"
        );
    }
    let loader = [
        "-e",
        "f",
        "-pie",
        "-dynamic-linker",
        "/lib/ld-linux-aarch64.so.1",
    ];
    let out = t.link("pie", &[&object], &loader);
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("recompile with -fPIC"));
    let settled = [&loader[..], &["-z", "nodynamic-undefined-weak"]].concat();
    let out = t.link("pie", &[&object], &settled);
    assert!(out.status.success(), "{out:?}");
}

/// A PIE that names its interpreter but links no shared library still has a
/// loader, which may bind an undefined weak function: the call goes through
/// a PLT entry with a JUMP_SLOT for it, as GNU ld and lld link it, where it
/// became a NOP (AArch64) or a call to 0 (x86-64). `-z
/// nodynamic-undefined-weak` and a static PIE still settle it to zero.
#[test]
fn a_pie_with_an_interpreter_lets_the_loader_bind_weak_calls() {
    for (target, call, loader) in [
        ("aarch64", "bl wf", "/lib/ld-linux-aarch64.so.1"),
        ("x86_64", "call wf@PLT", "/lib64/ld-linux-x86-64.so.2"),
    ] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let object = t.assembly(
            "call",
            &format!(".weak wf\n.text\n.globl f\nf:\n{call}\nret\n"),
        );
        for (extra, dynamic) in [
            (&[][..], true),
            (&["-z", "nodynamic-undefined-weak"], false),
        ] {
            let flags = [&["-e", "f", "-pie", "-dynamic-linker", loader][..], extra].concat();
            let out = t.link("pie", &[&object], &flags);
            assert!(out.status.success(), "{target}: {out:?}");
            let relocations = readelf_stdout(&["-rW"], &t.path("pie"));
            assert_eq!(
                relocations.contains("JUMP_SLOT") && relocations.contains("wf"),
                dynamic,
                "{target} {extra:?}:\n{relocations}"
            );
            assert!(readelf_stdout(&["-lW"], &t.path("pie")).contains("INTERP"));
        }
        let flags = ["-e", "f", "-pie", "--no-dynamic-linker"];
        let out = t.link("static-pie", &[&object], &flags);
        assert!(out.status.success(), "{target}: {out:?}");
        let relocations = readelf_stdout(&["-rW"], &t.path("static-pie"));
        assert!(
            !relocations.contains("JUMP_SLOT"),
            "{target}:\n{relocations}"
        );
    }
}
