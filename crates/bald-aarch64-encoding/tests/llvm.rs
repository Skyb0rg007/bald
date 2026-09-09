use bald_aarch64_encoding::{adr_immediate, patch_adr, patch_field};
use std::{fmt::Write, process::Command};

#[test]
fn encodings_match_llvm_assembler() {
    match Command::new("llvm-mc").arg("--version").output() {
        Ok(output) => assert!(output.status.success(), "llvm-mc failed: {output:?}"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                std::env::var_os("BALD_REQUIRE_LLVM_MC").is_none(),
                "required llvm-mc not found"
            );
            eprintln!("skipping: llvm-mc unavailable");
            return;
        }
        Err(error) => panic!("cannot run llvm-mc: {error}"),
    }

    let mut cases = Vec::new();
    for (mnemonic, base, lsb, width) in [
        ("b", 0x1400_0000, 0, 26),
        ("bl", 0x9400_0000, 0, 26),
        ("b.eq", 0x5400_0000, 5, 19),
        ("b.ne", 0x5400_0001, 5, 19),
        ("cbz x30,", 0xb400_001e, 5, 19),
        ("cbnz w17,", 0x3500_0011, 5, 19),
        ("tbz x30, #63,", 0xb6f8_001e, 5, 14),
        ("tbnz w17, #7,", 0x3738_0011, 5, 14),
    ] {
        let limit = 1i64 << (width + 1);
        for offset in [-limit, -limit + 4, -4, 0, 4, limit - 4] {
            // Start with a dirty immediate so this catches accidental OR-only
            // patching as well as wrong scaling or field placement.
            let dirty = patch_field(base, lsb, width, u32::MAX);
            cases.push((
                format!("{mnemonic} #{offset}"),
                patch_field(dirty, lsb, width, (offset / 4) as u32),
            ));
        }
    }
    for register in 0..32 {
        let name = if register == 31 {
            "xzr".to_owned()
        } else {
            format!("x{register}")
        };
        for (mnemonic, base, scale) in [("adr", 0x1000_0000, 1), ("adrp", 0x9000_0000, 4096)] {
            for immediate in [
                -(1i64 << 20),
                -(1 << 20) + 1,
                -4,
                -3,
                -2,
                -1,
                0,
                1,
                2,
                3,
                4,
                (1 << 20) - 1,
            ] {
                let encoded = patch_adr(patch_adr(base | register, -1), immediate);
                assert_eq!(adr_immediate(encoded), immediate);
                cases.push((
                    format!("{mnemonic} {name}, #{}", immediate * scale),
                    encoded,
                ));
            }
        }
    }
    for (mnemonic, base, scale) in [
        ("add x17, x30,", 0x9100_03d1, 1),
        ("ldrb w17, [x30,", 0x3940_03d1, 1),
        ("ldrh w17, [x30,", 0x7940_03d1, 2),
        ("ldr w17, [x30,", 0xb940_03d1, 4),
        ("ldr x17, [x30,", 0xf940_03d1, 8),
        ("ldr q31, [sp,", 0x3dc0_03ff, 16),
        ("str x17, [x30,", 0xf900_03d1, 8),
    ] {
        for immediate in [0, 1, 2, 2047, 2048, 4095] {
            let suffix = if mnemonic.contains('[') { "]" } else { "" };
            let encoded = patch_field(patch_field(base, 10, 12, u32::MAX), 10, 12, immediate);
            cases.push((
                format!("{mnemonic} #{}{suffix}", immediate * scale),
                encoded,
            ));
        }
    }
    for (mnemonic, base) in [("movz", 0xd280_0011), ("movk", 0xf280_0011)] {
        for shift in [0, 16, 32, 48] {
            for immediate in [0, 1, 32767, 32768, 65535] {
                cases.push((
                    format!("{mnemonic} x17, #{immediate}, lsl #{shift}"),
                    patch_field(base | ((shift / 16) << 21), 5, 16, immediate),
                ));
            }
        }
    }

    // One assembler process for the whole matrix; no sparse multi-gigabyte
    // objects are needed to check branch and ADRP range endpoints.
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("encodings.s");
    let mut assembly = String::new();
    for (instruction, _) in &cases {
        writeln!(assembly, "{instruction}").unwrap();
    }
    std::fs::write(&source, assembly).unwrap();
    let output = Command::new("llvm-mc")
        .args(["-triple=aarch64", "-show-encoding"])
        .arg(source)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "llvm-mc: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let words: Vec<u32> = text
        .lines()
        .filter_map(|line| {
            let (_, encoding) = line.split_once("encoding: [")?;
            let bytes: Vec<u8> = encoding
                .split_once(']')
                .unwrap()
                .0
                .split(',')
                .map(|byte| {
                    u8::from_str_radix(
                        byte.trim()
                            .strip_prefix("0x")
                            .expect("unresolved LLVM fixup"),
                        16,
                    )
                    .unwrap()
                })
                .collect();
            Some(u32::from_le_bytes(
                bytes.try_into().expect("expected one 4-byte instruction"),
            ))
        })
        .collect();
    assert_eq!(words.len(), cases.len());
    for ((instruction, actual), expected) in cases.iter().zip(words) {
        assert_eq!(
            *actual, expected,
            "{instruction}: got {actual:#010x}, LLVM {expected:#010x}"
        );
    }
    eprintln!("Compared {} ARM64 encodings against LLVM", cases.len());
}
