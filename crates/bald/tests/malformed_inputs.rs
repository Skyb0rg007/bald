//! Malformed inputs found by `scripts/fuzz-link-inputs.py` and the relocation
//! fuzzer: each must end in a malformed-input error, never a panic or a signal.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fuzz")
        .join(name)
}

fn assert_rejected(out: &Output, expected: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "bald did not fail cleanly: status={:?}\nstderr={stderr}",
        out.status
    );
    assert!(
        stderr.contains("error[malformed-input]") && stderr.contains(expected),
        "expected a malformed-input error mentioning {expected:?}:\n{stderr}"
    );
}

/// A defined symbol whose value lies before its section's address: every
/// output address is `placement + value - section.addr`, which wrapped.
#[test]
fn mach_o_symbol_outside_its_section_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for (arch, object) in [
        ("arm64", "macho-arm64-symbol-outside-section.o"),
        ("x86_64", "macho-x86_64-symbol-outside-section.o"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args([
                "--no-fork",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
            ])
            .args(["-dylib", "-undefined", "dynamic_lookup", "-o"])
            .arg(dir.path().join(format!("{arch}.dylib")))
            .arg(fixture(object))
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert_rejected(&out, "is outside its section");
    }
}

/// A `.debug$S` relocation naming a symbol past the table: the debug-info
/// garbage collector indexed the symbol table with it.
#[test]
fn coff_debug_relocation_past_the_symbol_table_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let objects = (0..4).map(|i| fixture(&format!("coff-arm64-debug-relocation/{i}.obj")));
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "main", "-o"])
        .arg(dir.path().join("out.exe"))
        .args(objects)
        .arg("/debug:full")
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert_rejected(&out, "debug relocation names symbol");
}

/// Relocation symbol indices past the table and symbol section numbers past
/// the section table reach PE section GC (sequential marking), import
/// section ordering and ICF target resolution, which indexed with them.
#[test]
fn coff_indices_past_their_tables_are_rejected_before_gc_order_and_icf() {
    let dir = tempfile::tempdir().unwrap();
    let object = |name: &str| fixture(&format!("coff-amd64-bad-indices/{name}.obj"));
    let lld_link = [
        "--no-fork",
        "/entry:main",
        "/subsystem:console",
        "/nodefaultlib",
    ];
    let cases: [(&[&str], &[&str], &str); 5] = [
        (&["gc_badsym"], &["/opt:ref"], "outside the symbol table"),
        (&["idata_badsym"], &[], "outside the symbol table"),
        (
            &["idata_head", "idata7_badsym"],
            &["/force:unresolved"],
            "outside the symbol table",
        ),
        (
            &["icf_targets_secnum"],
            &["/opt:noref,icf"],
            "names section",
        ),
        (&["icf_targets_relsym"], &["/opt:noref,icf"], "names symbol"),
    ];
    for (objects, flags, expected) in cases {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(lld_link)
            .args(flags)
            .arg(format!("/out:{}", dir.path().join("out.exe").display()))
            .args(objects.iter().map(|name| object(name)))
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert_rejected(&out, expected);
    }
    // GNU mode marks sequentially too.
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-m",
            "i386pep",
            "-e",
            "main",
            "--gc-sections",
            "-o",
        ])
        .arg(dir.path().join("gnu.exe"))
        .arg(object("gc_badsym"))
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert_rejected(&out, "outside the symbol table");
}

/// GOT and TLS GOT relocations in `.debug_info`: the scan skips debug
/// sections, so no GOT entry exists, and the write looked one up anyway.
#[test]
fn elf_got_relocation_in_debug_info_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for (emulation, object) in [
        ("elf_x86_64", "elf-x86_64-debug-got-relocations.o"),
        ("aarch64linux", "elf-aarch64-debug-got-relocation.o"),
    ] {
        for mode in ["-static", "-shared"] {
            let out = Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", "-m", emulation, mode, "-e", "_start", "-o"])
                .arg(dir.path().join("out"))
                .arg(fixture(object))
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert_rejected(&out, "GOT relocation in a non-allocated section");
        }
    }
}

/// A `.debug_info` relocation naming symbol 0xffffffff under
/// `--emit-relocs`: debug relocations skip the parse-time symbol check, and
/// copying them into the output indexed the symbol table with it.
#[test]
fn elf_emitted_debug_relocation_past_the_symbol_table_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-m",
            "elf_x86_64",
            "--emit-relocs",
            "-e",
            "f",
            "-o",
        ])
        .arg(dir.path().join("out"))
        .arg(fixture("elf-x86_64-debug-relocation-bad-symbol.o"))
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert_rejected(&out, "relocation references bad symbol index 4294967295");
}

/// Relocation sums past the 64-bit range: release builds always wrapped,
/// as ELF arithmetic does, but debug builds panicked on the overflow.
#[test]
fn elf_relocation_sums_wrap_instead_of_overflowing() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("wrap.s");
    std::fs::write(
        &source,
        ".globl _start\n_start: mov $60, %eax\n syscall\n\
         .section .tbss,\"awT\",@nobits\n.globl tl\ntl: .zero 8\n\
         .data\n.quad _start + 0x7fffffffffffffff\n.quad tl@tpoff - 0x7fffffffffffffff - 1\n",
    )
    .unwrap();
    let object = dir.path().join("wrap.o");
    let Ok(assembled) = Command::new("as")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .status()
    else {
        eprintln!("skipping: no assembler");
        return;
    };
    assert!(assembled.success());
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg(&object)
        .arg("-o")
        .arg(dir.path().join("wrap"))
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = std::fs::read(dir.path().join("wrap")).unwrap();
    // `_start + i64::MAX` wrapped: _start's address with the top bit set.
    let start = 0x401000u64;
    let wrapped = start.wrapping_add(0x7fff_ffff_ffff_ffff).to_le_bytes();
    assert!(image.windows(8).any(|window| window == wrapped));
}

/// An object for a machine bald does not link (MIPS, in each byte order and
/// class) is refused naming the machines it does link.
#[test]
fn unsupported_machines_are_refused_naming_the_supported_ones() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("m.s");
    std::fs::write(&source, "nop\n").unwrap();
    for (target, expected) in [
        (
            "mips64el-linux-gnuabi64",
            "bald links x86-64, i386, AArch64",
        ),
        ("mipsel-linux-gnu", "only i386, riscv32"),
        ("mips-linux-gnu", "only m68k, ppc32"),
        ("mips64-linux-gnuabi64", "only s390x, sparc64"),
    ] {
        let object = dir.path().join(format!("{target}.o"));
        let Ok(compiled) = Command::new("clang")
            .args(["-target", target, "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output()
        else {
            eprintln!("skipping: no clang");
            return;
        };
        if !compiled.status.success() {
            eprintln!("skipping {target}: clang cannot assemble for it");
            continue;
        }
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg(&object)
            .arg("-o")
            .arg(dir.path().join("out"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.code() == Some(1)
                && stderr.contains("machine 8")
                && stderr.contains(expected),
            "{target}: {stderr}"
        );
    }
}

/// A RISC-V or LoongArch relocation whose field runs past the end of its
/// section: the offset alone was checked, so an 8-byte R_RISCV_64 two bytes
/// before the end panicked slicing the output, and so did an 8-byte field at
/// offset 0 of a section shorter than 8 bytes.
#[test]
fn relocation_field_past_its_section_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for (name, target, emulation, rtype, data, expected) in [
        (
            "tail",
            "riscv64-linux-gnu",
            "elf64lriscv",
            "R_RISCV_64",
            ".word 0",
            "relocation offset 0x2 is outside its 4-byte section",
        ),
        (
            "short",
            "riscv64-linux-gnu",
            "elf64lriscv",
            "R_RISCV_64",
            ".half 0",
            "relocation offset 0x0 is outside its 2-byte section",
        ),
        (
            "la-short",
            "loongarch64-linux-gnu",
            "elf64loongarch",
            "R_LARCH_64",
            ".half 0",
            "relocation offset 0x0 is outside its 2-byte section",
        ),
    ] {
        let source = dir.path().join(format!("{name}.s"));
        std::fs::write(
            &source,
            format!(
                ".text\n.globl _start\n_start: nop\n.data\n{data}\n.reloc .-2, {rtype}, _start\n"
            ),
        )
        .unwrap();
        let object = dir.path().join(format!("{name}.o"));
        let Ok(assembled) = Command::new("clang")
            .arg(format!("--target={target}"))
            .arg("-c")
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .status()
        else {
            eprintln!("skipping: no clang");
            return;
        };
        assert!(assembled.success());
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-m", emulation, "-e", "_start", "-o"])
            .arg(dir.path().join("out"))
            .arg(&object)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert_rejected(&out, expected);
    }
}

/// An R_LARCH_ALIGN claiming more NOP padding than its section holds, or
/// padding that overlaps the previous run's, is malformed: the planner
/// deleted past the section's end (a debug-build overflow panic) or deleted
/// real instructions.
#[test]
fn loongarch_alignment_padding_past_its_section_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for (name, body) in [
        ("past", "nop\n.reloc ., R_LARCH_ALIGN, 28\nnop\nret\n"),
        (
            "overlap",
            ".reloc ., R_LARCH_ALIGN, 12\n.reloc .+4, R_LARCH_ALIGN, 4\n\
             nop\nnop\nnop\nnop\nret\n",
        ),
    ] {
        let source = dir.path().join(format!("{name}.s"));
        std::fs::write(&source, format!(".globl _start\n.text\n_start:\n{body}")).unwrap();
        let object = dir.path().join(format!("{name}.o"));
        let Ok(assembled) = Command::new("clang")
            .args(["--target=loongarch64-unknown-elf", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .status()
        else {
            eprintln!("skipping: no clang");
            return;
        };
        assert!(assembled.success());
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-m", "elf64loongarch", "-e", "_start", "-o"])
            .arg(dir.path().join("out"))
            .arg(&object)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert_rejected(&out, "R_LARCH_ALIGN at");
    }
}
