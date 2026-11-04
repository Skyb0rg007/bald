#![cfg(target_os = "linux")]
//! Round-10 audit findings for sanitizer and instrumentation runtimes and
//! the linker features they rely on, compared with LLD 23 (ld.lld
//! personality) and GNU ld 2.44 (GNU personality).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run(command: &mut Command) -> Output {
    command.output().expect("spawn tool")
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = run(command);
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write input");
    path
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

/// The bytes of section `name` of an ELF file, located through readelf.
fn section_bytes(file: &Path, name: &str) -> Vec<u8> {
    let out = run_ok(Command::new("readelf").arg("-SW").arg(file), "readelf -S");
    let text = String::from_utf8_lossy(&out.stdout).replace("[ ", "[");
    let line = text
        .lines()
        .find(|line| line.split_whitespace().nth(1) == Some(name))
        .unwrap_or_else(|| panic!("{} has no {name}:\n{text}", file.display()));
    let fields: Vec<&str> = line.split_whitespace().collect();
    let offset = usize::from_str_radix(fields[4], 16).expect("section offset");
    let size = usize::from_str_radix(fields[5], 16).expect("section size");
    std::fs::read(file).expect("read output")[offset..offset + size].to_vec()
}

/// The value of symbol `name` in `.symtab`.
fn symbol_value(file: &Path, name: &str) -> u64 {
    let out = run_ok(Command::new("nm").arg(file), "nm");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = text
        .lines()
        .find(|line| line.split_whitespace().nth(2) == Some(name))
        .unwrap_or_else(|| panic!("{} has no symbol {name}", file.display()));
    u64::from_str_radix(line.split_whitespace().next().expect("value"), 16).expect("symbol value")
}

/// Severity: rejection. Input: compiler-generated.
///
/// `clang --target=aarch64-linux-gnu -fsanitize=hwaddress` tags every
/// instrumented global by defining its symbol as an alias with the tag in
/// the top byte (`.set g, g.hwasan + 0x3b00000000000000`) and addresses it
/// through the GOT (`adrp :got:g` + `ldr :got_lo12:g`), so the loaded
/// pointer carries the tag (AArch64 Linux user space always has top-byte
/// ignore). LLD 23 relaxes an adjacent ADRP+LDR GOT pair to ADRP+ADD only
/// when the symbol's address is within ADRP's ±4 GiB of the site
/// (`AArch64Relaxer::tryRelaxAdrpLdr`), otherwise it keeps the GOT slot
/// holding the tagged address; GNU ld 2.44 keeps the GOT slot. bald decides
/// the relaxation at scan time without a range check and then refuses the
/// link in `bald-output-apply-aarch64` ("relocation R_AARCH64_ADR_GOT_PAGE
/// against `g` GOT page out of ±4GB range"), in both the ld.lld and the GNU
/// personality, `-no-pie` and `-pie`. Every `-O0` HWASan build with a global
/// (debug builds are where adjacent GOT pairs appear; `-O1` code happened to
/// split them) fails to link with bald; on aarch64 Linux with gcc's
/// libhwasan and an LLVM-compiled object the reference links run and report
/// tag mismatches.
#[test]
fn aarch64_hwasan_tagged_global_got_load_is_not_relaxed_out_of_range() {
    if !tools(&["clang", "readelf", "nm"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    write(dir, "m.c", "int g = 7;\nint get(void) { return g; }\n");
    // The runtime entry points the instrumented object needs, as stubs.
    write(
        dir,
        "stub.c",
        "__thread unsigned long __hwasan_tls;\n\
         void __hwasan_init(void) {}\n\
         void __hwasan_tag_mismatch_v2(void) {}\n\
         int get(void);\n\
         void _start(void) { register long x0 __asm__(\"x0\") = get(); \
         register long x8 __asm__(\"x8\") = 93; \
         __asm__ volatile(\"svc #0\" :: \"r\"(x0), \"r\"(x8)); for (;;); }\n",
    );
    let compiled = run(Command::new("clang").current_dir(dir).args([
        "--target=aarch64-linux-gnu",
        "-O0",
        "-fsanitize=hwaddress",
        "-fPIE",
        "-c",
        "m.c",
        "-o",
        "m.o",
    ]));
    if !compiled.status.success() {
        eprintln!("skipping: clang cannot build aarch64 hwasan objects");
        return;
    }
    run_ok(
        Command::new("clang").current_dir(dir).args([
            "--target=aarch64-linux-gnu",
            "-O1",
            "-fno-pic",
            "-c",
            "stub.c",
            "-o",
            "stub.o",
        ]),
        "clang stub",
    );

    let reference = dir.join("ref.out");
    run_ok(
        Command::new(reference_lld_path(Flavor::LdLld)).current_dir(dir).args(["m.o", "stub.o", "-o"]).arg(&reference),
        "reference ld.lld",
    );
    let tagged = symbol_value(&reference, "g");
    assert_ne!(tagged >> 56, 0, "clang tags the global");
    assert!(
        section_bytes(&reference, ".got").chunks(8).any(|word| word == tagged.to_le_bytes()),
        "LLD keeps a GOT slot holding the tagged address"
    );

    for (personality, extra) in [("ld.lld", None), ("ld.lld", Some("-pie")), ("aarch64-linux-gnu-ld", None)] {
        let out = dir.join(format!("{personality}{}.out", extra.unwrap_or("")));
        let mut link = Command::new(bald_as(dir, personality));
        link.env("BALD_CACHE", "0").current_dir(dir).args(extra).args(["m.o", "stub.o", "-o"]).arg(&out);
        let result = run(&mut link);
        assert!(
            result.status.success(),
            "bald ({personality} {extra:?}) must link the tagged GOT load as the reference does: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        if extra.is_none() {
            let value = symbol_value(&out, "g");
            assert!(
                section_bytes(&out, ".got").chunks(8).any(|word| word == value.to_le_bytes()),
                "bald ({personality}) must load the tagged address from a GOT slot"
            );
        }
    }
}
