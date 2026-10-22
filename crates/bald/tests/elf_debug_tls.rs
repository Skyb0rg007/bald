//! Debug-section values that depend on how GNU ld and lld read thread-local
//! symbols and tombstones: DTP-relative references to collected variables,
//! lld's TLS-segment offsets for absolute references, and legacy
//! `.zdebug_*` range lists, and which sections `-S` counts as debugging.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::Command;

fn object(t: &TestDir, name: &str, triple: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", triple])
}

/// Link with bald as `flavor` (`ld` or `ld.lld`), through a symlink.
fn link(t: &TestDir, flavor: &str, inputs: &[&Path], flags: &[&str]) -> PathBuf {
    let program = t.path(flavor);
    if !program.exists() {
        std::os::unix::fs::symlink(bald_executable(), &program).unwrap();
    }
    let image = t.path("image");
    let out = Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-o"])
        .arg(&image)
        .args(flags)
        .args(inputs)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    image
}

/// The `width`-byte word at `at` in the output section `name`.
fn section_word(image: &Path, name: &str, at: usize, width: usize, big: bool) -> u64 {
    let rows = readelf_stdout(&["-SW"], image);
    let row = rows
        .lines()
        .find(|row| row.split_whitespace().any(|v| v == name))
        .unwrap_or_else(|| panic!("no {name} in\n{rows}"));
    let fields: Vec<_> = row.split_whitespace().collect();
    let column = fields.iter().position(|v| *v == name).unwrap();
    let offset = usize::from_str_radix(fields[column + 3], 16).unwrap() + at;
    let bytes = std::fs::read(image).unwrap();
    let mut value = [0; 8];
    if big {
        value[8 - width..].copy_from_slice(&bytes[offset..offset + width]);
        u64::from_be_bytes(value)
    } else {
        value[..width].copy_from_slice(&bytes[offset..offset + width]);
        u64::from_le_bytes(value)
    }
}

fn tls_vaddr(image: &Path) -> u64 {
    let rows = readelf_stdout(&["-lW"], image);
    let row = rows
        .lines()
        .find(|row| row.trim_start().starts_with("TLS"))
        .unwrap();
    u64::from_str_radix(
        row.split_whitespace()
            .nth(2)
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap()
}

fn ready(tools: &[&str]) -> bool {
    let missing: Vec<_> = tools.iter().filter(|tool| !available(tool)).collect();
    if missing.is_empty() {
        true
    } else {
        eprintln!("skipping: {missing:?} required");
        false
    }
}

const TLS: &str = ".globl _start\n.section .text._start,\"ax\",@progbits\n_start: .long 0\n\
    .section .tdata.live,\"awT\",@progbits\n.quad 5\n.globl live\nlive: .long 1\n\
    .section .tdata.dead,\"awT\",@progbits\n.globl dead\ndead: .long 2\n";

/// A collected variable's DTP-relative debug location is the tombstone, 0,
/// in both modes, not 0 less the TLS block's address.
#[test]
fn dtp_offsets_to_collected_variables_are_tombstoned() {
    if !ready(&["clang"]) {
        return;
    }
    let t = TestDir::new();
    // `live` keeps the TLS segment; `_start` references it.
    let source = format!(
        "{TLS}.section .text._start\nmovl %fs:live@tpoff, %eax\n\
         .section .debug_info,\"\",@progbits\n.quad dead@dtpoff\n.long dead@dtpoff\n\
         .quad live@dtpoff\n"
    );
    let a = object(&t, "a.s", "x86_64-linux-gnu", &source);
    for flavor in ["ld", "ld.lld"] {
        let image = link(&t, flavor, &[&a], &["--gc-sections"]);
        assert_eq!(
            section_word(&image, ".debug_info", 0, 8, false),
            0,
            "{flavor}"
        );
        assert_eq!(
            section_word(&image, ".debug_info", 8, 4, false),
            0,
            "{flavor}"
        );
        assert_eq!(
            section_word(&image, ".debug_info", 12, 8, false),
            8,
            "{flavor}"
        );
    }
}

/// lld writes a TLS symbol's offset in the TLS segment for an absolute
/// reference (clang's `DW_OP_const8u` locations); GNU ld its address.
#[test]
fn absolute_debug_references_to_tls_follow_the_mode() {
    if !ready(&["clang"]) {
        return;
    }
    for (triple, big) in [
        ("x86_64-linux-gnu", false),
        ("riscv64-linux-gnu", false),
        ("s390x-linux-gnu", true),
        ("loongarch64-linux-gnu", false),
        ("sparcv9-linux-gnu", true),
    ] {
        let t = TestDir::new();
        let source = format!("{TLS}.section .debug_info,\"\",@progbits\n.quad live\n");
        let a = object(&t, "a.s", triple, &source);
        let image = link(&t, "ld.lld", &[&a], &[]);
        assert_eq!(
            section_word(&image, ".debug_info", 0, 8, big),
            8,
            "{triple}"
        );
        let image = link(&t, "ld", &[&a], &[]);
        let address = tls_vaddr(&image) + 8;
        assert_eq!(
            section_word(&image, ".debug_info", 0, 8, big),
            address,
            "{triple}"
        );
    }
}

/// `objcopy --compress-debug-sections=zlib-gnu` renames `.debug_ranges` to
/// `.zdebug_ranges` (when that shrinks it, hence the padding); its references to collected code still take the
/// `.debug_ranges` tombstone, 1, so a range list does not end early.
#[test]
fn zdebug_ranges_take_the_debug_ranges_tombstone() {
    if !ready(&["clang", "objcopy"]) {
        return;
    }
    let t = TestDir::new();
    let source = ".globl _start\n.section .text._start,\"ax\",@progbits\n_start: .long 0\n\
        .section .text.dead,\"ax\",@progbits\ndead: ret\n\
        .section .debug_ranges,\"\",@progbits\n.quad dead\n.quad dead+1\n.fill 256,1,0\n\
        .section .debug_info,\"\",@progbits\n.quad dead\n.fill 256,1,0\n";
    let plain = object(&t, "a.s", "x86_64-linux-gnu", source);
    let packed = t.path("z.o");
    let status = Command::new("objcopy")
        .arg("--compress-debug-sections=zlib-gnu")
        .arg(&plain)
        .arg(&packed)
        .status()
        .unwrap();
    assert!(status.success());
    let names = readelf_stdout(&["-SW"], &packed);
    assert!(names.contains(".zdebug_ranges"), "{names}");
    let image = link(&t, "ld", &[&packed], &["--gc-sections"]);
    assert_eq!(section_word(&image, ".debug_ranges", 0, 8, false), 1);
    assert_eq!(section_word(&image, ".debug_ranges", 8, 8, false), 1);
    assert_eq!(section_word(&image, ".debug_info", 0, 8, false), 0);
    let image = link(
        &t,
        "ld",
        &[&packed],
        &[
            "--gc-sections",
            "-z",
            "dead-reloc-in-nonalloc=.debug_info=7",
        ],
    );
    assert_eq!(section_word(&image, ".debug_info", 0, 8, false), 7);
}

/// A compressed `SHF_MERGE` string section's pieces keep the alignment of
/// its contents (`ch_addralign`), not the compressed header's.
#[test]
fn compressed_strings_merge_at_their_content_alignment() {
    if !ready(&["clang", "objcopy"]) {
        return;
    }
    let t = TestDir::new();
    let strings: String = (0..64).map(|i| format!(".asciz \"s{i}\"\n")).collect();
    let source = format!(
        ".globl _start\n.section .text._start,\"ax\",@progbits\n_start: ret\n\
         .section .debug_str,\"MS\",@progbits,1\n{strings}"
    );
    let plain = object(&t, "a.s", "x86_64-linux-gnu", &source);
    let packed = t.path("z.o");
    let status = Command::new("objcopy")
        .arg("--compress-debug-sections=zlib")
        .arg(&plain)
        .arg(&packed)
        .status()
        .unwrap();
    assert!(status.success());
    let size = |input: &Path| {
        let image = link(&t, "ld", &[input], &[]);
        let rows = readelf_stdout(&["-SW"], &image);
        let row = rows
            .lines()
            .find(|row| row.contains(" .debug_str "))
            .unwrap();
        let fields: Vec<_> = row.split_whitespace().collect();
        let at = fields.iter().position(|v| *v == ".debug_str").unwrap();
        u64::from_str_radix(fields[at + 4], 16).unwrap()
    };
    assert_eq!(size(&packed), size(&plain));
}

/// `-S` drops every section GNU ld's BFD calls debugging under `ld` (any
/// `.debug*`, `.zdebug*`, `.line*`, `.stab*`, `.gnu.linkonce.wi.*` and
/// `.gdb_index`), but only `.debug*` under `ld.lld`, as each linker does.
#[test]
fn strip_debug_drops_each_flavors_debugging_sections() {
    if !ready(&["clang"]) {
        return;
    }
    let t = TestDir::new();
    let names = [
        ".debug_info",
        ".debug.custom",
        ".debugfoo",
        ".line",
        ".gnu.linkonce.wi.x",
        ".gdb_index",
        ".zdebugx",
    ];
    let mut source = String::from(".globl _start\n.text\n_start: ret\n");
    for name in names {
        source.push_str(&format!(".section {name},\"\",@progbits\n.byte 1\n"));
    }
    let a = object(&t, "a.s", "x86_64-linux-gnu", &source);
    let kept = |image: &Path| -> Vec<String> {
        readelf_stdout(&["-SW"], image)
            .lines()
            .filter_map(|row| {
                let name = row.split(']').nth(1)?.split_whitespace().next()?;
                names.contains(&name).then(|| name.to_owned())
            })
            .collect()
    };
    assert_eq!(kept(&link(&t, "ld", &[&a], &["-S"])), Vec::<String>::new());
    // ld.lld keeps `.gnu.linkonce.wi.x` under that name; bald folds it into
    // `.debug_info` in both modes, which is kept since its input was not
    // `.debug*`.
    assert_eq!(
        kept(&link(&t, "ld.lld", &[&a], &["-S"])),
        [".line", ".debug_info", ".gdb_index", ".zdebugx"]
    );
}
