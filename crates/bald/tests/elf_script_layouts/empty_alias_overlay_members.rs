#![cfg(target_os = "linux")]
//! Round-22 audit of the script layout repairs (empty-section alias
//! provenance, OVERLAY members) in the GNU personality. Expected behaviour
//! is GNU ld 2.44's.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding bald under `name` (personality by program name).
fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn link(t: &TestDir, linker: &Path, args: &[&str]) -> Output {
    Command::new(linker).env("BALD_CACHE", "0").current_dir(t.path("")).args(args).output().expect("run bald")
}

fn gcc(t: &TestDir, flags: &[&str], source: &str, text: &str) -> PathBuf {
    let src = write(t, source, text);
    let object = t.path(&source.replace(".c", ".o"));
    let out = Command::new("gcc").args(flags).arg("-c").arg(&src).arg("-o").arg(&object).output().expect("gcc");
    assert!(out.status.success(), "gcc: {}", String::from_utf8_lossy(&out.stderr));
    object
}

fn nm_values(image: &Path) -> Vec<(String, u64)> {
    let out = Command::new("nm").arg(image).output().expect("run nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let value = u64::from_str_radix(fields.next()?, 16).ok()?;
            let _kind = fields.next()?;
            Some((fields.next()?.to_string(), value))
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (gcc -O1
/// -ffunction-sections -fdata-sections C firmware whose only initialised
/// variable is unused, linked with --gc-sections, so `.data` keeps just GNU
/// as's empty `.data` inputs) linked with a CubeMX-shaped script whose `.data`
/// pairs ST's and CMSIS's names: `_sdata = .; __data_start__ = _sdata; ...
/// _edata = .; __data_end__ = _edata;` (no `. = ALIGN(..)`). Found by fuzzing
/// aliases in empty output sections after 0c59319a4; x86-64, aarch64 and
/// riscv64 objects alike.
///
/// GNU ld evaluates `__data_start__ = _sdata` inside the empty output section
/// as the same address, so all four symbols are 0x20000000 (GNU ld 2.44).
/// The round-21 repair (audit21_scripts
/// `gnu_alias_in_an_empty_output_section_is_not_relocated_twice`) fixed only
/// the NOBITS `.bss` form: in an output section whose matched inputs are all
/// empty PROGBITS sections (`.data`, `.rodata`, any `> RAM`/`> FLASH`
/// section) bald still adds the section address twice, so `__data_start__`
/// and `__data_end__` are 0x40000000 (`y = x + k`, a chain `z = y` adds it
/// again: 0x60000000; an alias in the following `.bss` of `_edata` too).
/// A CMSIS startup copying `__data_start__..__data_end__`, or one that pairs
/// one ST and one CMSIS name, reads/writes outside RAM; map and debugger
/// views are wrong.
#[test]
fn gnu_alias_in_an_empty_progbits_output_section_is_not_relocated_twice() {
    if !have("gcc") || !have("nm") {
        eprintln!("skipping: gcc or nm is missing");
        return;
    }
    let t = TestDir::new();
    gcc(
        &t,
        &["-O1", "-ffunction-sections", "-fdata-sections"],
        "app.c",
        "unsigned int ticks;\nunsigned int history[8];\nunsigned int unused_calibration = 42;\n\
         void Reset_Handler(void) { for (;;) history[ticks++ & 7] = ticks; }\n",
    );
    write(
        &t,
        "flash.ld",
        "MEMORY\n{\n  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 256K\n  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K\n}\n\
         ENTRY(Reset_Handler)\nSECTIONS\n{\n\
         \x20 .text : { KEEP(*(.isr_vector)) *(.text*) *(.rodata*) _etext = .; } > FLASH\n\
         \x20 _sidata = LOADADDR(.data);\n\
         \x20 .data :\n  {\n    _sdata = .;\n    __data_start__ = _sdata;\n    *(.data*)\n\
         \x20   _edata = .;\n    __data_end__ = _edata;\n  } > RAM AT > FLASH\n\
         \x20 .bss :\n  {\n    _sbss = .;\n    __bss_start__ = _sbss;\n    *(.bss*)\n    *(COMMON)\n\
         \x20   _ebss = .;\n    __bss_end__ = _ebss;\n  } > RAM\n}\n",
    );
    let ld = bald_as(&t, "ld");
    let out = link(&t, &ld, &["--gc-sections", "-T", "flash.ld", "app.o", "-o", "app.elf"]);
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let symbols = nm_values(&t.path("app.elf"));
    let value = |name: &str| symbols.iter().find(|s| s.0 == name).map(|s| s.1);
    assert_eq!(value("_sdata"), Some(0x2000_0000), "{symbols:x?}");
    assert_eq!(value("_edata"), Some(0x2000_0000), "{symbols:x?}");
    // GNU ld 2.44: __data_start__ = __data_end__ = 0x20000000.
    for name in ["__data_start__", "__data_end__"] {
        assert_eq!(value(name), Some(0x2000_0000), "{name}: {symbols:x?}");
    }
}

/// Severity: wrong-output. Input: compiler-generated (gcc -O1 C firmware
/// with one overlay module placed by `__attribute__((section(".ovl_a")))`;
/// the second module is not built in this configuration) linked with a
/// MEMORY script whose `OVERLAY` gives every member start/end symbols
/// (`.ovl_b { _ovl_b_start = .; *(.ovl_b*) _ovl_b_end = .; }`). Found by
/// fuzzing OVERLAY around 0c59319a4; x86-64, aarch64 and 32-bit ARM objects.
///
/// Every OVERLAY member starts at the overlay's VMA, so GNU ld gives the
/// empty member's symbols the overlay address: 0x20001000 for `OVERLAY
/// 0x20001000 : AT (0x08010000)` and 0x20000000 for `OVERLAY : ... } > RAM
/// AT> FLASH` (GNU ld 2.44; 2.42 for ARM). bald gets an empty *lead* member
/// right (elf_script_reductions `overlay_group_effects_do_not_depend_on_
/// emitted_members`) but not a later one when the script has a MEMORY block:
/// with an explicit overlay address `_ovl_b_start`/`_ovl_b_end` are 0, with a
/// region they are the cursor after the preceding sections (0x20000054).
/// Overlay managers and debuggers that look modules up by these addresses
/// see a bogus module at address 0 / inside another module. Without MEMORY,
/// or in the ld.lld personality, bald agrees with the reference.
#[test]
fn gnu_empty_later_overlay_member_symbols_are_at_the_overlay_address() {
    if !have("gcc") || !have("nm") {
        eprintln!("skipping: gcc or nm is missing");
        return;
    }
    let t = TestDir::new();
    gcc(
        &t,
        &["-O1", "-fno-pic"],
        "app.c",
        "__attribute__((section(\".ovl_a\"))) int filter_a(int x) { return x * 3 + 1; }\n\
         int sample;\nvoid Reset_Handler(void) { for (;;) sample = filter_a(sample); }\n",
    );
    let ld = bald_as(&t, "ld");
    let mut failures = Vec::new();
    for (head, tail, base) in [
        ("OVERLAY 0x20001000 : AT (0x08010000)", "}", 0x2000_1000u64),
        ("OVERLAY : NOCROSSREFS", "} > RAM AT> FLASH", 0x2000_0000),
    ] {
        write(
            &t,
            "ovl.ld",
            &format!(
                "MEMORY\n{{\n  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 256K\n  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K\n}}\n\
                 ENTRY(Reset_Handler)\nSECTIONS\n{{\n\
                 \x20 .text : {{ *(.text*) *(.rodata*) }} > FLASH\n  {head}\n  {{\n\
                 \x20   .ovl_a {{ _ovl_a_start = .; *(.ovl_a*) _ovl_a_end = .; }}\n\
                 \x20   .ovl_b {{ _ovl_b_start = .; *(.ovl_b*) _ovl_b_end = .; }}\n  {tail}\n\
                 \x20 .data : {{ *(.data*) }} > RAM AT> FLASH\n  .bss : {{ *(.bss*) *(COMMON) }} > RAM\n}}\n"
            ),
        );
        let out = link(&t, &ld, &["-T", "ovl.ld", "app.o", "-o", "app.elf"]);
        assert!(out.status.success(), "bald ({head}): {}", String::from_utf8_lossy(&out.stderr));
        let symbols = nm_values(&t.path("app.elf"));
        let value = |name: &str| symbols.iter().find(|s| s.0 == name).map(|s| s.1);
        assert_eq!(value("_ovl_a_start"), Some(base), "{head}: {symbols:x?}");
        for name in ["_ovl_b_start", "_ovl_b_end"] {
            if value(name) != Some(base) {
                failures.push(format!("{head}: {name} = {:x?} (GNU ld 2.44: {base:#x})", value(name)));
            }
        }
    }
    assert!(failures.is_empty(), "an empty overlay member starts at the overlay's VMA: {failures:#?}");
}
