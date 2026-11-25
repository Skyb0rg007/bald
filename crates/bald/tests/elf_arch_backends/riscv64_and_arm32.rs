#![cfg(target_os = "linux")]
//! Round-7 audit findings for riscv64 and 32-bit ARM ELF links (GNU and
//! ld.lld personalities), compared with GNU ld 2.44 / arm-linux-gnueabihf-ld
//! 2.42 and LLD 23, run under qemu where a runtime check is needed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, personality))
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run bald")
}

fn assemble(dir: &Path, assembler: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(Command::new(assembler).args(flags).arg(&src).arg("-o").arg(&obj), assembler);
    obj
}

/// `(address, size)` of section `name`, from `readelf -SW`.
fn section(readelf: &str, file: &Path, name: &str) -> Option<(u64, u64)> {
    let out = run_ok(Command::new(readelf).arg("-SW").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let rest = line.split_once(']')?.1;
        let parts: Vec<&str> = rest.split_whitespace().collect();
        (parts.first() == Some(&name)).then(|| {
            (u64::from_str_radix(parts[2], 16).expect("address"), u64::from_str_radix(parts[4], 16).expect("size"))
        })
    })
}

const UBOOT_START: &str = "\
.section .vectors,\"ax\"
.globl _start
_start: b _start
.word msg
.data
msg: .word 1
.bss
counter: .word 0
.section .__bss_start,\"aw\"
.globl __bss_start
__bss_start:
.section .__bss_end,\"aw\"
.globl __bss_end
__bss_end:
.section .__rel_dyn_start,\"aw\"
.globl __rel_dyn_start
__rel_dyn_start:
";

/// The tail of U-Boot's `arch/arm/cpu/u-boot.lds`: `.bss` overlays the
/// relocation records through `(OVERLAY)` sections, and the dynamic
/// sections follow at `_image_binary_end`.
const UBOOT_SCRIPT: &str = "\
ENTRY(_start)
SECTIONS
{
\t. = 0x00000000;
\t.text : { *(.vectors) *(.text*) }
\t. = ALIGN(4);
\t.data : { *(.data*) }
\t.rel_dyn_start : { *(.__rel_dyn_start) }
\t.rel.dyn : { *(.rel*) }
\t_image_binary_end = .;
\t.bss_start __rel_dyn_start (OVERLAY) : { KEEP(*(.__bss_start)); __bss_base = .; }
\t.bss __bss_base (OVERLAY) : { *(.bss*) . = ALIGN(4); __bss_limit = .; }
\t.bss_end __bss_limit (OVERLAY) : { KEEP(*(.__bss_end)); }
\t.dynsym _image_binary_end : { *(.dynsym) }
\t.dynbss : { *(.dynbss) }
\t.dynstr : { *(.dynstr*) }
\t.dynamic : { *(.dynamic*) }
\t.hash : { *(.hash) }
}
";

/// Severity: rejection. Input: real-script:U-Boot `arch/arm/cpu/u-boot.lds`.
///
/// GNU ld lets an output section with its own address expression set `.`
/// for everything after it: in U-Boot's ARM script, `.dynsym
/// _image_binary_end : {…}` follows the `(OVERLAY)` `.bss_start`/`.bss`/
/// `.bss_end` descriptions (which leave `.` alone, F1450), and `.dynstr`,
/// `.dynamic` and `.hash` are laid out right after `.dynsym`
/// (arm-linux-gnueabihf-ld 2.42 and x86 GNU ld 2.44 alike). bald keeps the
/// "resume at the old `.`" point the non-allocated or removed description
/// left pending (the F1501/F2128 walker state) across the *placed*
/// addressed `.dynsym`, and hands it to the next address-less section, so
/// `.dynstr` lands back at the `.` before the overlays. With this script
/// that LMA overlaps `.rel.dyn` and the link is refused; with the full
/// U-Boot script (`-Ttext 0x87800000`, gc-sections) it links but puts
/// `.dynstr`/`.dynamic`/`.gnu.hash` in a second LOAD at VMA 0x4. The same
/// happens after any removed addressed section (`.q 0 : { *(.none) } .data
/// 0x2000 : {…} .rodata : {…}` puts `.rodata` back after `.text`, on x86-64
/// too). Found linking a U-Boot-style ARM board image (`-pie -Bstatic
/// --no-dynamic-linker -T u-boot.lds`).
#[test]
fn gnu_section_after_addressed_successor_of_overlay_resumes_after_it() {
    let (assembler, readelf) = ("arm-linux-gnueabihf-as", "arm-linux-gnueabihf-readelf");
    if !tools(&[assembler, readelf]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let obj = assemble(dir.path(), assembler, "start.s", UBOOT_START, &[]);
    std::fs::write(dir.path().join("u-boot.lds"), UBOOT_SCRIPT).expect("write script");
    let obj = obj.to_str().unwrap();
    let args = ["-pie", "-Bstatic", "--no-dynamic-linker", "-Ttext", "0x87800000", "-T", "u-boot.lds", obj];

    let reference = Path::new("/usr/bin/arm-linux-gnueabihf-ld");
    if reference.is_file() {
        run_ok(Command::new(reference).current_dir(dir.path()).args(args).args(["-o", "ref"]), "GNU ld");
        let (dynsym, size) = section(readelf, &dir.path().join("ref"), ".dynsym").expect("reference .dynsym");
        let (dynstr, _) = section(readelf, &dir.path().join("ref"), ".dynstr").expect("reference .dynstr");
        assert_eq!(dynstr, dynsym + size, "GNU ld reference");
    }

    let out = bald(dir.path(), "ld", &[&args[..], &["-o", "bald"]].concat());
    assert!(
        out.status.success(),
        "GNU ld places .dynstr after the addressed .dynsym; bald resumed at the pre-overlay `.`: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let image = dir.path().join("bald");
    let (dynsym, size) = section(readelf, &image, ".dynsym").expect(".dynsym");
    let (dynstr, _) = section(readelf, &image, ".dynstr").expect(".dynstr");
    assert_eq!(dynstr, dynsym + size, ".dynstr must follow the addressed .dynsym as in GNU ld");
}
