#![cfg(target_os = "linux")]
//! GNU ld linker scripts of the kind embedded SDKs, bootloaders and kernels
//! ship (Linux arm vmlinux.lds, ...) where bald's GNU personality diverges
//! from GNU ld (round 9).
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Run bald's GNU personality (`ld`) in `t` with `args`.
fn bald(t: &TestDir, args: &[&str]) -> Output {
    let linker = t.path("ld");
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    Command::new(&linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().expect("run bald")
}

/// Compile `source` (named `name`) with clang for `target`.
fn clang(t: &TestDir, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    output_ok(
        Command::new("clang").arg(format!("--target={target}")).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj),
        "clang",
    );
    obj
}

/// When `reference` is installed, run it with `args` in `t` and require
/// success, so the test documents what GNU ld accepts.
fn reference_accepts(t: &TestDir, reference: &str, args: &[&str]) {
    if Path::new(reference).exists() {
        let output = Command::new(reference).current_dir(t.dir.path()).args(args).output().expect("run GNU ld");
        assert!(output.status.success(), "GNU ld refused:\n{}", String::from_utf8_lossy(&output.stderr));
    }
}

/// Linux arch/arm/kernel/vmlinux.lds.S, trimmed: the kernel names every
/// orphan GNU ld reports for an ARM link (`ARM_DETAILS`, `ARM_ASSERTS`'s
/// `.plt` catch-all for `.iplt`/`.rel.iplt`/`.igot.plt`, `NOTES`,
/// `.ARM.attributes`) and links with `--orphan-handling=error` when
/// `CONFIG_WERROR` is set.
const ARM_VMLINUX_LDS: &str = r#"
OUTPUT_ARCH(arm)
ENTRY(stext)
jiffies = jiffies_64;
SECTIONS
{
 /DISCARD/ : { *(.ARM.exidx.exit.text) *(.ARM.extab.exit.text) *(.exitcall.exit) *(.discard) *(.discard.*) *(.note.GNU-stack) }
 . = 0xC0008000;
 .head.text : { _text = .; *(.head.text) }
 .text : {
  _stext = .;
  *(.text .text.fixup) *(.text.unlikely .text.unlikely.*) *(.text.hot .text.hot.*)
  *(.gnu.warning) *(.glue_7) *(.glue_7t) *(.vfp11_veneer) *(.v4_bx)
 }
 _etext = .;
 . = ALIGN((1 << 12));
 .rodata : AT(ADDR(.rodata) - 0) { __start_rodata = .; *(.rodata) *(.rodata.*) }
 .ARM.unwind_idx : { __start_unwind_idx = .; *(.ARM.exidx*) __stop_unwind_idx = .; }
 .ARM.unwind_tab : { __start_unwind_tab = .; *(.ARM.extab*) __stop_unwind_tab = .; }
 .notes : AT(ADDR(.notes) - 0) { __start_notes = .; KEEP(*(.note.*)) __stop_notes = .; }
 . = ALIGN((1 << 12));
 __init_begin = .;
 .init.text : AT(ADDR(.init.text) - 0) { _sinittext = .; *(.init.text .init.text.*) _einittext = .; }
 . = ALIGN((1 << 12));
 __init_end = .;
 _sdata = .;
 .data : AT(ADDR(.data) - 0) { *(.data .data.*) }
 _edata = .;
 __bss_start = .;
 .bss : AT(ADDR(.bss) - 0) { *(.bss..page_aligned) *(.dynbss) *(.bss) *(COMMON) }
 __bss_stop = .;
 _end = .;
 .comment 0 : { *(.comment) }
 .symtab 0 : { *(.symtab) } .strtab 0 : { *(.strtab) } .shstrtab 0 : { *(.shstrtab) }
 .ARM.attributes 0 : { *(.ARM.attributes) }
 .plt : { *(.iplt) *(.rel.iplt) *(.iplt) *(.igot.plt) }
 ASSERT(SIZEOF(.plt) == 0, "Unexpected run-time procedure linkages detected!")
}
"#;

const ARM_KERNEL_C: &str = r#"
unsigned long long jiffies_64 = 1;
int kbss[64];
const char linux_banner[] = "Linux version 6.12";
__attribute__((section(".init.text"))) int start_kernel(void) { return jiffies_64 + linux_banner[0] + kbss[3]; }
void stext(void) { start_kernel(); for (;;); }
"#;

/// Severity: rejection. Input: real-script:linux-arch-arm-vmlinux.lds.
/// GNU ld's ARM backend makes `.got`, `.got.plt` and `.rel.got` only when a
/// relocation needs the GOT, so a non-PIC kernel link has no such sections
/// and `--orphan-handling=error` (Linux's `CONFIG_LD_ORPHAN_WARN_LEVEL` under
/// `CONFIG_WERROR`) passes once the script names `.iplt`, `.rel.iplt`,
/// `.igot.plt`, `.comment` and the notes, as arch/arm's vmlinux.lds does.
/// bald's orphan report adds `.got`, `.got.plt` and `.rel.got` for every
/// non-x86 GNU target that is not AArch64/RISC-V (as if ARM made them the
/// way x86 does), sections the output never contains, and refuses the link
/// ("3 orphan section(s) the script does not name"); with the default warn
/// level every ARM kernel link prints three spurious orphan warnings.
/// Likely crate: bald-layout-orphan-diagnostics (`report`'s `pic_only` list).
#[test]
fn arm_kernel_orphan_error_ignores_got_sections_ld_never_makes() {
    if !available("clang") {
        eprintln!("skipping: clang not installed");
        return;
    }
    let t = TestDir::new();
    clang(
        &t,
        "armv7a-linux-gnueabi",
        "kernel.c",
        ARM_KERNEL_C,
        &["-O2", "-marm", "-mfloat-abi=soft", "-fno-pic", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables"],
    );
    std::fs::write(t.path("vmlinux.lds"), ARM_VMLINUX_LDS).unwrap();
    let args = ["-EL", "-p", "--no-undefined", "-X", "--orphan-handling=error", "-T", "vmlinux.lds", "kernel.o"];
    let mut reference_args = args.to_vec();
    reference_args.extend(["-o", "vmlinux.ref"]);
    reference_accepts(&t, "/usr/bin/arm-linux-gnueabihf-ld", &reference_args);
    let mut bald_args = args.to_vec();
    bald_args.extend(["-o", "vmlinux"]);
    let output = bald(&t, &bald_args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "bald refused the ARM kernel link GNU ld accepts:\n{stderr}");
    assert!(!stderr.contains("orphan"), "bald reports orphans GNU ld does not make:\n{stderr}");
}

/// The program headers of `image`, as `(type, p_filesz, flags)`.
fn load_segments(image: &Path) -> Vec<(String, u64, String)> {
    let output = output_ok(Command::new("readelf").arg("-lW").arg(image), "readelf");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.first() == Some(&"LOAD")).then(|| {
                let size = u64::from_str_radix(fields[4].trim_start_matches("0x"), 16).unwrap();
                (fields[1].to_owned(), size, fields[6..fields.len() - 1].concat())
            })
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (a freestanding boot
/// stub linked `-n -Ttext=0x100000`, as multiboot/bootloader images are).
/// Under `-n` (nmagic) GNU ld page-aligns the data that follows the text,
/// but a program with no writable data gets one `R E` LOAD that ends at its
/// last byte (`p_filesz` 0x40 here). bald still pads the image to the next
/// page as if data followed: the only LOAD covers 0x1040 bytes (a whole
/// page of zeros past the code, 64 KiB on ARM) and turns `RWE`, with bald
/// itself warning about RWX. A loader that copies segments (GRUB, QEMU
/// `-kernel`, OpenOCD's `load_image`/`flash write_image`) writes the extra
/// page past the image and maps the code writable.
/// Likely crate: the -n layout path (bald-elf-link-options / segment builder).
#[test]
fn nmagic_image_without_data_ends_at_its_last_section() {
    if !available("gcc") || !available("readelf") {
        eprintln!("skipping: gcc or readelf not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("boot.c");
    std::fs::write(
        &src,
        "static const char msg[] = \"booting\";\n\
         void _start(void) { volatile unsigned short *vga = (unsigned short *)0xb8000;\n\
         for (int i = 0; msg[i]; i++) vga[i] = 0x0f00 | msg[i]; for (;;) __asm__(\"hlt\"); }\n",
    )
    .unwrap();
    output_ok(
        Command::new("gcc")
            .args(["-O2", "-ffreestanding", "-fno-pic", "-fno-asynchronous-unwind-tables", "-fno-stack-protector"])
            .args(["-fcf-protection=none", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(t.path("boot.o")),
        "gcc",
    );
    let args = ["-n", "-Ttext=0x100000", "-z", "noexecstack", "boot.o"];
    let reference = "/opt/bald-test/binutils-2.44/bin/ld";
    if Path::new(reference).exists() {
        let mut reference_args = args.to_vec();
        reference_args.extend(["-o", "boot.ref"]);
        reference_accepts(&t, reference, &reference_args);
        let loads = load_segments(&t.path("boot.ref"));
        assert!(loads.iter().all(|(_, size, flags)| *size < 0x1000 && flags == "RE"), "GNU ld: {loads:?}");
    }
    let mut bald_args = args.to_vec();
    bald_args.extend(["-o", "boot"]);
    let output = bald(&t, &bald_args);
    assert!(output.status.success(), "bald failed:\n{}", String::from_utf8_lossy(&output.stderr));
    let loads = load_segments(&t.path("boot"));
    assert!(
        loads.iter().all(|(_, size, flags)| *size < 0x1000 && flags == "RE"),
        "bald's -n image pads its only LOAD to a page and makes it writable: {loads:?}"
    );
}
