#![cfg(target_os = "linux")]
//! Round-10 sweep of the round-9 repairs (GNU `-n` compact segments, orphan
//! diagnostics for linker-made sections, wasm `--emit-relocs` ABI symbols and
//! GNU `--help` probes): the same rules on other arches, output kinds and
//! neighbouring options, compared with GNU ld and the pinned LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

/// Run bald's GNU personality (an `ld` symlink in `t`) with `args`.
fn bald(t: &TestDir, args: &[&str]) -> Output {
    let linker = t.path("ld");
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    Command::new(&linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().expect("run bald")
}

/// Run `linker` in `t` with `args` and require success.
fn link_ok(t: &TestDir, linker: &str, args: &[&str]) {
    let output = Command::new(linker).current_dir(t.dir.path()).args(args).output().expect("run linker");
    assert!(output.status.success(), "{linker} refused:\n{}", String::from_utf8_lossy(&output.stderr));
}

/// The LOAD program headers of `image` as `(p_filesz, p_memsz, flags)`.
fn loads(image: &Path) -> Vec<(u64, u64, String)> {
    let output = output_ok(Command::new("readelf").arg("-lW").arg(image), "readelf");
    let hex = |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.first() == Some(&"LOAD"))
                .then(|| (hex(fields[4]), hex(fields[5]), fields[6..fields.len() - 1].concat()))
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (a freestanding x86
/// boot stub whose only writable data is its `.bss` stack, linked
/// `-n -Ttext=0x100000` as multiboot/bootloader images are).
/// Under `-n` GNU ld moves `.bss` to the next page, but the gap before a
/// NOBITS section is not file contents: the single LOAD's `p_filesz` ends
/// at the last PROGBITS byte (0x50 here) and `p_memsz` covers the stack.
/// The round-9 repair stopped bald padding an image with no writable data,
/// but with a writable `.bss` bald still writes the page gap into the file:
/// `p_filesz` 0x1050 (a page of zeros; 64 KiB on AArch64/ARM/ppc64, also
/// seen on i386, riscv64 and s390x) and a 4 KiB larger image. Loaders that
/// copy `p_filesz` bytes (GRUB, QEMU `-kernel`, OpenOCD `load_image`) write
/// that padding out. Likely crate: bald-layout-builtin-step (`place`'s
/// NMagic data transition) / the segment file-size computation.
#[test]
fn nmagic_bss_only_image_keeps_the_page_gap_out_of_the_file() {
    if !available("gcc") || !available("readelf") {
        eprintln!("skipping: gcc or readelf not installed");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("boot.c"),
        "static const char msg[] = \"booting\";\n\
         static unsigned char boot_stack[16384] __attribute__((aligned(16)));\n\
         static void kmain(void) { volatile unsigned short *vga = (unsigned short *)0xb8000;\n\
         for (int i = 0; msg[i]; i++) vga[i] = 0x0f00 | msg[i]; }\n\
         void _start(void) { __asm__ volatile(\"mov %0, %%rsp\" :: \"r\"(boot_stack + sizeof boot_stack));\n\
         kmain(); for (;;) __asm__(\"hlt\"); }\n",
    )
    .unwrap();
    output_ok(
        Command::new("gcc")
            .current_dir(t.dir.path())
            .args(["-O2", "-ffreestanding", "-fno-pic", "-fno-asynchronous-unwind-tables", "-fno-stack-protector"])
            .args(["-fcf-protection=none", "-c", "boot.c", "-o", "boot.o"]),
        "gcc",
    );
    let args = ["-n", "-Ttext=0x100000", "-z", "noexecstack", "boot.o"];
    if Path::new(GNU_LD).exists() {
        link_ok(&t, GNU_LD, &[&args[..], &["-o", "boot.ref"]].concat());
        let reference = loads(&t.path("boot.ref"));
        assert!(reference.iter().all(|(filesz, memsz, _)| *filesz < 0x1000 && *memsz >= 0x4000), "GNU: {reference:?}");
    }
    let output = bald(&t, &[&args[..], &["-o", "boot"]].concat());
    assert!(output.status.success(), "bald failed:\n{}", String::from_utf8_lossy(&output.stderr));
    let image = loads(&t.path("boot"));
    assert!(
        image.iter().all(|(filesz, _, _)| *filesz < 0x1000),
        "bald's -n image file-backs the page gap before .bss: {image:?}"
    );
}

/// Severity: wrong-output. Input: realistic-asm (a data-less `_start` that
/// writes a `.rodata` message and exits, as assembly tutorials, syscall test
/// programs and tiny freestanding tools are).
/// GNU ld 2.44 emits no LOAD for a writable segment that holds nothing: a
/// static x86-64 executable without `.data`/`.bss` gets its three read-only
/// and code LOADs only. bald adds a fourth, empty `RW` PT_LOAD (`p_filesz` =
/// `p_memsz` = 0 at the next page; with `-z noseparate-code` likewise, and on
/// AArch64, ARM, i386 and s390x; riscv64 even splits its read-only `.sdata`
/// between two empty RW LOADs). The round-9 repair skipped empty writable
/// sections only under `-n`. Tools and loaders that read the program headers
/// see an extra writable segment and the program break moves past it.
/// Likely crate: bald-layout-segments (`build_load_segments` keeps empty
/// writable sections outside NMagic).
#[test]
fn dataless_static_executable_has_no_empty_writable_load() {
    if !available("as") || !available("readelf") {
        eprintln!("skipping: as or readelf not installed");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("hello.s"),
        "  .section .rodata\nmsg: .ascii \"hello\\n\"\n  .text\n  .globl _start\n_start:\n\
         mov $1, %eax\n  mov $1, %edi\n  lea msg(%rip), %rsi\n  mov $6, %edx\n  syscall\n\
         mov $60, %eax\n  xor %edi, %edi\n  syscall\n  .section .note.GNU-stack,\"\",@progbits\n",
    )
    .unwrap();
    output_ok(Command::new("as").current_dir(t.dir.path()).args(["hello.s", "-o", "hello.o"]), "as");
    let mut reference_count = None;
    if Path::new(GNU_LD).exists() {
        link_ok(&t, GNU_LD, &["hello.o", "-o", "hello.ref"]);
        let reference = loads(&t.path("hello.ref"));
        assert!(reference.iter().all(|(_, memsz, _)| *memsz != 0), "GNU: {reference:?}");
        reference_count = Some(reference.len());
    }
    let output = bald(&t, &["hello.o", "-o", "hello"]);
    assert!(output.status.success(), "bald failed:\n{}", String::from_utf8_lossy(&output.stderr));
    let image = loads(&t.path("hello"));
    assert!(image.iter().all(|(_, memsz, _)| *memsz != 0), "bald emits an empty PT_LOAD: {image:?}");
    if let Some(count) = reference_count {
        assert_eq!(image.len(), count, "LOAD count differs from GNU ld: {image:?}");
    }
}

/// A kernel-style script: names text, data, notes, the `.plt` catch-all for
/// `.iplt`/`.igot.plt` and `.rela.*` with Linux's zero-size ASSERTs, but not
/// `.got`/`.got.plt`, which GNU ld makes for these targets only when a
/// relocation needs them.
const S390_LDS: &str = r#"
OUTPUT_ARCH(s390:64-bit)
ENTRY(startup)
SECTIONS
{
 . = 0x100000;
 .text : { _text = .; *(.text.startup) *(.text .text.*) _etext = .; }
 .rodata : { *(.rodata .rodata.*) }
 .notes : { KEEP(*(.note.*)) }
 .data : { _sdata = .; *(.data .data.*) _edata = .; }
 .bss : { __bss_start = .; *(.bss .bss.*) *(COMMON) __bss_stop = .; }
 _end = .;
 .comment 0 : { *(.comment) }
 .plt : { *(.plt) *(.plt.*) *(.iplt) *(.igot .igot.plt) }
 ASSERT(SIZEOF(.plt) == 0, "Unexpected run-time procedure linkages detected!")
 .rela.dyn : { *(.rela.*) *(.rela_*) }
 ASSERT(SIZEOF(.rela.dyn) == 0, "Unexpected run-time relocations (.rela) detected!")
 /DISCARD/ : { *(.eh_frame) *(.note.GNU-stack) *(.discard) *(.discard.*) }
}
"#;

/// Linux arch/powerpc/kernel/vmlinux.lds.S, trimmed: `.got : { *(.got .toc) }`,
/// `.branch_lt`/`.sfpr` in `.text`, `.glink`/`.iplt`/`.plt`/`.rela*` discarded.
const PPC64_LDS: &str = r#"
OUTPUT_ARCH(powerpc:common64)
ENTRY(_stext)
jiffies = jiffies_64;
SECTIONS
{
 . = 0xc000000000000000;
 .text : { _text = .; _stext = .; *(.text.head) *(.text .text.*) *(.sfpr) *(.branch_lt) }
 _etext = .;
 . = ALIGN(0x10000);
 .rodata : { __start_rodata = .; *(.rodata) *(.rodata.*) }
 .notes : { __start_notes = .; KEEP(*(.note.*)) __stop_notes = .; }
 . = ALIGN(0x10000);
 _sdata = .;
 .data : { *(.data .data.*) *(.sdata) *(.sdata2) }
 .opd : { KEEP(*(.opd)) }
 .got : ALIGN(256) { __toc_start = .; *(.got .toc) }
 _edata = .;
 . = ALIGN(0x10000);
 __bss_start = .;
 .sbss : { *(.sbss) } .bss : { *(.bss) *(COMMON) }
 __bss_stop = .;
 _end = .;
 .comment 0 : { *(.comment) }
 /DISCARD/ : {
  *(*.EMB.apuinfo) *(.glink .iplt .plt .comment) *(.gnu.version*) *(.gnu.attributes)
  *(.eh_frame) *(.rela*) *(.note.GNU-stack)
 }
}
"#;

/// Severity: rejection. Input: real-script:linux-arch-powerpc-vmlinux.lds
/// (trimmed) and a kernel-style s390x boot script.
/// GNU ld's s390x and ppc64 backends make `.got`/`.got.plt`/`.igot.plt` only
/// on demand (ppc64 has no `.got.plt`/`.igot.plt` at all), so a non-PIC
/// kernel object linked with `--orphan-handling=error` (Linux's
/// `CONFIG_LD_ORPHAN_WARN_LEVEL=error` under `CONFIG_WERROR`; powerpc selects
/// `ARCH_WANT_LD_ORPHAN_WARN`) passes once the script names what GNU reports.
/// The round-9 repair excused only ARM: bald's orphan report still adds
/// x86's unconditional backend inputs for every other non-AArch64/RISC-V
/// target, so it refuses the s390x link (`.got`, `.got.plt`) and the ppc64
/// kernel link (`.got.plt`, `.igot.plt`), and the default warn level prints
/// the same spurious orphans. Likely crate: bald-layout-orphan-diagnostics
/// (`report`'s `pic_only` / `opts.arch != Arch::Arm` list).
#[test]
fn orphan_error_ignores_got_sections_s390x_and_ppc64_never_make() {
    let cases = [
        (
            "s390x-linux-gnu",
            S390_LDS,
            "unsigned long jiffies = 1; int kbss[64]; const char banner[] = \"Linux version\";\n\
             void startup(void) { kbss[3] = jiffies + banner[0]; for (;;); }\n",
        ),
        (
            "powerpc64le-linux-gnu",
            PPC64_LDS,
            "unsigned long long jiffies_64 = 1; int kbss[64]; const char linux_banner[] = \"Linux version 6.12\";\n\
             int start_kernel(void) { return jiffies_64 + linux_banner[0] + kbss[3]; }\n\
             void _stext(void) { start_kernel(); for (;;); }\n",
        ),
    ];
    let mut failures = Vec::new();
    for (triple, script, source) in cases {
        let gcc = format!("{triple}-gcc");
        if !available(&gcc) {
            eprintln!("skipping {triple}: {gcc} not installed");
            continue;
        }
        let t = TestDir::new();
        std::fs::write(t.path("kernel.c"), source).unwrap();
        std::fs::write(t.path("vmlinux.lds"), script).unwrap();
        output_ok(
            Command::new(&gcc)
                .current_dir(t.dir.path())
                .args(["-O2", "-ffreestanding", "-fno-pic", "-fno-asynchronous-unwind-tables"])
                .args(["-c", "kernel.c", "-o", "kernel.o"]),
            &gcc,
        );
        let args = ["--orphan-handling=error", "-T", "vmlinux.lds", "kernel.o"];
        let reference = format!("/usr/bin/{triple}-ld");
        if Path::new(&reference).exists() {
            link_ok(&t, &reference, &[&args[..], &["-o", "vmlinux.ref"]].concat());
        }
        let output = bald(&t, &[&args[..], &["-o", "vmlinux"]].concat());
        if !output.status.success() {
            failures.push(format!("{triple}:\n{}", String::from_utf8_lossy(&output.stderr)));
        }
    }
    assert!(failures.is_empty(), "bald refuses kernel links GNU ld accepts:\n{}", failures.join("\n"));
}

/// Symbol names of the wasm `linking` symbol table, in order.
fn wasm_symbol_names(module: &Path) -> Vec<String> {
    let output = output_ok(Command::new("llvm-readobj").arg("--symbols").arg(module), "llvm-readobj");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (a wasm32 module with a
/// constructor and an address-taken function, linked `--emit-relocs` with
/// `--export-all` or `--export-dynamic`, as Emscripten-style main modules
/// and post-link profilers' builds are).
/// wasm-ld 23 lists its own hidden ABI definitions (`__wasm_call_ctors`,
/// `__stack_pointer`) in the retained symbol table only when an input refers
/// to them or `--export=NAME` names them; `--export-all`/`--export-dynamic`
/// export them without making them used. The round-9 repair takes every
/// planned export row as such a request, so bald now adds
/// `__wasm_call_ctors` and `__stack_pointer` (`--export-all`) or
/// `__stack_pointer` (`--export-dynamic`) at the front of the table: the
/// exports agree but the symbol set and numbering differ from wasm-ld's.
/// Likely crate: bald-wasm-image-sections (`abi_exports` from all export
/// rows) / bald-wasm-emit (`Final::append`).
#[test]
fn emit_relocs_export_all_lists_no_unused_abi_symbols() {
    if !available("clang") || !available("llvm-readobj") || !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: clang, llvm-readobj or the reference wasm-ld missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::write(
        dir.join("a.c"),
        "int counter = 3;\n\
         static int table_target(int x) { return x + counter; }\n\
         int (*fp)(int) = table_target;\n\
         __attribute__((export_name(\"run\"))) int run(int x) { return fp(x); }\n\
         __attribute__((constructor)) static void init(void) { counter++; }\n\
         void _start(void) { run(1); }\n",
    )
    .unwrap();
    output_ok(
        Command::new("clang").current_dir(dir).args(["--target=wasm32-unknown-unknown", "-O2", "-c", "a.c"]),
        "clang",
    );
    let mut failures = Vec::new();
    for option in ["--export-all", "--export-dynamic"] {
        let mut names = Vec::new();
        for (label, mut command) in [
            ("ref", Command::new(reference_lld_path(Flavor::WasmLd))),
            ("bald", {
                let mut command = Command::new(bald_executable());
                command.env("BALD_CACHE", "0").arg("--wasm");
                command
            }),
        ] {
            let out = dir.join(format!("{label}.wasm"));
            let output =
                command.current_dir(dir).args(["--emit-relocs", option, "a.o", "-o"]).arg(&out).output().unwrap();
            assert!(output.status.success(), "{label} {option}: {}", String::from_utf8_lossy(&output.stderr));
            names.push(wasm_symbol_names(&out));
        }
        assert!(!names[0].iter().any(|name| name == "__stack_pointer"), "wasm-ld {option}: {:?}", names[0]);
        if names[0] != names[1] {
            failures.push(format!("{option}: wasm-ld {:?}\n  bald {:?}", names[0], names[1]));
        }
    }
    assert!(failures.is_empty(), "retained symbol tables differ:\n{}", failures.join("\n"));
}

/// `ld --help` as `$LD --help 2>&1` sees it.
fn help(ld: &Path) -> String {
    let out = Command::new(ld).arg("--help").env("BALD_CACHE", "0").output().expect("spawn ld --help");
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// Severity: wrong-output. Input: real-project:gcc (gcc/configure.ac's
/// "linker --demangle support" check).
/// GCC's configure defines HAVE_LD_DEMANGLE only if
/// `$gcc_cv_ld --help 2>&1 | grep no-demangle` matches; GNU ld 2.44 prints
/// `--no-demangle  Do not demangle symbol names`. The round-9 `--help`
/// repair added the compression formats and `-z` keywords, but bald's list
/// still spells only `--demangle` (it accepts `--no-demangle`), and it is
/// the only GNU 2.44 `--help` option missing. A GCC configured with bald
/// therefore lacks HAVE_LD_DEMANGLE, so its collect2 removes
/// `-Wl,--demangle[=style]`/`-Wl,--no-demangle` from the link line instead
/// of passing them to the linker.
#[test]
fn gnu_help_lists_no_demangle_for_gcc_configure() {
    let t = TestDir::new();
    let ld = t.path("ld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    if Path::new(GNU_LD).exists() {
        assert!(help(Path::new(GNU_LD)).contains("no-demangle"));
    }
    let output = Command::new(&ld).env("BALD_CACHE", "0").args(["--no-demangle", "--version"]).output().unwrap();
    assert!(output.status.success(), "bald rejects --no-demangle");
    assert!(help(&ld).contains("no-demangle"), "GCC's `grep no-demangle` finds nothing in bald's --help");
}
