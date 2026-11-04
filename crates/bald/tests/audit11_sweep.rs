#![cfg(target_os = "linux")]
//! Round-11 sweep of the round-10 repairs (orphan diagnostics for
//! linker-made sections, tagged-global GOT relaxation, compact/script
//! layout, GNU direct-DLL import order, ThinLTO wrapper imports, ARM
//! placement, script symbol binding, Wasm incremental ordinals): the same
//! rules on other arches, personalities and output kinds, compared with
//! GNU ld and the pinned LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::process::{Command, Output};

/// Run bald's GNU personality (an `ld` symlink in `t`) with `args`.
fn bald(t: &TestDir, args: &[&str]) -> Output {
    let linker = t.path("ld");
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    Command::new(&linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().expect("run bald")
}

/// Linux `arch/powerpc/kernel/vmlinux.lds.S` for a 32-bit kernel, trimmed
/// to the statements a small object reaches.
const PPC32_LDS: &str = r#"
OUTPUT_ARCH(powerpc:common)
ENTRY(_stext)
SECTIONS
{
	. = 0xc0000000;
	_text = .;
	.text : {
		_stext = .;
		*(.text .text.*)
		*(.sfpr)
		*(.got1)
		*(.fixup)
	}
	_etext = .;
	.rodata : { *(.rodata .rodata.*) }
	.data : {
		*(.data .data.*)
		*(.data.rel*)
		*(.sdata .sdata.*)
		*(.sdata2)
		*(.got.plt) *(.got)
		*(.plt)
		*(.branch_lt)
	}
	.got2 : { *(.got2) }
	.dynamic : { *(.dynamic) }
	.hash : { *(.hash) }
	.gnu.hash : { *(.gnu.hash) }
	.interp : { *(.interp) }
	.dynsym : { *(.dynsym) }
	.dynstr : { *(.dynstr) }
	.rela.dyn : { __rela_dyn_start = .; *(.rela*) }
	.sbss : { *(.sbss .sbss.*) }
	.bss : { *(.bss .bss.*) *(COMMON) }
	_end = .;
	/DISCARD/ : {
		*(*.EMB.apuinfo)
		*(.glink .iplt .plt .rela.glink .rela.iplt)
		*(.gnu.version*)
		*(.gnu.attributes)
		*(.eh_frame)
		*(.comment) *(.note.GNU-stack)
	}
}
"#;

/// Severity: rejection. Input: real-script:linux-arch-powerpc-vmlinux.lds
/// (32-bit `CONFIG_PPC32` branch, trimmed).
/// GNU ld's 32-bit PowerPC backend makes no `.got.plt`/`.igot.plt` (its
/// lazy slots and IFUNC slots live in `.plt`/`.iplt`), so a non-PIC 32-bit
/// kernel object linked with `--orphan-handling=error` (Linux's
/// `CONFIG_LD_ORPHAN_WARN_LEVEL=error`; powerpc selects
/// `ARCH_WANT_LD_ORPHAN_WARN`) against the kernel's own script links:
/// GNU ld 2.42 (`powerpc64-linux-gnu-ld -m elf32ppc`) reports no orphan.
/// The round-10 repair (c6f6e39fc) moved only s390x and the three PPC64
/// targets out of x86's unconditional backend-input list; `Arch::Ppc32`
/// still gets `.got`, `.got.plt`, `.igot.plt`, `.rela.got`, `.iplt` and
/// `.rela.iplt` as empty "orphans", so bald refuses the link ("orphan
/// section `.igot.plt' is not named by the script") and the default warn
/// level prints spurious orphans. Likely crate:
/// bald-layout-orphan-diagnostics (`report`'s `pic_only`/`ppc64` lists).
#[test]
fn ppc32_kernel_orphan_error_ignores_got_sections_gnu_never_makes() {
    if !available("clang") {
        eprintln!("skipping: clang not installed");
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("kernel.c"),
        "unsigned long jiffies = 1; int kbss[64]; const char linux_banner[] = \"Linux version 6.12\";\n\
         int start_kernel(void) { return jiffies + linux_banner[0] + kbss[3]; }\n\
         void _stext(void) { start_kernel(); for (;;); }\n",
    )
    .unwrap();
    std::fs::write(t.path("vmlinux.lds"), PPC32_LDS).unwrap();
    let compiled = Command::new("clang")
        .current_dir(t.dir.path())
        .args(["--target=powerpc-linux-gnu", "-O2", "-ffreestanding", "-fno-pic"])
        .args(["-fno-asynchronous-unwind-tables", "-c", "kernel.c", "-o", "kernel.o"])
        .output()
        .expect("run clang");
    if !compiled.status.success() {
        eprintln!("skipping: clang cannot target powerpc-linux-gnu");
        return;
    }
    let args = ["-m", "elf32ppc", "--orphan-handling=error", "-T", "vmlinux.lds", "kernel.o"];
    let reference = "/usr/bin/powerpc64-linux-gnu-ld";
    if Path::new(reference).exists() {
        output_ok(
            Command::new(reference).current_dir(t.dir.path()).args(args).args(["-o", "vmlinux.ref"]),
            "GNU ld accepts the 32-bit kernel link",
        );
    }
    let output = bald(&t, &[&args[..], &["-o", "vmlinux"]].concat());
    assert!(
        output.status.success(),
        "bald refuses the 32-bit PowerPC kernel link GNU ld accepts:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
