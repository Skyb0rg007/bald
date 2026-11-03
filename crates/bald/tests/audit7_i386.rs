#![cfg(target_os = "linux")]
//! Round-7 audit of 32-bit x86 (`-m elf_i386`) in bald's GNU and ld.lld
//! personalities.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn run_ok(command: &mut Command, what: &str) -> String {
    let out = command.env("BALD_CACHE", "0").output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Assemble `source` as an i386 object with llvm-mc.
fn mc32(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    run_ok(
        Command::new("llvm-mc").args(["--triple=i386-linux-gnu", "--filetype=obj", "-o"]).arg(&obj).arg(&src),
        "llvm-mc",
    );
    obj
}

/// bald under the personality `name` (`ld` or `ld.lld`), via a symlink.
fn bald_as(t: &TestDir, name: &str) -> Command {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0");
    command
}

fn output(command: &mut Command) -> Output {
    command.output().expect("run bald")
}

fn readelf(args: &[&str], image: &Path) -> String {
    run_ok(Command::new("llvm-readelf").args(args).arg(image), "llvm-readelf")
}

/// Severity: rejection. Input: real-project:xv6 (x86 kernel, `entry.S` +
/// `kernel.ld`, linked by its Makefile with `ld -m elf_i386 -T kernel.ld`).
///
/// xv6 enters its higher-half kernel at the physical address of `entry`:
/// `entry.S` says `.globl _start` / `_start = V2P_WO(entry)` with
/// `V2P_WO(x) ((x) - KERNBASE)` and `KERNBASE 0x80000000`, and `kernel.ld`
/// links `.text` at 0x80100000 with `AT(0x100000)`. The assembler records
/// `_start` as a `.text`-relative symbol whose st_value is the 32-bit
/// wrapped offset 0x80000000. GNU ld 2.44 and LLD 23 compute
/// section address + value modulo 2^32 for ELFCLASS32, so `_start` (and the
/// entry point) is 0x00100000 and the kernel boots under QEMU. bald refuses
/// the link in both personalities with "error[internal-invariant]: symbol
/// value does not fit the ELF32 representation" (it adds the offset as a
/// 64-bit value, 0x80100000 + 0x80000000 = 0x1_0010_0000), so the xv6
/// kernel (and any 32-bit higher-half kernel written this way; the same
/// happens with `-m armelf_linux_eabi`) cannot be built.
#[test]
fn i386_section_symbol_offset_wraps_to_32_bits() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc or llvm-readelf missing");
        return;
    }
    let t = TestDir::new();
    let entry = mc32(
        &t,
        "entry",
        ".globl _start\n_start = entry - 0x80000000\nlocal_start = entry - 0x80000000\n\
         .text\n.globl entry\nentry:\n movl $1, %eax\n int $0x80\n",
    );
    let script = t.path("kernel.ld");
    std::fs::write(
        &script,
        "OUTPUT_FORMAT(\"elf32-i386\", \"elf32-i386\", \"elf32-i386\")\nOUTPUT_ARCH(i386)\nENTRY(_start)\n\
         SECTIONS\n{\n\t. = 0x80100000;\n\t.text : AT(0x100000) {\n\t\t*(.text .stub .text.* .gnu.linkonce.t.*)\n\t}\n\
         \tPROVIDE(etext = .);\n\t. = ALIGN(0x1000);\n\t.data : { *(.data) }\n\t.bss : { *(.bss) }\n\tPROVIDE(end = .);\n}\n",
    )
    .unwrap();
    let mut bad = Vec::new();
    for personality in ["ld", "ld.lld"] {
        let image = t.path(&format!("kernel-{personality}.elf"));
        let out = output(
            bald_as(&t, personality).args(["-m", "elf_i386", "-T"]).arg(&script).arg("-o").arg(&image).arg(&entry),
        );
        if !out.status.success() {
            bad.push(format!("{personality}: link refused: {}", String::from_utf8_lossy(&out.stderr).trim()));
            continue;
        }
        let header = readelf(&["-h"], &image);
        if !header.lines().any(|l| l.contains("Entry point address:") && l.trim_end().ends_with("0x100000")) {
            bad.push(format!("{personality}: entry point is not 0x100000:\n{header}"));
        }
        let symbols = readelf(&["-sW"], &image);
        if !symbols.lines().any(|line| {
            line.ends_with(" local_start")
                && line.split_whitespace().nth(1).is_some_and(|value| u64::from_str_radix(value, 16) == Ok(0x100000))
        }) {
            bad.push(format!("{personality}: local section-relative value is not 0x100000:\n{symbols}"));
        }
    }
    assert!(
        bad.is_empty(),
        "GNU ld 2.44 and LLD 23 link xv6's `_start = entry - 0x80000000` at 0x100000:\n{}",
        bad.join("\n")
    );
}

/// Severity: wrong-output. Input: realistic-asm.
///
/// GNU ld's x86 ELIMINATE_COPY_RELOCS (elf32-i386.c shares
/// `_bfd_x86_elf_*` with x86-64): once a shared library's variable gets a
/// copy relocation because code makes a non-GOT reference to it (here
/// `movl obj, %eax`, what `gcc -m32 -fno-pic` emits for `extern int obj`),
/// every other reference binds statically to the copy, writable
/// PC-relative words (`.long obj - .`) included. GNU ld 2.44 `-m elf_i386`
/// writes `R_386_COPY obj` and no other dynamic relocation. The round-5
/// repair of this rule
/// (`x86_64_gnu_writable_pc_relative_word_to_copy_relocated_object_binds_to_the_copy`,
/// audit5_repairs3) only taught the x86-64 scanner
/// (`has_pc_relative_imports` is set only in crates/bald-reloc-scan-x86-64,
/// consumed in crates/bald-layout-dyn/src/lib.rs), so bald's i386 GNU
/// personality still writes an extra dynamic `R_386_PC32 obj` next to the
/// copy for a word in `.data` or `.data.rel.ro` (a `.rodata` word is
/// settled correctly), so `.rel.dyn` carries a relocation GNU's does not.
#[test]
fn i386_gnu_writable_pc_relative_word_to_copy_relocated_object_binds_to_the_copy() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc or llvm-readelf missing");
        return;
    }
    let t = TestDir::new();
    let lib_obj = mc32(&t, "lib", ".globl obj\n.data\n.type obj,@object\n.size obj,4\nobj: .long 5\n");
    let lib = t.path("libobj.so");
    run_ok(bald_as(&t, "ld").args(["-m", "elf_i386", "-shared", "-o"]).arg(&lib).arg(&lib_obj), "bald -shared");
    let mut bad = Vec::new();
    for section in [".data", ".data.rel.ro"] {
        let main = mc32(
            &t,
            "main",
            &format!(".globl _start\n.text\n_start: movl obj, %eax\n ret\n.section {section},\"aw\"\n.long obj - .\n"),
        );
        let image = t.path("copy.out");
        run_ok(
            bald_as(&t, "ld")
                .args(["-m", "elf_i386", "-no-pie", "--dynamic-linker", "/lib/ld-linux.so.2", "-o"])
                .arg(&image)
                .arg(&main)
                .arg(&lib),
            "bald link",
        );
        let relocs: Vec<String> = readelf(&["-rW"], &image)
            .lines()
            .filter(|l| l.contains("R_386_"))
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                format!("{} {}", f[2], f.get(4).copied().unwrap_or(""))
            })
            .collect();
        if relocs != ["R_386_COPY obj"] {
            bad.push(format!("{section}: {relocs:?}"));
        }
    }
    assert!(bad.is_empty(), "GNU ld 2.44 writes only R_386_COPY obj:\n{}", bad.join("\n"));
}

/// The memtest86+ (build32) link script `ldscripts/memtest_shared.lds`,
/// trimmed of nothing that matters here: it names each input relocation
/// section the GNU ld i386 backend creates and ends with
/// `/DISCARD/ : { *(*) }`.
const MEMTEST_SHARED_LDS: &str = "OUTPUT_FORMAT(\"elf32-i386\")
OUTPUT_ARCH(i386)
ENTRY(startup32)
SECTIONS {
\t. = 0;
\t.text : {
\t\t_start = .;
\t\t*(.text)
\t\t*(.text.*)
\t\t*(.plt)
\t\t_etext = . ;
\t} = 0x9090
\t.rodata : {
\t\t*(.rodata)
\t\t*(.rodata.*)
\t}
\t.dynsym     : { *(.dynsym) }
\t.dynstr     : { *(.dynstr) }
\t.hash       : { *(.hash) }
\t.gnu.hash   : { *(.gnu.hash) }
\t.dynamic    : { *(.dynamic) }
\t.rel.text    : { *(.rel.text   .rel.text.*) }
\t.rel.rodata  : { *(.rel.rodata .rel.rodata.*) }
\t.rel.data    : { *(.rel.data   .rel.data.*) }
\t.rel.got     : { *(.rel.got    .rel.got.*) }
\t.rel.plt     : { *(.rel.plt    .rel.plt.*) }
\t. = ALIGN(4);
\t.data : {
\t\t_data = .;
\t\t*(.data)
\t\t*(.data.*)
\t}
\t.got : {
\t\t*(.got.plt)
\t\t*(.got)
\t\t_edata = . ;
\t}
\t. = ALIGN(4);
\t.bss : {
\t\t_bss = .;
\t\t*(.dynbss)
\t\t*(.bss)
\t\t*(.bss.*)
\t\t*(COMMON)
\t\t. = ALIGN(16);
\t\t_stacks = .;
\t\t*(.stacks)
\t\t_estacks = .;
\t\t_ebss = .;
\t}
\t/DISCARD/ : { *(*) }
}
";

/// Severity: runtime. Input: real-script:memtest86+ (build32
/// `ldscripts/memtest_shared.lds`, linked `ld -m elf_i386 -shared
/// -Bsymbolic -T memtest_shared.lds` from `gcc -m32 -fpic` objects; the
/// image relocates itself from `_DYNAMIC`'s DT_REL/DT_RELSZ at startup).
///
/// GNU ld's i386 backend keeps the dynamic relocations of GOT slots in its
/// linker-created `.rel.got` input section, which this script collects into
/// `.rel.got` before `/DISCARD/ : { *(*) }` drops everything unnamed; DT_REL
/// /DT_RELSZ then cover them (GNU ld 2.44 also relaxes gcc's `R_386_GOT32X`
/// loads to `@GOTOFF` here, so only `R_386_GOT32` slots, e.g. from
/// `-Wa,-mrelax-relocations=no` or older assemblers, are left). bald keeps a
/// GOT slot for each `R_386_GOT32`/`R_386_GOT32X` load and puts the slots'
/// `R_386_RELATIVE` records in a synthetic `.rel.dyn`, which
/// `/DISCARD/ : { *(*) }` silently discards: the slots keep their link-time
/// addresses with no relocation, DT_RELSZ covers only `.rel.data`, and once
/// memtest is loaded anywhere but 0 every global it reaches through the GOT
/// (its test table, strings, counters) points at the wrong memory.
#[test]
fn i386_gnu_script_keeps_got_slot_relocations_named_rel_got() {
    if !have("cc") || !have("llvm-readelf") || !have("llvm-objdump") {
        eprintln!("skipping: cc, llvm-readelf or llvm-objdump missing");
        return;
    }
    let t = TestDir::new();
    let head = mc32(
        &t,
        "head",
        "\t.text\n\t.globl startup32\nstartup32:\n\tcall 0f\n0:\tpopl %ebx\n\taddl $_GLOBAL_OFFSET_TABLE_+[.-0b], %ebx\n\
         \tleal _DYNAMIC@GOTOFF(%ebx), %eax\n\tleal _bss@GOTOFF(%ebx), %edi\n\tcall main\n\thlt\n\
         \t.section .stacks,\"aw\",@nobits\n\t.fill 4096,1,0\n\t.section .note.GNU-stack,\"\",@progbits\n",
    );
    let src = t.path("main.c");
    std::fs::write(
        &src,
        "struct test { const char *name; void (*fn)(void); };\nstatic void a(void) {}\nvoid b(void) {}\n\
         const char *names[] = {\"x\", \"y\"};\nstruct test tests[] = {{\"a\", a}, {\"b\", b}};\nint counter;\n\
         int main(void) { int s = 0; for (int i = 0; i < 2; i++) { tests[i].fn(); s += names[i][0]; } return s + counter; }\n",
    )
    .unwrap();
    let mut bad = Vec::new();
    for relax in ["-Wa,-mrelax-relocations=yes", "-Wa,-mrelax-relocations=no"] {
        let obj = t.path("main.o");
        let cc = Command::new("cc")
            .args(["-m32", "-fpic", "-O2", "-ffreestanding", "-fno-stack-protector", "-fno-asynchronous-unwind-tables"])
            .arg(relax)
            .arg("-c")
            .arg("-o")
            .arg(&obj)
            .arg(&src)
            .output()
            .expect("cc");
        if !cc.status.success() {
            eprintln!("skipping: cc -m32 cannot compile: {}", String::from_utf8_lossy(&cc.stderr));
            return;
        }
        let script = t.path("memtest_shared.lds");
        std::fs::write(&script, MEMTEST_SHARED_LDS).unwrap();
        let image = t.path("memtest_shared");
        run_ok(
            bald_as(&t, "ld")
                .args(["-m", "elf_i386", "-shared", "-Bsymbolic", "-T"])
                .arg(&script)
                .arg("-o")
                .arg(&image)
                .arg(&head)
                .arg(&obj),
            "bald link",
        );
        // Every GOT word that holds an address of this image needs a record.
        let sections = readelf(&["-SW"], &image);
        let Some(got) = sections.lines().find(|l| l.split_whitespace().any(|w| w == ".got")) else {
            continue;
        };
        let fields: Vec<&str> = got.split_whitespace().collect();
        let at = fields.iter().position(|w| *w == ".got").unwrap();
        let addr = u64::from_str_radix(fields[at + 2], 16).unwrap();
        let size = u64::from_str_radix(fields[at + 4], 16).unwrap();
        let dump = run_ok(Command::new("llvm-objdump").args(["-s", "-j", ".got"]).arg(&image), "llvm-objdump");
        let mut words = Vec::new();
        for line in dump.lines().filter(|l| l.starts_with(' ')) {
            let mut parts = line.split_whitespace();
            let Some(base) = parts.next().and_then(|a| u64::from_str_radix(a, 16).ok()) else { continue };
            for (i, chunk) in parts.take(4).enumerate() {
                if chunk.len() != 8 || base + 4 * i as u64 >= addr + size {
                    break;
                }
                let Ok(word) = u32::from_str_radix(chunk, 16) else { break };
                let b = word.to_be_bytes();
                words.push((base + 4 * i as u64, u32::from_le_bytes(b)));
            }
        }
        let relocs: Vec<u64> = readelf(&["-rW"], &image)
            .lines()
            .filter(|l| l.contains("R_386_"))
            .filter_map(|l| u64::from_str_radix(l.split_whitespace().next()?, 16).ok())
            .collect();
        // GOT[0..3] are the reserved `.got.plt` words (GOT[0] = _DYNAMIC).
        for (word_at, value) in words.into_iter().filter(|(a, _)| *a >= addr + 12) {
            if value != 0 && !relocs.contains(&word_at) {
                bad.push(format!("{relax}: GOT word at {word_at:#x} = {value:#x} has no dynamic relocation"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "GNU ld 2.44 keeps GOT slot relocations in `.rel.got` (covered by DT_REL):\n{}",
        bad.join("\n")
    );
}

/// Severity: crash. Input: real-script:GNU ld 2.44 `-m elf_i386 -pie
/// --verbose` default script (its `.got : { *(.got) *(.igot) }` and
/// `.got.plt : { *(.got.plt) *(.igot.plt) }` statements, reduced), as
/// projects copy it into their own `-T` scripts; `cc -m32 -fPIE` IFUNC.
///
/// A PIE's or static PIE's call to a local IFUNC goes through an `.iplt`
/// stub `jmp *slot@GOT(%ebx)` and an `R_386_IRELATIVE` slot. GNU ld puts
/// that slot in `.igot.plt` (after `_GLOBAL_OFFSET_TABLE_`) and links the
/// script; with the full default script the program runs (glibc static-pie
/// too). bald puts the slot in `.igot`, which this script places in `.got`,
/// i.e. *below* the GOT base, and its i386 PIC stub writer computes
/// `slot_addr - layout.got_base` in unsigned arithmetic
/// (crates/bald-output-synthetic/src/lib.rs:345, and :330 for IBT stubs):
/// bald panics with "attempt to subtract with overflow" instead of writing
/// the negative displacement. Every `-pie`/`-static-pie` i386 link with
/// an IFUNC (all of static glibc's string functions) under GNU's own
/// default script crashes the linker.
#[test]
fn i386_pie_iplt_slot_below_the_got_base_links() {
    if !have("cc") || !have("llvm-readelf") || !have("llvm-objdump") || !have("llvm-nm") {
        eprintln!("skipping: cc or llvm tools missing");
        return;
    }
    let t = TestDir::new();
    let src = t.path("ifunc.c");
    std::fs::write(
        &src,
        "static int impl(void) { return 42; }\nstatic void *res(void) { return (void *)impl; }\n\
         int ifn(void) __attribute__((ifunc(\"res\")));\nvoid _start(void) { ifn(); }\n",
    )
    .unwrap();
    let obj = t.path("ifunc.o");
    let cc = Command::new("cc")
        .args(["-m32", "-fPIE", "-O2", "-ffreestanding", "-fno-asynchronous-unwind-tables", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("cc");
    if !cc.status.success() {
        eprintln!("skipping: cc -m32 cannot compile: {}", String::from_utf8_lossy(&cc.stderr));
        return;
    }
    let script = t.path("pie.x");
    std::fs::write(
        &script,
        "SECTIONS\n{\n  . = SEGMENT_START(\"text-segment\", 0) + SIZEOF_HEADERS;\n  .interp : { *(.interp) }\n\
         .dynsym : { *(.dynsym) }\n  .dynstr : { *(.dynstr) }\n\
         .rel.dyn : { *(.rel.text .rel.text.*) *(.rel.got) *(.rel.ifunc) }\n\
         .rel.plt : { *(.rel.plt) *(.rel.iplt) }\n  .plt : { *(.plt) *(.iplt) }\n  .text : { *(.text .text.*) }\n\
         . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));\n\
         .dynamic : { *(.dynamic) }\n  .got : { *(.got) *(.igot) }\n\
         . = DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 12 ? 12 : 0, .);\n\
         .got.plt : { *(.got.plt) *(.igot.plt) }\n  .data : { *(.data .data.*) }\n  .bss : { *(.bss .bss.*) }\n\
         . = DATA_SEGMENT_END (.);\n}\n",
    )
    .unwrap();
    let image = t.path("pie");
    let out =
        output(bald_as(&t, "ld").args(["-m", "elf_i386", "-pie", "-T"]).arg(&script).arg("-o").arg(&image).arg(&obj));
    assert!(
        out.status.success(),
        "GNU ld 2.44 links an i386 PIE IFUNC under its default -pie script; bald:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The stub must reach the IRELATIVE slot through %ebx = GOT base.
    let got = readelf(&["-sW"], &image)
        .lines()
        .find(|l| l.ends_with(" _GLOBAL_OFFSET_TABLE_"))
        .and_then(|l| u64::from_str_radix(l.split_whitespace().nth(1)?, 16).ok())
        .expect("_GLOBAL_OFFSET_TABLE_");
    let slot = readelf(&["-rW"], &image)
        .lines()
        .find(|l| l.contains("R_386_IRELATIVE"))
        .and_then(|l| u64::from_str_radix(l.split_whitespace().next()?, 16).ok())
        .expect("R_386_IRELATIVE");
    let disasm = run_ok(Command::new("llvm-objdump").arg("-d").arg(&image), "llvm-objdump");
    let displacements: Vec<_> = disasm
        .lines()
        .filter_map(|l| {
            let operand = l.split("jmpl\t*").nth(1)?.strip_suffix("(%ebx)")?;
            let (negative, hex) = match operand.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, operand),
            };
            let value = i64::from_str_radix(hex.strip_prefix("0x")?, 16).ok()?;
            Some(if negative { -value } else { value })
        })
        .collect();
    assert!(!displacements.is_empty(), "jmpl *disp(%ebx) stub missing:\n{disasm}");
    // GNU's preceding PLT0 trampoline also jumps through %ebx; the IFUNC
    // stub must reach this resolver's IRELATIVE slot, rather than PLT0's.
    assert!(
        displacements.iter().any(|&disp| got.wrapping_add_signed(disp) == slot),
        "stub does not reach the IRELATIVE slot:\n{disasm}"
    );
}
