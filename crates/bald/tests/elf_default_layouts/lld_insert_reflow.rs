#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-lldinsert-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding an `ld.lld` symlink to bald.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

/// True when every tool runs; otherwise prints why the test is skipped.
fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if !Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("skipping: {tool} is not available");
            return false;
        }
    }
    true
}

/// Assembles x86-64 `source` with the host `as`.
fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Links with bald run as `ld.lld`.
fn link(dir: &Path, out: &str, args: &[&str]) -> PathBuf {
    let exe = dir.join(out);
    let result = Command::new(bald_bin(dir).join("ld.lld"))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(result.status.success(), "bald as ld.lld {args:?}: {}", String::from_utf8_lossy(&result.stderr));
    exe
}

fn exit_code(exe: &Path) -> Option<i32> {
    Command::new(exe).output().unwrap().status.code()
}

/// LLD defines `etext`/`_etext` as the end of the last
/// section of the last read-only (non-writable) PT_LOAD
/// (`Writer::setReservedSymbolSections`: "_etext is the first location after
/// the last read-only loadable segment"), and a symbol has one value: the
/// one a data command `QUAD(etext)` stores is the one code reads. With
/// `SECTIONS { .dc : { dcw = .; QUAD(etext) } .ins : { *(.ins) } } INSERT
/// AFTER .data;` the code section `.ins` gets its own R E PT_LOAD after the
/// RW one, so LLD 23.1.1's `etext` is the end of `.ins`: `ins_fn < etext`
/// holds and `dcw == etext`; the program below exits 3 (`-static`), and
/// with `-pie` (where the stored word is the unrelocated link-time value)
/// bit 0 alone, 1.
#[test]
fn a34_lldinsert_01_etext_ends_last_readonly_load_after_insert() {
    if !have(&["as"]) {
        return;
    }
    let dir = scratch("01");
    let obj = assemble(
        &dir,
        "e",
        ".globl _start\n.text\n_start:\n  xor %edi, %edi\n  lea ins_fn(%rip), %rax\n  lea etext(%rip), %rdx\n\
         cmp %rdx, %rax\n  jae 1f\n  or $1, %edi\n1:\n  cmp dcw(%rip), %rdx\n  jne 2f\n  or $2, %edi\n2:\n\
         call ins_fn\n  mov $60, %eax\n  syscall\n.section .ins,\"ax\",@progbits\n.globl ins_fn\nins_fn:\n  ret\n\
         .data\n.quad 1\n",
    );
    std::fs::write(
        dir.join("i.ld"),
        "SECTIONS { .dc : { dcw = .; QUAD(etext) } .ins : { *(.ins) } } INSERT AFTER .data;\n",
    )
    .unwrap();
    let o = obj.to_str().unwrap();
    let static_exe = link(&dir, "s.out", &["-static", o, "-T", "i.ld"]);
    let pie = link(&dir, "p.out", &["-pie", o, "-T", "i.ld"]);
    let got = (exit_code(&static_exe), exit_code(&pie));
    assert_eq!(
        got,
        (Some(3), Some(1)),
        "ins_fn < etext and QUAD(etext) == etext (LLD 23: -static exits 3, -pie exits 1)"
    );
}

/// [`link`] through gcc: compiles `source` at `-O1` and links it with
/// bald as `ld.lld` (`-fuse-ld=lld -B<bald symlinks>`) and `args`.
fn gcc_lld(dir: &Path, source: &str, args: &[&str], out: &str) -> PathBuf {
    let src = dir.join(format!("{out}.c"));
    std::fs::write(&src, source).unwrap();
    let exe = dir.join(out);
    let result = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(["-O1", "-w", "-fuse-ld=lld"])
        .arg(format!("-B{}", bald_bin(dir).display()))
        .arg(&src)
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(result.status.success(), "gcc -fuse-ld=lld {args:?}: {}", String::from_utf8_lossy(&result.stderr));
    exe
}

fn pt_tls(image: &Path) -> (u64, u64) {
    let out = Command::new("readelf").arg("-lW").arg(image).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let fields: Vec<_> = text
        .lines()
        .find(|l| l.trim_start().starts_with("TLS"))
        .expect("PT_TLS")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    (hex(&fields[2]), hex(&fields[fields.len() - 1]))
}

/// LLD aligns the start of PT_TLS to its `p_align` (the
/// largest TLS input alignment) whatever the script, and static glibc's
/// `__libc_setup_tls` relies on it: it places the TLS image in a
/// `p_align`-aligned block without a first-byte offset. `gcc -O1
/// -static-pie -fuse-ld=lld prog.c -Wl,-T,ow.ld -Wl,-z,noseparate-code`
/// with `OVERWRITE_SECTIONS { .init_array : { KEEP(*(SORT_BY_INIT_PRIORITY(
/// .init_array.*))) KEEP(*(.init_array)) } }` (no `ALIGN` anywhere) and the
/// program below (a 32-aligned `.tdata`, a 64-aligned `.tbss`): LLD 23.1.1
/// starts PT_TLS at 0xaef80 (`p_align` 0x40) and the program prints `5 6 3`.
#[test]
fn a34_lldinsert_02_lld_overwrite_sections_noseparate_code_aligns_pt_tls() {
    if !have(&["gcc", "readelf"]) || !Path::new("/usr/lib/x86_64-linux-gnu/rcrt1.o").exists() {
        eprintln!("skipping: needs gcc, readelf and the x86-64 glibc static-pie start files");
        return;
    }
    let dir = scratch("02");
    for body in [
        ".init_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP(*(.init_array)) }",
        ".fini_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*))) KEEP(*(.fini_array)) }",
        ".data : { *(.data .data.*) }",
        ".data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }",
    ] {
        std::fs::write(dir.join("ow.ld"), format!("OVERWRITE_SECTIONS {{ {body} }}\n")).unwrap();
        for kind in ["-static", "-static-pie"] {
            let exe = gcc_lld(
                &dir,
                "#include <stdio.h>\n__thread int t32[2] __attribute__((aligned(32))) = {5, 6};\n\
                 __thread long z64[2] __attribute__((aligned(64)));\n\
                 int main(void) { z64[1] = 3; printf(\"%d %d %ld\\n\", t32[0], t32[1], z64[1]); return 0; }\n",
                &[kind, "-Wl,-T,ow.ld", "-Wl,-z,noseparate-code"],
                "prog",
            );
            let (vaddr, align) = pt_tls(&exe);
            let out = Command::new(&exe).output().unwrap();
            assert_eq!(
                (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned()),
                (Some(0), "5 6 3\n".to_owned()),
                "{kind} {body}: LLD 23 prints `5 6 3`; PT_TLS p_vaddr {vaddr:#x}, p_align {align:#x}"
            );
            assert_eq!(vaddr % align, 0, "{kind} {body}: PT_TLS must align to p_align");
        }
    }
}

/// LLD applies `INSERT` commands one after another in
/// script order (`LinkerScript::processInsertCommands`): each moves its
/// descriptions next to wherever the anchor stands at that point, so two
/// fragments may name each other's sections. LLD 23.1.1 links
/// `SECTIONS { .data : { *(.data) } } INSERT BEFORE .bss; SECTIONS { .bss :
/// { *(.bss) } } INSERT AFTER .data;` (also `.data` AFTER `.bss` with `.bss`
/// BEFORE `.data`, or `.a` AFTER `.data` with `.data` AFTER `.a`) and the
/// program below exits 42 (`-static`, `-pie`).
#[test]
fn a34_lldinsert_03_lld_insert_fragments_naming_each_other_link() {
    if !have(&["as"]) {
        return;
    }
    let dir = scratch("03");
    let obj = assemble(
        &dir,
        "c",
        ".globl _start\n.text\n_start:\n movl dv(%rip), %edi\n addl bv(%rip), %edi\n addl av(%rip), %edi\n\
         movl $60, %eax\n syscall\n.data\ndv: .long 30\n.section .a,\"aw\"\nav: .long 12\n.bss\nbv: .long 0\n",
    );
    let scripts = [
        "SECTIONS { .data : { *(.data) } } INSERT BEFORE .bss;\nSECTIONS { .bss : { *(.bss) } } INSERT AFTER .data;\n",
        "SECTIONS { .a : { *(.a) } } INSERT AFTER .data;\nSECTIONS { .data : { *(.data) } } INSERT AFTER .a;\n",
    ];
    let o = obj.to_str().unwrap();
    let mut failures = Vec::new();
    for (i, script) in scripts.iter().enumerate() {
        let name = format!("s{i}.ld");
        std::fs::write(dir.join(&name), script).unwrap();
        for kind in ["-static", "-pie"] {
            let exe = dir.join(format!("c{i}{kind}.out"));
            let result = Command::new(bald_bin(&dir).join("ld.lld"))
                .current_dir(&dir)
                .env("BALD_CACHE", "0")
                .args([kind, o, "-T", &name, "-o"])
                .arg(&exe)
                .output()
                .unwrap();
            if !result.status.success() {
                failures
                    .push(format!("{kind} {script:?}: refused: {}", String::from_utf8_lossy(&result.stderr).trim()));
            } else if exit_code(&exe) != Some(42) {
                failures.push(format!("{kind} {script:?}: exit {:?} (LLD 23 exits 42)", exit_code(&exe)));
            }
        }
    }
    assert!(failures.is_empty(), "LLD 23 links and runs each: {failures:#?}");
}

/// A script expression reads a linker-defined name at the
/// value the finished image gives it. On RISC-V LLD's `__bss_start` is the
/// start of `.sbss`, which precedes `.bss`; LLD 23.1.1 links the program
/// below (`-static`, `SECTIONS { .dc : { dcw = .; QUAD(__bss_start) } }
/// INSERT AFTER .data;`, `--defsym=bs=__bss_start`) with `dcw[0]`, `bs` and
/// `__bss_start` all 0x12010 (`.sbss`) and the program exits 3 under
/// qemu-riscv64.
#[test]
fn a34_lldinsert_04_riscv_insert_expression_reads_bss_start_as_symbol() {
    if !have(&["llvm-mc", "qemu-riscv64-static"]) {
        return;
    }
    let dir = scratch("04");
    let src = dir.join("r.s");
    std::fs::write(
        &src,
        ".globl _start\n.text\n_start:\n  li a0, 0\n  lla t0, __bss_start\n  lla t1, dcw\n  ld t1, 0(t1)\n\
         bne t0, t1, 1f\n  ori a0, a0, 1\n1:\n  lla t2, bs\n  bne t0, t2, 2f\n  ori a0, a0, 2\n2:\n  li a7, 93\n  ecall\n\
         .data\n.quad 1\n.section .sbss,\"aw\",@nobits\n.zero 4\n.bss\n.zero 64\n",
    )
    .unwrap();
    let obj = dir.join("r.o");
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple=riscv64", "-mattr=-relax"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::write(dir.join("f.ld"), "SECTIONS { .dc : { dcw = .; QUAD(__bss_start) } } INSERT AFTER .data;\n")
        .unwrap();
    let exe = link(&dir, "r.out", &["-static", obj.to_str().unwrap(), "-T", "f.ld", "--defsym=bs=__bss_start"]);
    let code = Command::new("qemu-riscv64-static").arg(&exe).output().unwrap().status.code();
    assert_eq!(code, Some(3), "QUAD(__bss_start) and --defsym bs=__bss_start must equal __bss_start (LLD 23 exits 3)");
}

#[test]
fn lld_insert_etext_aliases_and_data_commands_end_readonly_not_writable_code() {
    if !have(&["as"]) {
        return;
    }
    let dir = scratch("etext-neighbours");
    let object = assemble(
        &dir,
        "e",
        ".globl _start\n.text\n_start:\n lea tail_end(%rip), %rax\n\
         lea etext(%rip), %rdx\n cmp %rax, %rdx\n jne 1f\n\
         lea _etext(%rip), %rdx\n cmp %rax, %rdx\n jne 1f\n\
         lea alias(%rip), %rdx\n cmp %rax, %rdx\n jne 1f\n\
         cmpq $0, dcw(%rip)\n jne 1f\n cmpq $0, dcw+8(%rip)\n jne 1f\n\
         mov $42, %edi\n jmp 2f\n\
         1: xor %edi, %edi\n2: mov $60, %eax\n syscall\n\
         .section .ins,\"ax\",@progbits\n ret\n\
         .section .rwcode,\"awx\",@progbits\n ret\n.data\n.quad 1\n",
    );
    std::fs::write(
        dir.join("e.ld"),
        "SECTIONS { .dc : { dcw = .; QUAD(etext - tail_end) QUAD(_etext - tail_end) }\n\
         .ins : { *(.ins) } .tail : { BYTE(7) tail_end = .; } .rwcode : { *(.rwcode) } } INSERT AFTER .data;\n",
    )
    .unwrap();
    for mode in ["-static", "-pie"] {
        for extra in ["--no-rosegment", "-zseparate-code"] {
            let image =
                link(&dir, "e.out", &[mode, extra, object.to_str().unwrap(), "-T", "e.ld", "--defsym=alias=etext"]);
            assert_eq!(exit_code(&image), Some(42), "{mode} {extra}");
        }
    }
}
