#![cfg(target_os = "linux")]
//! Round-3 audit of bald's GNU-ld personality on ELF with the built-in layout
//! (no linker script), checked against GNU ld 2.44 on x86-64, AArch64 and
//! RISC-V. Expected values are GNU ld 2.44's, hard-coded.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools() -> bool {
    let ok = ["llvm-mc", "llvm-nm", "llvm-readelf"].iter().all(|t| have(t));
    if !ok {
        eprintln!("skipping: llvm-mc, llvm-nm or llvm-readelf missing");
    }
    ok
}

/// Assemble `source` for `triple` with llvm-mc.
fn mc(t: &TestDir, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args([&format!("-triple={triple}"), "-filetype=obj", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("run llvm-mc");
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Link with bald's GNU personality; panics on failure.
fn bald(t: &TestDir, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
    let image = t.path(out);
    let o = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(args)
        .args(inputs)
        .arg("-o")
        .arg(&image)
        .output()
        .expect("run bald");
    assert!(o.status.success(), "bald {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    image
}

fn sym(image: &Path, name: &str) -> u64 {
    let out = Command::new("llvm-nm").arg(image).output().expect("run llvm-nm");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() == 3 && f[2] == name).then(|| u64::from_str_radix(f[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} not defined in {}", image.display()))
}

fn section_addr(image: &Path, name: &str) -> u64 {
    let out = Command::new("llvm-readelf").args(["-SW"]).arg(image).output().expect("run llvm-readelf");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find_map(|l| {
            let rest = l.trim_start().strip_prefix('[')?;
            let f: Vec<&str> = rest.split_once(']')?.1.split_whitespace().collect();
            (f.first() == Some(&name)).then(|| u64::from_str_radix(f[2], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no section {name} in {}", image.display()))
}

/// Severity: wrong-output.
/// GNU ld's built-in AArch64 (and ARM) script defines `__end__` with `_end`,
/// after `.bss` *and* the orphan NOBITS sections GNU places after it
/// (`_bss_end__ = .; __bss_end__ = .; . = ALIGN(8); ... __end__ = .; _end =
/// .;`); the RISC-V script does the same with `__BSS_END__` (which also feeds
/// `__global_pointer$`). With an orphan `.mybss` NOBITS section, GNU ld 2.44
/// gives `__end__ == _end` (AArch64) and `__BSS_END__ == _end` (RISC-V) in
/// executables, PIEs and static links. bald binds both markers to the end of
/// the `.bss` output section (`gnu_bound` in bald-elf-reserved-symbols treats
/// them like `__bss_end__`), so they stop short of the orphan: `__end__` /
/// `__BSS_END__` equal `__bss_end__` while `_end` lies 0x20 bytes further.
/// Heap-start users of `__end__` (newlib-style sbrk) would overlap the orphan.
#[test]
fn gnu_end_markers_follow_orphan_nobits_after_bss() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    let body = "\n.data\n.quad 1\n.bss\n.zero 16\n.section .mybss,\"aw\",@nobits\n.zero 32\n";
    let a64 =
        mc(&t, "aarch64-linux-gnu", "a64", &format!(".globl _start\n.text\n_start: nop{body}.data\n.quad __end__\n"));
    let rv = mc(
        &t,
        "riscv64-linux-gnu",
        "rv",
        &format!(".globl _start\n.text\n_start: nop{body}.data\n.quad __BSS_END__\n"),
    );
    let mut bad = Vec::new();
    for mode in [&[][..], &["-pie"][..], &["-static"][..]] {
        let image = bald(&t, "a64.out", mode, &[&a64]);
        let (marker, end) = (sym(&image, "__end__"), sym(&image, "_end"));
        if marker != end {
            bad.push(format!("aarch64 {mode:?}: __end__ {marker:#x} != _end {end:#x}"));
        }
        let image = bald(&t, "rv.out", mode, &[&rv]);
        let (marker, end) = (sym(&image, "__BSS_END__"), sym(&image, "_end"));
        if marker != end {
            bad.push(format!("riscv64 {mode:?}: __BSS_END__ {marker:#x} != _end {end:#x}"));
        }
    }
    assert!(bad.is_empty(), "GNU ld 2.44 puts these markers at _end:\n{}", bad.join("\n"));
}

/// Severity: wrong-output.
/// GNU ld's built-in RISC-V script sets `__SDATA_BEGIN__` inside the `.sdata`
/// output statement, which follows `.data`, `.data1` and the writable orphans
/// GNU places after `.data`; with no small-data input the (removed) `.sdata`
/// still sits there, so `__SDATA_BEGIN__ == _edata` and
/// `__global_pointer$ = MIN(__SDATA_BEGIN__ + 0x800, ...)` follows it. GNU ld
/// 2.44 (exe, `-pie`) with `.data` 0x100 bytes, a writable orphan `mysec`
/// 0x100 bytes and a large `.bss`: `__SDATA_BEGIN__ = _edata`,
/// `__global_pointer$ = _edata + 0x800`. bald puts `__SDATA_BEGIN__` at the
/// end of `.data` (ignoring `mysec`/`.data1`), so it and `__global_pointer$`
/// are 0x100 lower than GNU's: the gp register the startup code loads and
/// every gp-relative relaxation differ from GNU ld's.
#[test]
fn riscv_sdata_begin_follows_writable_orphans_without_small_data() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    let obj = mc(
        &t,
        "riscv64-linux-gnu",
        "sd",
        ".globl _start\n.text\n_start: nop\n.data\n.zero 0x100\n.section mysec,\"aw\"\n.zero 0x100\n\
         .bss\n.zero 0x3000\n.data\n.quad __SDATA_BEGIN__\n",
    );
    for mode in [&[][..], &["-pie"][..]] {
        let image = bald(&t, "sd.out", mode, &[&obj]);
        let edata = sym(&image, "_edata");
        assert_eq!(
            (sym(&image, "__SDATA_BEGIN__"), sym(&image, "__global_pointer$")),
            (edata, edata + 0x800),
            "{mode:?}: GNU ld 2.44 gives __SDATA_BEGIN__ = _edata and __global_pointer$ = _edata + 0x800"
        );
    }
}

/// Severity: wrong-output.
/// In a dynamically linked RISC-V executable (PIE or not), a general- or
/// local-dynamic `tls_index` for a thread-local the executable itself
/// defines names module 1 — the executable is always the first module — so
/// GNU ld 2.44 (like LLD) writes the constant 1 into the GOT and emits no
/// dynamic relocation for it; only imported variables get
/// `R_RISCV_TLS_DTPMOD64 sym`. bald emits a symbol-less
/// `R_RISCV_TLS_DTPMOD64` per such GOT entry (static and no-DSO PIE links
/// already get the constant), so its `.rela.dyn` carries extra TLS
/// relocations the reference does not have. (x86-64 and AArch64 relax these
/// sequences, so only RISC-V, which keeps GD/LD, shows it.)
#[test]
fn riscv_dynamic_executable_writes_own_tls_module_id_statically() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    let lib_obj = mc(&t, "riscv64-linux-gnu", "lf", ".globl lf\n.text\nlf: ret\n");
    let lib = bald(&t, "liblf.so", &["-shared"], &[&lib_obj]);
    let obj = mc(
        &t,
        "riscv64-linux-gnu",
        "gd",
        ".globl _start\n.text\n_start:\n la.tls.gd a0, x\n la.tls.gd a1, y\n ret\n\
         .section .tbss,\"awT\",@nobits\n.globl x\nx: .zero 4\ny: .zero 4\n",
    );
    for mode in [&["-pie"][..], &[][..]] {
        let image = bald(&t, "gd.out", mode, &[&obj, &lib]);
        let out = Command::new("llvm-readelf").args(["-rW"]).arg(&image).output().expect("run llvm-readelf");
        let text = String::from_utf8_lossy(&out.stdout);
        let tls: Vec<&str> = text.lines().filter(|l| l.contains("R_RISCV_TLS")).collect();
        assert!(
            tls.is_empty(),
            "{mode:?}: GNU ld 2.44 writes module ID 1 with no TLS dynamic relocation, bald: {tls:#?}"
        );
    }
}

/// Severity: wrong-output.
/// `-Ttext`/`-Tdata`/`-Tbss` (= `--section-start=.text=...` etc.) set the
/// address of the default script's `.text`/`.data`/`.bss` output statement.
/// When that statement gets no input it is removed and its address goes with
/// it, even when (as gas emits them) empty `.data`/`.bss` input sections
/// exist: GNU ld 2.44 leaves an orphan that would follow it (`orx` "ax" code
/// with no `.text`, `.mydata` "aw" data with an empty `.data`, `.mybss`
/// NOBITS with an empty `.bss`) at its ordinary place in the image (x86-64: `orx` at 0x401000,
/// `.mydata`/`.mybss` right after the preceding data; AArch64 and RISC-V
/// `-Ttext` likewise). bald hands the requested address to the orphan, moving
/// it (and what follows) to 0x500000/0x900000/0xa00000.
#[test]
fn section_start_of_empty_default_section_does_not_move_orphans() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    let mut bad = Vec::new();
    let text_only = ".globl _start\n.section orx,\"ax\"\n_start: nop\n.section .mydata,\"aw\"\n.quad 1\n";
    for triple in ["x86_64-linux-gnu", "aarch64-linux-gnu", "riscv64-linux-gnu"] {
        let obj = mc(&t, triple, "tx", text_only);
        let image = bald(&t, "tx.out", &["-Ttext=0x500000"], &[&obj]);
        let addr = section_addr(&image, "orx");
        if addr == 0x500000 {
            bad.push(format!("{triple} -Ttext: orx moved to {addr:#x}"));
        }
    }
    let data = mc(
        &t,
        "x86_64-linux-gnu",
        "dx",
        ".globl _start\n.text\n_start: ret\n.data\n.section .mydata,\"aw\"\n.quad 1\n",
    );
    let image = bald(&t, "dx.out", &["-Tdata=0x900000"], &[&data]);
    if section_addr(&image, ".mydata") == 0x900000 {
        bad.push("x86_64 -Tdata: .mydata moved to 0x900000".to_string());
    }
    let bss = mc(
        &t,
        "x86_64-linux-gnu",
        "bx",
        ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n.bss\n.section .mybss,\"aw\",@nobits\n.zero 32\n",
    );
    let image = bald(&t, "bx.out", &["-Tbss=0xa00000"], &[&bss]);
    let (data_at, bss_at) = (section_addr(&image, ".data"), section_addr(&image, ".mybss"));
    if bss_at != data_at + 8 {
        bad.push(format!("x86_64 -Tbss: .mybss at {bss_at:#x}, GNU: right after .data ({:#x})", data_at + 8));
    }
    assert!(bad.is_empty(), "GNU ld 2.44 keeps these orphans in place:\n{}", bad.join("\n"));
}
