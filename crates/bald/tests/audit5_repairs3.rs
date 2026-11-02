#![cfg(target_os = "linux")]
//! Round-5 audit of the repairs of the round-3 findings (audit3_*.rs): the
//! same rules in neighbouring architectures, personalities and inputs, and
//! cases near a repair that it broke. Expected values are those of GNU ld
//! 2.44 (2.42 for ARM) and LLD 23, hard-coded.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools(names: &[&str]) -> bool {
    let missing: Vec<&str> = names.iter().copied().filter(|t| !have(t)).collect();
    if !missing.is_empty() {
        eprintln!("skipping: missing {missing:?}");
    }
    missing.is_empty()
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

/// bald invoked as `ld.lld` (LLD personality) through a symlink in `t`.
fn ld_lld(t: &TestDir) -> PathBuf {
    let link = t.path("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Link with `linker` (bald's GNU personality when `None`); panics on failure.
fn link(t: &TestDir, linker: Option<&Path>, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
    let image = t.path(out);
    let program = linker.map_or_else(|| PathBuf::from(bald_executable()), Path::to_path_buf);
    let o = Command::new(program)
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

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("llvm-readelf").args(args).arg(image).output().expect("run llvm-readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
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
    readelf(&["-SW"], image)
        .lines()
        .find_map(|l| {
            let rest = l.trim_start().strip_prefix('[')?;
            let f: Vec<&str> = rest.split_once(']')?.1.split_whitespace().collect();
            (f.first() == Some(&name)).then(|| u64::from_str_radix(f[2], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no section {name} in {}", image.display()))
}

/// Dynamic relocations as (type, symbol name or "") pairs.
fn dyn_relocs(image: &Path) -> Vec<(String, String)> {
    readelf(&["-rW"], image)
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let kind = f.get(2).filter(|k| k.starts_with("R_"))?;
            Some(((*kind).to_owned(), f.get(4).map_or(String::new(), |s| (*s).to_owned())))
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated.
/// GNU ld's built-in RISC-V script places a writable orphan (a linker-set
/// section such as `myset` from `__attribute__((section("myset")))`) right
/// after `.data`, ahead of the `.sdata` statement that opens with
/// `__SDATA_BEGIN__ = .`; `__global_pointer$` is then
/// `MIN(__SDATA_BEGIN__ + 0x800, MAX(.data + 0x800, _end - 0x800))`. GNU ld
/// 2.44 (exe and `-static`, 0x100-byte `myset`, 8 bytes of `.sdata`, a 64 KiB
/// `.bss`): `.data` 0x110b4, `myset` 0x110bc, `.sdata` and `__SDATA_BEGIN__`
/// 0x111bc, `__global_pointer$` 0x119bc. bald puts `myset` after `.sdata`,
/// so `__SDATA_BEGIN__` is 0x110bc and the gp register value 0x118bc: every
/// gp-relative relaxation and the startup's `gp` differ from GNU's. Same with
/// `riscv64-linux-gnu-gcc -fno-pie -no-pie` C (a linker set plus small
/// globals). Incomplete repair of `riscv_sdata_begin_follows_writable_orphans_without_small_data`
/// (audit3_gnu_elf), which fixed `__SDATA_BEGIN__` only when no `.sdata`
/// input exists. Likely `crates/bald-layout-*` built-in orphan placement for
/// RISC-V (orphan "aw" anchor `.data` vs `.sdata`).
#[test]
fn riscv_gnu_writable_orphan_precedes_sdata() {
    if !tools(&["llvm-mc", "llvm-nm", "llvm-readelf"]) {
        return;
    }
    let t = TestDir::new();
    let obj = mc(
        &t,
        "riscv64-linux-gnu",
        "set",
        ".globl _start\n.text\n_start: lui a0, %hi(__global_pointer$)\n\
         .data\n.quad 1\n.section .sdata,\"aw\"\n.quad 2\n\
         .section myset,\"aw\"\n.zero 0x100\n.bss\n.zero 0x10000\n",
    );
    let mut bad = Vec::new();
    for mode in [&[][..], &["-static"][..]] {
        let image = link(&t, None, "set.out", mode, &[&obj]);
        let (set, sdata) = (section_addr(&image, "myset"), section_addr(&image, ".sdata"));
        let (begin, gp) = (sym(&image, "__SDATA_BEGIN__"), sym(&image, "__global_pointer$"));
        if (set, sdata, begin, gp) != (0x110bc, 0x111bc, 0x111bc, 0x119bc) {
            bad.push(format!(
                "{mode:?}: myset {set:#x}, .sdata {sdata:#x}, __SDATA_BEGIN__ {begin:#x}, __global_pointer$ {gp:#x}"
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "GNU ld 2.44: myset 0x110bc, .sdata = __SDATA_BEGIN__ 0x111bc, __global_pointer$ 0x119bc\n{}",
        bad.join("\n")
    );
}

/// Severity: wrong-output. Input: compiler-generated.
/// In a dynamically linked executable (PIE or not) a general- or
/// local-dynamic `tls_index` for a thread-local the executable defines names
/// module 1, so GNU ld (arm-linux-gnueabihf-ld 2.42) and LLD 23 write the
/// constant 1 into the GOT and emit no dynamic relocation for it; only
/// imported variables get `R_ARM_TLS_DTPMOD32 sym`. ARM keeps GD/LD
/// sequences in executables (no relaxation), so `clang
/// --target=armv7a-linux-gnueabihf -fPIC` code that takes `&own` / `&st`
/// shows it. bald, in both its GNU and ld.lld personalities, emits a
/// symbol-less `R_ARM_TLS_DTPMOD32` per such GOT entry, so `.rel.dyn` has
/// extra TLS relocations the references do not. Incomplete repair of
/// `riscv_dynamic_executable_writes_own_tls_module_id_statically`
/// (audit3_gnu_elf), which gated the rule on `arch.is_riscv()` in
/// `bald-output-content-tables/src/got.rs`, `bald-output-dyn-records/src/tls.rs`
/// and `bald-layout-dyn/src/sections.rs`.
#[test]
fn arm_dynamic_executable_writes_own_tls_module_id_statically() {
    if !tools(&["clang", "llvm-mc", "llvm-readelf"]) {
        return;
    }
    let t = TestDir::new();
    let lib_obj = mc(
        &t,
        "armv7a-linux-gnueabihf",
        "tga",
        ".syntax unified\n.globl __tls_get_addr\n.type __tls_get_addr,%function\n__tls_get_addr: bx lr\n",
    );
    let lib = link(&t, None, "libtga.so", &["-shared"], &[&lib_obj]);
    let src = t.path("t.c");
    std::fs::write(
        &src,
        "__thread int own = 7;\nstatic __thread int st = 9;\nint *p1(void) { return &own; }\n\
         int *p2(void) { return &st; }\nvoid _start(void) { p1(); p2(); }\n",
    )
    .unwrap();
    let obj = t.path("t.o");
    let out = Command::new("clang")
        .args(["--target=armv7a-linux-gnueabihf", "-fPIC", "-O1", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .expect("run clang");
    assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
    let lld = ld_lld(&t);
    let mut bad = Vec::new();
    for (personality, linker) in [("GNU", None), ("ld.lld", Some(lld.as_path()))] {
        for mode in ["-pie", "-no-pie"] {
            let args = [mode, "--dynamic-linker", "/lib/ld-linux-armhf.so.3"];
            let image = link(&t, linker, "tls.out", &args, &[&obj, &lib]);
            let tls: Vec<_> = dyn_relocs(&image).into_iter().filter(|(kind, _)| kind.contains("TLS")).collect();
            if !tls.is_empty() {
                bad.push(format!("{personality} {mode}: {tls:?}"));
            }
        }
    }
    assert!(bad.is_empty(), "GNU ld and LLD write module ID 1 with no TLS dynamic relocation:\n{}", bad.join("\n"));
}

/// Severity: wrong-output. Input: realistic-asm.
/// GNU ld's x86 ELIMINATE_COPY_RELOCS: a shared library's variable gets a
/// copy relocation when some non-GOT reference sits outside a writable
/// section (here `mov obj(%rip)`, what gcc `-fPIE`/`-fno-pie` emits for an
/// `extern int obj`); every other reference, writable PC-relative words
/// (`.long obj - .`, `.quad obj - .`) included, then binds statically to the
/// copy. GNU ld 2.44 (exe and `-pie`) writes `R_X86_64_COPY obj` and no
/// other dynamic relocation. bald's GNU personality keeps a dynamic
/// `R_X86_64_PC32 obj` / `R_X86_64_PC64 obj` for each writable PC-relative
/// word next to the copy, so `.rela.dyn` carries relocations GNU's does not
/// (absolute `.quad obj` words are folded into the copy correctly).
/// Over-reach of the repair of
/// `x86_64_gnu_writable_pc_relative_word_to_dso_object_stays_dynamic`
/// (audit3_sweep_elf), which decides per relocation site
/// (`crates/bald-reloc-scan-x86-64/src/lib.rs`, `RK_DIRECT` arm) without
/// regard to whether the symbol is copy-relocated anyway.
#[test]
fn x86_64_gnu_writable_pc_relative_word_to_copy_relocated_object_binds_to_the_copy() {
    if !tools(&["llvm-mc", "llvm-readelf"]) {
        return;
    }
    let t = TestDir::new();
    let lib_obj =
        mc(&t, "x86_64-linux-gnu", "lib", ".globl obj\n.data\n.type obj,@object\n.size obj,8\nobj: .quad 5\n");
    let lib = link(&t, None, "libobj.so", &["-shared"], &[&lib_obj]);
    let mut bad = Vec::new();
    // An absolute global selects the full PIE scanner. Both scanner paths
    // must leave writable-only imports dynamic and settle them when code
    // also requires a COPY, for both PC32 and PC64 fields.
    for absolute in [false, true] {
        for copy in [false, true] {
            let body = if copy { "mov obj(%rip), %eax\n ret" } else { "ret" };
            let marker = if absolute { ".globl absolute_marker\nabsolute_marker = 7\n" } else { "" };
            let main = mc(
                &t,
                "x86_64-linux-gnu",
                "main",
                &format!("{marker}.globl _start\n.text\n_start: {body}\n.data\n.long obj - .\n.quad obj - .\n"),
            );
            for mode in ["-no-pie", "-pie"] {
                let args = [mode, "--dynamic-linker", "/lib64/ld-linux-x86-64.so.2"];
                let image = link(&t, None, "copy.out", &args, &[&main, &lib]);
                let relocs = dyn_relocs(&image);
                let expected: Vec<_> =
                    if copy { ["R_X86_64_COPY"].as_slice() } else { ["R_X86_64_PC32", "R_X86_64_PC64"].as_slice() }
                        .iter()
                        .map(|kind| ((*kind).to_owned(), "obj".to_owned()))
                        .collect();
                if relocs != expected {
                    bad.push(format!("{mode}, absolute={absolute}, copy={copy}: {relocs:?}"));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "GNU ld 2.44 binds writable PC-relative words dynamically unless code requires COPY:\n{}",
        bad.join("\n")
    );
}

/// Severity: wrong-output. Input: compiler-generated.
/// In a RISC-V shared library, a protected (non-preemptible) IFUNC whose
/// address is taken PC-relatively in another file (`lla`/`PCREL_HI20`, what
/// gcc `-fPIC` emits for `(void *)f` given a `visibility("protected")`
/// declaration) and that is also called (`call f`) gets one PLT entry whose
/// `.got.plt` slot GNU ld 2.44 fills with `R_RISCV_IRELATIVE`: the symbol
/// binds locally. bald's GNU personality fills that slot with a symbolic
/// `R_RISCV_JUMP_SLOT f` (and adds an unused `.igot` slot with its own
/// `R_RISCV_IRELATIVE`), so a protected symbol is looked up by the loader.
/// With the `lla` in the defining file, or a hidden IFUNC, bald agrees with
/// GNU. Over-reach of the repair of
/// `lld_riscv64_pic_data_word_names_canonical_ifunc_plt_entry` (audit3_lld_elf),
/// which made only `HI20`/`RVC_LUI` canonical for GNU RISC-V
/// (`crates/bald-reloc-scan-loop/src/lib.rs`, `canonical_ifuncs`).
#[test]
fn riscv_gnu_protected_ifunc_plt_slot_is_irelative() {
    if !tools(&["llvm-mc", "llvm-readelf"]) {
        return;
    }
    let t = TestDir::new();
    let def = mc(
        &t,
        "riscv64-linux-gnu",
        "def",
        ".text\nimpl: ret\nres: lla a0, impl\n ret\n.globl f\n.protected f\n\
         .type f, %gnu_indirect_function\n.set f, res\n.globl g\ng: call f\n ret\n",
    );
    let user = mc(&t, "riscv64-linux-gnu", "use", ".protected f\n.globl h\nh: lla a0, f\n ret\n");
    let image = link(&t, None, "libf.so", &["-shared"], &[&def, &user]);
    let relocs = dyn_relocs(&image);
    assert_eq!(
        relocs,
        [("R_RISCV_IRELATIVE".to_owned(), String::new())],
        "GNU ld 2.44 writes one R_RISCV_IRELATIVE and no JUMP_SLOT for the protected IFUNC"
    );
}
