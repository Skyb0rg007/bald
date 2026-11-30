#![cfg(target_os = "linux")]

use bald_test_support_base::bald_as;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::tools_available;
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// Link with `linker` (bald's GNU personality when `None`); panics on failure.
fn link(t: &TestDir, linker: Option<&Path>, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
    let image = t.path(out);
    let program = linker.map_or_else(bald_executable, Path::to_path_buf);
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

#[test]
fn riscv_gnu_writable_orphan_precedes_sdata() {
    if !tools_available(&["llvm-mc", "llvm-nm", "llvm-readelf"]) {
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

#[test]
fn arm_dynamic_executable_writes_own_tls_module_id_statically() {
    if !tools_available(&["clang", "llvm-mc", "llvm-readelf"]) {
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
    let lld = bald_as(t.dir.path(), "ld.lld");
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

#[test]
fn x86_64_gnu_protected_size_words_work_with_text_relocations_disabled() {
    if !tools_available(&["llvm-mc", "llvm-readelf"]) {
        return;
    }
    let t = TestDir::new();
    let obj = mc(
        &t,
        "x86_64-linux-gnu",
        "protected-size",
        ".data\n.globl value\n.protected value\n.type value,@object\nvalue: .quad 0\n.size value,8\n+         .text\n.reloc ., R_X86_64_SIZE64, value\n.quad 0\n.reloc ., R_X86_64_SIZE32, value\n.long 0\n",
    );
    let library = link(&t, None, "sizes.so", &["-shared", "-z", "text"], &[&obj]);
    assert!(dyn_relocs(&library).is_empty());
    let contents = readelf(&["-x", ".text"], &library);
    assert!(contents.contains("08000000 00000000 08000000"), "{contents}");
}

#[test]
fn x86_64_gnu_writable_pc_relative_word_to_copy_relocated_object_binds_to_the_copy() {
    if !tools_available(&["llvm-mc", "llvm-readelf"]) {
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

#[test]
fn riscv_gnu_protected_ifunc_plt_slot_is_irelative() {
    if !tools_available(&["llvm-mc", "llvm-readelf"]) {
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
