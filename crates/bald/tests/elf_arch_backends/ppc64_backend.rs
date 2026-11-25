#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-ppc64-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("llvm-readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// The `.symtab` (`-s`) or `.dynsym` (`--dyn-syms`) lines naming `name`.
fn symbol_lines(image: &Path, table: &str, name: &str) -> Vec<String> {
    let all = readelf(&[table, "-W"], image);
    let mut lines = Vec::new();
    let mut in_symtab = table != "-s";
    for line in all.lines() {
        if table == "-s" && line.starts_with("Symbol table") {
            in_symtab = line.contains("'.symtab'");
        }
        if in_symtab && line.split_whitespace().last().is_some_and(|n| n == name || n.starts_with(&format!("{name}@")))
        {
            lines.push(line.to_owned());
        }
    }
    lines
}

/// GNU ld 2.44 and LLD 23 write the library definition's ELFv2 local-entry bits
/// (`STO_PPC64_LOCAL`, 0x60 for an 8-byte global entry) into the executable's
/// undefined `.symtab` entry, as they do in `.dynsym`.
#[test]
fn a34_ppc64_02_undefined_symtab_entries_keep_the_library_local_entry_bits() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("symtab-localentry");
    let triple = "powerpc64le-linux-gnu";
    assemble(
        &dir,
        triple,
        "lib",
        ".abiversion 2\n.text\n.globl f\n.type f,@function\nf:\n addis 2,12,.TOC.-f@ha\n addi 2,2,.TOC.-f@l\n.localentry f, .-f\n blr\n",
    );
    assemble(
        &dir,
        triple,
        "main",
        ".abiversion 2\n.text\n.globl _start\n.type _start,@function\n_start:\n bl f\n nop\n blr\n",
    );
    for flavor in ["ld", "ld.lld"] {
        let lib = format!("lib-{flavor}.so");
        linked(&dir, flavor, &["-shared", "-soname", &lib, "lib.o", "-o", &lib]);
        let exe = format!("main-{flavor}");
        linked(&dir, flavor, &["main.o", &lib, "-o", &exe]);
        let image = dir.join(&exe);
        let dynamic = symbol_lines(&image, "--dyn-syms", "f");
        assert!(dynamic.iter().all(|l| l.contains("localentry") || l.contains("0x60")), "{flavor}: {dynamic:?}");
        let lines = symbol_lines(&image, "-s", "f");
        assert!(!lines.is_empty(), "{flavor}: f in .symtab");
        assert!(
            lines.iter().all(|l| l.contains("localentry") || l.contains("0x60")),
            "{flavor}: GNU ld 2.44 and LLD 23 keep the library's local-entry bits in .symtab too: {lines:?}"
        );
    }
}

/// GNU ld 2.44 (ppc64, ELFv1 and ELFv2, `-shared` and `-pie`) links
/// position-dependent code that builds an address from absolute
/// `@ha`/`@l`/`@higher`/`@highest` halves (`R_PPC64_ADDR16_HA`, `_LO`,
/// `_LO_DS`, `_HIGHER`, `_HIGHEST`): each field becomes a dynamic relocation of
/// the same type (section-relative for a local symbol, symbolic for a
/// preemptible one) and the output gets `DT_TEXTREL`; glibc's ppc64
/// `elf_machine_rela` applies those types. Narrow data words (`.long x`,
/// `.short x`: `R_PPC64_ADDR32`, `R_PPC64_ADDR16`) hit the same refusal; GNU ld
/// 2.44 gives them `R_PPC64_ADDR32`/`ADDR16`/`UADDR32` records.
#[test]
fn a34_ppc64_03_gnu_mode_pic_absolute_halves_become_text_relocations() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("pic-textrel");
    for (triple, abi) in [("powerpc64le-linux-gnu", 2), ("powerpc64-linux-gnu", 1)] {
        let name = format!("nt{abi}");
        assemble(
            &dir,
            triple,
            &name,
            &format!(
                ".abiversion {abi}\n.text\n.globl g\ng:\n lis 3, x@ha\n addi 3, 3, x@l\n lis 4, y@ha\n ld 4, y@l(4)\n blr\n.data\n.globl x\nx: .quad 1\ny: .quad 2\n"
            ),
        );
        let object = format!("{name}.o");
        let lib = format!("{name}.so");
        let out = link(&dir, "ld", &["-shared", &object, "-o", &lib]);
        assert!(
            out.status.success(),
            "{triple}: GNU ld 2.44 writes R_PPC64_ADDR16_* text relocations: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let image = dir.join(&lib);
        let relocs = readelf(&["-r", "-W"], &image);
        for rtype in ["R_PPC64_ADDR16_HA", "R_PPC64_ADDR16_LO ", "R_PPC64_ADDR16_LO_DS"] {
            assert!(relocs.contains(rtype), "{triple}: {rtype} missing: {relocs}");
        }
        assert!(readelf(&["-d"], &image).contains("TEXTREL"), "{triple}: DT_TEXTREL");
    }
}

/// ELFv1 non-PIE executable with a local IFUNC whose address is taken both
/// TOC-relatively (`addis 3,2,f@toc@ha; addi 3,3,f@toc@l`, what clang emits for
/// `return f;`) and in a data word (`.quad f`).
#[test]
fn a34_ppc64_04_elfv1_ifunc_toc_relative_address_matches_data_pointers() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("v1-ifunc-equality");
    let triple = "powerpc64-linux-gnu";
    assemble(
        &dir,
        triple,
        "lib",
        ".abiversion 1\n.section .opd,\"aw\",@progbits\n.p2align 3\n.globl ext\n.type ext,@function\next: .quad .Lx, .TOC.@tocbase, 0\n.text\n.Lx: blr\n",
    );
    assemble(
        &dir,
        triple,
        "main",
        ".abiversion 1\n.section .opd,\"aw\",@progbits\n.p2align 3\n.globl resolve_e\n.type resolve_e,@function\n\
         resolve_e: .quad .Lr, .TOC.@tocbase, 0\ne_a: .quad .Le, .TOC.@tocbase, 0\n.globl _start\n.type _start,@function\n\
         _start: .quad .Ls, .TOC.@tocbase, 0\n.text\n.Lr: addis 3,2,e_a@toc@ha\n addi 3,3,e_a@toc@l\n blr\n\
         .Le: addi 3,3,10\n blr\n.Ls: addis 3,2,exe_ifn@toc@ha\n addi 3,3,exe_ifn@toc@l\n bl ext\n nop\n blr\n\
         .globl exe_ifn\n.type exe_ifn,@gnu_indirect_function\n.set exe_ifn, resolve_e\n\
         .data\n.p2align 3\n.globl exe_ifnptr\nexe_ifnptr: .quad exe_ifn\n",
    );
    for flavor in ["ld", "ld.lld"] {
        let lib = format!("lib-{flavor}.so");
        let args = ["-shared", "-soname", &lib, "lib.o", "-o", &lib];
        if flavor == "ld.lld" {
            let rejected = link(&dir, flavor, &args);
            assert!(!rejected.status.success(), "LLD does not support declared ELFv1");
            assert!(String::from_utf8_lossy(&rejected.stderr).contains("ELFv1"));
            continue;
        }
        linked(&dir, flavor, &args);
        let exe = format!("main-{flavor}");
        let out = link(&dir, flavor, &["main.o", &lib, "-o", &exe]);
        if !out.status.success() {
            // GNU ld 2.44's answer: the TOC-relative IFUNC reference is refused.
            continue;
        }
        let image = dir.join(&exe);
        let word = symbol_lines(&image, "-s", "exe_ifnptr")
            .first()
            .and_then(|l| l.split_whitespace().nth(1).map(|v| u64::from_str_radix(v, 16).unwrap()))
            .expect("exe_ifnptr");
        let relocs = readelf(&["-r", "-W"], &image);
        let irelative_on_word = relocs.lines().any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() >= 3
                && u64::from_str_radix(f[0], 16).is_ok_and(|o| o == word)
                && (f[2] == "R_PPC64_IRELATIVE" || f[2] == "R_PPC64_JMP_IREL")
        });
        assert!(
            !irelative_on_word,
            "{flavor}: the data word gets the resolver's result while `addis/addi exe_ifn@toc` yields the .igot \
             descriptor, so `exe_ifn == exe_ifnptr` is false at run time:\n{relocs}"
        );
    }
}
