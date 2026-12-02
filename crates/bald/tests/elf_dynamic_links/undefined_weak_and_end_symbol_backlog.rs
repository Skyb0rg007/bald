#![cfg(target_os = "linux")]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bald-audit3-sweep-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn asm(&self, triple: &str, name: &str, text: &str) -> PathBuf {
        let src = self.path(&format!("{name}.s"));
        std::fs::write(&src, text).unwrap();
        let obj = self.path(name);
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", &format!("-triple={triple}")])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// Run bald (GNU personality) with `args` and `-o <out>`.
    fn bald(&self, out: &str, args: &[&str], inputs: &[&Path]) -> (PathBuf, Output) {
        let path = self.path(out);
        let output = Command::new(bald_bfd_executable())
            .env("BALD_CACHE", "0")
            .args(args)
            .args(inputs)
            .arg("-o")
            .arg(&path)
            .output()
            .unwrap();
        (path, output)
    }

    fn bald_ok(&self, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
        let (path, output) = self.bald(out, args, inputs);
        assert!(output.status.success(), "bald {args:?}: {}", String::from_utf8_lossy(&output.stderr));
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tools_ok() -> bool {
    if !available("llvm-mc") {
        eprintln!("skipping: llvm-mc not available");
        return false;
    }
    true
}

/// Lines of `readelf -rW` that name `sym`.
fn relocs_naming(image: &Path, sym: &str) -> Vec<String> {
    readelf_stdout(&["-rW"], image)
        .lines()
        .filter(|l| l.split_whitespace().any(|w| w == sym))
        .map(str::to_string)
        .collect()
}

/// Value of the `.symtab` symbol `name`.
fn symbol_value(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["-sW"], image)
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 8 && f[7] == name).then(|| u64::from_str_radix(f[1], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no symbol {name}"))
}

/// End address (`sh_addr + sh_size`) of section `name`.
fn section_end(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["-SW"], image)
        .lines()
        .find_map(|l| {
            let l = l.split_once(']')?.1;
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 5 && f[0] == name)
                .then(|| u64::from_str_radix(f[2], 16).unwrap() + u64::from_str_radix(f[4], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no section {name}"))
}

#[test]
fn i386_code_pc32_and_got_references_keep_weak_binding_in_a_pie() {
    if !tools_ok() {
        return;
    }
    let d = Dir::new("i386weak");
    let lib_o = d.asm("i386-linux-gnu", "o.o", ".globl other\n.type other,@function\nother: ret\n");
    let lib = d.bald_ok("libo.so", &["-m", "elf_i386", "-shared"], &[&lib_o]);
    let main = d.asm(
        "i386-linux-gnu",
        "m.o",
        ".weak wk\n.globl _start\n.text\n_start: movl wk@GOT(%ebx),%edi\n call wk\n ret\n",
    );
    let fixed = d.bald_ok("fixed", &["-m", "elf_i386", "-no-pie"], &[&main, &lib]);
    assert!(relocs_naming(&fixed, "wk").is_empty());

    let pie = d.bald_ok("pie", &["-m", "elf_i386", "-pie", "-z", "notext"], &[&main, &lib]);
    let relocs = relocs_naming(&pie, "wk");
    assert!(relocs.iter().any(|line| line.contains("R_386_PC32")), "{relocs:?}");
    assert!(relocs.iter().any(|line| line.contains("R_386_GLOB_DAT")), "{relocs:?}");

    let local = d.bald_ok("local", &["-m", "elf_i386", "-pie", "-z", "nodynamic-undefined-weak"], &[&main, &lib]);
    assert!(relocs_naming(&local, "wk").is_empty());
}

#[test]
fn ignored_exported_undefined_direct_reference_links_without_import_slot() {
    if !tools_ok() {
        return;
    }
    let d = Dir::new("ignored");
    let lib_o = d.asm("x86_64-linux-gnu", "o.o", ".globl other\n.type other,@function\nother: ret\n");
    let lib = d.bald_ok("libo.so", &["-shared"], &[&lib_o]);
    let main = d.asm("x86_64-linux-gnu", "m.o", ".globl _start\n_start: movl $s7, %eax\n ret\n");
    let (out, output) = d.bald("x", &["-E", "--unresolved-symbols=ignore-all"], &[&main, &lib]);
    assert!(
        output.status.success(),
        "x86-64: GNU ld links (UND s7, field 0); bald: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(relocs_naming(&out, "s7").is_empty(), "x86-64: no dynamic relocation against s7");

    let lib_a = d.asm("aarch64-linux-gnu", "oa.o", ".globl other\n.type other,%function\nother: ret\n");
    let lib_a = d.bald_ok("liboa.so", &["-shared"], &[&lib_a]);
    let main_a =
        d.asm("aarch64-linux-gnu", "ma.o", ".globl _start\n_start: adrp x0, s7\n add x0, x0, :lo12:s7\n ret\n");
    let out = d.bald_ok("xa", &["-E", "--unresolved-symbols=ignore-all"], &[&main_a, &lib_a]);
    let relocs = relocs_naming(&out, "s7");
    assert!(relocs.is_empty(), "aarch64: GNU ld writes no dynamic relocation against s7; bald: {relocs:?}");
}

#[test]
fn end_symbol_covers_orphan_nobits_without_data_inputs() {
    if !tools_ok() {
        return;
    }
    let d = Dir::new("orphanend");
    let body = ".globl _start\n_start: nop\n.section .noinit,\"aw\",@nobits\n.zero 64\n";
    let cases: [(&str, &[&str]); 4] = [
        ("x86_64-linux-gnu", &["-no-pie"]),
        ("x86_64-linux-gnu", &["-pie"]),
        ("aarch64-linux-gnu", &["-pie"]),
        ("riscv64-linux-gnu", &["-pie"]),
    ];
    let mut failures = Vec::new();
    for (i, (triple, args)) in cases.iter().enumerate() {
        let obj = d.asm(triple, &format!("a{i}.o"), body);
        let out = d.bald_ok(&format!("x{i}"), args, &[&obj]);
        let end = symbol_value(&out, "_end");
        let orphan_end = section_end(&out, ".noinit");
        if end < orphan_end {
            failures.push(format!("{triple} {args:?}: _end {end:#x} < end of .noinit {orphan_end:#x}"));
        }
    }
    assert!(failures.is_empty(), "GNU ld puts _end past the orphan NOBITS section: {failures:#?}");
}
