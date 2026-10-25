//! The section-at-a-time appliers must enforce the same discard policy.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[derive(Clone, Copy)]
struct Target {
    triple: &'static str,
    word: &'static str,
    bytes: usize,
    big: bool,
}
const PPC32: Target = Target {
    triple: "powerpc-linux-gnu",
    word: ".long",
    bytes: 4,
    big: true,
};
const PPC64: Target = Target {
    triple: "powerpc64le-linux-gnu",
    word: ".quad",
    bytes: 8,
    big: false,
};
const RISCV: Target = Target {
    triple: "riscv64-linux-gnu",
    word: ".quad",
    bytes: 8,
    big: false,
};
const SPARC: Target = Target {
    triple: "sparcv9-linux-gnu",
    word: ".quad",
    bytes: 8,
    big: true,
};
const LOONG: Target = Target {
    triple: "loongarch64-linux-gnu",
    word: ".quad",
    bytes: 8,
    big: false,
};

fn object(t: &TestDir, name: &str, target: Target, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", target.triple])
}
fn link(t: &TestDir, inputs: &[&Path], flags: &[&str], threads: &str) -> Output {
    link_as(bald_executable(), t, inputs, flags, threads)
}
/// Link in ld.lld mode, through a symlink of that name.
fn link_lld(t: &TestDir, inputs: &[&Path], flags: &[&str], threads: &str) -> Output {
    let lld = t.path("ld.lld");
    if !lld.exists() {
        std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    }
    link_as(lld, t, inputs, flags, threads)
}
fn link_as(
    program: impl AsRef<std::ffi::OsStr>,
    t: &TestDir,
    inputs: &[&Path],
    flags: &[&str],
    threads: &str,
) -> Output {
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", threads, "-o"])
        .arg(t.path("image"))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap()
}
fn success(out: Output) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
fn ready() -> bool {
    if available("clang") {
        true
    } else {
        eprintln!("skipping: clang required for cross ELF discard tests");
        false
    }
}
fn group() -> &'static str {
    ".section .text.foo,\"axG\",@progbits,foo,comdat\n.globl foo\nfoo: .long 0\n.local lost\nlost: .long 1\n"
}
fn section_word(t: &TestDir, name: &str, target: Target) -> u64 {
    let image = t.path("image");
    let rows = readelf_stdout(&["-SW"], &image);
    let row = rows
        .lines()
        .find(|row| row.split_whitespace().any(|v| v == name))
        .unwrap();
    let fields: Vec<_> = row.split_whitespace().collect();
    let at = fields.iter().position(|v| *v == name).unwrap();
    let offset = usize::from_str_radix(fields[at + 3], 16).unwrap();
    let bytes = std::fs::read(image).unwrap();
    let mut value = [0; 8];
    if target.big {
        value[8 - target.bytes..].copy_from_slice(&bytes[offset..offset + target.bytes]);
        u64::from_be_bytes(value)
    } else {
        value[..target.bytes].copy_from_slice(&bytes[offset..offset + target.bytes]);
        u64::from_le_bytes(value)
    }
}
fn symbol_value(t: &TestDir, name: &str) -> u64 {
    let rows = readelf_stdout(&["-sW"], &t.path("image"));
    let row = rows
        .lines()
        .find(|row| row.split_whitespace().last() == Some(name))
        .unwrap();
    u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap()
}
fn allocated(target: Target) {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let a = object(&t, "a.s", target, group());
    for relocation in ["lost", ".text.foo+4"] {
        let b = object(
            &t,
            "b.s",
            target,
            &format!(
                "{}\n.data\n.globl _start\n_start: {} {relocation}\n",
                group(),
                target.word
            ),
        );
        for threads in ["--threads=1", "--threads=4"] {
            let out = link(&t, &[&a, &b], &[], threads);
            assert!(
                !out.status.success(),
                "{} linked a discarded target",
                target.triple
            );
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(error.contains("discarded section"), "{error}");
            assert!(!error.contains("panicked"), "{error}");
        }
    }
}
fn debug(target: Target) {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let a = object(&t, "a.s", target, group());
    for (name, value) in [(".debug_ranges", 1), (".debug_loc", 1), (".debug_info", 0)] {
        let b = object(
            &t,
            "b.s",
            target,
            &format!(
                "{}\n.section {name},\"\",@progbits\n{} .text.foo+4\n",
                group(),
                target.word
            ),
        );
        for threads in ["--threads=1", "--threads=4"] {
            // GNU ld follows the kept same-size copy of the group.
            success(link(&t, &[&a, &b], &[], threads));
            assert_eq!(
                section_word(&t, name, target),
                symbol_value(&t, "foo") + 4,
                "{}/{name}",
                target.triple
            );
            // lld tombstones a reference into the discarded copy.
            success(link_lld(&t, &[&a, &b], &[], threads));
            assert_eq!(
                section_word(&t, name, target),
                value,
                "{}/{name}",
                target.triple
            );
            success(link_lld(
                &t,
                &[&a, &b],
                &["-z", "dead-reloc-in-nonalloc=.debug_*=77"],
                threads,
            ));
            assert_eq!(section_word(&t, name, target), 77);
        }
    }
    // A discarded weak body can resolve to a surviving absolute zero.
    // Such a definition must retain zero even in range/location lists.
    let weak = group().replace(".globl foo", ".weak foo");
    let a = object(&t, "weak-a.s", target, &weak);
    let b = object(
        &t,
        "weak-b.s",
        target,
        &format!(
            "{weak}\n.section .debug_ranges,\"\",@progbits\n{} foo\n",
            target.word
        ),
    );
    let zero = object(&t, "zero.s", target, ".globl foo\n.set foo,0\n");
    success(link(&t, &[&a, &b, &zero], &[], "--threads=1"));
    assert_eq!(section_word(&t, ".debug_ranges", target), 0);
}
fn twin(target: Target) {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let prefix = object(
        &t,
        "prefix.s",
        target,
        ".section .debug_macro,\"\",@progbits\n.fill 16,1,0\n",
    );
    let source = ".section .debug_macro,\"G\",@progbits,macro_sig,comdat\n.local macro_body\nmacro_body: .quad 42\n";
    let a = object(&t, "a.s", target, source);
    let b = object(
        &t,
        "b.s",
        target,
        &format!(
            "{source}\n.section .debug_info,\"\",@progbits\n{} macro_body+3\n",
            target.word
        ),
    );
    let c = object(
        &t,
        "c.s",
        target,
        &format!(
            "{source}\n.section .debug_refs_c,\"\",@progbits\n{} macro_body+5\n",
            target.word
        ),
    );
    for threads in ["--threads=1", "--threads=4"] {
        success(link(&t, &[&prefix, &a, &b, &c], &[], threads));
        // The kept debug group starts after the 16-byte prefix. This is
        // GNU ld's kept-debug-twin policy, also used by Bald's x86 applier.
        assert_eq!(section_word(&t, ".debug_info", target), 19);
        assert_eq!(section_word(&t, ".debug_refs_c", target), 21);
    }
}
macro_rules! cases {
    ($target:ident, $allocated:ident, $debug:ident, $twin:ident) => {
        #[test]
        fn $allocated() {
            allocated($target);
        }
        #[test]
        fn $debug() {
            debug($target);
        }
        #[test]
        fn $twin() {
            twin($target);
        }
    };
}
cases!(PPC32, ppc32_allocated, ppc32_debug, ppc32_twin);
cases!(PPC64, ppc64_allocated, ppc64_debug, ppc64_twin);
cases!(RISCV, riscv_allocated, riscv_debug, riscv_twin);
cases!(SPARC, sparc_allocated, sparc_debug, sparc_twin);
cases!(LOONG, loongarch_allocated, loongarch_debug, loongarch_twin);
