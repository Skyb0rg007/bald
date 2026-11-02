#![cfg(target_os = "linux")]
//! Audit of ELF dynamic linking and symbol semantics on x86-64, aarch64 and
//! riscv64 glibc targets, checked by running programs against GNU ld.

use bald_test_support_base::bald_executable;
use bald_test_support_base::cross::Cross;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_libc::bald_as_ld;
use std::process::Command;

fn riscv64() -> Option<Cross> {
    let mut t = Cross::glibc(
        "riscv64-linux-gnu-",
        &["qemu-riscv64-static", "qemu-riscv64"],
        "/usr/riscv64-linux-gnu",
        false,
        "skipping: no riscv64 cross toolchain, sysroot or qemu",
    )?;
    t.env.push(("BALD_CACHE", "0".to_string()));
    Some(t)
}

/// In a non-PIE executable, a non-PIC (`lui`/`addi`, `R_RISCV_HI20`)
/// reference to an IFUNC defined in the executable makes its PLT entry the
/// function's canonical address. GNU ld (and LLD) then fill every GOT slot
/// for that symbol, including the one a PIC object reaches with
/// `R_RISCV_GOT_HI20`, with the canonical PLT address, so `&f` is the same
/// in both objects. bald's riscv64 backend instead shares the PLT's
/// `R_RISCV_IRELATIVE` slot as the GOT entry, so the PIC object sees the
/// resolved implementation and function-pointer equality breaks (static and
/// dynamic non-PIE alike; x86-64 and aarch64 are correct).
#[test]
fn riscv64_canonical_plt_ifunc_address_matches_got_reference() {
    let Some(t) = riscv64() else {
        return;
    };
    t.write(
        "lib.c",
        "static int impl(void) { return 1; }\n\
         static void *resolve(void) { return (void *)impl; }\n\
         int pub(void) __attribute__((ifunc(\"resolve\")));\n\
         void *addr_pub(void) { return (void *)pub; }\n",
    );
    t.write(
        "m.c",
        "#include <stdio.h>\nint pub(void); void *addr_pub(void);\n\
         int main(void) { printf(\"eq=%d call=%d\\n\", addr_pub() == (void *)pub, pub()); return 0; }\n",
    );
    t.cc(&["-O1", "-fPIC", "-c", "lib.c", "-o", "lib.o"]);
    t.cc(&["-O1", "-fno-pic", "-c", "m.c", "-o", "m.o"]);
    for mode in ["-static", "-no-pie"] {
        t.gnu(&[mode, "m.o", "lib.o", "-o", "gnu"]);
        t.expect("gnu", "eq=1 call=1\n");
        t.cc(&[mode, "m.o", "lib.o", "-o", "bald"]);
        let (out, code) = t.run("bald", &[]);
        assert_eq!((out.as_str(), code), ("eq=1 call=1\n", Some(0)), "{mode}");
    }
}

/// With `--dynamic-list`, a shared library binds every export the list does
/// not name directly and keeps only the listed ones interposable; lld treats
/// a dynamic list as `-Bsymbolic` restricted to unlisted names, and the
/// `-Bsymbolic-non-weak[-functions]` policies only add to that (they never
/// make an unlisted name interposable again). bald's GNU personality lets
/// `-Bsymbolic-non-weak` / `-Bsymbolic-non-weak-functions` replace the
/// dynamic list's policy, so unlisted weak definitions (and, for the
/// `-functions` form, unlisted data) stay preemptible and an executable's
/// same-named definitions hijack the library's own references. bald's
/// `ld.lld` personality and LLD get this right.
#[test]
fn dynamic_list_still_binds_unlisted_symbols_under_bsymbolic_non_weak() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj(
        "lib.c",
        "#include <stdio.h>\n\
         int data = 1; __attribute__((weak)) int wdata = 2;\n\
         int f(void) { return 10; } __attribute__((weak)) int wf(void) { return 20; }\n\
         void lib(void) { printf(\"%d %d %d %d\\n\", data, wdata, f(), wf()); }\n",
        &["-fPIC", "-O0"],
    );
    let main = t.obj(
        "main.c",
        "int data = 100, wdata = 200; int f(void) { return 1000; } int wf(void) { return 2000; }\n\
         void lib(void); int main(void) { lib(); return 0; }\n",
        &["-fPIC", "-O0"],
    );
    std::fs::write(t.path("list"), "{ data; };\n").unwrap();
    let list = format!("--dynamic-list={}", t.path("list").display());
    for policy in ["-Bsymbolic-non-weak-functions", "-Bsymbolic-non-weak"] {
        let so = t.path("libl.so");
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .args(["-shared", "-soname", "libl.so", "-o"])
                .arg(&so)
                .arg(&list)
                .arg(policy)
                .arg(&lib),
            "bald -shared",
        );
        let exe = t.path("main");
        output_ok(Command::new("cc").arg("-o").arg(&exe).arg(&main).arg(&so).arg("-Wl,--no-as-needed"), "cc main");
        let run = output_ok(Command::new(&exe).env("LD_LIBRARY_PATH", t.path("")), "run main");
        // Only the listed `data` is interposed by the executable.
        assert_eq!(String::from_utf8_lossy(&run.stdout), "100 2 10 20\n", "{policy}");
    }
}

/// An executable must export each of its definitions that a linked shared
/// library references, under the version the reference names, so it can
/// interpose. GNU ld does this for a shared library's versioned references
/// (`foo@V2`, `foo@V1`) even when the library that originally provided
/// those versions is a `DT_NEEDED` entry it cannot find at link time (only
/// a warning). bald exports the executable's `foo@V1` but drops its default
/// `foo@@V2` in that situation, so at run time the library's `foo@V2`
/// reference binds to the original provider instead of the executable's
/// interposing definition.
#[test]
fn executable_exports_default_version_referenced_by_dso_with_missing_needed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    std::fs::create_dir_all(t.path("hid")).unwrap();
    std::fs::write(t.path("sv"), "V1 { global: foo; };\nV2 { global: foo; } V1;\n").unwrap();
    let b = t.obj(
        "b.c",
        "int b1(void) { return 10; } __asm__(\".symver b1, foo@V1\");\n\
         int b2(void) { return 20; } __asm__(\".symver b2, foo@@V2\");\n",
        &["-fPIC"],
    );
    let a = t.obj(
        "a.c",
        "int foo(void); int fooold(void); __asm__(\".symver fooold, foo@V1\");\n\
         int acall(void) { return foo() * 100 + fooold(); }\n",
        &["-fPIC"],
    );
    let m = t.obj(
        "m.c",
        "#include <stdio.h>\nint c1(void) { return 1; } int c2(void) { return 2; }\n\
         __asm__(\".symver c1, foo@V1\\n.symver c2, foo@@V2\");\n\
         int acall(void); int main(void) { printf(\"%d\\n\", acall()); return 0; }\n",
        &["-fPIE", "-ffunction-sections"],
    );
    let sv = format!("-Wl,--version-script={}", t.path("sv").display());
    output_ok(
        Command::new("cc").args(["-shared", "-Wl,-soname,libb.so", &sv, "-o"]).arg(t.path("hid/libb.so")).arg(&b),
        "libb.so",
    );
    output_ok(
        Command::new("cc")
            .args(["-shared", "-Wl,-soname,liba.so", "-o"])
            .arg(t.path("liba.so"))
            .arg(&a)
            .arg(t.path("hid/libb.so")),
        "liba.so",
    );
    // libb.so is not on the search path when the executable is linked.
    // GC and ICF can populate the shared export lookup cache before emission.
    let bdir = bald_as_ld(&t);
    let libs = format!("{}:{}", t.path("").display(), t.path("hid").display());
    for (mode, option) in [("plain", None), ("gc", Some("-Wl,--gc-sections")), ("icf", Some("-Wl,--icf=safe"))] {
        let exe = t.path(&format!("m-{mode}"));
        let mut command = Command::new("cc");
        command
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}", bdir.display()))
            .args(["-pie", "-o"])
            .arg(&exe)
            .arg(&m)
            .arg(t.path("liba.so"));
        if let Some(option) = option {
            command.arg(option);
        }
        output_ok(&mut command, "bald exe");
        let run = output_ok(Command::new(&exe).env("LD_LIBRARY_PATH", &libs), "run m");
        // GNU ld: the executable's foo@@V2 (2) and foo@V1 (1) both interpose.
        assert_eq!(String::from_utf8_lossy(&run.stdout), "201\n", "{mode}");
    }
}

/// Check the canonical address contract without requiring a RISC-V runtime.
#[test]
fn riscv64_nonpie_canonical_ifunc_has_a_distinct_address_got_word() {
    if !bald_test_support_base::elf_tools::available("llvm-mc") {
        eprintln!("skipping: llvm-mc not available");
        return;
    }
    let t = TestDir::new();
    let source = t.path("canonical.s");
    std::fs::write(&source,
        ".text\n.globl _start, f\n.type f,@gnu_indirect_function\nf: ret\n_start:\n lui a0,%hi(f)\n addi a0,a0,%lo(f)\n .Lgot:\n auipc a1,%got_pcrel_hi(f)\n ld a1,%pcrel_lo(.Lgot)(a1)\n ret\n").unwrap();
    let object = t.path("canonical.o");
    output_ok(
        Command::new("llvm-mc")
            .args(["-triple=riscv64-linux-gnu", "-filetype=obj"])
            .arg(&source)
            .arg("-o")
            .arg(&object),
        "assemble canonical IFUNC",
    );
    let image = t.path("canonical");
    output_ok(
        Command::new(bald_executable()).env("BALD_CACHE", "0").args(["-static", "-o"]).arg(&image).arg(&object),
        "link canonical IFUNC",
    );
    let headers = bald_test_support_base::elf_tools::readelf_stdout(&["-SW"], &image);
    let iplt = headers
        .lines()
        .filter_map(|line| line.split_once(']'))
        .map(|(_, rest)| rest.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.first() == Some(&".iplt"))
        .and_then(|fields| u64::from_str_radix(fields[2], 16).ok())
        .expect("IPLT section");
    let got = bald_test_support_base::elf_tools::readelf_stdout(&["-x", ".got"], &image);
    let bytes: Vec<u8> = got
        .lines()
        .filter(|line| line.trim_start().starts_with("0x"))
        .flat_map(|line| line.split_whitespace().skip(1).take(4))
        .filter(|word| word.len() == 8 && word.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .flat_map(|word| (0..4).map(move |at| u8::from_str_radix(&word[2 * at..2 * at + 2], 16).unwrap()))
        .collect();
    assert!(
        bytes.chunks_exact(8).any(|word| u64::from_le_bytes(word.try_into().unwrap()) == iplt),
        "GOT must contain the IPLT address, independently of the resolver-result slot: {got}"
    );
}
