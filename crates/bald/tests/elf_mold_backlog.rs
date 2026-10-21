#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

fn driver(t: &TestDir, lld: bool) -> PathBuf {
    let directory = t.path(if lld { "lld-driver" } else { "gnu-driver" });
    std::fs::create_dir_all(&directory).unwrap();
    let script = directory.join("ld");
    std::fs::write(
        &script,
        format!(
            "#!/bin/bash\nexec -a {} \"{}\" --no-fork --threads=1 \"$@\"\n",
            if lld { "ld.lld" } else { "ld" },
            bald_executable().display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(script, std::fs::Permissions::from_mode(0o755)).unwrap();
    directory
}

fn link(t: &TestDir, lld: bool, objects: &[&Path], flags: &[&str]) -> PathBuf {
    let output = t.path(if lld { "lld-image" } else { "gnu-image" });
    output_ok(
        Command::new("cc")
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}", driver(t, lld).display()))
            .args(objects)
            .args(flags)
            .arg("-o")
            .arg(&output),
        "link regression",
    );
    output
}

#[test]
fn tls_common_and_tbss_keep_distinct_storage_in_each_thread() {
    let mut t = TestDir::new();
    let assembly = t.obj(
        "tls.s",
        r#"
.section .tbss,"awT",@nobits
.globl x
.p2align 4
x: .zero 1024
.section .tcommon,"awT",@nobits
.globl y
.p2align 5
y: .zero 1024
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    let main = t.obj(
        "tls-main.c",
        r#"
#include <pthread.h>
extern _Thread_local char x[1024], y[1024];
static void *check(void *arg) {
  if (x[0] || y[0] || x[1023] || y[1023]) return (void *)1;
  x[0]=3; x[1023]=5;
  if (y[0] || y[1023]) return (void *)2;
  y[0]=7; y[1023]=9;
  return (void *)(long)(x[0]!=3 || x[1023]!=5);
}
int main(void) {
  if (check(0)) return 1;
  pthread_t thread; void *result;
  if (pthread_create(&thread, 0, check, 0) || pthread_join(thread, &result)) return 2;
  return result != 0;
}
"#,
        &[],
    );
    for lld in [false, true] {
        let image = link(&t, lld, &[&assembly, &main], &["-pthread"]);
        output_ok(&mut Command::new(image), "run independent TLS blocks");
    }
}

#[test]
fn folded_code_keeps_the_strongest_alignment_even_when_it_appears_last() {
    let mut t = TestDir::new();
    let assembly = t.obj(
        "fold.s",
        r#"
.section .text.prefix,"ax",@progbits
.globl prefix
prefix: .byte 0x90,0x90
.section .text.first,"ax",@progbits
.globl first
first: ret
.section .text.aligned,"ax",@progbits
.p2align 5
.globl aligned
aligned: ret
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    let main = t.obj(
        "fold-main.c",
        r#"
#include <stdint.h>
extern void first(void), aligned(void);
int main(void) {
  void (*volatile a)(void)=first, (*volatile b)(void)=aligned;
  a(); b();
  return a != b || ((uintptr_t)b & 31) != 0;
}
"#,
        &[],
    );
    let image = link(&t, true, &[&main, &assembly], &["-Wl,--icf=all"]);
    output_ok(&mut Command::new(image), "run folded aligned functions");
}

#[test]
fn wide_string_merging_preserves_character_boundaries_and_contents() {
    let mut t = TestDir::new();
    let a = t.obj(
        "wide-a.c",
        r#"
#include <uchar.h>
#include <wchar.h>
char *a="hello";
char16_t *b=u"hello";
char32_t *c=U"hello";
wchar_t *d=L"hello";
"#,
        &["-O2"],
    );
    let b = t.obj(
        "wide-b.c",
        r#"
#include <uchar.h>
#include <wchar.h>
extern char *a; extern char16_t *b; extern char32_t *c; extern wchar_t *d;
char *aa="hello"; char16_t *bb=u"hello";
char32_t *cc=U"hello"; wchar_t *dd=L"hello";
int main(void) {
  if (a!=aa || b!=bb || c!=cc || d!=dd) return 1;
  for (int i=0; i<6; ++i)
    if (a[i]!=b[i] || b[i]!=c[i] || c[i]!=d[i] || a[i]!="hello"[i]) return 2;
  return 0;
}
"#,
        &["-O2"],
    );
    for lld in [false, true] {
        output_ok(
            &mut Command::new(link(&t, lld, &[&a, &b], &[])),
            "run wide strings",
        );
    }
}

fn section(t: &TestDir, image: &Path, name: &str) -> Vec<u8> {
    let destination = t.path("section.bin");
    output_ok(
        Command::new("objcopy")
            .arg(format!("--dump-section={name}={}", destination.display()))
            .arg(image)
            .arg(t.path("copied-image")),
        "read section",
    );
    std::fs::read(destination).unwrap()
}

#[test]
fn nonallocated_merge_relocations_follow_the_actual_fragment_order() {
    let mut t = TestDir::new();
    let object = t.obj(
        "nonalloc.s",
        r#"
.globl _start
.text
_start: ret
.section .foo,"",@progbits
.quad one - 1
.quad two - 1
.section .bar,"MS",@progbits,1
.globl one,two
one: .string "abc"
two: .string "xyz"
"#,
        &[],
    );
    for lld in [false, true] {
        let image = link(&t, lld, &[&object], &["-nostdlib"]);
        let symbols = readelf_stdout(&["-sW"], &image);
        let value = |name: &str| {
            let line = symbols
                .lines()
                .find(|line| line.split_whitespace().last() == Some(name))
                .unwrap();
            u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
        };
        let foo = section(&t, &image, ".foo");
        let bar = section(&t, &image, ".bar");
        for (i, name, bytes) in [(0, "one", b"abc\0"), (1, "two", b"xyz\0")] {
            let offset = value(name);
            assert_eq!(
                u64::from_le_bytes(foo[i * 8..i * 8 + 8].try_into().unwrap()),
                offset.wrapping_sub(1)
            );
            assert_eq!(&bar[offset as usize..offset as usize + 4], bytes);
        }
    }
}

#[test]
fn copied_relro_data_stays_protected_after_input_transcoding() {
    use bald_test_support_lld::{Flavor, reference_lld_path};
    let t = TestDir::new();
    for (target, code) in [
        ("i386-linux-gnu", "mov ro,%eax\nret"),
        (
            "armeb-linux-gnueabi",
            ".syntax unified\n.arch armv7-a\n.arm\nmovw r0,:lower16:ro\nmovt r0,:upper16:ro\nldr r1,[r0]\nbx lr",
        ),
        (
            "aarch64_be-linux-gnu",
            "adrp x0,ro\nldr x0,[x0,:lo12:ro]\nret",
        ),
    ] {
        let source = t.path("provider.s");
        std::fs::write(&source, ".section .data.rel.ro,\"aw\",%progbits\n.p2align 3\n.globl ro\n.type ro,%object\nro: .quad 42\n.size ro,8\n").unwrap();
        let object = t.path("provider.o");
        output_ok(
            Command::new("clang")
                .arg(format!("--target={target}"))
                .arg("-c")
                .arg(&source)
                .arg("-o")
                .arg(&object),
            "assemble cross provider",
        );
        let library = t.path("provider.so");
        output_ok(
            Command::new(reference_lld_path(Flavor::LdLld))
                .args(["-shared", "-o"])
                .arg(&library)
                .arg(&object),
            "link reference RELRO provider",
        );
        std::fs::write(&source, format!(".text\n.globl _start\n_start:\n{code}\n")).unwrap();
        output_ok(
            Command::new("clang")
                .arg(format!("--target={target}"))
                .arg("-c")
                .arg(&source)
                .arg("-o")
                .arg(&object),
            "assemble cross consumer",
        );
        for lld in [false, true] {
            let image = t.path("cross-image");
            let flags: &[&str] = if target.starts_with("armeb") {
                &["--be8"]
            } else {
                &[]
            };
            output_ok(
                Command::new(driver(&t, lld).join("ld"))
                    .args(flags)
                    .env("BALD_CACHE", "0")
                    .arg(&object)
                    .arg(&library)
                    .arg("-o")
                    .arg(&image),
                "link copied cross data",
            );
            let relocations = readelf_stdout(&["-rW"], &image);
            assert!(
                relocations.lines().any(|line| line.contains("COPY")
                    && line.split_whitespace().any(|word| word == "ro")),
                "{target}: {relocations}"
            );
            let symbols = readelf_stdout(&["-sW"], &image);
            let line = symbols
                .lines()
                .find(|line| line.split_whitespace().last() == Some("ro"))
                .unwrap();
            let address = u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap();
            let segments = readelf_stdout(&["-lW"], &image);
            assert!(
                segments
                    .lines()
                    .filter(|line| line.trim_start().starts_with("GNU_RELRO"))
                    .any(|line| {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        let read = |i: usize| {
                            u64::from_str_radix(fields[i].trim_start_matches("0x"), 16).unwrap()
                        };
                        address >= read(2) && address + 8 <= read(2) + read(5)
                    }),
                "{target}: copy {address:#x} outside RELRO:\n{segments}"
            );
        }
    }
}

#[test]
fn mixed_nonallocated_merge_kinds_do_not_advertise_a_uniform_record_format() {
    let mut t = TestDir::new();
    let strings = t.obj(
        "strings.s",
        ".text\n.globl _start\n_start: ret\n.section .wide,\"MS\",@progbits,2\n.short 65,0\n",
        &[],
    );
    let constants = t.obj(
        "constants.s",
        ".section .wide,\"M\",@progbits,2\n.short 66\n",
        &[],
    );
    for lld in [false, true] {
        let image = link(&t, lld, &[&strings, &constants], &["-nostdlib"]);
        let headers = readelf_stdout(&["-SW"], &image);
        let line = headers
            .lines()
            .find(|line| line.contains(".wide "))
            .unwrap();
        assert!(
            !line
                .split_whitespace()
                .any(|word| matches!(word, "M" | "MS" | "S")),
            "{line}"
        );
    }
}

#[test]
fn warnings_do_not_prevent_a_shared_librarys_undefined_data_binding_at_runtime() {
    let mut t = TestDir::new();
    let object = t.obj(
        "warn.c",
        "extern int hook; int get(void) { return hook; }\n",
        &["-fPIC"],
    );
    let source = t.path("warn-main.c");
    std::fs::write(
        &source,
        "int hook=42; int get(void); int main(void) { return get()!=42; }\n",
    )
    .unwrap();
    for lld in [false, true] {
        let library = t.path("libwarn.so");
        let output = output_ok(
            Command::new(driver(&t, lld).join("ld"))
                .env("BALD_CACHE", "0")
                .args(["--shared", "-z", "defs", "--warn-unresolved-symbols"])
                .arg(&object)
                .arg("-o")
                .arg(&library),
            "link warned shared reference",
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("undefined symbol: hook"));
        assert!(
            readelf_stdout(&["-rW"], &library)
                .lines()
                .any(|line| line.contains("GLOB_DAT") && line.contains("hook"))
        );
        let image = t.path("warn-main");
        output_ok(
            Command::new("cc")
                .arg(&source)
                .arg(&library)
                .arg("-rdynamic")
                .arg("-o")
                .arg(&image),
            "link shared reference provider",
        );
        output_ok(&mut Command::new(image), "run warned shared reference");
    }
}
