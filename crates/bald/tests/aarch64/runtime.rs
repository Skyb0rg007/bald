use bald_test_support_base::cross::{Cross, gnu_and_qemu, link_glibc, run_glibc};
use bald_test_support_elf::aarch64::A;
use bald_test_support_lld::{Flavor, reference_lld};

/// Decoding a relocation back out of the image proves the field was written
/// the way the test expected; running the program proves the whole image
/// agrees — PLT and GOT shapes, TLS block placement and the TP offsets into
/// it, init/fini array ordering, and the segment permissions the loader
/// actually enforces. The dynamic half adds the loader's own view.
#[test]
fn glibc_programs_run_under_qemu() {
    let Some((gcc, qemu)) = gnu_and_qemu("aarch64-linux-gnu-gcc", &["qemu-aarch64-static", "qemu-aarch64"]) else {
        eprintln!("skipping: no aarch64 cross toolchain or qemu");
        return;
    };
    let t = A::new();
    let src = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static __thread int counter = 41;
static __thread char scratch[64];
static int ctor_ran;
__attribute__((constructor)) static void ctor(void) { ctor_ran = 1; }
int main(int argc, char **argv) {
    counter += argc;
    strcpy(scratch, "tls");
    char *heap = malloc(4096);
    memset(heap, 'x', 4095);
    heap[4095] = 0;
    printf("ok counter=%d %s %zu ctor=%d %s\n", counter, scratch, strlen(heap), ctor_ran,
           argv[0] ? "argv" : "none");
    free(heap);
    return 0;
}
"#;
    let c = t.path("qemu.c");
    std::fs::write(&c, src).unwrap();
    let o = t.path("qemu.o");
    bald_test_support_base::cross::compile_object(gcc, &c, &o, &["-O2"]);
    let want = "ok counter=42 tls 4095 ctor=1 argv";

    let exe = t.path("qemu_static");
    link_glibc(gcc, &o, &exe, None);
    run_glibc(gcc, qemu, &exe, false, want);

    let dyn_exe = t.path("qemu_dynamic");
    link_glibc(gcc, &o, &dyn_exe, Some("/lib/ld-linux-aarch64.so.1"));
    run_glibc(gcc, qemu, &dyn_exe, true, want);
}

/// Odd-addressed packed pointers must remain R_AARCH64_RELATIVE records.
/// An even sub-word address is a valid direct RELR entry, separate from the
/// bitmap runs of word-aligned sites; execute both forms under QEMU.
#[test]
fn relr_keeps_misaligned_relative_sites_in_rela_dyn() {
    let Some(t) = Cross::glibc(
        "aarch64-linux-gnu-",
        &["qemu-aarch64-static", "qemu-aarch64"],
        "/usr/aarch64-linux-gnu",
        false,
        "skipping: no aarch64 cross toolchain, sysroot or qemu",
    ) else {
        return;
    };
    t.write(
        "m.c",
        r#"
#include <stdio.h>
char arr[4096];
#pragma pack(push, 1)
struct U { char c; void *p; };
#pragma pack(pop)
struct U un[3] = {{1, &arr[0]}, {1, &arr[1]}, {1, &arr[2]}};
void *al[3] = {&arr[0], &arr[1], &arr[2]};
int main(void) {
    for (int i = 0; i < 3; i++)
        printf("%ld %ld\n", (long)((char *)un[i].p - arr), (long)((char *)al[i] - arr));
}
"#,
    );
    t.cc(&["-O1", "-fPIE", "-pie", "-Wl,-z,pack-relative-relocs", "m.c", "-o", "m"]);
    let relocations = t.dynamic_relocations("m", "R_AARCH64_RELATIVE");
    assert_eq!(relocations.len(), 2, "{relocations:?}");
    let un = t.symbol("m", "un").unwrap();
    let al = t.symbol("m", "al").unwrap();
    assert_eq!(un % 8, 0, "fixture must align the packed array's base");
    let listing = t.readelf(&["-r"], "m");
    let mut unpacked: Vec<_> = listing
        .lines()
        .filter(|line| line.contains("R_AARCH64_RELATIVE"))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
        .collect();
    unpacked.sort_unstable();
    assert_eq!(unpacked, [un + 1, un + 19], "{listing}");
    let packed = bald_test_support_elf::elf_debug::relr_places(&t.path("m"));
    let packed_un: Vec<_> = packed.iter().copied().filter(|&site| un <= site && site < un + 27).collect();
    assert_eq!(packed_un, [un + 10]);
    assert!([al, al + 8, al + 16].iter().all(|site| packed.contains(site)));
    assert!(t.dynamic_tag("m", "RELR").is_some());
    t.expect("m", "0 0\n1 1\n2 2\n");
}

/// Each LOAD's permissions, in order, as `readelf -lW` prints them.
fn load_flags(t: &Cross, name: &str) -> Vec<String> {
    t.readelf(&["-l"], name)
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields[6..fields.len() - 1].concat()
        })
        .collect()
}

/// binutils turns `-z separate-code` on by default only for x86 Linux
/// (ld/configure.tgt), so GNU ld for AArch64 and riscv64 maps the headers,
/// code and read-only data with one R+X LOAD and the data with an RW one.
/// bald's GNU personality follows that per-target default, and `-z
/// separate-code` still separates them as GNU ld does; every image runs.
#[test]
fn default_separate_code_follows_gnu_ld_per_target() {
    for (prefix, qemus, sysroot, arch) in [
        ("aarch64-linux-gnu-", ["qemu-aarch64-static", "qemu-aarch64"], "/usr/aarch64-linux-gnu", "aarch64"),
        ("riscv64-linux-gnu-", ["qemu-riscv64-static", "qemu-riscv64"], "/usr/riscv64-linux-gnu", "riscv64"),
    ] {
        let skip = format!("skipping: no {arch} cross toolchain, sysroot or qemu");
        let Some(t) = Cross::glibc(prefix, &qemus, sysroot, false, &skip) else {
            continue;
        };
        t.write(
            "m.c",
            "#include <stdio.h>\nstatic const char msg[] = \"ro\";\nint rw = 41;\n\
             int main(void) { printf(\"%s %d\\n\", msg, rw + 1); return 0; }\n",
        );
        t.cc(&["-O1", "-c", "m.c", "-o", "m.o"]);
        for (extra, want) in [
            (&["-static"][..], &["RE", "RW"][..]),
            (&["-static", "-Wl,-z,separate-code"], &["R", "RE", "R", "RW"]),
            (&["-static", "-Wl,-z,noseparate-code"], &["RE", "RW"]),
            (&[], &["RE", "RW"]),
        ] {
            t.gnu(&[&["m.o", "-o", "gnu"], extra].concat());
            t.cc(&[&["m.o", "-o", "bald"], extra].concat());
            assert_eq!(load_flags(&t, "gnu"), want, "{arch} GNU ld {extra:?}");
            assert_eq!(load_flags(&t, "bald"), want, "{arch} bald {extra:?}");
            t.expect("bald", "ro 42\n");
        }
    }
}

/// LLD 23 maps the headers with its first segment: the read-only one, or
/// with `--no-rosegment` the code's. ld.lld mode on AArch64 put them in the
/// R+X text LOAD even with the read-only segment.
#[test]
fn lld_mode_keeps_the_headers_out_of_the_code() {
    let Some(t) = Cross::glibc(
        "aarch64-linux-gnu-",
        &["qemu-aarch64-static", "qemu-aarch64"],
        "/usr/aarch64-linux-gnu",
        false,
        "skipping: no aarch64 cross toolchain, sysroot or qemu",
    ) else {
        return;
    };
    t.write(
        "x.s",
        ".globl _start\n.text\n_start:\n adrp x1, ro\n ldr x0, [x1, :lo12:ro]\n\
         adrp x1, rw\n ldr x2, [x1, :lo12:rw]\n add x0, x0, x2\n mov x8, #93\n svc #0\n\
         .section .rodata,\"a\"\n.balign 8\nro: .quad 30\n.data\n.balign 8\nrw: .quad 4\n",
    );
    t.tool("as", &["x.s", "-o", "x.o"]);
    for (args, want) in [
        (&[][..], "R"),
        (&["-z", "separate-code"], "R"),
        (&["-z", "noseparate-code"], "R"),
        (&["--no-rosegment"], "RE"),
    ] {
        let lld = reference_lld(Flavor::LdLld)
            .current_dir(t.dir.path())
            .args(args)
            .args(["x.o", "-o", "lld"])
            .status()
            .unwrap();
        assert!(lld.success(), "LLD {args:?}");
        t.bald_ok(&[&["-flavor", "gnu"], args, &["x.o", "-o", "bald"]].concat());
        assert_eq!(load_flags(&t, "lld")[0], want, "LLD {args:?}");
        let bald = load_flags(&t, "bald");
        assert_eq!(bald[0], want, "bald {args:?}: {bald:?}");
        assert_eq!(t.run("bald", &[]).1, Some(34), "{args:?}");
    }
}
