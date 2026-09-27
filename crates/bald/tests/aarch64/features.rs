//! AArch64 ELF feature tests.

use bald_test_support_base::elf_tools::readelf;
use bald_test_support_base::elf_tools::sym_addr;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_dynamic::elf_cross_dynamic::cross_link_command;
use bald_test_support_elf::aarch64::*;
use std::process::Command;

#[test]
fn icf_folds_identical_aarch64_functions() {
    // ICF on aarch64: byte-identical functions fold to one address (incl.
    // the CALL26/FDE paths); a function calling a DIFFERENT target stays
    // separate. Validated structurally (llvm-nm addresses + valid ELF), as
    // the rest of this file, since aarch64 binaries can't run here.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let src = t.path("icf.c");
    std::fs::write(
        &src,
        r#"
extern int ext(int);
extern int ext2(int);
__attribute__((noinline)) int call_a(int x){ return ext(x) + 5; }
__attribute__((noinline)) int call_b(int x){ return ext(x) + 5; }
__attribute__((noinline)) int call_c(int x){ return ext2(x) + 5; }
int leaf_a(int x){ return x*7+3; }
int leaf_b(int x){ return x*7+3; }
int leaf_d(int x){ return x*9+1; }
int use(int x){ return call_a(x)+call_b(x)+call_c(x)+leaf_a(x)+leaf_b(x)+leaf_d(x); }
"#,
    )
    .unwrap();
    let o = t.path("icf.o");
    let out = Command::new("clang")
        .args([
            "-target",
            "aarch64-linux-gnu",
            "-O1",
            "-ffunction-sections",
            "-fpic",
            "-c",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "clang: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let so = t.path("icf.so");
    let link = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-shared", "--icf=all", "-o"])
        .arg(&so)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "bald --icf link failed:\n{}",
        String::from_utf8_lossy(&link.stderr)
    );

    // Valid AArch64 ELF that llvm-objdump fully parses.
    let dis = Command::new("llvm-objdump")
        .arg("-d")
        .arg(&so)
        .output()
        .unwrap();
    assert!(
        dis.status.success(),
        "folded aarch64 .so did not disassemble"
    );

    let a = |n: &str| sym_addr(&so, n);
    // Same body + same call target fold; different call target stays.
    assert_eq!(
        a("call_a"),
        a("call_b"),
        "identical CALL26 functions did not fold"
    );
    assert_ne!(
        a("call_a"),
        a("call_c"),
        "different-target functions wrongly folded"
    );
    // Leaf twins fold; distinct leaf stays.
    assert_eq!(a("leaf_a"), a("leaf_b"), "identical leaves did not fold");
    assert_ne!(a("leaf_a"), a("leaf_d"), "distinct leaf wrongly folded");
}

#[test]
fn non_pic_reference_to_an_import_gets_a_plt_entry_and_a_copy() {
    // adrp/add builds an imported symbol's address inside the executable's
    // own image, so the linker owes it one: a canonical PLT for a function, a
    // copy relocation for data. Bald recorded no import for those
    // relocations, so an address-taken import disagreed with the library and
    // a write through imported data faulted. GNU ld emits both, and so does
    // Bald's RISC-V path now — the same gap existed on both.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    if !Command::new("ld.lld")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        eprintln!("skipping: ld.lld unavailable");
        return;
    }
    let t = A::new();
    let libsrc = t.path("lib.c");
    std::fs::write(&libsrc, "int f(void){ return 5; }\nint shared_data = 7;\n").unwrap();
    let libo = t.path("lib.o");
    assert!(
        Command::new("clang")
            .args([
                "-target",
                "aarch64-linux-gnu",
                "-O1",
                "-fpic",
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-c",
            ])
            .arg(&libsrc)
            .arg("-o")
            .arg(&libo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let so = t.path("libimp.so");
    assert!(
        Command::new("ld.lld")
            .args([
                "-m",
                "aarch64linux",
                "-shared",
                "-soname",
                "libimp.so",
                "-o"
            ])
            .arg(&so)
            .arg(&libo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let cli = t.cc(
        "client.c",
        "extern int f(void);\nextern int shared_data;\nvoid *taken;\n\
         void _start(void){ taken = (void*)&f; shared_data = 9;\n\
         register long x8 asm(\"x8\")=93, x0 asm(\"x0\")=0; asm volatile(\"svc #0\"::\"r\"(x8),\"r\"(x0)); }\n",
    );
    let exe = t.path("client.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--no-pie", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(&cli)
        .arg(&so)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let readelf_out = |args: &[&str]| -> String {
        let o = Command::new(readelf())
            .args(args)
            .arg(&exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).to_string()
    };
    let relocs = readelf_out(&["-rW"]);
    assert!(
        relocs.contains("R_AARCH64_COPY") && relocs.contains("shared_data"),
        "a non-PIC write to imported data needs a copy relocation:\n{relocs}"
    );
    let dynsyms = readelf_out(&["--dyn-syms", "-W"]);
    assert!(
        dynsyms.lines().any(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            f.len() >= 8 && f[7] == "f" && !f[1].trim_start_matches('0').is_empty()
        }),
        "an address-taken import needs a canonical PLT the library can find:\n{dynsyms}"
    );
}

#[test]
fn got_page_relative_loads_are_supported() {
    // R_AARCH64_LD64_GOTPAGE_LO15 is the second half of an adrp/ldr pair that
    // addresses the GOT off its own page rather than the symbol's. GCC emits
    // it for ordinary GOT access — nothing exotic, and nothing to do with TLS
    // — and Bald refused it as "not yet supported", which took out a fifth of
    // the aarch64 cases the TLS fuzzer generated. Clang prefers TLSDESC here,
    // so the object comes from the cross GCC, and the test asserts the
    // relocation is present before asserting the link.
    let cc = "aarch64-linux-gnu-gcc";
    if Command::new(cc).arg("--version").output().is_err() {
        eprintln!("skipping: no aarch64 cross toolchain");
        return;
    }
    let t = A::new();
    let src = t.path("gotpage.c");
    std::fs::write(
        &src,
        "#include <pthread.h>\n\
         __thread int t1 = 3, t2 = 4;\n\
         extern int helper(void);\n\
         static void *w(void *p) { t1 += (long)p; t2 += (long)p;\n\
           return (void *)(long)(t1 + t2 + helper()); }\n\
         int main(void) { pthread_t th; void *r;\n\
           pthread_create(&th, 0, w, (void *)1L); pthread_join(th, &r);\n\
           return (long)r == 19 ? 0 : 1; }\n",
    )
    .unwrap();
    let helper = t.path("helper.c");
    std::fs::write(&helper, "int helper(void) { return 10; }\n").unwrap();
    let obj = t.path("gotpage.o");
    assert!(
        Command::new(cc)
            .args(["-O1", "-fpie", "-c", "-o"])
            .arg(&obj)
            .arg(&src)
            .output()
            .unwrap()
            .status
            .success()
    );
    let relocs = Command::new(readelf())
        .args(["-rW"])
        .arg(&obj)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&relocs.stdout);
    if !text.contains("R_AARCH64_LD64_GOTPAGE_LO15") {
        eprintln!("skipping: this compiler does not emit LD64_GOTPAGE_LO15");
        return;
    }

    let driver = t.path("driver");
    std::fs::create_dir_all(&driver).unwrap();
    make_file_link(env!("CARGO_BIN_EXE_bald"), driver.join("ld")).unwrap();
    let exe = t.path("gotpage.elf");
    let out = cross_link_command(cc)
        .arg(format!("-B{}", driver.display()))
        .args(["-O1", "-fpie", "-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg(&helper)
        .arg("-lpthread")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "an ordinary GOT-page load must link:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--execute-only`: on aarch64 the hardware honours a segment that is
/// executable and not readable, so the linker's job is to stop code sharing
/// a segment with anything that has to be read — the ELF headers included.
#[test]
fn execute_only_leaves_the_text_segment_unreadable() {
    if !tools() {
        eprintln!("skipping: no clang/llvm tools");
        return;
    }
    let a = A::new();
    // A note keeps the headers company in the first, readable segment —
    // which is how every real aarch64 object arrives (gcc and clang both
    // emit .note.gnu.property for branch protection).
    let obj = a.cc(
        "xo.c",
        r#"
__asm__(".section .note.tag,\"a\",@note\n.long 0\n.long 0\n.long 1\n.text\n");
static const char msg[] = "hi";
int value(void) { return msg[0]; }
void _start(void) { __asm__ volatile("mov x8, #93\n mov x0, #0\n svc #0"); __builtin_unreachable(); }
"#,
    );
    let exe = a.path("xo");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--execute-only", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let segments = Command::new(readelf())
        .args(["-l", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&segments.stdout);
    let loads: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with("LOAD"))
        .collect();
    // The headers stay readable; the code does not.
    assert!(
        loads.first().is_some_and(|l| l.contains(" R ")),
        "first LOAD is not readable:\n{text}"
    );
    let exec: Vec<&&str> = loads.iter().filter(|l| l.contains("E ")).collect();
    assert!(!exec.is_empty(), "no executable segment:\n{text}");
    for load in exec {
        assert!(
            !load.contains("R E"),
            "executable segment is still readable:\n{load}"
        );
    }
}

/// The same option on any other target is a lie — the permission bit exists
/// but nothing enforces it — so it is refused there, as lld refuses it.
#[test]
fn execute_only_is_refused_where_nothing_enforces_it() {
    if !tools() {
        eprintln!("skipping: no clang/llvm tools");
        return;
    }
    let a = A::new();
    let src = a.path("xo2.c");
    std::fs::write(&src, "void _start(void){}\n").unwrap();
    let obj = src.with_extension("o");
    let cc = Command::new("clang")
        .args(["-target", "x86_64-linux-gnu", "-ffreestanding", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    if !cc.status.success() {
        eprintln!("skipping: no x86-64 target in this clang");
        return;
    }
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--execute-only", "-e", "_start", "-o"])
        .arg(a.path("xo2"))
        .arg(&obj)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("aarch64"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--android-memtag-mode` writes the note Android's loader reads to decide
/// whether to run a program with memory tagging. The bytes are checked
/// against lld's, which is the only thing that makes such a note useful.
#[test]
fn android_memtag_note_is_the_one_the_loader_reads() {
    if !tools() {
        eprintln!("skipping: no clang/llvm tools");
        return;
    }
    let a = A::new();
    let obj = a.cc("mt.c", "void _start(void){}\n");
    let exe = a.path("mt");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "--android-memtag-mode=sync",
            "--android-memtag-heap",
            "--android-memtag-stack",
            "-e",
            "_start",
            "-o",
        ])
        .arg(&exe)
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dump = Command::new(readelf())
        .args(["-x", ".note.android.memtag", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let dump = String::from_utf8_lossy(&dump.stdout);
    // namesz 8, descsz 4, type 4, "Android\0", then mode 2 (sync) | heap
    // (1<<2) | stack (1<<3) = 0x0e.
    assert!(
        dump.contains("08000000 04000000 04000000 416e6472"),
        "{dump}"
    );
    assert!(dump.contains("6f696400 0e000000"), "{dump}");

    // The note is allocated and inside a PT_NOTE, or the loader never sees
    // it.
    let segments = Command::new(readelf())
        .args(["-l", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let segments = String::from_utf8_lossy(&segments.stdout);
    assert!(segments.contains("NOTE"), "{segments}");
}

/// An `adrp`/`ldr` GOT load of an address fixed relative to the code becomes
/// `adrp`/`add`, as lld and mold do: no slot, no load. A target the loader
/// may preempt, an absolute value, or one with a pair whose load does not
/// reuse the `adrp` register keeps its slot, for every reference.
#[test]
fn got_loads_of_image_addresses_relax_to_adrp_add() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let src = t.path("relax.s");
    std::fs::write(
        &src,
        ".text\n.globl _start\n_start:\n\
         adrp x0, :got:hidden_data\nldr x0, [x0, :got_lo12:hidden_data]\n\
         adrp x1, :got:exported\nldr x1, [x1, :got_lo12:exported]\n\
         adrp x2, :got:other\nldr x3, [x2, :got_lo12:other]\n\
         adrp x4, :got:abs_sym\nldr x4, [x4, :got_lo12:abs_sym]\nret\n\
         .data\n.globl hidden_data\n.hidden hidden_data\nhidden_data: .quad 1\n\
         .globl exported\nexported: .quad 2\n.globl other\n.hidden other\nother: .quad 3\n",
    )
    .unwrap();
    let obj = t.path("relax.o");
    let out = Command::new("clang")
        .args(["-target", "aarch64-linux-gnu", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let word = |image: &std::path::Path, va: u64| {
        let bytes = bald_test_support_base::elf_tools::read_at_va(image, va, 4);
        u32::from_le_bytes(bytes.try_into().unwrap())
    };
    for (kind, flags, exported_relaxes) in [
        ("static", &["-static", "-e", "_start"][..], true),
        ("pie", &["-pie", "-e", "_start"][..], true),
        ("shared", &["-shared"][..], false),
    ] {
        let image = t.path(&format!("relax-{kind}"));
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--defsym=abs_sym=0x1238"])
            .args(flags)
            .arg("-o")
            .arg(&image)
            .arg(&obj)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{kind}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let start = sym_addr(&image, "_start");
        let relaxed_to = |pair: u64, register: u32| {
            let (adrp, second) = (
                word(&image, start + pair * 8),
                word(&image, start + pair * 8 + 4),
            );
            let immediate = (((adrp >> 5) & 0x7ffff) << 2 | (adrp >> 29) & 3) as i64;
            let page =
                ((start + pair * 8) & !0xfff).wrapping_add_signed((immediate << 43 >> 43) << 12);
            (second & 0xffc0_0000 == 0x9100_0000).then(|| {
                assert_eq!(
                    second & 0x3ff,
                    register << 5 | register,
                    "{kind}: add registers"
                );
                page + u64::from((second >> 10) & 0xfff)
            })
        };
        assert_eq!(
            relaxed_to(0, 0),
            Some(sym_addr(&image, "hidden_data")),
            "{kind}"
        );
        let exported = relaxed_to(1, 1);
        if exported_relaxes {
            assert_eq!(exported, Some(sym_addr(&image, "exported")), "{kind}");
        } else {
            assert_eq!(
                exported, None,
                "{kind}: a preemptible export keeps its slot"
            );
        }
        assert_eq!(
            relaxed_to(2, 3),
            None,
            "{kind}: the load uses another register"
        );
        assert_eq!(
            relaxed_to(3, 4),
            None,
            "{kind}: an absolute symbol keeps its slot"
        );
    }
}

#[test]
fn aarch64_build_attributes_are_not_merged_as_arm_or_riscv_attributes() {
    // Clang 20+ gives AArch64 objects a `.ARM.attributes` section in the
    // aeabi_feature_and_bits format (these are Chromium's bytes). Routing it
    // to the 32-bit ARM/RISC-V merger failed every such link.
    if !tools() {
        eprintln!("skipping: clang unavailable");
        return;
    }
    let t = A::new();
    let obj = t.cc(
        "attrs.s",
        r#"
.section .ARM.attributes,"",@0x70000003
.byte 0x41, 0x23, 0, 0, 0
.asciz "aeabi_feature_and_bits"
.byte 1, 0, 0, 1, 1, 1, 2, 1
.text
.globl _start
_start: ret
"#,
    );
    let (exe, out) = t.link_bald("attrs.elf", "_start", &[&obj]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sections = Command::new(readelf()).arg("-SW").arg(&exe).output().unwrap();
    assert!(String::from_utf8_lossy(&sections.stdout).contains(".ARM.attributes"));
}
