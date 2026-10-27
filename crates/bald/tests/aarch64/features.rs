//! AArch64 ELF feature tests.

use bald_test_support_base::elf_tools::{
    AARCH64_PIC, bald_ok, clang_object, read_at_va, readelf_stdout, sym_addr, sym_addr_opt,
};
use bald_test_support_base::fs::make_file_link;
use bald_test_support_elf::aarch64::{A, tools};
use bald_test_support_lld::{Flavor, reference_lld};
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
    let o = clang_object(
        &t.path("icf.c"),
        r"
extern int ext(int);
extern int ext2(int);
__attribute__((noinline)) int call_a(int x){ return ext(x) + 5; }
__attribute__((noinline)) int call_b(int x){ return ext(x) + 5; }
__attribute__((noinline)) int call_c(int x){ return ext2(x) + 5; }
int leaf_a(int x){ return x*7+3; }
int leaf_b(int x){ return x*7+3; }
int leaf_d(int x){ return x*9+1; }
int use(int x){ return call_a(x)+call_b(x)+call_c(x)+leaf_a(x)+leaf_b(x)+leaf_d(x); }
",
        &[
            "-target",
            "aarch64-linux-gnu",
            "-O1",
            "-ffunction-sections",
            "-fpic",
        ],
    );
    let so = t.path("icf.so");
    bald_ok(&so, &["-shared", "--icf=all"], &[&o]);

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

    // Folded copies leave .symtab: exactly one name per folded pair stays,
    // and functions that stay distinct keep different addresses.
    let a = |n: &str| sym_addr_opt(&so, n);
    let survivor = |x: &str, y: &str, what: &str| match (a(x), a(y)) {
        (Some(addr), None) | (None, Some(addr)) => addr,
        other => panic!("{what}: {x}/{y} -> {other:x?}"),
    };
    let kept = |n: &str| a(n).unwrap_or_else(|| panic!("unfolded {n} lost its name"));
    // Same body + same call target fold; different call target stays.
    let call = survivor(
        "call_a",
        "call_b",
        "identical CALL26 functions did not fold",
    );
    assert_ne!(
        call,
        kept("call_c"),
        "different-target functions wrongly folded"
    );
    // Leaf twins fold; distinct leaf stays.
    let leaf = survivor("leaf_a", "leaf_b", "identical leaves did not fold");
    assert_ne!(leaf, kept("leaf_d"), "distinct leaf wrongly folded");
}

#[test]
fn non_pic_reference_to_an_import_gets_a_plt_entry_and_a_copy() {
    // adrp/add builds an imported symbol's address inside the executable's
    // own image, so the linker owes it one: a canonical PLT for a function, a
    // copy relocation for data, as GNU ld emits.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let libo = clang_object(
        &t.path("lib.c"),
        "int f(void){ return 5; }\nint shared_data = 7;\n",
        AARCH64_PIC,
    );
    let so = t.path("libimp.so");
    assert!(
        reference_lld(Flavor::LdLld)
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
    bald_ok(&exe, &["--no-pie", "-e", "_start"], &[&cli, &so]);
    let relocs = readelf_stdout(&["-rW"], &exe);
    assert!(
        relocs.contains("R_AARCH64_COPY") && relocs.contains("shared_data"),
        "a non-PIC write to imported data needs a copy relocation:\n{relocs}"
    );
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &exe);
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
    // addresses the GOT off its own page rather than the symbol's; GCC emits
    // it for ordinary GOT access. Clang prefers TLSDESC here, so the object
    // comes from the cross GCC, and the relocation must be present first.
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
    let text = readelf_stdout(&["-rW"], &obj);
    if !text.contains("R_AARCH64_LD64_GOTPAGE_LO15") {
        eprintln!("skipping: this compiler does not emit LD64_GOTPAGE_LO15");
        return;
    }

    let driver = t.path("driver");
    std::fs::create_dir_all(&driver).unwrap();
    make_file_link(env!("CARGO_BIN_EXE_bald"), driver.join("ld")).unwrap();
    let exe = t.path("gotpage.elf");
    let out = Command::new(cc)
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
    bald_ok(&exe, &["--execute-only", "-e", "_start"], &[&obj]);
    let text = readelf_stdout(&["-l", "-W"], &exe);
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
    let memtag = [
        "--android-memtag-mode=sync",
        "--android-memtag-heap",
        "--android-memtag-stack",
        "-e",
        "_start",
    ];
    bald_ok(&exe, &memtag, &[&obj]);
    let dump = readelf_stdout(&["-x", ".note.android.memtag", "-W"], &exe);
    // namesz 8, descsz 4, type 4, "Android\0", then mode 2 (sync) | heap
    // (1<<2) | stack (1<<3) = 0x0e.
    assert!(
        dump.contains("08000000 04000000 04000000 416e6472"),
        "{dump}"
    );
    assert!(dump.contains("6f696400 0e000000"), "{dump}");

    // The note is allocated and inside a PT_NOTE, or the loader never sees
    // it.
    let segments = readelf_stdout(&["-l", "-W"], &exe);
    assert!(segments.contains("NOTE"), "{segments}");
}

/// LLD 23 spells memory tagging `-z memtag-mode=`, `-z memtag-heap`,
/// `-z memtag-stack` and `--android-memtag-note`: the mode alone gives a
/// dynamic AArch64 output DT_AARCH64_MEMTAG_MODE/HEAP/STACK, the note needs
/// `--android-memtag-note` and comes before the package-metadata note, and
/// with no mode the switches are warned no-ops. Bald as ld.lld must agree.
/// (LLD 23 crashes writing a dynamic executable's tags, so dynamic outputs
/// here are shared libraries.)
#[test]
fn lld_memtag_spellings_match_lld() {
    if !tools() {
        eprintln!("skipping: no clang/llvm tools");
        return;
    }
    let a = A::new();
    let obj = a.cc("mt.c", "void _start(void){}\n");
    let driver = a.path("driver");
    std::fs::create_dir_all(&driver).unwrap();
    make_file_link(env!("CARGO_BIN_EXE_bald"), driver.join("ld.lld")).unwrap();
    let link = |lld: bool, out: &str, flags: &[&str]| {
        let mut command = if lld {
            reference_lld(Flavor::LdLld)
        } else {
            let mut command = Command::new(driver.join("ld.lld"));
            command.env("BALD_CACHE", "off").arg("--no-fork");
            command
        };
        let out = command
            .args(["-e", "_start", "-o"])
            .arg(a.path(out))
            .args(flags)
            .arg(&obj)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).replace("bald:", "ld.lld:");
        (out.status.success(), stderr)
    };
    let notes = |out: &str| -> (Vec<String>, String, String) {
        let path = a.path(out);
        let sections = readelf_stdout(&["-SW"], &path);
        let names = sections
            .lines()
            .filter(|line| line.contains(" NOTE "))
            .filter_map(|line| line.split_whitespace().find(|w| w.starts_with(".note")))
            .map(str::to_owned)
            .collect();
        let memtag = if sections.contains(".note.android.memtag") {
            readelf_stdout(&["-x", ".note.android.memtag", "-W"], &path)
                .lines()
                .filter(|line| line.trim_start().starts_with("0x"))
                .flat_map(|line| line.split_whitespace().skip(1).take(4))
                .filter(|word| word.len() == 8 && word.bytes().all(|b| b.is_ascii_hexdigit()))
                .collect()
        } else {
            String::new()
        };
        let tags = readelf_stdout(&["-dW"], &path)
            .lines()
            .filter(|line| line.contains("0x000000007000000"))
            .map(|line| {
                let words: Vec<_> = line.split_whitespace().collect();
                format!("{} {}\n", words[0], words[words.len() - 1])
            })
            .collect();
        (names, memtag, tags)
    };
    for flags in [
        &["-z", "memtag-mode=sync"][..],
        &["-z", "memtag-mode=sync", "--android-memtag-note"],
        &[
            "-z",
            "memtag-mode=async",
            "-z",
            "memtag-heap",
            "-z",
            "memtag-stack",
            "--android-memtag-note",
            "--package-metadata=abc",
            "--build-id=0x0102",
        ],
        &["-z", "memtag-mode=sync", "-z", "memtag-mode=none"],
        &[
            "-z",
            "memtag-heap",
            "-z",
            "memtag-stack",
            "--android-memtag-note",
        ],
        &["-shared", "-z", "memtag-mode=sync", "-z", "memtag-heap"],
        &[
            "-shared",
            "-z",
            "memtag-mode=async",
            "-z",
            "memtag-stack",
            "--android-memtag-note",
            "--package-metadata=abc",
        ],
        &["-z", "memtag-mode=bogus"],
    ] {
        let lld = link(true, "lld", flags);
        let bald = link(false, "bald", flags);
        if lld.0 {
            assert_eq!(bald, lld, "{flags:?}");
            assert_eq!(notes("bald"), notes("lld"), "{flags:?}");
        } else {
            assert!(!bald.0, "{flags:?}: {}", bald.1);
            assert!(
                bald.1.contains("unknown -z memtag-mode= value: bogus"),
                "{}",
                bald.1
            );
        }
    }
    // GNU ld 2.44 has no such keyword.
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "_start", "-z", "memtag-mode=sync", "-o"])
        .arg(a.path("gnu"))
        .arg(&obj)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("-z memtag-mode=sync ignored"), "{stderr}");
    assert!(!readelf_stdout(&["-SW"], &a.path("gnu")).contains("memtag"));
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
    let obj = clang_object(
        &t.path("relax.s"),
        ".text\n.globl _start\n_start:\n\
         adrp x0, :got:hidden_data\nldr x0, [x0, :got_lo12:hidden_data]\n\
         adrp x1, :got:exported\nldr x1, [x1, :got_lo12:exported]\n\
         adrp x2, :got:other\nldr x3, [x2, :got_lo12:other]\n\
         adrp x4, :got:abs_sym\nldr x4, [x4, :got_lo12:abs_sym]\nret\n\
         .data\n.globl hidden_data\n.hidden hidden_data\nhidden_data: .quad 1\n\
         .globl exported\nexported: .quad 2\n.globl other\n.hidden other\nother: .quad 3\n",
        &["-target", "aarch64-linux-gnu"],
    );
    let word = |image: &std::path::Path, va: u64| {
        let bytes = read_at_va(image, va, 4);
        u32::from_le_bytes(bytes.try_into().unwrap())
    };
    for (kind, flags, exported_relaxes) in [
        ("static", &["-static", "-e", "_start"][..], true),
        ("pie", &["-pie", "-e", "_start"][..], true),
        ("shared", &["-shared"][..], false),
    ] {
        let image = t.path(&format!("relax-{kind}"));
        bald_ok(
            &image,
            &[&["--defsym=abs_sym=0x1238"], flags].concat(),
            &[&obj],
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
    // aeabi_feature_and_bits format (these are Chromium's bytes), which is not
    // the 32-bit ARM/RISC-V attribute format.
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
    assert!(readelf_stdout(&["-SW"], &exe).contains(".ARM.attributes"));
}
