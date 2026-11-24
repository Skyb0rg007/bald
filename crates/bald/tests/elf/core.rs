#![cfg(not(windows))]

//! ELF end-to-end tests: core.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::{available, read_at_va, readelf, readelf_stdout, sym_addr};
use bald_test_support_elf::elf_fixtures::{EXIT_HELPERS, PIC, PLAIN};
use bald_test_support_elf::elf_harness::{plain_with, readelf_ok, write_file, x86_64_host};
use std::path::Path;
use std::process::Command;

/// The size of `.got`, or 0 when there is none.
fn got_size(exe: &Path) -> u64 {
    readelf_ok(&["-S", "-W"], exe)
        .lines()
        .find_map(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            let name = words.iter().position(|word| *word == ".got")?;
            u64::from_str_radix(words.get(name + 4)?, 16).ok()
        })
        .unwrap_or(0)
}

/// Archive `member` alone into `archive`, off the link line.
fn ar_rcs(archive: &Path, member: &Path) {
    output_ok(Command::new("ar").arg("rcs").arg(archive).arg(member), "ar");
}

#[test]
fn discard_all_omits_local_symbols_but_keeps_the_symbol_table() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "locals.s",
        ".text\n.globl _start\n_start:\n mov $60,%eax\n xor %edi,%edi\n syscall\n\
         .type named_local,@function\nnamed_local:\n ret\n\
         .data\n.quad named_local\n",
        &[],
    );

    let ordinary = t.link_ok(&[]);
    let ordinary_symbols = readelf_stdout(&["-Ws"], &ordinary);
    assert!(ordinary_symbols.contains("named_local"), "{ordinary_symbols}");

    let discarded = t.link_ok(&["-x"]);
    let discarded_symbols = readelf_ok(&["-Ws"], &discarded);
    assert!(!discarded_symbols.contains("named_local"), "{discarded_symbols}");
    assert!(discarded_symbols.contains("_start"), "{discarded_symbols}");
    assert!(discarded_symbols.contains(".symtab"), "{discarded_symbols}");

    // Retained relocations still need local STT_SECTION records even though
    // ordinary locals are gone.
    let emitted = t.link_ok(&["-x", "--emit-relocs"]);
    readelf_ok(&["-rW"], &emitted);

    // GNU retains the reduced table that emitted relocations require.
    // The LLD personality rejects the pair in the argument regressions.
    for strip in ["-s", "--strip-all"] {
        let emitted = t.link_ok(&["-q", strip]);
        readelf_ok(&["-rW"], &emitted);
    }
    t.link_ok(&["-r", "-q", "-s"]);
}

/// A kept record naming an empty section (crtstuff's `.tm_clone_table`)
/// keeps that section's header for its symbol, as GNU ld does, rather than
/// pointing at no symbol at all.
#[test]
fn emitted_relocations_into_an_empty_section_name_it() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "empty.s",
        ".section .tm_clone_table,\"aw\",@progbits\n.Ltable:\n\
         .text\n.globl _start\n_start:\n lea .Ltable(%rip), %rdi\n\
         mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    let exe = t.link_ok(&["-q"]);
    let relocs = readelf_ok(&["-rW"], &exe);
    let record =
        relocs.lines().find(|line| line.contains("R_X86_64_PC32")).unwrap_or_else(|| panic!("no kept PC32:\n{relocs}"));
    assert!(record.contains(".tm_clone_table"), "{relocs}");
    assert!(readelf_ok(&["-SW"], &exe).contains(".tm_clone_table"));
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn c_code_with_data_rodata_and_bss() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
long write(int fd, const void *buf, unsigned long n) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(1), "D"(fd), "S"(buf), "d"(n)
                     : "rcx", "r11", "memory");
    return ret;
}
void exit(int code) {
    __asm__ volatile("syscall" :: "a"(60), "D"(code));
    __builtin_unreachable();
}
const char msg[] = "hello from bald\n";   /* .rodata */
int initialized = 40;                     /* .data */
int zeroed[1000];                         /* .bss */
void _start(void) {
    zeroed[123] = 2;
    write(1, msg, sizeof(msg) - 1);
    exit(initialized + zeroed[123]);
}
"#,
        PLAIN,
    );
    let exe = t.link_ok(&[]);
    let out = run(&exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello from bald\n");
    assert_eq!(out.status.code(), Some(42));
}

#[test]
fn multiple_files_cross_references() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.c",
        r#"
extern int add(int, int);
extern int base_value;
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(add(base_value, 7)); }
"#,
        PLAIN,
    );
    t.compile("b.c", "extern int base_value; int add(int a, int b) { return a + b + base_value; }", PLAIN);
    t.compile("c.c", "int base_value = 10;", PLAIN);
    let exe = t.link_ok(&[]);
    // 10 + 7 + 10 = 27
    assert_eq!(run(&exe).status.code(), Some(27));
}

#[test]
fn pic_objects_with_got_relaxation() {
    if !x86_64_host() {
        return;
    }
    // Default modern codegen: extern data via REX_GOTPCRELX (relaxed to lea),
    // extern calls via PLT32 (resolved to direct calls).
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
extern int shared_counter;
extern int bump(void);
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) {
    bump();
    bump();
    exit(shared_counter);
}
"#,
        PIC,
    );
    t.compile("counter.c", "int shared_counter = 5; int bump(void) { return ++shared_counter; }", PIC);
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(7));
}

#[test]
fn legacy_gotpcrel_local_relaxation() {
    if !x86_64_host() {
        return;
    }
    // Rust emits plain GOTPCREL for -fno-plt calls and address loads; a local
    // definition needs no GOT slot. -mrelax-relocations=no keeps GNU as from
    // upgrading these to GOTPCRELX.
    let mut t = TestDir::new();
    let obj = t.compile(
        "legacy-got.s",
        r"
    .globl _start
    .text
_start:
    call *local_fn@GOTPCREL(%rip)
    mov %eax, %edi
    mov local_data@GOTPCREL(%rip), %rax
    add (%rax), %edi
    mov $60, %eax
    syscall

    .globl local_fn
local_fn:
    mov $9, %eax
    ret

    .data
    .globl local_data
local_data:
    .long 24
",
        &["-Wa,-mrelax-relocations=no"],
    );
    assert!(
        readelf_stdout(&["-r", "-W"], &obj).contains("R_X86_64_GOTPCREL "),
        "fixture did not contain legacy GOTPCREL"
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(33));
    assert_eq!(got_size(&exe), 0, "local legacy GOTPCREL references should not allocate GOT slots");
}

#[test]
fn legacy_gotpcrel_weak_undefined_keeps_slot() {
    if !x86_64_host() {
        return;
    }
    // A weak undefined symbol's GOT slot must remain zero. Rewriting this mov
    // to lea would produce the image base instead and defeat the null guard.
    let mut t = TestDir::new();
    t.compile(
        "legacy-weak.s",
        r"
    .weak missing
    .globl _start
    .text
_start:
    mov missing@GOTPCREL(%rip), %rax
    test %rax, %rax
    jne 1f
    mov $21, %edi
    jmp 2f
1:
    mov $99, %edi
2:
    mov $60, %eax
    syscall
",
        &["-Wa,-mrelax-relocations=no"],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(21));
}

#[test]
fn legacy_gotpcrel_data_bytes_keep_slot() {
    if !x86_64_host() {
        return;
    }
    // Plain GOTPCREL is also valid data. Even bytes that happen to look like
    // an indirect call must not be rewritten outside an executable section.
    let mut t = TestDir::new();
    t.compile(
        "legacy-data.s",
        r"
    .data
probe:
    .byte 0xff, 0x15
    .long target@GOTPCREL-4

    .globl target
target:
    .quad 0

    .text
    .globl _start
_start:
    mov $60, %eax
    xor %edi, %edi
    syscall
",
        &[],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(0));
    assert!(got_size(&exe) > 0, "legacy GOTPCREL data must retain a GOT slot");
}

/// An absolute symbol's value does not move with a position-independent
/// image, so there `mov abs@GOTPCREL(%rip)` keeps its GOT load: rewritten to
/// `lea abs(%rip)` it would add the load base. Only an executable at a fixed
/// address relaxes it, to `mov $abs`, as GNU ld does.
#[test]
fn gotpcrel_to_an_absolute_symbol_relaxes_only_at_a_fixed_address() {
    if !available("clang") || !available("llvm-nm") || !available(readelf()) {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = TestDir::new();
    let mut objects = Vec::new();
    for (name, source) in [
        ("use.s", ".text\n.globl _start\n_start:\nmovq abs_sym@GOTPCREL(%rip), %rax\nret\n"),
        ("def.s", ".globl abs_sym\nabs_sym = 0x1234\n"),
    ] {
        let src = write_file(&t, name, source);
        let obj = src.with_extension("o");
        output_ok(
            Command::new("clang").args(["-target", "x86_64-linux-gnu", "-c"]).arg(&src).arg("-o").arg(&obj),
            "clang",
        );
        objects.push(obj);
    }
    // 48 8b 05 is the GOT load; 48 c7 c0 the relaxed `mov $imm32`.
    for (flags, opcode) in [(&["-static"][..], 0xc7), (&["-pie"][..], 0x8b), (&["-shared"][..], 0x8b)] {
        let image = t.path("out");
        output_ok(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", "-e", "_start"])
                .args(flags)
                .arg("-o")
                .arg(&image)
                .args(&objects),
            "bald",
        );
        let start = sym_addr(&image, "_start");
        assert_eq!(read_at_va(&image, start + 1, 1)[0], opcode, "{flags:?}");
    }
}

/// A relaxed GOT load whose target is out of `lea`'s ±2 GiB keeps the GOT
/// load, as in lld, where bald used to refuse the link; `--no-relax` keeps
/// every one, as in GNU ld and lld.
#[test]
fn gotpcrel_relaxation_keeps_the_slot_out_of_reach() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "far.s",
        r#"
    .text
    .globl _start
_start:
    movq near@GOTPCREL(%rip), %rax
    movq (%rax), %rdi
    movq far@GOTPCREL(%rip), %rax
    addq (%rax), %rdi
    movq absy@GOTPCREL(%rip), %rax
    addq %rax, %rdi
    call *fn@GOTPCREL(%rip)
    addq %rax, %rdi
    mov $60, %eax
    syscall
fn: mov $3, %eax
    ret
    .section .rodata
near: .quad 4
    .data
far: .quad 7
    .globl absy
    .set absy, 0x10
    # A read-only section between GOT and data keeps LLD from mapping their
    # multi-gigabyte virtual gap into one enormous writable file range.
    .section .bridge,"a",@progbits
    .byte 0
"#,
        &[],
    );
    // The opcode byte of each GOT load in order (`call *` reads ff, its
    // relaxed form 67 e8).
    let opcodes = |exe: &Path| {
        let start = sym_addr(exe, "_start");
        [1, 11, 21, 31].map(|at| read_at_va(exe, start + at, 1)[0])
    };
    let check = |exe: &Path, lld: bool, far: bool, relax: bool, reference: bool| {
        assert!(
            std::fs::metadata(exe).unwrap().len() < 1024 * 1024,
            "fixture must keep its large virtual gap out of the file"
        );
        assert_eq!(run(exe).status.code(), Some(30));
        if far {
            assert!(sym_addr(exe, "far") - sym_addr(exe, "_start") > 0x8000_0000);
        }
        let expected = if !relax {
            [0x8b, 0x8b, 0x8b, 0x15]
        } else {
            let near = if lld { 0x8d } else { 0xc7 };
            // LLD keeps the absolute symbol's GOT slot; Bald can encode its
            // fitting value directly, like GNU's MOV-imm relaxation.
            [near, if far { 0x8b } else { near }, if lld && reference { 0x8b } else { 0xc7 }, 0xe8]
        };
        assert_eq!(opcodes(exe), expected, "lld={lld} far={far} relax={relax} reference={reference}");
    };
    for lld in [false, true] {
        let personality = if lld { "--personality=lld" } else { "--personality=gnu" };
        let reference = if lld {
            Some(bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld))
        } else {
            bald_test_support_elf::elf_script::system_ld_path()
        };
        for (far, relax) in [(true, true), (true, false), (false, true)] {
            // Keep .text low in both personalities: otherwise LLD can place
            // orphan code next to the high .data, hiding the reach boundary.
            let mut flags = vec![
                "--section-start=.text=0x401000",
                "--section-start=.rodata=0x402000",
                "--section-start=.got=0x403000",
                "--section-start=.bridge=0x404000",
            ];
            flags.push(if far { "--section-start=.data=0x100001000" } else { "--section-start=.data=0x405000" });
            if !relax {
                flags.push("--no-relax");
            }
            let mut bald_flags = flags.clone();
            bald_flags.extend(["--no-fork", "--threads=1", personality]);
            let exe = t.link_ok(&bald_flags);
            check(&exe, lld, far, relax, false);
            if let Some(reference) = &reference {
                let output =
                    Command::new(reference).args(&flags).args(&t.objects).arg("-o").arg(&exe).output().unwrap();
                if !output.status.success() && !lld && far && relax {
                    // GNU's relaxer may refuse a far target instead of keeping
                    // its GOT load; Bald retains that slot in either mode.
                    assert!(!output.status.success());
                    assert!(String::from_utf8_lossy(&output.stderr).contains("relink with --no-relax"));
                } else {
                    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                    check(&exe, lld, far, relax, true);
                }
            }
        }
    }
}

#[test]
fn real_got_slot_non_relaxable() {
    if !x86_64_host() {
        return;
    }
    // `add foo@GOTPCREL(%rip), %rax` cannot be relaxed to lea by our current
    // rules, so it exercises the real GOT path: the slot must contain the
    // absolute address of the symbol.
    let mut t = TestDir::new();
    t.compile(
        "got.s",
        r"
    .globl _start
    .text
_start:
    xor %rax, %rax
    addq target@GOTPCREL(%rip), %rax   # rax = &target (loaded from GOT)
    mov (%rax), %edi                   # edi = target = 33
    mov $60, %rax
    syscall

    .data
    .globl target
target:
    .long 33
",
        &[],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(33));
}

#[test]
fn weak_symbol_overridden_by_strong() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "weak.c",
        r#"
__attribute__((weak)) int value(void) { return 1; }
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(value()); }
"#,
        PLAIN,
    );
    t.compile("strong.c", "int value(void) { return 9; }", PLAIN);
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(9));
}

#[test]
fn weak_undefined_resolves_to_zero() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "weakundef.c",
        r#"
__attribute__((weak)) extern int missing;
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(&missing == 0 ? 21 : 99); }
"#,
        PLAIN,
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(21));
}

#[test]
fn common_symbols_merge() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let flags = plain_with(&["-fcommon"]);
    t.compile(
        "c1.c",
        r#"
int shared[4];   /* tentative definition */
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
extern void set(void);
void _start(void) { set(); exit(shared[2]); }
"#,
        &flags,
    );
    t.compile("c2.c", "int shared[4]; void set(void) { shared[2] = 17; }", &flags);
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(17));
}

#[test]
fn custom_entry_point() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "entry.s",
        r"
    .globl begin_here
    .text
begin_here:
    mov $60, %rax
    mov $5, %rdi
    syscall
",
        &[],
    );
    let exe = t.link_ok(&["-e", "begin_here"]);
    assert_eq!(run(&exe).status.code(), Some(5));
}

#[test]
fn linker_defined_symbols() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "linkdef.c",
        r#"
extern char __bss_start[], _end[], __ehdr_start[];
int big[4096];
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) {
    /* ELF magic at __ehdr_start, and .bss covers `big` */
    int ok = __ehdr_start[1] == 'E' && __ehdr_start[2] == 'L' && __ehdr_start[3] == 'F';
    long bss_size = _end - __bss_start;
    ok = ok && bss_size >= (long)sizeof(big);
    exit(ok ? 11 : 99);
}
"#,
        PLAIN,
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(11));
}

#[test]
fn undefined_symbol_is_an_error() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("undef.c", "extern int nowhere(void); void _start(void) { nowhere(); }", PLAIN);
    let (_, out) = t.link(&[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("undefined reference") && stderr.contains("nowhere"), "unexpected error output: {stderr}");
}

#[test]
fn duplicate_symbol_is_an_error() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("d1.c", "int clash(void) { return 1; } void _start(void) {}", PLAIN);
    t.compile("d2.c", "int clash(void) { return 2; }", PLAIN);
    let (_, out) = t.link(&[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("duplicate symbol") && stderr.contains("clash"), "unexpected error output: {stderr}");
}

#[test]
fn many_objects_stress() {
    if !x86_64_host() {
        return;
    }
    // 60 objects with cross-file calls and data references; catches layout
    // and offset bugs that small tests miss.
    let mut t = TestDir::new();
    let n = 60;
    for i in 0..n {
        let next_decl = if i + 1 < n { format!("extern int step{}(int);", i + 1) } else { String::new() };
        let body =
            if i + 1 < n { format!("return step{}(x + val{});", i + 1, i) } else { format!("return x + val{i};") };
        t.compile(&format!("s{i}.c"), &format!("{next_decl}\nint val{i} = 1;\nint step{i}(int x) {{ {body} }}"), PLAIN);
    }
    t.compile(
        "main.c",
        r#"
extern int step0(int);
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(step0(0)); }
"#,
        PLAIN,
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(60));
}

#[test]
fn archive_basic_extraction() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int lib_fn(int); void _start(void) {{ exit(lib_fn(4)); }}"),
        PLAIN,
    );
    let a = t.obj("a.c", "extern int helper(int); int lib_fn(int x) { return helper(x) + 1; }", PLAIN);
    let b = t.obj("b.c", "int helper(int x) { return x * 10; }", PLAIN);
    t.archive("libtest.a", &[&a, &b], "rcs");
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(41));
}

#[test]
fn archive_members_are_lazy() {
    if !x86_64_host() {
        return;
    }
    // The unused member defines `_start` too — a duplicate-symbol error if it
    // were extracted. Lazy semantics must leave it alone.
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int wanted(void); void _start(void) {{ exit(wanted()); }}"),
        PLAIN,
    );
    let used = t.obj("used.c", "int wanted(void) { return 8; }", PLAIN);
    let unused = t.obj("unused.c", "void _start(void) {} int unrelated(void) { return 1; }", PLAIN);
    t.archive("liblazy.a", &[&used, &unused], "rcs");
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(8));
}

#[test]
fn huge_archive_keeps_raw_members_lazy() {
    if !x86_64_host() {
        return;
    }
    // Archives this large stay in compact RawInput form through reachability;
    // exactly one of the 8192 members may be materialized.
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int wanted(void); void _start(void) {{ exit(wanted()); }}"),
        PLAIN,
    );
    let member = t.obj("only.c", "int wanted(void) { return 29; }", PLAIN);
    let members = vec![member.as_path(); 8_192];
    let archive = t.archive("libhuge.a", &members, "qcs");
    let report = t.path("archive-stats.txt");
    let report_arg = format!("--print-archive-stats={}", report.display());
    let exe = t.link_ok(&[&report_arg]);

    assert_eq!(run(&exe).status.code(), Some(29));
    assert_eq!(
        std::fs::read_to_string(report).unwrap(),
        format!("members\textracted\tarchive\n8192\t1\t{}\n", archive.display())
    );
}

/// `-t` names each input as GNU ld 2.42 does: an archive once by its own
/// name, and under `-t -t` each member it extracted as `(archive)member`.
#[test]
fn trace_names_inputs_and_extracted_members() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int wanted(void); void _start(void) {{ exit(wanted()); }}"),
        PLAIN,
    );
    let unused = t.obj("unused.c", "int unrelated(void) { return 1; }", PLAIN);
    let used = t.obj("used.c", "int wanted(void) { return 8; }", PLAIN);
    let archive = t.archive("liblazy.a", &[&unused, &used], "rcs");
    let (main, archive) = (main.display(), archive.display());
    for (flags, expected) in [
        (&["-t"][..], format!("{main}\n{archive}\n")),
        (&["--trace", "-t"], format!("{main}\n{archive}\n({archive})used.o\n")),
        (&["-t", "-t", "--whole-archive"], format!("{main}\n{archive}\n({archive})unused.o\n({archive})used.o\n")),
    ] {
        let (_, output) = t.link(flags);
        assert!(output.status.success(), "{flags:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected, "{flags:?}");
    }
}

#[test]
fn archive_circular_deps_without_groups() {
    if !x86_64_host() {
        return;
    }
    // memberA needs memberB and vice versa, split across two archives listed
    // once each. GNU ld needs --start-group for this; the fixpoint doesn't.
    let mut t = TestDir::new();
    t.compile("main.c", &format!("{EXIT_HELPERS} extern int ping(int); void _start(void) {{ exit(ping(3)); }}"), PLAIN);
    let ping = t.obj("ping.c", "extern int pong(int); int ping(int x) { return x <= 0 ? 0 : 1 + pong(x - 1); }", PLAIN);
    let pong = t.obj("pong.c", "extern int ping(int); int pong(int x) { return x <= 0 ? 0 : 1 + ping(x - 1); }", PLAIN);
    t.archive("libping.a", &[&ping], "rcs");
    t.archive("libpong.a", &[&pong], "rcs");
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(3));
}

#[test]
fn library_search_with_dash_l() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int from_lib(void); void _start(void) {{ exit(from_lib()); }}"),
        PLAIN,
    );
    let m = t.obj("m.c", "int from_lib(void) { return 23; }", PLAIN);
    let lib = t.path("libm23.a");
    ar_rcs(&lib, &m);
    let dir = t.dir.path().to_str().unwrap().to_string();
    let exe = t.link_ok(&["-L", &dir, "-lm23"]);
    assert_eq!(run(&exe).status.code(), Some(23));
}

#[test]
fn sysroot_expands_marked_library_search_paths() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int rooted(void); void _start(void) {{ exit(rooted()); }}"),
        PLAIN,
    );
    let member = t.obj("rooted.c", "int rooted(void) { return 31; }", PLAIN);
    let sysroot = t.path("sdk");
    let libdir = sysroot.join("usr/lib");
    std::fs::create_dir_all(&libdir).unwrap();
    let archive = libdir.join("librooted.a");
    ar_rcs(&archive, &member);

    let root_arg = format!("--sysroot={}", sysroot.display());
    let exe = t.link_ok(&[&root_arg, "-L=/usr/lib", "-lrooted"]);
    assert_eq!(run(&exe).status.code(), Some(31));
}

#[test]
fn missing_library_is_an_error() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("main.c", &format!("{EXIT_HELPERS} void _start(void) {{ exit(0); }}"), PLAIN);
    let dir = t.dir.path().to_str().unwrap().to_string();
    let (_, out) = t.link(&["-L", &dir, "-lnothere"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("-lnothere"), "unexpected error: {stderr}");
}

#[test]
fn thin_archive() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int thin_fn(void); void _start(void) {{ exit(thin_fn()); }}"),
        PLAIN,
    );
    let m = t.obj("thin_member.c", "int thin_fn(void) { return 29; }", PLAIN);
    t.archive("libthin.a", &[&m], "rcsT");
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(29));
}

#[test]
fn weak_definition_prevents_extraction() {
    if !x86_64_host() {
        return;
    }
    // A weak definition in an eager object satisfies references; the archive
    // member with the strong definition must NOT be pulled in.
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS}
__attribute__((weak)) int value(void) {{ return 6; }}
void _start(void) {{ exit(value()); }}"
        ),
        PLAIN,
    );
    let strong = t.obj(
        "strong.c",
        // Poison pill: extracting this member would also redefine _start.
        "int value(void) { return 66; } void _start(void) {}",
        PLAIN,
    );
    t.archive("libweak.a", &[&strong], "rcs");
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(6));
}

/// Objects that reference `bar` before `foo`, for archive-order tests: the
/// first object's reference is queued first.
fn bar_then_foo_objects(t: &mut TestDir) {
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS} extern int bar(void); extern int use_foo(void);
void _start(void) {{ exit(bar() + use_foo()); }}"
        ),
        PLAIN,
    );
    t.compile("use_foo.c", "extern int foo(void); int use_foo(void) { return foo(); }", PLAIN);
}

#[test]
fn earlier_archive_strong_definition_beats_later_weak_member() {
    if !x86_64_host() {
        return;
    }
    // `bar` extracts a member of the later archive that defines `foo`
    // weakly. GNU ld and lld still extract the earlier archive's strong
    // `foo` for the reference queued before that member arrived.
    let mut t = TestDir::new();
    bar_then_foo_objects(&mut t);
    let strong = t.obj("foo3.c", "int foo(void) { return 3; }", PLAIN);
    let weak =
        t.obj("foobarw.c", "__attribute__((weak)) int foo(void) { return 2; } int bar(void) { return 20; }", PLAIN);
    t.archive("libf3.a", &[&strong], "rcs");
    t.archive("libfbw.a", &[&weak], "rcs");
    assert_eq!(run(&t.link_ok(&[])).status.code(), Some(23));

    // In one archive, the strong member comes first too.
    let mut t = TestDir::new();
    bar_then_foo_objects(&mut t);
    let strong = t.obj("foo3.c", "int foo(void) { return 3; }", PLAIN);
    let weak =
        t.obj("foobarw.c", "__attribute__((weak)) int foo(void) { return 2; } int bar(void) { return 20; }", PLAIN);
    t.archive("libone.a", &[&strong, &weak], "rcs");
    assert_eq!(run(&t.link_ok(&[])).status.code(), Some(23));

    // The weak member's archive first: it provides `foo`, as in GNU ld.
    let mut t = TestDir::new();
    bar_then_foo_objects(&mut t);
    let weak =
        t.obj("foobarw.c", "__attribute__((weak)) int foo(void) { return 2; } int bar(void) { return 20; }", PLAIN);
    let strong = t.obj("foo3.c", "int foo(void) { return 3; }", PLAIN);
    t.archive("libfbw.a", &[&weak], "rcs");
    t.archive("libf3.a", &[&strong], "rcs");
    assert_eq!(run(&t.link_ok(&[])).status.code(), Some(22));
}

#[test]
fn archive_members_defining_one_symbol_strongly_collide() {
    if !x86_64_host() {
        return;
    }
    // `foo` extracts libf3.a's member and `bar` libfb.a's, which defines
    // `foo` again: GNU ld and lld report the duplicate.
    let mut t = TestDir::new();
    bar_then_foo_objects(&mut t);
    let foo = t.obj("foo3.c", "int foo(void) { return 3; }", PLAIN);
    let both = t.obj("foobar2.c", "int foo(void) { return 2; } int bar(void) { return 20; }", PLAIN);
    t.archive("libf3.a", &[&foo], "rcs");
    t.archive("libfb.a", &[&both], "rcs");
    let (_, out) = t.link(&[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "linked a duplicate foo");
    assert!(stderr.contains("duplicate symbol: foo"), "unexpected error: {stderr}");
}

#[test]
fn entry_and_defsym_names_extract_archive_members() {
    if !x86_64_host() {
        return;
    }
    // GNU ld and lld enter the entry symbol and the names --defsym reads as
    // undefined, so archive members that define them are extracted.
    let mut t = TestDir::new();
    t.compile("main.c", "int unrelated;", PLAIN);
    let entry = t.obj("entry.c", &format!("{EXIT_HELPERS} void my_entry(void) {{ exit(7); }}"), PLAIN);
    let alias = t.obj("alias.c", "int alias_target(void) { return 1; }", PLAIN);
    let expr = t.obj("expr.c", "int expr_target(void) { return 2; }", PLAIN);
    t.archive("libroots.a", &[&entry, &alias, &expr], "rcs");
    let exe = t.link_ok(&["-e", "my_entry", "--defsym", "aliased=alias_target", "--defsym", "computed=expr_target+4"]);
    assert_eq!(run(&exe).status.code(), Some(7));
    assert_eq!(sym_addr(&exe, "aliased"), sym_addr(&exe, "alias_target"));
    assert_eq!(sym_addr(&exe, "computed"), sym_addr(&exe, "expr_target") + 4);
}

#[test]
fn archives_ignore_members_that_are_not_objects() {
    if !x86_64_host() {
        return;
    }
    // A README, an empty file, garbage and a BSD `__.SYMDEF` member: ld.bfd
    // and mold skip them, lld warns.
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int wanted(void); void _start(void) {{ exit(wanted()); }}"),
        PLAIN,
    );
    let member = t.obj("wanted.c", "int wanted(void) { return 12; }", PLAIN);
    let readme = write_file(&t, "README", b"hello\n");
    let empty = write_file(&t, "empty.o", Vec::new());
    let junk = write_file(&t, "junk.o", b"garbage\x7fELF");
    let symdef = write_file(&t, "__.SYMDEF", b"x");
    t.archive("libjunk.a", &[&readme, &empty, &member, &junk, &symdef], "rcs");
    assert_eq!(run(&t.link_ok(&[])).status.code(), Some(12));
}

#[test]
fn common_symbol_upgraded_by_archive_definition() {
    if !x86_64_host() {
        return;
    }
    // A tentative (common) definition in an eager file; the archive holds the
    // real initialized definition. The member must be extracted.
    let mut t = TestDir::new();
    let flags = plain_with(&["-fcommon"]);
    t.compile("main.c", &format!("{EXIT_HELPERS} int setting; void _start(void) {{ exit(setting); }}"), &flags);
    let real = t.obj("real.c", "int setting = 31;", &flags);
    t.archive("libreal.a", &[&real], "rcs");
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(31));
}

#[test]
fn sysroot_applies_to_absolute_inputs_in_nested_library_scripts() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        &format!("{EXIT_HELPERS} extern int rooted(void); void _start(void) {{ exit(rooted()); }}"),
        PLAIN,
    );
    let member = t.obj("rooted.c", "int rooted(void) { return 31; }", PLAIN);
    let root = t.path("sdk");
    let libdir = root.join("usr/lib");
    std::fs::create_dir_all(&libdir).unwrap();
    let archive = libdir.join("librooted.a");
    ar_rcs(&archive, &member);
    std::fs::write(libdir.join("librooted.so"), "GROUP ( /usr/lib/nested.ld )").unwrap();
    std::fs::write(libdir.join("nested.ld"), "INPUT ( /usr/lib/librooted.a )").unwrap();
    let outside = t.path("outside.ld");
    let output = t.path("out");
    for sysroot in ["sdk".to_string(), root.display().to_string()] {
        for entry in ["-lrooted".to_string(), outside.display().to_string()] {
            for target in
                [archive.display().to_string(), "=/usr/lib/librooted.a".into(), "$SYSROOT/usr/lib/librooted.a".into()]
            {
                std::fs::write(&outside, format!("GROUP ( {target} )")).unwrap();
                output_ok(
                    Command::new(env!("CARGO_BIN_EXE_bald"))
                        .current_dir(t.dir.path())
                        .args(["--no-fork", "--sysroot", &sysroot, "-L=/usr/lib"])
                        .arg(&main)
                        .arg(&entry)
                        .arg("-o")
                        .arg(&output),
                    &format!("bald {sysroot} {entry} {target}"),
                );
                assert_eq!(run(&output).status.code(), Some(31));
            }
        }
    }
}

#[test]
fn huge_section_alignment_leaves_the_padding_sparse() {
    if !x86_64_host() {
        return;
    }
    // A section aligned to 2 GiB puts 2 GiB of padding in the file. lld
    // leaves it as a hole; allocating it wrote 2 GiB of zeros.
    let mut t = TestDir::new();
    t.compile(
        "big.s",
        ".globl _start\n_start: mov $60, %eax\n syscall\n\
         .section .data.big,\"aw\",@progbits\n.p2align 31\n.quad 1\n",
        &[],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let metadata = std::fs::metadata(&exe).unwrap();
    assert!(metadata.len() > 1 << 31);
    use std::os::unix::fs::MetadataExt as _;
    let allocated = metadata.blocks() * 512;
    // Some file systems cannot hold holes; only check where one could.
    let probe = t.path("probe");
    let file = std::fs::File::create(&probe).unwrap();
    file.set_len(1 << 30).unwrap();
    if std::fs::metadata(&probe).unwrap().blocks() * 512 < 1 << 20 {
        assert!(allocated < 64 << 20, "{allocated} bytes allocated");
    }
}

/// A first `--incremental` link leaves room after each debug section for
/// patches to grow into; the room is a hole in the file, as nothing is
/// stored there (128 MiB of `.debug_info` leaves 64 MiB; an output this
/// large is otherwise allocated whole before it is written).
#[test]
fn a_first_incremental_link_leaves_its_debug_room_unallocated() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "debug.s",
        ".globl _start\n_start: mov $60, %eax\n syscall\n\
         .section .debug_info,\"\",@progbits\n.fill 134217728,1,7\n",
        &[],
    );
    let exe = t.link_ok(&["--incremental"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let metadata = std::fs::metadata(&exe).unwrap();
    use std::os::unix::fs::MetadataExt as _;
    let allocated = metadata.blocks() * 512;
    assert!(metadata.len() > 190 << 20, "{} bytes", metadata.len());
    let probe = t.path("probe");
    let file = std::fs::File::create(&probe).unwrap();
    file.set_len(1 << 30).unwrap();
    if std::fs::metadata(&probe).unwrap().blocks() * 512 < 1 << 20 {
        assert!(allocated < metadata.len() - (48 << 20), "{allocated} of {} bytes allocated", metadata.len());
    }
}

/// R_X86_64_16 and R_X86_64_8 accept a signed or an unsigned value, as in
/// GNU ld (complain_overflow_bitfield) and lld (checkIntUInt): `-2` fits a
/// byte, `0xffff` a half-word; one past either range is refused.
#[test]
fn narrow_absolute_fields_take_signed_or_unsigned_values() {
    if !available("clang") || !available(readelf()) {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = TestDir::new();
    let assemble = |name: &str, source: &str| {
        let src = write_file(&t, name, source);
        let obj = src.with_extension("o");
        output_ok(
            Command::new("clang").args(["-target", "x86_64-linux-gnu", "-c"]).arg(&src).arg("-o").arg(&obj),
            "clang",
        );
        obj
    };
    let user = assemble(
        "use.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl fields\n\
         fields: .short lo16, hi16\n.byte lo8, hi8\n",
    );
    let link = |lo16: i64, hi16: i64, lo8: i64, hi8: i64| {
        let def = assemble(
            "def.s",
            &format!(
                ".globl lo16, hi16, lo8, hi8\nlo16 = {lo16}\nhi16 = {hi16}\n\
                 lo8 = {lo8}\nhi8 = {hi8}\n"
            ),
        );
        let image = t.path("out");
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-static", "-e", "_start", "-o"])
            .arg(&image)
            .args([&user, &def])
            .output()
            .unwrap();
        (image, out)
    };
    let (image, out) = link(-0x8000, 0xffff, -0x80, 0xff);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(read_at_va(&image, sym_addr(&image, "fields"), 6), [0x00, 0x80, 0xff, 0xff, 0x80, 0xff]);
    for (bounds, rtype) in [
        ((-0x10001, 0, 0, 0), "R_X86_64_16"),
        ((0, 0x10000, 0, 0), "R_X86_64_16"),
        ((0, 0, -0x101, 0), "R_X86_64_8"),
        ((0, 0, 0, 0x100), "R_X86_64_8"),
    ] {
        let (_, out) = link(bounds.0, bounds.1, bounds.2, bounds.3);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{bounds:?}");
        assert!(stderr.contains(&format!("out of range for {rtype}")), "{stderr}");
    }
}
