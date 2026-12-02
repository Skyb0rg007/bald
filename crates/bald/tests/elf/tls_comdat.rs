#![cfg(not(windows))]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};
use bald_test_support_elf::elf_fixtures::{CXX_SHARED, EXIT_HELPERS, PLAIN, TLS_SETUP, text_size};
use std::path::Path;
use std::process::Command;

#[test]
fn tls_local_exec() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "tls_le.c",
        &format!(
            r"{TLS_SETUP}
__thread int t_init = 13;
__thread int t_zero;
__thread char t_arr[100];
__thread long t_big __attribute__((aligned(64)));
void _start(void) {{
    setup_tls();
    if (t_init != 13) exit(1);
    if (t_zero != 0) exit(2);
    if ((u64)&t_big & 63) exit(3);
    t_zero = 7;
    t_init += t_zero;      /* 20 */
    t_arr[50] = 3;
    exit(t_init + t_arr[50] + t_arr[49]);  /* 23 */
}}
"
        ),
        PLAIN,
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(23));
}

#[test]
fn tls_initial_exec_via_got() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // -fpic -ftls-model=initial-exec generates GOTTPOFF: the GOT slot must
    // hold the TP-relative offset.
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            r"{TLS_SETUP}
extern int get_tls(void);
extern void set_tls(int);
void _start(void) {{
    setup_tls();
    if (get_tls() != 41) exit(1);
    set_tls(19);
    exit(get_tls());  /* 19 */
}}
__thread int ie_var = 41;
"
        ),
        PLAIN,
    );
    t.compile(
        "accessor.c",
        r"
extern __thread int ie_var;
int get_tls(void) { return ie_var; }
void set_tls(int v) { ie_var = v; }
",
        &["-ffreestanding", "-fpic", "-ftls-model=initial-exec"],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(19));
}

#[test]
fn tls_general_and_local_dynamic_relaxed() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // -fpic with the traditional dialect: extern TLS → TLSGD sequences,
    // function-local static TLS → TLSLD + DTPOFF32. Both must relax to LE
    // (there is no __tls_get_addr in this link — its call is consumed).
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            r"{TLS_SETUP}
extern int bump_shared(int);
extern int bump_local(int);
__thread int shared_tls = 11;
void _start(void) {{
    setup_tls();
    if (bump_shared(5) != 16) exit(1);   /* GD access */
    if (bump_local(1) != 5) exit(2);     /* LD access */
    if (bump_local(2) != 7) exit(3);
    exit(bump_shared(0) + bump_local(0)); /* 16 + 7 = 23 */
}}
"
        ),
        PLAIN,
    );
    t.compile(
        "accessor.c",
        r"
extern __thread int shared_tls;
static __thread int local_acc = 4;
int bump_shared(int d) { shared_tls += d; return shared_tls; }
int bump_local(int d) { local_acc += d; return local_acc; }
",
        &["-ffreestanding", "-fpic", "-mtls-dialect=gnu"],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(23));
}

#[test]
fn comdat_groups_deduplicate() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS}
extern int use_a(int);
extern int use_b(int);
void _start(void) {{
    int a = use_a(5);   /* shared_add(tmax(5,1), 2): calls=1 -> 8 */
    int b = use_b(1);   /* shared_add(tmax(1,3), 4): calls=2 -> 9 */
    exit(a + b);        /* 17 — proves the static `calls` deduplicated */
}}"
        ),
        PLAIN,
    );
    t.compile_cxx(
        "a.cpp",
        &format!(r#"{CXX_SHARED} extern "C" int use_a(int x) {{ return shared_add(tmax(x, 1), 2); }}"#),
        &[],
    );
    t.compile_cxx(
        "b.cpp",
        &format!(r#"{CXX_SHARED} extern "C" int use_b(int x) {{ return shared_add(tmax(x, 3), 4); }}"#),
        &[],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(17));
}

#[test]
fn references_into_a_discarded_comdat_copy_are_errors() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // `late.s` points a plain data section at a local label inside its copy
    // of group `cf`. When `early.s`'s copy wins, the label has no address:
    // ld.bfd and lld refuse the link rather than write 0. Debug info may
    // still refer to the discarded copy.
    let mut t = TestDir::new();
    let early = t.compile(
        "early.s",
        ".globl _start\n_start: call cf\n mov $60, %eax\n syscall\n\
         .section .text.cf,\"axG\",@progbits,cf,comdat\n.globl cf\ncf: ret\n",
        &[],
    );
    let late = t.compile(
        "late.s",
        ".section .text.cf,\"axG\",@progbits,cf,comdat\n.globl cf\ncf: nop\nlab: ret\n\
         .section .debug_info,\"\",@progbits\n.quad lab\n\
         .section .data.ref,\"aw\",@progbits\n.quad lab\n",
        &[],
    );
    let (_, out) = t.link(&[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "linked a reference to a discarded copy");
    assert!(stderr.contains("relocation refers to a symbol in a discarded section: lab"), "unexpected error: {stderr}");
    assert!(stderr.contains("referenced by") && stderr.contains("(.data.ref+0x0)"));

    // With the referring file's copy kept, the link is fine.
    let exe = t.path("kept");
    let output = Command::new(bald_bfd_executable()).arg("-o").arg(&exe).arg(&late).arg(&early).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn comdat_duplicate_copies_are_dropped_not_just_tolerated() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // x.cpp and y.cpp hold only the same COMDAT function, so adding y.cpp
    // must not grow .text.
    const PURE_COMDAT: &str = r"
inline long big_inline(long v) {
    long r = v;
    for (int i = 0; i < 100; i++) r = r * 3 + i;
    return r;
}
";
    let main_src = format!(
        "{EXIT_HELPERS}
extern long (*px)(long);
void _start(void) {{ exit(px(1) & 0x3f); }}"
    );

    let with_x = || {
        let mut t = TestDir::new();
        t.compile("main.c", &main_src, PLAIN);
        t.compile_cxx("x.cpp", &format!("{PURE_COMDAT} long (*px)(long) = &big_inline;"), &[]);
        t
    };
    let t1 = with_x();
    let exe1 = t1.link_ok(&[]);

    let mut t2 = with_x();
    t2.compile_cxx("y.cpp", &format!("{PURE_COMDAT} long (*py)(long) = &big_inline;"), &[]);
    let exe2 = t2.link_ok(&[]);

    assert_eq!(run(&exe1).status.code(), run(&exe2).status.code());
    assert_eq!(text_size(&exe1), text_size(&exe2), "duplicate COMDAT group contributed to .text");
}

fn text_bytes(exe: &Path) -> Vec<u8> {
    // Not /dev/stdout: objcopy renames a temporary file over its output,
    // which as root replaces the /dev/stdout symlink.
    let out = exe.with_extension("text");
    output_ok(Command::new("objcopy").args(["-O", "binary", "--only-section=.text"]).arg(exe).arg(&out), "objcopy");
    std::fs::read(&out).unwrap()
}

/// An executable's initial-exec access to its own thread-local needs no GOT
/// slot: `mov` and `add` become the immediate forms GNU ld and lld write,
/// including `add $imm` where `lea` would need a SIB byte.
#[test]
fn initial_exec_relaxes_to_local_exec_in_executables() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "ie.s",
        r#"
.text
.globl _start
_start:
    movq tv@gottpoff(%rip), %rax
    movq tv@gottpoff(%rip), %r9
    addq tv@gottpoff(%rip), %rcx
    addq tv@gottpoff(%rip), %r12
    addq tv@gottpoff(%rip), %r13
    mov $60, %eax
    xor %edi, %edi
    syscall
.section .tbss,"awT",@nobits
.globl tv
tv: .zero 8
"#,
        &[],
    );
    let exe = t.link_ok(&[]);
    let text = text_bytes(&exe);
    let expected: &[u8] = &[
        0x48, 0xc7, 0xc0, 0xf8, 0xff, 0xff, 0xff, // mov $-8, %rax
        0x49, 0xc7, 0xc1, 0xf8, 0xff, 0xff, 0xff, // mov $-8, %r9
        0x48, 0x8d, 0x89, 0xf8, 0xff, 0xff, 0xff, // lea -8(%rcx), %rcx
        0x49, 0x81, 0xc4, 0xf8, 0xff, 0xff, 0xff, // add $-8, %r12
        0x4d, 0x8d, 0xad, 0xf8, 0xff, 0xff, 0xff, // lea -8(%r13), %r13
    ];
    assert_eq!(&text[..expected.len()], expected);
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// APX GOT and TLS rewrites follow each personality's relocation policy.
#[test]
fn apx_got_and_tls_relocations_relax_like_their_legacy_forms() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let source = t.path("apx.s");
    std::fs::write(
        &source,
        r#"
.text
.globl _start
_start:
    movq data@GOTPCREL(%rip), %r16
    movq data@GOTPCREL(%rip), %r27
    movq tv@gottpoff(%rip), %r17
    leaq tv@tlsdesc(%rip), %r18
    movq %r18, %rax
    call *tv@tlscall(%rax)
.data
data: .quad 1
.section .tbss,"awT",@nobits
.globl tv
tv: .zero 8
"#,
    )
    .unwrap();
    let object = t.path("apx.o");
    if !Command::new("as").arg("-o").arg(&object).arg(&source).status().is_ok_and(|status| status.success()) {
        eprintln!("skipping: assembler without APX support");
        return;
    }
    let descriptor_source = t.path("descriptor-only.s");
    std::fs::write(
        &descriptor_source,
        std::fs::read_to_string(&source).unwrap().replace("    movq tv@gottpoff(%rip), %r17\n", ""),
    )
    .unwrap();
    let descriptor_object = t.path("descriptor-only.o");
    output_ok(
        Command::new("as").arg("-o").arg(&descriptor_object).arg(&descriptor_source),
        "descriptor-only APX object",
    );
    for personality in ["gnu", "lld"] {
        let lld = personality == "lld";
        let link = |name: &str, flags: &[&str], input: &Path| {
            let image = t.path(&format!("{personality}-{name}"));
            output_ok(
                Command::new(bald_bfd_executable())
                    .args(["-flavor", bald_test_support_drivers::elf_flavor(personality)])
                    .args(["--no-fork", "-o"])
                    .arg(&image)
                    .args(flags)
                    .arg(input),
                "APX link",
            );
            image
        };
        for (pie, flags) in [(false, &[][..]), (true, &["-pie"][..])] {
            let image = link(if pie { "pie" } else { "exec" }, flags, &object);
            let text = text_bytes(&image);
            for (at, lea, immediate) in [
                (0, [0xd5, 0x48, 0x8d, 0x05], [0xd5, 0x18, 0xc7, 0xc0]),
                (8, [0xd5, 0x4c, 0x8d, 0x1d], [0xd5, 0x19, 0xc7, 0xc3]),
            ] {
                let value = i32::from_le_bytes(text[at + 4..at + 8].try_into().unwrap()) as i64;
                let address = if lld || pie {
                    assert_eq!(&text[at..at + 4], &lea);
                    (sym_addr(&image, "_start") + at as u64 + 8).wrapping_add_signed(value)
                } else {
                    // GNU non-PIC GOT loads relax to a sign-extended immediate.
                    assert_eq!(&text[at..at + 4], &immediate);
                    value as u64
                };
                assert_eq!(address, sym_addr(&image, "data"));
            }
            assert_eq!(&text[16..24], &[0xd5, 0x18, 0xc7, 0xc1, 0xf8, 0xff, 0xff, 0xff]);
            assert_eq!(&text[24..32], &[0xd5, 0x18, 0xc7, 0xc2, 0xf8, 0xff, 0xff, 0xff]);
            assert_eq!(&text[32..36], &[0xd5, 0x48, 0x89, 0xd0]);
            assert_eq!(&text[36..38], &[0x66, 0x90]);
        }
        let unrelaxed = link("no-relax", &["--no-relax"], &object);
        let text = text_bytes(&unrelaxed);
        for (at, opcode) in [(0, [0xd5, 0x48, 0x8b, 0x05]), (8, [0xd5, 0x4c, 0x8b, 0x1d])] {
            assert_eq!(&text[at..at + 4], &opcode);
            let displacement = i32::from_le_bytes(text[at + 4..at + 8].try_into().unwrap()) as i64;
            let slot = (sym_addr(&unrelaxed, "_start") + at as u64 + 8).wrapping_add_signed(displacement);
            assert_eq!(
                u64::from_le_bytes(read_at_va(&unrelaxed, slot, 8).try_into().unwrap()),
                sym_addr(&unrelaxed, "data")
            );
        }
        let library = link("shared", &["-shared"], &object);
        let relocations = readelf_stdout(&["-rW"], &library);
        // GNU reuses the symbol's existing IE slot; LLD keeps its descriptor.
        assert_eq!(relocations.contains("R_X86_64_TLSDESC"), lld, "{relocations}");
        assert!(relocations.contains("R_X86_64_TPOFF64"), "{relocations}");
        let text = text_bytes(&library);
        assert_eq!(&text[24..28], if lld { &[0xd5, 0x48, 0x8d, 0x15] } else { &[0xd5, 0x48, 0x8b, 0x15] });
        assert_eq!(&text[36..38], if lld { &[0xff, 0x10] } else { &[0x66, 0x90] });
        let descriptor_library = link("descriptor-only", &["-shared"], &descriptor_object);
        let relocations = readelf_stdout(&["-rW"], &descriptor_library);
        assert!(relocations.contains("R_X86_64_TLSDESC"), "{relocations}");
        assert!(!relocations.contains("R_X86_64_TPOFF64"), "{relocations}");
        let text = text_bytes(&descriptor_library);
        assert_eq!(&text[text.len() - 2..], &[0xff, 0x10]);
    }
}

/// A symbol defined only in a COMDAT group copy that lost selection (the
/// winning copy lacks it: an ODR violation) is an error, as with ld, lld and
/// mold, not a silent zero the program would call.
#[test]
fn reference_to_a_symbol_only_in_a_discarded_comdat_copy_is_an_error() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "winner.s",
        ".section .text.foo,\"axG\",@progbits,grp,comdat\n.globl foo\nfoo: ret\n\
         .text\n.globl _start\n_start: call use_bar\n mov $60,%eax\n xor %edi,%edi\n syscall\n",
        &[],
    );
    t.compile(
        "loser.s",
        ".section .text.foo,\"axG\",@progbits,grp,comdat\n.globl foo\nfoo: ret\n\
         .section .text.bar,\"axG\",@progbits,grp,comdat\n.globl bar\nbar: ret\n\
         .text\n.globl use_bar\nuse_bar: call bar\n ret\n",
        &[],
    );
    let (_, output) = t.link(&[]);
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("bar"), "{error}");
}

/// The same for a weak copy, as C++ inline functions and their static
/// locals are: when the winning group holds the name only as a local (an
/// LTO object that internalized it), a reference from the losing copy's
/// file is an error, as in GNU ld, not a silent zero. An unreferenced lost
/// copy is no error.
#[test]
fn weak_reference_to_a_discarded_comdat_copy_binds_to_zero() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let link = |user: &str| {
        let mut t = TestDir::new();
        t.compile(
            "winner.s",
            ".section .bss.cnt,\"awG\",@nobits,cnt,comdat\ncnt:\n .zero 4\n\
             .text\n.globl _start\n_start:\n call g\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
            &[],
        );
        t.compile(
            "loser.s",
            &format!(
                ".section .bss.cnt,\"awG\",@nobits,cnt,comdat\n.weak cnt\ncnt:\n .zero 4\n\
                 .text\n.globl g\ng:\n{user} ret\n"
            ),
            &[],
        );
        let (exe, output) = t.link(&["-static"]);
        (t, exe, output)
    };
    let (_t, exe, output) = link(" mov cnt(%rip), %eax\n");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let address = sym_addr(&exe, "g");
    let instruction = read_at_va(&exe, address, 6);
    assert_eq!(&instruction[..2], &[0x8b, 0x05]);
    let displacement = i32::from_le_bytes(instruction[2..].try_into().unwrap());
    assert_eq!((address + 6).wrapping_add_signed(i64::from(displacement)), 0);
    let (_t, exe, output) = link(" mov $3, %eax\n");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(run(&exe).status.code(), Some(3));
}

/// A weak definition lost with a discarded COMDAT copy is no strong
/// reference: when only another file references the name, weakly, the
/// reference binds to zero, as in GNU ld and lld.
#[test]
fn weak_reference_to_a_name_only_in_a_discarded_weak_comdat_copy_is_zero() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("o2.s", ".section .text.G,\"axG\",@progbits,G,comdat\n.weak b\nb: ret\n", &[]);
    t.compile(
        "o1.s",
        ".section .text.G,\"axG\",@progbits,G,comdat\n.weak a\na: ret\n\
         .text\n.globl _start\n_start:\n mov ptr(%rip), %rdi\n add $7, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    t.compile("o3.s", ".data\n.globl ptr\nptr:\n.weak a\n.quad a\n", &[]);
    let (exe, output) = t.link(&["-static"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(run(&exe).status.code(), Some(7));
}

/// A TLS reference bound to a non-TLS definition, or the reverse, makes
/// code address the variable the wrong way; GNU ld refuses it, from
/// objects and shared libraries alike.
#[test]
fn tls_type_mismatches_are_refused() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let tls_ref =
        t.obj("tls_ref.s", ".globl _start\n_start:\n movq x@gottpoff(%rip), %rcx\n mov $60, %eax\n syscall\n", &[]);
    let weak_tls_ref = t.obj(
        "weak_tls_ref.s",
        ".weak x\n.globl _start\n_start:\n movq x@gottpoff(%rip), %rcx\n mov $60, %eax\n syscall\n",
        &[],
    );
    let start = t.obj("start.s", ".globl _start\n_start:\n mov $60, %eax\n syscall\n", &[]);
    let plain_ref = t.obj("plain_ref.s", ".globl f\nf:\n lea x(%rip), %rax\n ret\n", &[]);
    let object_def = t.obj("object_def.s", ".data\n.globl x\n.type x,@object\n.size x,4\nx: .long 1\n", &[]);
    let common_def = t.obj("common_def.s", ".comm x,4,4\n", &[]);
    let tls_def = t.obj(
        "tls_def.s",
        ".section .tdata,\"awT\",@progbits\n.globl x\n.type x,@tls_object\n.size x,4\nx: .long 1\n",
        &[],
    );
    let weak_tls_def = t.obj(
        "weak_tls_def.s",
        ".section .tdata,\"awT\",@progbits\n.weak x\n.type x,@tls_object\nx: .long 7\n\
         .text\nf: movq x@gottpoff(%rip), %rax\nret\n",
        &[],
    );
    let weak_object_def = t.obj(
        "weak_object_def.s",
        ".data\n.weak x\n.type x,@object\nx: .long 9\n\
         .text\nf: movl x(%rip), %eax\nret\n",
        &[],
    );
    let link = |inputs: &[&std::path::PathBuf], extra: &[&str]| {
        Command::new(bald_bfd_executable()).arg("-o").arg(t.path("out")).args(extra).args(inputs).output().unwrap()
    };
    let shared = |name: &str, object: &Path| {
        let library = t.path(name);
        output_ok(
            Command::new(bald_bfd_executable()).args(["-shared", "-o"]).arg(&library).arg(object),
            "shared library",
        );
        library
    };
    let object_library = shared("libobject.so", &object_def);
    let tls_library = shared("libtls.so", &tls_def);

    for inputs in [
        vec![&tls_ref, &tls_def],
        vec![&weak_tls_ref],
        vec![&tls_ref, &tls_library],
        vec![&start, &plain_ref, &object_def],
        vec![&start, &weak_tls_def, &tls_def],
        vec![&start, &tls_def, &weak_tls_def],
        vec![&start, &weak_object_def, &object_def],
        vec![&start, &object_def, &weak_object_def],
    ] {
        let output = link(&inputs, &["-pie"]);
        assert!(output.status.success(), "{inputs:?}: {}", String::from_utf8_lossy(&output.stderr));
    }
    for (inputs, expected) in [
        (
            vec![&tls_ref, &object_def],
            ["x: TLS reference in ", "tls_ref.o mismatches non-TLS definition in ", "object_def.o section .data"],
        ),
        (
            vec![&weak_tls_ref, &common_def],
            ["x: TLS reference in ", "weak_tls_ref.o mismatches non-TLS definition in ", "common_def.o section COMMON"],
        ),
        (
            vec![&start, &plain_ref, &tls_def],
            ["x: TLS definition in ", "tls_def.o section .tdata mismatches non-TLS reference in ", "plain_ref.o"],
        ),
        (
            vec![&tls_ref, &object_library],
            ["x: TLS reference in ", "tls_ref.o mismatches non-TLS definition in ", "libobject.so"],
        ),
        (
            vec![&start, &plain_ref, &tls_library],
            ["x: TLS definition in ", "libtls.so mismatches non-TLS reference in ", "plain_ref.o"],
        ),
    ] {
        let output = link(&inputs, &["-pie"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{inputs:?} linked");
        for fragment in expected {
            assert!(stderr.contains(fragment), "{inputs:?}: {stderr}");
        }
    }
    // References inside the defining object still use that declaration's
    // addressing model when another object overrides its weak definition.
    for (weak, strong, expected) in
        [(&weak_tls_def, &object_def, "weak_tls_def.o"), (&weak_object_def, &tls_def, "weak_object_def.o")]
    {
        for inputs in [vec![&start, weak, strong], vec![&start, strong, weak]] {
            let output = link(&inputs, &["-pie"]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{inputs:?} linked");
            assert!(stderr.contains("mismatches non-TLS definition"), "{stderr}");
            assert!(stderr.contains(expected), "{stderr}");
        }
    }
}

/// A TLS rewrite consumes the resolver's relocation as well as its bytes.
/// Matching opcodes alone must never let it discard an unrelated call.
#[test]
fn tls_rewrites_validate_the_paired_resolver_relocation() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    for (model, sequence) in [
        ("gd", ".byte 0x66\nleaq x@tlsgd(%rip), %rdi\n.byte 0x66,0x66,0x48\ncall wrong\n"),
        ("ld", "leaq x@tlsld(%rip), %rdi\ncall wrong\n"),
        ("gd_indirect", ".byte 0x66\nleaq x@tlsgd(%rip), %rdi\n.byte 0x66,0x48\ncall *wrong@GOTPCREL(%rip)\n"),
        ("ld_indirect", "leaq x@tlsld(%rip), %rdi\ncall *wrong@GOTPCREL(%rip)\n"),
        ("large", "leaq x@tlsgd(%rip), %rdi\nmovabs $wrong@PLTOFF, %rax\nadd %rbx, %rax\ncall *%rax\n"),
        ("ld_large", "leaq x@tlsld(%rip), %rdi\nmovabs $wrong@PLTOFF, %rax\nadd %rbx, %rax\ncall *%rax\n"),
    ] {
        let object = t.obj(
            &format!("{model}.s"),
            &format!(
                ".section .tdata,\"awT\",@progbits\n.globl x\n.type x,@tls_object\nx: .quad 7\n\
                      .text\n.globl _start\n_start:\n{sequence}ret\n.globl wrong\nwrong: ret\n"
            ),
            &[],
        );
        let out = Command::new(bald_bfd_executable())
            .args(["--no-fork", "-static", "-o"])
            .arg(t.path("out"))
            .arg(&object)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{model}: {stderr}");
        assert!(stderr.contains("TLS") && stderr.contains("resolver relocation"), "{model}: {stderr}");
        // The corresponding resolver call must still relax without a
        // __tls_get_addr definition, including indirect and large forms.
        let valid = t.obj(
            &format!("{model}_valid.s"),
            &format!(
                ".section .tdata,\"awT\",@progbits\n.globl x\n.type x,@tls_object\nx: .quad 7\n\
                      .text\n.globl _start\n_start:\n{}ret\n",
                sequence.replace("wrong", "__tls_get_addr")
            ),
            &[],
        );
        output_ok(
            Command::new(bald_bfd_executable()).args(["--no-fork", "-static", "-o"]).arg(t.path("valid")).arg(valid),
            &format!("{model} valid resolver"),
        );
    }
}
