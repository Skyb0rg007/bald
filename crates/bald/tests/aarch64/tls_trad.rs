//! AArch64 traditional general-dynamic TLS (`-mtls-dialect=trad`): a GOT
//! tls_index pair passed to `__tls_get_addr`, kept in shared libraries and
//! relaxed in executables to initial-exec or local-exec the way GNU ld does.
//!
//! The programs run under qemu against the cross glibc, several threads
//! each checking their own copies; the relaxed sequences are compared with
//! GNU ld's. Every test skips cleanly without the toolchain or emulator.

use bald_test_support_base::cross::Cross;

fn setup() -> Option<Cross> {
    Cross::glibc(
        "aarch64-linux-gnu-",
        &["qemu-aarch64-static", "qemu-aarch64"],
        "/usr/aarch64-linux-gnu",
        false,
        "skipping: no aarch64 cross toolchain, sysroot or qemu",
    )
}

const CFLAGS: [&str; 3] = ["-O2", "-mtls-dialect=trad", "-pthread"];

/// A library's thread-locals: an exported one the program also uses, and a
/// static one only the library reaches.
const LIB: &str = r#"
__thread int lt = 100;
static __thread int priv;
int lib_get(void) { return lt + priv++; }
"#;

/// Each thread gives every thread-local its own value, reads them back
/// through the library and directly, and reports whether its copies
/// survived the other threads.
const MAIN: &str = r#"
#include <pthread.h>
#include <stdio.h>
extern __thread int lt;
__thread int mine = 9;
static __thread int counter;
int lib_get(void);
__attribute__((noinline)) int *mine_addr(void) { return &mine; }
__attribute__((noinline)) int bump(void) { return ++counter; }
static void *body(void *arg) {
    long id = (long)arg;
    lt = id * 1000;
    *mine_addr() = id;
    for (long i = 0; i < id; i++) bump();
    int a = lib_get(), b = lib_get();
    long ok = lt == id * 1000 && mine == id && counter == id && a == id * 1000 && b == a + 1;
    return (void *)ok;
}
int main(void) {
    pthread_t t[4];
    long ok = 1;
    for (long i = 0; i < 4; i++) pthread_create(&t[i], 0, body, (void *)(i + 1));
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(t[i], &r);
        ok &= (long)r;
    }
    lt += 1;
    printf("ok=%ld lt=%d mine=%d counter=%d lib=%d\n", ok, lt, mine, bump(), lib_get());
    return 0;
}
"#;

const MAIN_OUT: &str = "ok=1 lt=101 mine=9 counter=1 lib=101\n";

fn args<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    CFLAGS
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

/// `name`'s dynamic relocations of thread-locals and calls to
/// `__tls_get_addr`, as `type symbol` without versions.
fn tls_relocations(t: &Cross, name: &str) -> Vec<String> {
    t.dynamic_relocations(name, "R_AARCH64_")
        .into_iter()
        .filter(|r| r.contains("TLS") || r.contains("__tls_get_addr"))
        .map(|r| r.split('@').next().unwrap().to_string())
        .collect()
}

#[test]
fn trad_general_dynamic_runs_kept_and_relaxed() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    t.cc(&args(&["-fpic", "-c", "lib.c", "main.c"]));
    t.cc(&args(&["-shared", "lib.o", "-o", "libbald.so"]));
    t.gnu(&args(&["-shared", "lib.o", "-o", "libgnu.so"]));

    // The library keeps general-dynamic: a pair for the exported variable
    // the loader fills symbolically, and one for the static variable whose
    // offset is known (DTPMOD64 against no symbol).
    assert_eq!(
        tls_relocations(&t, "libbald.so"),
        [
            "R_AARCH64_JUMP_SLOT __tls_get_addr",
            "R_AARCH64_TLS_DTPMOD64 ",
            "R_AARCH64_TLS_DTPMOD64 lt",
            "R_AARCH64_TLS_DTPREL64 lt",
        ]
    );
    assert_eq!(
        tls_relocations(&t, "libbald.so"),
        tls_relocations(&t, "libgnu.so")
    );

    for lib in ["bald", "gnu"] {
        for (exe, mode) in [("pie", "-pie"), ("nopie", "-no-pie")] {
            let exe = format!("{exe}-{lib}");
            let l = format!("-l{lib}");
            t.cc(&args(&[mode, "main.o", "-L.", &l, "-o", &exe]));
            t.expect(&exe, MAIN_OUT);
            // The imported variable relaxes to initial-exec, the program's
            // own to local-exec; no call to __tls_get_addr is left.
            assert_eq!(
                tls_relocations(&t, &exe),
                ["R_AARCH64_TLS_TPREL64 lt"],
                "{exe}"
            );
        }
    }
    // Everything local: local-exec throughout.
    for (exe, mode) in [("static", "-static"), ("static-pie", "-static-pie")] {
        t.cc(&args(&[mode, "main.o", "lib.o", "-o", exe]));
        t.expect(exe, MAIN_OUT);
    }
}

/// The instructions of `func` in `exe`, without addresses: the encoding of
/// every instruction but those that may reach the GOT, data or another
/// function (any with an address or an immediate offset, but for the
/// move-wide forms that carry TP offsets), whose fields depend on the
/// layout.
fn code(t: &Cross, exe: &str, func: &str) -> Vec<String> {
    let dis = t.view("objdump", &["-d", &format!("--disassemble={func}")], exe);
    let mut words: Vec<String> = dis
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t').skip(1);
            let word = fields.next()?.trim();
            let insn = fields.next()?.trim();
            let operands = fields.next().unwrap_or("");
            // Objdump omits #0 for unsigned-offset LDR. Its GOT displacement
            // still depends on layout; keep register-offset encodings checked.
            let zero_offset_load = u32::from_str_radix(word, 16)
                .is_ok_and(|encoding| encoding & 0xffff_fc00 == 0xf940_0000);
            let layout = zero_offset_load
                || matches!(insn, "adrp" | "adr" | "bl" | "b")
                || operands.contains('<')
                || operands.contains('#') && !matches!(insn, "movz" | "movk" | "mov");
            Some(if layout {
                insn.to_string()
            } else {
                format!("{word} {insn}")
            })
        })
        .collect();
    // What follows the final `ret` is the section's fill, not the
    // function: GNU ld 2.42 writes no-ops there, 2.44 (and bald) zeros.
    if let Some(end) = words.iter().rposition(|insn| insn.ends_with(" ret")) {
        words.truncate(end + 1);
    }
    words
}

#[test]
fn trad_relaxations_match_gnu_ld() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    t.cc(&args(&["-fpic", "-c", "lib.c", "main.c"]));
    t.gnu(&args(&["-shared", "lib.o", "-o", "libl.so"]));
    for mode in ["-pie", "-no-pie", "-static"] {
        let (bald, gnu) = (format!("bald{mode}"), format!("gnu{mode}"));
        let libs: &[&str] = if mode == "-static" {
            &["lib.o"]
        } else {
            &["-L.", "-ll"]
        };
        t.cc(&args(&[&[mode, "main.o", "-o", &bald], libs].concat()));
        t.gnu(&args(&[&[mode, "main.o", "-o", &gnu], libs].concat()));
        for func in ["main", "mine_addr", "bump", "body"] {
            let ours = code(&t, &bald, func);
            assert!(!ours.is_empty(), "no {func} in {bald}");
            assert!(
                ours.iter().any(|insn| insn.ends_with(" mrs")),
                "{func} in {bald} kept a call: {ours:#?}"
            );
            assert_eq!(ours, code(&t, &gnu, func), "{func} {mode}");
        }
    }
}

/// The tiny (`adr`) and large (`movz`/`movk` off the GOT base) sequences,
/// which only hand-written assembly produces: each function returns the
/// address of `tv` as `__tls_get_addr` would.
const SEQUENCES: &str = r#"
	.text
	.globl	tiny_addr
	.type	tiny_addr, %function
tiny_addr:
	stp	x29, x30, [sp, #-16]!
	adr	x0, :tlsgd:tv
	bl	__tls_get_addr
	nop
	ldp	x29, x30, [sp], #16
	ret
	.globl	large_addr
	.type	large_addr, %function
large_addr:
	stp	x29, x30, [sp, #-16]!
	adrp	x2, _GLOBAL_OFFSET_TABLE_
	add	x2, x2, :lo12:_GLOBAL_OFFSET_TABLE_
	movz	x0, #:tlsgd_g1:tv
	movk	x0, #:tlsgd_g0_nc:tv
	add	x0, x2, x0
	bl	__tls_get_addr
	nop
	ldp	x29, x30, [sp], #16
	ret
	.globl	small_addr
	.type	small_addr, %function
small_addr:
	stp	x29, x30, [sp, #-16]!
	adrp	x0, :tlsgd:tv
	add	x0, x0, :tlsgd_lo12:tv
	bl	__tls_get_addr
	nop
	ldp	x29, x30, [sp], #16
	ret
"#;

const SEQUENCE_MAIN: &str = r#"
#include <pthread.h>
#include <stdio.h>
extern __thread long tv;
long *tiny_addr(void), *large_addr(void), *small_addr(void);
static int same(void) { return tiny_addr() == &tv && large_addr() == &tv && small_addr() == &tv; }
static void *body(void *arg) {
    *large_addr() = (long)arg;
    return (void *)(long)(same() && tv == (long)arg && *tiny_addr() == (long)arg);
}
int main(void) {
    pthread_t t[3];
    long ok = same();
    for (long i = 0; i < 3; i++) pthread_create(&t[i], 0, body, (void *)(i + 10));
    for (int i = 0; i < 3; i++) {
        void *r;
        pthread_join(t[i], &r);
        ok &= (long)r;
    }
    printf("ok=%ld tv=%ld\n", ok, *small_addr());
    return 0;
}
"#;

#[test]
fn trad_tiny_and_large_sequences_run() {
    let Some(t) = setup() else {
        return;
    };
    t.write("seq.s", SEQUENCES);
    t.write("tv.c", "__thread long tv = 7;\n");
    t.write("main.c", SEQUENCE_MAIN);
    t.cc(&args(&["-fpic", "-c", "seq.s", "tv.c", "main.c"]));
    let want = "ok=1 tv=7\n";
    // Kept, in a library that defines tv or imports it.
    t.cc(&args(&["-shared", "tv.o", "-o", "libtv.so"]));
    t.cc(&args(&["-shared", "seq.o", "tv.o", "-o", "libseq.so"]));
    t.cc(&args(&[
        "-shared",
        "seq.o",
        "-L.",
        "-ltv",
        "-o",
        "libseqx.so",
    ]));
    t.cc(&args(&["main.o", "-L.", "-lseq", "-o", "kept"]));
    t.expect("kept", want);
    t.cc(&args(&[
        "main.o",
        "-L.",
        "-lseqx",
        "-ltv",
        "-o",
        "kept-import",
    ]));
    t.expect("kept-import", want);
    // Relaxed: initial-exec for the library's tv, local-exec for the
    // program's own.
    t.cc(&args(&["main.o", "seq.o", "-L.", "-ltv", "-o", "ie"]));
    t.expect("ie", want);
    t.cc(&args(&["main.o", "seq.o", "tv.o", "-o", "le"]));
    t.expect("le", want);
    t.cc(&args(&[
        "-static", "main.o", "seq.o", "tv.o", "-o", "static",
    ]));
    t.expect("static", want);

    // GNU ld writes the same code, but for the large initial-exec rewrite,
    // whose `ldr x0, [gp, x0]` it encodes as a PC-relative literal load.
    for (exe, extra) in [
        ("le", &["tv.o"][..]),
        ("ie", &["-L.", "-ltv"][..]),
        ("static", &["-static", "tv.o"][..]),
    ] {
        let gnu = format!("{exe}-gnu");
        t.gnu(&args(&[&["main.o", "seq.o", "-o", &gnu], extra].concat()));
        for func in ["tiny_addr", "large_addr", "small_addr"] {
            let ours = code(&t, exe, func);
            let theirs = code(&t, &gnu, func);
            if exe == "ie" && func == "large_addr" {
                assert!(ours.contains(&"f8606840 ldr".to_string()), "{ours:#?}");
                continue;
            }
            assert_eq!(ours, theirs, "{func} in {exe}");
        }
    }
}

#[test]
fn trad_sequence_without_its_call_is_refused_in_an_executable() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "bad.s",
        "\t.text\n\t.globl\tmain\nmain:\n\tadrp\tx0, :tlsgd:tv\n\tadd\tx0, x0, :tlsgd_lo12:tv\n\
         \tret\n\t.section\t.tbss,\"awT\",%nobits\n\t.globl\ttv\ntv:\n\t.zero\t8\n",
    );
    t.cc(&["-c", "bad.s"]);
    let err = t.fails(&["bad.o", "-o", "bad"]);
    assert!(
        err.contains("unrecognized TLSGD code sequence")
            && err.contains("R_AARCH64_TLSGD_ADD_LO12_NC"),
        "{err}"
    );
    // A shared library keeps the sequence and needs no call to rewrite.
    t.cc(&["-shared", "bad.o", "-o", "libbad.so"]);
}

/// A freestanding static program: the rewrite replaces the call, so no
/// `__tls_get_addr` need exist, as in GNU ld. The program points the thread
/// pointer at a block of its own and exits with what it stored there.
#[test]
fn relaxed_sequence_needs_no_tls_get_addr() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "free.c",
        r#"
extern __thread int v;
static long block[8];
__attribute__((noinline)) int *v_addr(void) { return &v; }
void _start(void) {
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(block));
    *v_addr() = 7;
    register long code __asm__("x0") = v + block[2];
    __asm__ volatile("mov x8, #93\n\tsvc #0" : : "r"(code));
    for (;;) {}
}
__thread int v = 1;
"#,
    );
    t.cc(&args(&["-fpic", "-ffreestanding", "-c", "free.c"]));
    t.bald_ok(&["-static", "free.o", "-o", "free"]);
    t.tool("ld", &["-static", "free.o", "-o", "free-gnu"]);
    // v is the block's first word after the 16-byte TCB.
    assert_eq!(t.run("free", &[]).1, Some(14));
    assert_eq!(code(&t, "free", "v_addr"), code(&t, "free-gnu", "v_addr"));
}
