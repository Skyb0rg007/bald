//! AArch64 forms GNU ld carries out and lld does not, which only
//! hand-written assembly produces: the tiny- and large-model TLSDESC
//! sequences and the GOT-offset loads. Also the TLS refusals around them:
//! an addend on a library's kept descriptor, and a sequence's instruction
//! past its section's end.
//!
//! The programs run under qemu against the cross glibc; the relaxed
//! sequences are compared with GNU ld's. Every test skips cleanly without
//! the toolchain or emulator.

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

/// Each function returns the address of `tv` through a TLSDESC call.
const SEQUENCES: &str = r#"
	.text
	.globl	tiny_addr
	.type	tiny_addr, %function
tiny_addr:
	stp	x29, x30, [sp, #-16]!
	ldr	x1, :tlsdesc:tv
	adr	x0, :tlsdesc:tv
	.tlsdesccall tv
	blr	x1
	mrs	x1, tpidr_el0
	add	x0, x0, x1
	ldp	x29, x30, [sp], #16
	ret
	.globl	large_addr
	.type	large_addr, %function
large_addr:
	stp	x29, x30, [sp, #-16]!
	adrp	x2, _GLOBAL_OFFSET_TABLE_
	add	x2, x2, :lo12:_GLOBAL_OFFSET_TABLE_
	movz	x0, #:tlsdesc_off_g1:tv
	movk	x0, #:tlsdesc_off_g0_nc:tv
	.tlsdescldr tv
	ldr	x1, [x2, x0]
	.tlsdescadd tv
	add	x0, x2, x0
	.tlsdesccall tv
	blr	x1
	mrs	x1, tpidr_el0
	add	x0, x0, x1
	ldp	x29, x30, [sp], #16
	ret
"#;

const SEQUENCE_MAIN: &str = r#"
#include <pthread.h>
#include <stdio.h>
extern __thread long tv;
long *tiny_addr(void), *large_addr(void);
static int same(void) { return tiny_addr() == &tv && large_addr() == &tv; }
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
    printf("ok=%ld tv=%ld\n", ok, *tiny_addr());
    return 0;
}
"#;

/// The instructions of `func` in `exe`, without addresses: the encoding of
/// every instruction but those whose fields depend on the layout.
fn code(t: &Cross, exe: &str, func: &str) -> Vec<String> {
    let dis = t.view("objdump", &["-d", &format!("--disassemble={func}")], exe);
    let mut words: Vec<String> = dis
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t').skip(1);
            let word = fields.next()?.trim();
            let insn = fields.next()?.trim();
            let operands = fields.next().unwrap_or("");
            let layout = matches!(insn, "adrp" | "adr" | "bl" | "b")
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
fn tiny_and_large_tlsdesc_run_kept_and_relaxed_as_gnu_ld_writes_them() {
    let Some(t) = setup() else {
        return;
    };
    t.write("seq.s", SEQUENCES);
    t.write("tv.c", "__thread long tv = 7;\n");
    t.write("main.c", SEQUENCE_MAIN);
    t.cc(&["-O2", "-pthread", "-fpic", "-c", "seq.s", "tv.c", "main.c"]);
    let want = "ok=1 tv=7\n";
    // Kept, in a library that defines tv or imports it.
    t.cc(&["-shared", "tv.o", "-o", "libtv.so"]);
    t.cc(&["-shared", "seq.o", "tv.o", "-o", "libseq.so"]);
    t.cc(&["-shared", "seq.o", "-L.", "-ltv", "-o", "libseqx.so"]);
    t.cc(&["-pthread", "main.o", "-L.", "-lseq", "-o", "kept"]);
    t.expect("kept", want);
    let import = [
        "-pthread",
        "main.o",
        "-L.",
        "-lseqx",
        "-ltv",
        "-o",
        "kept-import",
    ];
    t.cc(&import);
    t.expect("kept-import", want);
    // Relaxed: initial-exec for the library's tv, local-exec for the
    // program's own; the same code GNU ld writes (but for the large
    // initial-exec offset into the GOT, which depends on the layout).
    let code = |exe: &str, func: &str| -> Vec<String> {
        let words = code(&t, exe, func).into_iter();
        words
            .map(|insn| match insn.split_once(' ') {
                Some((_, op @ ("movz" | "movk"))) if exe.starts_with("ie") => op.to_string(),
                _ => insn,
            })
            .collect()
    };
    for (exe, extra) in [
        ("ie", &["-L.", "-ltv"][..]),
        ("le", &["tv.o"][..]),
        ("static", &["-static", "tv.o"][..]),
    ] {
        let gnu = format!("{exe}-gnu");
        t.cc(&[&["-pthread", "main.o", "seq.o", "-o", exe], extra].concat());
        t.expect(exe, want);
        t.gnu(&[&["-pthread", "main.o", "seq.o", "-o", &gnu], extra].concat());
        for func in ["tiny_addr", "large_addr"] {
            assert_eq!(code(exe, func), code(&gnu, func), "{func} {exe}");
        }
    }
}

#[test]
fn gotoff_loads_reach_the_symbols_slot() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "gotoff.s",
        r#"
	.text
	.globl	movw_load
movw_load:
	movz	x0, #:gotoff_g1:var
	movk	x0, #:gotoff_g0_nc:var
	adrp	x1, _GLOBAL_OFFSET_TABLE_
	add	x1, x1, :lo12:_GLOBAL_OFFSET_TABLE_
	ldr	x0, [x1, x0]
	ret
	.globl	lo15_load
lo15_load:
	adrp	x1, _GLOBAL_OFFSET_TABLE_
	add	x1, x1, :lo12:_GLOBAL_OFFSET_TABLE_
	ldr	x0, [x1, #:gotoff_lo15:var]
	ret
	.data
	.globl	var
	.type	var, %object
	.size	var, 8
var:	.quad	1
"#,
    );
    t.write(
        "main.c",
        "#include <stdio.h>\nextern long var; long *movw_load(void), *lo15_load(void);\n\
         int main(void) { printf(\"%d\\n\", movw_load() == &var && lo15_load() == &var); }\n",
    );
    t.cc(&["-c", "gotoff.s", "main.c"]);
    for mode in ["-pie", "-no-pie", "-static"] {
        let exe = format!("go{mode}");
        t.cc(&[mode, "main.o", "gotoff.o", "-o", &exe]);
        t.expect(&exe, "1\n");
    }
    t.cc(&["-shared", "gotoff.o", "-o", "libgo.so"]);
    t.cc(&["main.o", "-L.", "-lgo", "-o", "go-shared"]);
    t.expect("go-shared", "1\n");
}

#[test]
fn kept_tlsdesc_with_an_addend_addresses_the_descriptor_as_gnu_ld_does() {
    let Some(t) = setup() else {
        return;
    };
    // GNU ld 2.42 drops the addend, whose dynamic R_AARCH64_TLSDESC has
    // none; addressing slot + 8 instead calls the descriptor's argument.
    let call = "\t.tlsdesccall tarr+8\n\tblr\tx1\n\tmrs\tx1, tpidr_el0\n\
                \tadd\tx0, x0, x1\n\tldr\tx0, [x0]\n\tldp\tx29, x30, [sp], #16\n\tret\n";
    t.write(
        "add.s",
        &format!(
            "\t.text\n\t.globl\tsmall\nsmall:\n\tstp\tx29, x30, [sp, #-16]!\n\
             \tadrp\tx0, :tlsdesc:tarr+8\n\tldr\tx1, [x0, :tlsdesc_lo12:tarr+8]\n\
             \tadd\tx0, x0, :tlsdesc_lo12:tarr+8\n{call}\
             \t.globl\ttiny\ntiny:\n\tstp\tx29, x30, [sp, #-16]!\n\
             \tldr\tx1, :tlsdesc:tarr+8\n\tadr\tx0, :tlsdesc:tarr+8\n{call}\
             \t.section\t.tdata,\"awT\",%progbits\n\t.globl\ttarr\ntarr:\t.quad\t1, 2\n"
        ),
    );
    t.write(
        "main.c",
        "#include <stdio.h>\nlong small(void), tiny(void);\n\
         int main(void) { printf(\"%ld %ld\\n\", small(), tiny()); }\n",
    );
    t.cc(&["-c", "add.s", "main.c"]);
    t.cc(&["-shared", "add.o", "-o", "libadd.so"]);
    t.cc(&["main.o", "-L.", "-ladd", "-o", "add"]);
    t.expect("add", "1 1\n");
}

#[test]
fn tls_sequence_past_its_section_end_is_refused() {
    let Some(t) = setup() else {
        return;
    };
    for rtype in [
        "R_AARCH64_TLSGD_ADR_PAGE21",
        "R_AARCH64_TLSGD_ADD_LO12_NC",
        "R_AARCH64_TLSLD_ADR_PAGE21",
        "R_AARCH64_TLSLD_ADD_LO12_NC",
        "R_AARCH64_TLSDESC_LD_PREL19",
        "R_AARCH64_TLSDESC_OFF_G1",
    ] {
        t.write(
            "end.s",
            &format!(
                ".globl _start\n_start: ret\n.section .text.x,\"ax\"\n.short 0\n\
                 .reloc 0, {rtype}, v\n.section .tbss,\"awT\",@nobits\nv: .zero 4\n"
            ),
        );
        t.tool("as", &["end.s", "-o", "end.o"]);
        for flags in [&["-shared"][..], &[]] {
            let out = t.bald(&[flags, &["--no-fork", "end.o", "-o", "end"]].concat());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{rtype} {flags:?} linked");
            assert!(!stderr.contains("panicked"), "{rtype} {flags:?}: {stderr}");
        }
    }
}
