//! AArch64 relocations against GNU ld: GOT loads out of a relaxed ADRP's
//! reach, and the less common relocation forms compilers and hand-written
//! assembly use. The programs run under qemu against the cross glibc; every
//! test skips cleanly without the toolchain or emulator.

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

/// The instruction mnemonics of `func` in `exe`.
fn mnemonics(t: &Cross, exe: &str, func: &str) -> Vec<String> {
    let dis = t.view("objdump", &["-d", &format!("--disassemble={func}")], exe);
    dis.lines().filter_map(|line| Some(line.split('\t').nth(2)?.trim().to_string())).collect()
}

/// A GOT load whose target lies more than 4 GiB of pages from the code keeps
/// its slot, as in lld (GNU ld never relaxes it): relaxed to `adrp`/`add`,
/// the ADRP could not reach. `--no-relax` keeps every GOT load.
#[test]
fn got_load_out_of_adrp_reach_keeps_its_slot() {
    let Some(t) = setup() else {
        return;
    };
    t.write("big.c", "char big[5UL << 30];\n");
    t.write("var.c", "int var __attribute__((section(\".bss.zzz\")));\nint near = 5;\n");
    t.write(
        "main.c",
        r#"
#include <stdio.h>
extern int var, near;
extern char big[];
__attribute__((noinline)) int *get(void) { return &var; }
__attribute__((noinline)) int *get_near(void) { return &near; }
int main(void) {
    var = 42;
    big[0] = 1;
    printf("%d %d %d\n", *get(), *get_near(), get() == &var);
    return 0;
}
"#,
    );
    t.cc(&["-O2", "-fPIC", "-c", "big.c", "var.c", "main.c"]);
    let objects = ["big.o", "var.o", "main.o"];
    for (exe, extra) in [("pie", &["-pie"][..]), ("no-relax", &["-Wl,--no-relax"])] {
        t.cc(&[&objects[..], extra, &["-o", exe]].concat());
        t.gnu(&[&objects[..], extra, &["-o", &format!("{exe}-gnu")]].concat());
        t.expect(exe, "42 5 1\n");
        t.expect(&format!("{exe}-gnu"), "42 5 1\n");
        // The far target keeps its load; the near one relaxes unless
        // relaxation is off.
        assert_eq!(mnemonics(&t, exe, "get")[..2], ["adrp", "ldr"], "{exe}");
        let near = if exe == "no-relax" { "ldr" } else { "add" };
        assert_eq!(mnemonics(&t, exe, "get_near")[1], near, "{exe}");
    }
}

/// An undefined weak thread-local in a static image sits at TP offset 0,
/// through local-exec and through the TLSDESC and
/// traditional general-dynamic sequences relaxed to it, and through an
/// initial-exec GOT slot. A dynamic PIE's unresolved TLSDESC instead
/// resolves to null: GNU's AArch64 backend ignores the switch requesting
/// loader-less weak references.
#[test]
fn undefined_weak_thread_local_is_at_the_thread_pointer() {
    let Some(mut t) = setup() else {
        return;
    };
    t.env.push(("BALD_PERSONALITY", "gnu".into()));
    t.write(
        "wt.c",
        r#"
#include <stdio.h>
extern __thread int wtls __attribute__((weak));
int main(void) {
    char *tp;
    __asm__("mrs %0, tpidr_el0" : "=r"(tp));
    printf("%d %d\n", &wtls != 0, (char *)&wtls == tp);
    return 0;
}
"#,
    );
    for (model, flags) in [
        ("desc", &["-fPIC"][..]),
        ("trad", &["-fPIC", "-mtls-dialect=trad"]),
        ("le", &["-ftls-model=local-exec"]),
        ("ie", &["-fPIC", "-ftls-model=initial-exec"]),
    ] {
        let obj = format!("wt-{model}.o");
        t.cc(&[flags, &["-O2", "-c", "wt.c", "-o", &obj]].concat());
        // GNU's AArch64 backend ignores nodynamic-undefined-weak. In a
        // dynamic PIE an unresolved descriptor therefore produces a null
        // address, while the other models retain their TP-relative result.
        for mode in ["-static", "-static-pie", "-pie"] {
            if model == "le" && mode != "-static" {
                continue;
            }
            let exe = format!("wt-{model}{mode}");
            let weak = if mode == "-pie" { &["-Wl,-z,nodynamic-undefined-weak"][..] } else { &[] };
            t.cc(&[&[mode][..], weak, &[&obj, "-o", &exe]].concat());
            let expected = if model == "desc" && mode == "-pie" { "0 0\n" } else { "1 1\n" };
            t.expect(&exe, expected);
        }
    }
    t.gnu(&["-pie", "-Wl,-z,nodynamic-undefined-weak", "wt-desc.o", "-o", "wt-desc-nodynamic-gnu"]);
    t.expect("wt-desc-nodynamic-gnu", "0 0\n");
    // Retain the default loader-bound policy too, against GNU ld: the
    // unresolved descriptor's address is null, not TP offset zero.
    t.cc(&["-pie", "wt-desc.o", "-o", "wt-desc-loader"]);
    t.gnu(&["-pie", "wt-desc.o", "-o", "wt-desc-loader-gnu"]);
    t.expect("wt-desc-loader", "0 0\n");
    t.expect("wt-desc-loader-gnu", "0 0\n");
    // Local-exec adds GNU ld's zero offset to the thread pointer, in both
    // halves.
    t.gnu(&["-static", "wt-le.o", "-o", "wt-le-gnu"]);
    let zero_adds = |exe: &str| {
        let dis = t.view("objdump", &["-d", "--disassemble=main"], exe);
        dis.lines()
            .filter_map(|line| line.split_once("\tadd\t"))
            .filter(|(_, operands)| {
                let fields: Vec<&str> = operands.split(", ").collect();
                fields.len() >= 3 && fields[0] == fields[1] && fields[2] == "#0x0"
            })
            .count()
    };
    assert_eq!(zero_adds("wt-le-static"), 2);
    assert_eq!(zero_adds("wt-le-gnu"), 2);
}

/// `-mcmodel=tiny` code: an initial-exec access loads its TP offset with a
/// literal `ldr` of the GOT slot (`TLSIE_LD_GOTTPREL_PREL19`), and `-fpic`
/// code loads addresses the same way (`GOT_LD_PREL19`). Both keep their
/// slots in every output, as in GNU ld.
#[test]
fn tiny_code_model_literal_got_loads_run() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "tls.c",
        "#include <stdio.h>\nextern __thread int v;\n\
         int main(void) { printf(\"%d\\n\", v); return 0; }\n",
    );
    t.write("tls_def.c", "__thread int v = 42;\n");
    t.write(
        "got.c",
        "#include <stdio.h>\nextern int gv; extern int f(void); int lib_gv(void);\n\
         int (*fp)(void) = f;\n\
         int main(void) { printf(\"%d %d %d %d\\n\", gv, f(), fp(), lib_gv()); return 0; }\n",
    );
    t.write("got_def.c", "int gv = 7;\nint f(void) { return 3; }\n");
    t.write("got_lib.c", "extern int gv;\nint lib_gv(void) { return gv + 1; }\n");
    t.cc(&["-O2", "-mcmodel=tiny", "-c", "tls.c", "tls_def.c"]);
    t.cc(&["-O2", "-mcmodel=tiny", "-fPIC", "-c", "got.c", "got_def.c", "got_lib.c"]);
    let relocations = t.readelf(&["-r"], "tls.o") + &t.readelf(&["-r"], "got.o");
    assert!(relocations.contains("R_AARCH64_TLSIE_LD_GOTTPREL_PREL19"));
    assert!(relocations.contains("R_AARCH64_GOT_LD_PREL19"));
    for mode in ["-no-pie", "-pie", "-static", "-static-pie"] {
        let (tls, got) = (format!("tls{mode}"), format!("got{mode}"));
        t.cc(&[mode, "tls.o", "tls_def.o", "-o", &tls]);
        t.expect(&tls, "42\n");
        t.cc(&[mode, "got.o", "got_def.o", "got_lib.o", "-o", &got]);
        t.expect(&got, "7 3 3 8\n");
    }
    // From a shared library: the program's thread-local through a
    // TLS_TPREL64 slot, the library's data through GLOB_DAT ones.
    t.cc(&["-O2", "-mcmodel=tiny", "-fPIC", "-c", "tls_def.c", "-o", "tls_pic.o"]);
    t.cc(&["-shared", "tls_pic.o", "-o", "libtd.so"]);
    t.cc(&["-shared", "got_def.o", "got_lib.o", "-o", "libgd.so"]);
    t.cc(&["tls.o", "-L.", "-ltd", "-o", "tls-dyn"]);
    t.expect("tls-dyn", "42\n");
    t.cc(&["got.o", "-L.", "-lgd", "-o", "got-dyn"]);
    t.expect("got-dyn", "7 3 3 8\n");
    let dynamic = t.dynamic_relocations("libgd.so", "R_AARCH64_");
    assert!(dynamic.contains(&"R_AARCH64_GLOB_DAT gv".to_string()), "{dynamic:?}");
}

/// Local-dynamic TLS and the MOVW forms of initial-exec: the small and
/// tiny sequences and the variable's DTPREL offset in ADD and load forms,
/// and the GOT slot's offset from `_GLOBAL_OFFSET_TABLE_` by movz/movk.
const TLS_SEQUENCES: &str = r#"
	.text
	.globl	ld_small, ld_tiny, ie_large, tv
	.hidden	tv
	.type	ld_small, %function
ld_small:
	stp	x29, x30, [sp, #-16]!
	adrp	x0, :tlsldm:tv
	add	x0, x0, :tlsldm_lo12_nc:tv
	bl	__tls_get_addr
	add	x0, x0, :dtprel_hi12:tv
	add	x0, x0, :dtprel_lo12_nc:tv
	ldp	x29, x30, [sp], #16
	ret
	.type	ld_tiny, %function
ld_tiny:
	stp	x29, x30, [sp, #-16]!
	adr	x0, :tlsldm:tv
	bl	__tls_get_addr
	ldr	x1, [x0, :dtprel_lo12:tv]
	add	x0, x0, :dtprel_lo12:tv
	ldp	x29, x30, [sp], #16
	ret
	.type	ie_large, %function
ie_large:
	adrp	x2, _GLOBAL_OFFSET_TABLE_
	add	x2, x2, :lo12:_GLOBAL_OFFSET_TABLE_
	movz	x0, #:gottprel_g1:itv
	movk	x0, #:gottprel_g0_nc:itv
	ldr	x0, [x2, x0]
	mrs	x1, tpidr_el0
	add	x0, x0, x1
	ret
	.section .tbss,"awT",%nobits
	.p2align 3
	.zero	24
tv:	.zero	8
"#;

const TLS_MAIN: &str = r#"
#include <stdio.h>
extern __thread long itv;
long *ld_small(void), *ld_tiny(void), *ie_large(void), *c_tv(void);
int main(void) {
    *ld_small() = 5;
    printf("%d %d %ld %d\n", ld_small() == c_tv(), ld_tiny() == c_tv(), *ld_tiny(),
           ie_large() == &itv);
    return 0;
}
"#;

#[test]
fn local_dynamic_and_large_initial_exec_run() {
    let Some(t) = setup() else {
        return;
    };
    t.write("tls.s", TLS_SEQUENCES);
    t.write("main.c", TLS_MAIN);
    t.write(
        "helper.c",
        "extern __thread long tv __attribute__((visibility(\"hidden\")));\n\
         long *c_tv(void) { return &tv; }\n__thread long itv = 3;\n",
    );
    t.cc(&["-O2", "-fPIC", "-c", "tls.s", "main.c", "helper.c"]);
    let want = "1 1 5 1\n";
    let objects = ["main.o", "tls.o", "helper.o"];
    for mode in ["-no-pie", "-pie", "-static", "-static-pie"] {
        let exe = format!("tls{mode}");
        t.cc(&[&[mode][..], &objects, &["-o", &exe]].concat());
        t.expect(&exe, want);
    }
    // A library keeps the sequences: the module's pair (DTPMOD64 against
    // no symbol) and an imported TP offset.
    t.cc(&["-shared", "tls.o", "helper.o", "-o", "libtls.so"]);
    t.cc(&["main.o", "-L.", "-ltls", "-o", "tls-dyn"]);
    t.expect("tls-dyn", want);
    let dynamic = t.dynamic_relocations("libtls.so", "R_AARCH64_TLS");
    assert!(dynamic.contains(&"R_AARCH64_TLS_DTPMOD64 ".to_string()), "{dynamic:?}");
    assert!(dynamic.contains(&"R_AARCH64_TLS_TPREL64 itv".to_string()), "{dynamic:?}");
    // An executable rewrites both local-dynamic sequences as GNU ld does:
    // `mrs x0, tpidr_el0`, `add x0, x0, #0x10` and no call.
    t.gnu(&["-static", "main.o", "tls.o", "helper.o", "-o", "tls-gnu"]);
    for exe in ["tls-static", "tls-gnu"] {
        for func in ["ld_small", "ld_tiny"] {
            let dis = t.view("objdump", &["-d", &format!("--disassemble={func}")], exe);
            assert!(dis.contains("d53bd040") && dis.contains("91004000"), "{exe}: {dis}");
            assert!(!dis.contains("\tbl\t"), "{exe}: {dis}");
        }
    }
}

/// Signed MOVW forms: of S + A (`MOVW_SABS_G*`, MOVN for a negative value)
/// and of S + A - P (`MOVW_PREL_G*`, forward and back).
const MOVW_SEQUENCES: &str = r#"
	.text
	.globl	prel_fwd, prel_back, sabs_neg, sabs_small, sabs_gv
	.type	prel_fwd, %function
prel_fwd:
1:	movz	x0, #:prel_g1:gv
	movk	x0, #:prel_g0_nc:gv+4
	adr	x1, 1b
	add	x0, x0, x1
	ret
before:
	nop
	.type	prel_back, %function
prel_back:
1:	movz	x0, #:prel_g1:before
	movk	x0, #:prel_g0_nc:before+4
	adr	x1, 1b
	add	x0, x0, x1
	adr	x2, before
	sub	x0, x0, x2
	ret
	.type	sabs_neg, %function
sabs_neg:
	movz	x0, #:abs_g1_s:neg
	movk	x0, #:abs_g0_nc:neg
	ret
	.type	sabs_small, %function
sabs_small:
	movz	x0, #:abs_g0_s:small
	ret
	.type	sabs_gv, %function
sabs_gv:
	movz	x0, #:abs_g2_s:gv
	movk	x0, #:abs_g1_nc:gv
	movk	x0, #:abs_g0_nc:gv
	ret
"#;

#[test]
fn signed_and_pc_relative_movw_forms_run() {
    let Some(t) = setup() else {
        return;
    };
    t.write("movw.s", MOVW_SEQUENCES);
    t.write("abs.s", "\t.globl neg, small\n\t.set neg, -0x12345\n\t.set small, -5\n");
    t.write(
        "main.c",
        r#"
#include <stdio.h>
long gv = 1;
long *prel_fwd(void);
long prel_back(void), sabs_neg(void), sabs_small(void), sabs_gv(void);
int main(void) {
    printf("%d %ld %ld %ld %d\n", prel_fwd() == &gv, prel_back(), sabs_neg(), sabs_small(),
           sabs_gv() == (long)&gv);
    return 0;
}
"#,
    );
    t.cc(&["-O2", "-c", "movw.s", "abs.s", "main.c"]);
    for mode in ["-no-pie", "-static"] {
        let exe = format!("movw{mode}");
        t.cc(&[mode, "main.o", "movw.o", "abs.o", "-o", &exe]);
        t.expect(&exe, "1 0 -74565 -5 1\n");
    }
    // An absolute address built in registers cannot move with a PIE, as GNU
    // ld also refuses; like GNU ld, its unchecked groups refuse even an
    // absolute symbol there (Y29-3).
    let err = t.fails(&["-pie", "main.o", "movw.o", "abs.o", "-o", "movw-pie"]);
    assert!(err.contains("R_AARCH64_MOVW_UABS_G0_NC against `neg`"), "{err}");
}

/// A local-dynamic DTPREL offset (`:dtprel_hi12:c`) is one in this module's
/// TLS block, which a thread-local another module defines does not have:
/// GNU ld refuses the link ("TLS relocation ... against undefined symbol"),
/// in an executable and a library alike, where bald linked it. The same
/// object links once the variable is the module's own.
#[test]
fn local_dynamic_offset_of_another_modules_thread_local_is_refused() {
    let Some(t) = setup() else {
        return;
    };
    t.write("def.c", "__thread int c = 100;\n");
    t.write(
        "ld.s",
        "\t.text\n\t.globl get\nget:\n\tstp x29, x30, [sp, -16]!\n\
         \tadrp x0, :tlsldm:c\n\tadd x0, x0, :tlsldm_lo12_nc:c\n\tbl __tls_get_addr\n\
         \tadd x0, x0, :dtprel_hi12:c\n\tadd x0, x0, :dtprel_lo12_nc:c\n\
         \tldp x29, x30, [sp], 16\n\tret\n",
    );
    t.cc(&["-O2", "-fPIC", "-c", "def.c", "-o", "def.o"]);
    t.cc(&["-c", "ld.s", "-o", "ld.o"]);
    t.bald_ok(&["-shared", "def.o", "-o", "libdef.so"]);
    for args in [&["-e", "get", "ld.o", "libdef.so", "-o", "exe"][..], &["-shared", "ld.o", "-o", "libld.so"]] {
        let refused = t.bald(args);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            !refused.status.success()
                && stderr.contains("unresolvable R_AARCH64_TLSLD_ADD_DTPREL_HI12 relocation against symbol `c`"),
            "{args:?}: {stderr}"
        );
    }
    t.bald_ok(&["-shared", "ld.o", "def.o", "-o", "libboth.so"]);
}
