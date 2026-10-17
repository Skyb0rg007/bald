#![cfg(not(windows))]

//! ELF end-to-end tests: static runtime.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::{
    MUSL_DIR, bald_as_ld, compile_musl, fde_count, gcc_dir, glibc_static_available,
    link_glibc_static, link_with_musl, musl_available,
};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::with_bald;
use bald_test_support_elf::elf_fixtures::{EXIT_HELPERS, PLAIN};
use std::{path::Path, process::Command};

#[test]
fn musl_libc_hello_world() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !musl_available() {
        eprintln!("skipping: musl not installed");
        return;
    }
    let t = TestDir::new();
    let obj = compile_musl(
        &t,
        "hello.c",
        r#"
#include <stdio.h>
#include <string.h>
int main(void) {
    char buf[64];
    snprintf(buf, sizeof buf, "hello via %s libc!", "musl");
    puts(buf);
    return strlen(buf) & 0x7f;  /* 20 */
}
"#,
    );
    let exe = link_with_musl(&t, &[&obj]);
    let out = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "hello via musl libc!\n"
    );
    assert_eq!(out.status.code(), Some(20));
}

#[test]
fn musl_libc_stress() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !musl_available() {
        eprintln!("skipping: musl not installed");
        return;
    }
    let t = TestDir::new();
    let obj = compile_musl(
        &t,
        "stress.c",
        r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>
static int ctor_ran = 0;
__attribute__((constructor)) static void ctor(void) { ctor_ran = 42; }
static void bye(void) { puts("atexit ran"); }
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
int main(void) {
    if (ctor_ran != 42) return 1;               /* .init_array ran */
    int *v = malloc(100 * sizeof(int));
    for (int i = 0; i < 100; i++) v[i] = (i * 7919) % 100;
    qsort(v, 100, sizeof(int), cmp);
    for (int i = 1; i < 100; i++) if (v[i - 1] > v[i]) return 2;
    printf("sqrt(2) = %.4f\n", sqrt(2.0));
    errno = 0;
    if (fopen("/nonexistent-path-xyz", "r") || errno == 0) return 3;
    char *dup = strdup("heap string works");
    puts(dup);
    free(dup);
    free(v);
    atexit(bye);
    return 0;
}
"#,
    );
    let exe = link_with_musl(&t, &[&obj]);
    let out = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "sqrt(2) = 1.4142\nheap string works\natexit ran\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn musl_libc_pthreads_tls() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !musl_available() {
        eprintln!("skipping: musl not installed");
        return;
    }
    let t = TestDir::new();
    let obj = compile_musl(
        &t,
        "threads.c",
        r#"
#include <pthread.h>
#include <stdio.h>
#include <errno.h>
static __thread int tls_counter = 100;
static int results[4];
static void *worker(void *arg) {
    long id = (long)arg;
    tls_counter += id;          /* per-thread copy */
    errno = (int)id;            /* errno is TLS in musl */
    results[id] = tls_counter * 1000 + errno;
    return 0;
}
int main(void) {
    pthread_t th[4];
    for (long i = 0; i < 4; i++) pthread_create(&th[i], 0, worker, (void *)i);
    for (int i = 0; i < 4; i++) pthread_join(th[i], 0);
    for (long i = 0; i < 4; i++)
        if (results[i] != (100 + i) * 1000 + i) return 1;
    puts("4 threads, TLS + errno all correct");
    return 0;
}
"#,
    );
    let exe = link_with_musl(&t, &[&obj]);
    let out = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "4 threads, TLS + errno all correct\n"
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn musl_real_unwinder_walks_our_eh_frame() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // libgcc's unwinder walks bald's PT_GNU_EH_FRAME, .eh_frame_hdr, FDEs and
    // CIEs through several frames.
    if !musl_available() {
        eprintln!("skipping: musl not installed");
        return;
    }
    let Some(gcc) = gcc_dir().filter(|directory| directory.join("libgcc_eh.a").exists()) else {
        eprintln!("skipping: libgcc_eh.a not found");
        return;
    };
    let t = TestDir::new();
    let src = t.path("unwind.c");
    std::fs::write(
        &src,
        r#"
#include <stdio.h>
#include <unwind.h>
/* Minimal glibc-compatible _dl_find_object for a static binary: hand the
   unwinder the PT_GNU_EH_FRAME this linker produced. */
struct dl_find_object {
    unsigned long long dlfo_flags;
    void *dlfo_map_start, *dlfo_map_end;
    void *dlfo_link_map, *dlfo_eh_frame;
    unsigned long long reserved[7];
};
extern char __ehdr_start[], _end[];
int _dl_find_object(void *addr, struct dl_find_object *result) {
    char *e = __ehdr_start;
    unsigned long phoff = *(unsigned long *)(e + 32);
    unsigned short phentsize = *(unsigned short *)(e + 54);
    unsigned short phnum = *(unsigned short *)(e + 56);
    for (int i = 0; i < phnum; i++) {
        char *p = e + phoff + (unsigned long)i * phentsize;
        if (*(unsigned int *)p == 0x6474e550) { /* PT_GNU_EH_FRAME */
            result->dlfo_flags = 0;
            result->dlfo_map_start = e;
            result->dlfo_map_end = _end;
            result->dlfo_link_map = 0;
            result->dlfo_eh_frame = (void *)*(unsigned long *)(p + 16);
            return 0;
        }
    }
    (void)addr;
    return -1;
}
static int frames = 0;
static _Unwind_Reason_Code cb(struct _Unwind_Context *ctx, void *arg) {
    (void)arg;
    if (_Unwind_GetIP(ctx)) frames++;
    return _URC_NO_REASON;
}
__attribute__((noinline)) static void level3(void) {
    _Unwind_Backtrace(cb, 0);
    printf("unwound %s frames\n", frames >= 4 ? "enough" : "too few");
}
__attribute__((noinline)) static void level2(void) { level3(); __asm__ volatile(""); }
__attribute__((noinline)) static void level1(void) { level2(); __asm__ volatile(""); }
int main(void) { level1(); return frames >= 4 ? 0 : 1; }
"#,
    )
    .unwrap();
    let obj = t.path("unwind.o");
    output_ok(
        Command::new("musl-gcc")
            .args(["-c", "-fasynchronous-unwind-tables", "-o"])
            .arg(&obj)
            .arg(&src),
        "musl-gcc",
    );

    let exe = t.path("out");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(&exe)
            .arg("-static")
            .arg(format!("{MUSL_DIR}/crt1.o"))
            .arg(format!("{MUSL_DIR}/crti.o"))
            .arg(&obj)
            .args(["-L", MUSL_DIR, "-L"])
            .arg(gcc)
            .args(["-lc", "-lgcc_eh", "-lgcc"])
            .arg(format!("{MUSL_DIR}/crtn.o")),
        "bald",
    );
    let res = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "unwound enough frames\n"
    );
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn discarded_comdat_fdes_are_dropped() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Duplicate COMDAT functions across TUs each bring an FDE; the loser
    // group's FDE must not survive into the unwind table.
    const SRC: &str = r"
inline int comdat_fn(int v) { return v * 3 + 1; }
";
    let main_src = format!(
        "{EXIT_HELPERS}
extern int (*pf)(int);
void _start(void) {{ exit(pf(2)); }}"
    );
    let unwind_flags: &[&str] = &["-fasynchronous-unwind-tables"];

    let with_x = || {
        let mut t = TestDir::new();
        t.compile("main.c", &main_src, PLAIN);
        t.compile_cxx(
            "x.cpp",
            &format!("{SRC} int (*pf)(int) = &comdat_fn;"),
            unwind_flags,
        );
        t
    };
    let t1 = with_x();
    let exe1 = t1.link_ok(&[]);

    let mut t2 = with_x();
    t2.compile_cxx(
        "y.cpp",
        &format!("{SRC} int (*pg)(int) = &comdat_fn;"),
        unwind_flags,
    );
    let exe2 = t2.link_ok(&[]);

    assert_eq!(run(&exe1).status.code(), Some(7));
    assert_eq!(run(&exe2).status.code(), Some(7));
    assert_eq!(
        fde_count(&exe1),
        fde_count(&exe2),
        "discarded COMDAT FDE leaked into the unwind table"
    );
}

#[test]
fn output_symtab_works_with_nm() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS}
int global_data = 5;
static int local_fn(int x) {{ return x + global_data; }}
void _start(void) {{ exit(local_fn(2)); }}"
        ),
        PLAIN,
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(7));

    let out = Command::new("nm").arg(&exe).output().expect("run nm");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let has = |suffix: &str| text.lines().any(|l| l.ends_with(suffix));
    assert!(has(" T _start"), "no _start in nm output:\n{text}");
    assert!(
        has(" D global_data"),
        "no global_data in nm output:\n{text}"
    );
    assert!(has(" t local_fn"), "no local_fn in nm output:\n{text}");
}

#[test]
fn merge_strings_deduplicate_across_files() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Identical literals in different TUs must land at the same address
    // (SHF_MERGE dedup), and distinct ones must not. -O1 puts literals in
    // .rodata.str1.1 and keeps rodata addressing simple.
    let flags = [PLAIN, &["-O1"]].concat();
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS}
extern const char *str_a(void);
extern const char *str_b(void);
extern const char *str_c(void);
const char *local(void) {{ return \"shared literal\"; }}
void _start(void) {{
    int same = str_a() == str_b() && str_a() == local();
    int diff = str_a() != str_c();
    /* also check content survived relocation mapping */
    const char *s = str_a();
    int content = s[0] == 's' && s[7] == 'l' && s[13] == 'l';
    exit(same && diff && content ? 42 : (same ? 1 : 2));
}}"
        ),
        &flags,
    );
    t.compile(
        "a.c",
        r#"const char *str_a(void) { return "shared literal"; }"#,
        &flags,
    );
    t.compile(
        "b.c",
        r#"const char *str_b(void) { return "shared literal"; }"#,
        &flags,
    );
    t.compile(
        "c.c",
        r#"const char *str_c(void) { return "different literal"; }"#,
        &flags,
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn merge_strings_pie_data_pointers() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // In a PIE, the addend of an R_X86_64_RELATIVE pointing into a merged
    // string section is mapped through the deduplicated layout.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    // Two TUs share strings, so dedup reorders output offsets vs each input.
    let a = t.path("ma.c");
    std::fs::write(
        &a,
        r#"#include <stdio.h>
#include <string.h>
const char *A[] = {"alpha_one", "bravo_two", "charlie_three"};
extern const char *B[];
int main(void){
    if (strcmp(A[0],"alpha_one")||strcmp(A[1],"bravo_two")||strcmp(A[2],"charlie_three")) return 1;
    if (strcmp(B[0],"charlie_three")||strcmp(B[1],"bravo_two")) return 2;
    printf("%s %s %s %s\n", A[0], A[1], B[0], B[1]);
    return 0;
}"#,
    )
    .unwrap();
    let b = t.path("mb.c");
    std::fs::write(&b, r#"const char *B[] = {"charlie_three", "bravo_two"};"#).unwrap();
    let ao = t.path("ma.o");
    let bo = t.path("mb.o");
    for (src, obj) in [(&a, &ao), (&b, &bo)] {
        output_ok(
            Command::new("cc")
                .args(["-O2", "-fpie", "-c"])
                .arg(src)
                .arg("-o")
                .arg(obj),
            "cc",
        );
    }
    let exe = t.path("m.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-pie", "-o"])
            .arg(&exe)
            .arg(&ao)
            .arg(&bo),
        "link",
    );
    let res = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "alpha_one bravo_two charlie_three bravo_two\n"
    );
    assert_eq!(
        res.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}

#[test]
fn merge_constants_deduplicate() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Floating-point constants live in .rodata.cst8 (SHF_MERGE, entsize 8).
    let flags = [PLAIN, &["-O1"]].concat();
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS}
extern double da(void);
extern double db(void);
void _start(void) {{
    exit(da() + db() == 6.5 ? 42 : 1);
}}"
        ),
        &flags,
    );
    t.compile("da.c", "double da(void) { return 3.25; }", &flags);
    t.compile("db.c", "double db(void) { return 3.25; }", &flags);
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn merge_constants_preserve_strictest_duplicate_alignment() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // One cst8 fragment per dedup shard leaves the align-1 cst16 below eight
    // bytes into its shard; the identical align-16 copy may share it only if
    // the shared address is 16-aligned.
    t.compile(
        "shard-prefix.s",
        ".section .rodata.cst8,\"aM\",@progbits,8\n\
         .p2align 3\n\
         .quad 0, 2, 3, 4, 5, 8, 10, 15\n",
        &[],
    );
    let loose = t.compile(
        "loose-constant.s",
        ".section .rodata.cst16,\"aM\",@progbits,16\n\
         .ascii \"abcdefghijklmno\"\n\
         .byte 0\n",
        &[],
    );
    // GNU as aligns cst16 to 16; lower it to the alignment LLVM may emit.
    output_ok(
        Command::new("objcopy")
            .args(["--set-section-alignment", ".rodata.cst16=1"])
            .arg(&loose),
        "objcopy",
    );
    t.compile(
        "strict-constant.s",
        ".section .rodata.cst16,\"aM\",@progbits,16\n\
         .p2align 4\n\
         strict_constant:\n\
         .ascii \"abcdefghijklmno\"\n\
         .byte 0\n\
         .text\n\
         .globl _start\n\
         _start:\n\
         movaps strict_constant(%rip), %xmm0\n\
         xor %edi, %edi\n\
         mov $60, %eax\n\
         syscall\n",
        &[],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(
        run(&exe).status.code(),
        Some(0),
        "an align-16 merge constant was emitted at a misaligned address"
    );
}

#[test]
fn merge_constants_keep_duplicate_alignment_when_gc_compacts_them() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // Section GC re-places the surviving merge fragments. An align-8 owner
    // that an align-16 copy shares must keep 16-byte alignment once the dead
    // strings before it in its shard are gone and live odd-length strings
    // stay. Constants and strings share the .rodata pool; fragment GC runs
    // only for links of 8192 sections. `.L` names, like a compiler's, root
    // nothing themselves.
    const PIECES: usize = 64;
    let mut loose = String::from(".section .rodata.str1.1,\"aMS\",@progbits,1\n");
    for i in 0..300 {
        loose += &format!(".Ldead{i}: .asciz \"{}_{i}\"\n", "d".repeat(1 + i * 7 % 29));
    }
    for i in 0..60 {
        loose += &format!(".Llive{i}: .asciz \"{}_{i}\"\n", "l".repeat(1 + i * 5 % 23));
    }
    loose += ".section .text.dead,\"ax\",@progbits\n.globl dead\ndead:\n";
    for i in 0..300 {
        loose += &format!("lea .Ldead{i}(%rip), %rax\n");
    }
    loose += "ret\n.section .rodata.cst16,\"aM\",@progbits,16\n.p2align 3\n";
    for i in 0..PIECES {
        loose += &format!(".Lloose{i}: .quad {i}, 12\n");
    }
    loose += ".section .text.loose,\"ax\",@progbits\n.globl loose\nloose:\n";
    for i in 0..60 {
        loose += &format!("lea .Llive{i}(%rip), %rax\n");
    }
    for i in 0..PIECES {
        loose += &format!("lea .Lloose{i}(%rip), %rax\n");
    }
    loose += "ret\n";
    t.compile("loose.s", &loose, &[]);
    let mut strict = String::from(".section .rodata.cst16,\"aM\",@progbits,16\n.p2align 4\n");
    for i in 0..PIECES {
        strict += &format!(".Lstrict{i}: .quad {i}, 12\n");
    }
    strict += ".text\n.globl _start\n_start:\ncall loose\n";
    for i in 0..PIECES {
        strict += &format!("movaps .Lstrict{i}(%rip), %xmm0\n");
    }
    strict += "xor %edi, %edi\nmov $60, %eax\nsyscall\n";
    t.compile("strict.s", &strict, &[]);
    let filler: String = (0..8200)
        .map(|i| format!(".section .text.f{i},\"ax\",@progbits\n.globl f{i}\nf{i}: ret\n"))
        .collect();
    t.compile("filler.s", &filler, &[]);
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(
        run(&exe).status.code(),
        Some(0),
        "GC compaction moved a shared align-16 merge constant to a misaligned address"
    );
}

#[test]
fn ifunc_irelative_static_protocol() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Freestanding equivalent of what glibc's static startup does: walk
    // __rela_iplt_start..__rela_iplt_end, run each IRELATIVE resolver, patch
    // the slot, then call the ifunc through its canonical stub. The REL
    // spelling of the bounds is GNU ld's and lld's for REL targets only:
    // here it stays undefined, and a weak reference reads 0.
    let mut t = TestDir::new();
    t.compile(
        "ifunc.c",
        &format!(
            r#"{EXIT_HELPERS}
typedef struct {{ unsigned long r_offset, r_info; long r_addend; }} Rela;
extern Rela __rela_iplt_start[], __rela_iplt_end[];
extern char __rel_iplt_start[] __attribute__((weak)), __rel_iplt_end[] __attribute__((weak));

static int impl_picked(void) {{ return 42; }}
__attribute__((unused)) static int impl_wrong(void) {{ return 1; }}
static void *pick(void) {{ void *p = (void *)(&impl_picked); __asm__("" : "+r"(p)); return p; }}
int chosen(void) __attribute__((ifunc("pick")));

void _start(void) {{
    int n = 0;
    if (__rel_iplt_start || __rel_iplt_end) exit(6);
    for (Rela *r = __rela_iplt_start; r < __rela_iplt_end; r++) {{
        if ((unsigned)r->r_info != 37) exit(2);  /* R_X86_64_IRELATIVE */
        void *(*resolver)(void) = (void *(*)(void))r->r_addend;
        *(unsigned long *)r->r_offset = (unsigned long)resolver();
        n++;
    }}
    if (n != 1) exit(3);
    if (chosen() != 42) exit(4);
    /* address-of must go through the same canonical stub */
    int (*fp)(void) = &chosen;
    exit(fp() == 42 ? 42 : 5);
}}
"#
        ),
        PLAIN,
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn glibc_static_hello() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // glibc's static libc is the IFUNC gauntlet: memcpy/strlen/etc dispatch
    // through IRELATIVE relocations processed by its own startup code.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("hello.c");
    std::fs::write(
        &src,
        r#"
#include <stdio.h>
#include <string.h>
int main(void) {
    char buf[64];
    strcpy(buf, "glibc static works");
    printf("%s\n", buf);
    return (int)strlen(buf) & 0x7f;  /* 18 */
}
"#,
    )
    .unwrap();
    let obj = t.path("hello.o");
    output_ok(
        Command::new("gcc").args(["-c", "-o"]).arg(&obj).arg(&src),
        "gcc",
    );
    let exe = link_glibc_static(&t, &obj, false);
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "glibc static works\n");
    assert_eq!(res.status.code(), Some(18));
}

#[test]
fn glibc_static_cxx_exceptions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The everything test: static libstdc++ + glibc, iostream, vector,
    // string, and a real throw/catch driven by libgcc's unwinder walking
    // bald's .eh_frame_hdr.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("exc.cpp");
    std::fs::write(
        &src,
        r#"
#include <iostream>
#include <stdexcept>
#include <vector>
#include <string>
int main() {
    std::vector<std::string> v{"C++", "exceptions", "through", "bald"};
    try {
        for (auto &s : v) std::cout << s << " ";
        std::cout << "\n";
        throw std::runtime_error("caught!");
    } catch (const std::exception &e) {
        std::cout << "exception " << e.what() << std::endl;
        return 33;
    }
    return 1;
}
"#,
    )
    .unwrap();
    let obj = t.path("exc.o");
    output_ok(
        Command::new("g++").args(["-c", "-o"]).arg(&obj).arg(&src),
        "g++",
    );
    let exe = link_glibc_static(&t, &obj, true);
    let res = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "C++ exceptions through bald \nexception caught!\n"
    );
    assert_eq!(res.status.code(), Some(33));
}

#[test]
fn glibc_static_cxx_exceptions_without_eh_frame_hdr() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Without the search table, libgcc finds the frames only through what
    // crtbeginT registers: `mov $.eh_frame, %edi`, its empty .eh_frame's
    // section symbol, which must name the records linked after it. At zero
    // the unwinder found nothing and the throw aborted.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("exc.cpp");
    std::fs::write(
        &src,
        r#"
#include <cstdio>
#include <stdexcept>
__attribute__((noinline)) int f(int x) { if (x > 100) throw std::runtime_error("thrown"); return x; }
int main(int argc, char **) {
    try { f(argc * 1000); } catch (const std::exception &e) { std::printf("%s\n", e.what()); return 33; }
    return 1;
}
"#,
    )
    .unwrap();
    let obj = t.path("exc.o");
    output_ok(
        Command::new("g++")
            .args(["-O1", "-c", "-o"])
            .arg(&obj)
            .arg(&src),
        "g++",
    );
    let bdir = bald_as_ld(&t);
    let exe = t.path("out");
    output_ok(
        Command::new("g++")
            .arg(format!("-B{}", bdir.display()))
            .args(["-static", "-Wl,--no-eh-frame-hdr", "-o"])
            .arg(&exe)
            .arg(&obj),
        "g++ -B<bald> -static",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "thrown\n");
    assert_eq!(res.status.code(), Some(33));
}

#[test]
fn gcc_driver_uses_bald_as_ld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("d.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\nint main(void){puts(\"driver ok\");return 9;}\n",
    )
    .unwrap();
    let exe = t.path("d.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-static", "-o"])
            .arg(&exe)
            .arg(&src),
        "gcc",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "driver ok\n");
    assert_eq!(res.status.code(), Some(9));
}

#[test]
fn rustc_uses_bald_as_linker() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() || Command::new("rustc").arg("--version").output().is_err() {
        eprintln!("skipping: glibc static or rustc not available");
        return;
    }
    let t = TestDir::new();
    let src = t.path("hi.rs");
    std::fs::write(
        &src,
        r#"
fn main() {
    let v: Vec<String> = (1..=3).map(|i| format!("rust-{i}")).collect();
    println!("{} linked by bald", v.join(" "));
    let r = std::panic::catch_unwind(|| panic!("unwind test"));
    assert!(r.is_err());
    println!("panic caught, unwinding works");
    std::process::exit(21);
}
"#,
    )
    .unwrap();
    let exe = t.path("hi.out");
    let bdir = bald_as_ld(&t);
    output_ok(
        Command::new("rustc")
            .args(["-C", "target-feature=+crt-static", "-C"])
            .arg(format!("link-arg=-B{}", bdir.display()))
            .arg("-o")
            .arg(&exe)
            .arg(&src),
        "rustc",
    );
    let res = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "rust-1 rust-2 rust-3 linked by bald\npanic caught, unwinding works\n"
    );
    assert_eq!(res.status.code(), Some(21));
}

/// (start, end) of the image's PT_GNU_RELRO, if it has one.
fn relro_range(exe: &Path) -> Option<(u64, u64)> {
    let headers = readelf_stdout(&["-lW"], exe);
    let line = headers
        .lines()
        .find(|l| l.trim_start().starts_with("GNU_RELRO"))?;
    let f: Vec<_> = line.split_whitespace().collect();
    let hex = |i: usize| u64::from_str_radix(f[i].trim_start_matches("0x"), 16).unwrap();
    Some((hex(2), hex(2) + hex(5)))
}

/// Assert each of the sections `names` lies inside the image's RELRO region.
fn assert_in_relro(exe: &Path, names: &[&str]) {
    let (start, end) = relro_range(exe).expect("no PT_GNU_RELRO");
    let sections = readelf_stdout(&["-SW"], exe);
    for name in names {
        let (addr, size) = sections
            .lines()
            .find_map(|line| {
                let f: Vec<_> = line.split_once(']')?.1.split_whitespace().collect();
                let hex = |i: usize| u64::from_str_radix(f[i], 16).unwrap();
                (f.first() == Some(name)).then(|| (hex(2), hex(4)))
            })
            .unwrap_or_else(|| panic!("no {name}:\n{sections}"));
        assert!(
            start <= addr && addr + size <= end,
            "{name} [{addr:#x}, {:#x}) outside RELRO [{start:#x}, {end:#x})",
            addr + size
        );
    }
}

#[test]
fn static_executable_protects_its_relro_sections() {
    use std::os::unix::process::ExitStatusExt;
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("r.c");
    std::fs::write(
        &src,
        "extern void (*__init_array_start[])(void);\n\
         static void f(void) {}\n\
         __attribute__((constructor)) static void c(void) {}\n\
         int g = 7;\n\
         int *const cp[] = {&g};\n\
         int main(int argc, char **argv) {\n\
             if (argc > 1) *(void (*volatile *)(void))__init_array_start = f;\n\
             return *cp[0];\n\
         }\n",
    )
    .unwrap();
    // A static non-PIE image gets a RELRO region, as from ld and lld.
    let exe = t.path("r");
    output_ok(
        with_bald("gcc", &t)
            .args(["-fPIE", "-static", "-Wl,-z,relro", "-o"])
            .arg(&exe)
            .arg(&src),
        "gcc",
    );
    // (Its `.got` needs no region: a static image's is read-only.)
    assert_in_relro(&exe, &[".init_array", ".data.rel.ro"]);
    assert_eq!(run(&exe).status.code(), Some(7));
    let write = Command::new(&exe).arg("write").output().unwrap();
    assert_eq!(
        write.status.signal(),
        Some(11),
        "the .init_array write succeeded"
    );
}

#[test]
fn tls_template_lies_inside_relro() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("tl.c");
    std::fs::write(
        &src,
        "int g; __thread int t = 5; __thread int z;\n\
         int *const cp[] = {&g};\n\
         int main(void) { return t - 5 + z + (cp[0] != &g); }\n",
    )
    .unwrap();
    // The loader only reads the template, so ld and lld protect it with
    // the rest of the RELRO run, ahead of the arrays.
    for (out, mode) in [("pie", "-pie"), ("static", "-static")] {
        let exe = t.path(out);
        output_ok(
            with_bald("gcc", &t)
                .args(["-fPIE", mode, "-Wl,-z,relro", "-o"])
                .arg(&exe)
                .arg(&src),
            "gcc",
        );
        assert_in_relro(&exe, &[".tdata", ".init_array", ".data.rel.ro"]);
        assert_eq!(run(&exe).status.code(), Some(0), "{mode}");
    }
}
