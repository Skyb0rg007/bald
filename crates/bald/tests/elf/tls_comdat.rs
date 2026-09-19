#![cfg(not(windows))]

//! ELF end-to-end tests: tls comdat.

use bald_test_support_base::elf_core::*;
use bald_test_support_elf::elf_fixtures::*;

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
            r#"{TLS_SETUP}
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
"#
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
            r#"{TLS_SETUP}
extern int get_tls(void);
extern void set_tls(int);
void _start(void) {{
    setup_tls();
    if (get_tls() != 41) exit(1);
    set_tls(19);
    exit(get_tls());  /* 19 */
}}
__thread int ie_var = 41;
"#
        ),
        PLAIN,
    );
    t.compile(
        "accessor.c",
        r#"
extern __thread int ie_var;
int get_tls(void) { return ie_var; }
void set_tls(int v) { ie_var = v; }
"#,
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
            r#"{TLS_SETUP}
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
"#
        ),
        PLAIN,
    );
    t.compile(
        "accessor.c",
        r#"
extern __thread int shared_tls;
static __thread int local_acc = 4;
int bump_shared(int d) { shared_tls += d; return shared_tls; }
int bump_local(int d) { local_acc += d; return local_acc; }
"#,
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
        &format!(
            r#"{CXX_SHARED} extern "C" int use_a(int x) {{ return shared_add(tmax(x, 1), 2); }}"#
        ),
        &[],
    );
    t.compile_cxx(
        "b.cpp",
        &format!(
            r#"{CXX_SHARED} extern "C" int use_b(int x) {{ return shared_add(tmax(x, 3), 4); }}"#
        ),
        &[],
    );
    let exe = t.link_ok(&[]);
    assert_eq!(run(&exe).status.code(), Some(17));
}

#[test]
fn comdat_duplicate_copies_are_dropped_not_just_tolerated() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // x.cpp and y.cpp contain ONLY a comdat function (plus a data pointer to
    // force emission). Linking main+x and main+x+y must produce identical
    // .text sizes: the duplicate group is discarded, not appended.
    const PURE_COMDAT: &str = r#"
inline long big_inline(long v) {
    long r = v;
    for (int i = 0; i < 100; i++) r = r * 3 + i;
    return r;
}
"#;
    let main_src = format!(
        "{EXIT_HELPERS}
extern long (*px)(long);
void _start(void) {{ exit(px(1) & 0x3f); }}"
    );

    let mut t1 = TestDir::new();
    t1.compile("main.c", &main_src, PLAIN);
    t1.compile_cxx(
        "x.cpp",
        &format!("{PURE_COMDAT} long (*px)(long) = &big_inline;"),
        &[],
    );
    let exe1 = t1.link_ok(&[]);

    let mut t2 = TestDir::new();
    t2.compile("main.c", &main_src, PLAIN);
    t2.compile_cxx(
        "x.cpp",
        &format!("{PURE_COMDAT} long (*px)(long) = &big_inline;"),
        &[],
    );
    t2.compile_cxx(
        "y.cpp",
        &format!("{PURE_COMDAT} long (*py)(long) = &big_inline;"),
        &[],
    );
    let exe2 = t2.link_ok(&[]);

    assert_eq!(run(&exe1).status.code(), run(&exe2).status.code());
    assert_eq!(
        text_size(&exe1),
        text_size(&exe2),
        "duplicate COMDAT group contributed to .text"
    );
}
