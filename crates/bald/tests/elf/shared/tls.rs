use super::*;

#[test]
fn tls_inside_bald_built_shared_library() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    // GD/LD sequences in a bald-built .so stay __tls_get_addr calls, with no
    // DF_STATIC_TLS, so the library stays dlopen-able.
    let t = TestDir::new();
    let so = bald_shared_lib(
        &t,
        "libtl.so",
        "tl.c",
        r"
static __thread int counter = 30;    /* local-dynamic (module tls_index) */
__thread int shared_counter = 5;     /* exported: general-dynamic        */
int bump(int d) { counter += d; return counter; }
int bump_shared(int d) { shared_counter += d; return shared_counter; }
",
        &[],
    );
    let text = readelf_stdout(&["-d", "-r", "-W"], &so);
    assert!(
        text.contains("DTPMOD64"),
        "GD/LD need DTPMOD64 records:\n{text}"
    );
    assert!(
        !text.contains("STATIC_TLS"),
        "dynamic TLS must not force static TLS:\n{text}"
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        r"
extern __thread int shared_counter;
int bump(int); int bump_shared(int);
int main(void) {
    if (bump(3) != 33) return 1;
    if (bump(1) != 34) return 2;
    if (bump_shared(2) != 7) return 3;
    if (shared_counter != 7) return 4;   /* same block from the exe side */
    return 42;
}
",
    )
    .unwrap();
    let res = run_against(&t, &mainsrc, "tl");
    assert_eq!(
        res.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}

#[test]
fn dlopened_library_with_dynamic_tls() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    // A dlopened module's __thread accesses go through __tls_get_addr.
    let t = TestDir::new();
    bald_shared_lib(
        &t,
        "libdtls.so",
        "dtls.c",
        r"
#include <pthread.h>
static __thread int per_thread = 7;
__thread int exported_tls = 100;
int poke(int d) { per_thread += d; exported_tls += d; return per_thread; }
static void *worker(void *arg) {
    (void)arg;
    /* a fresh thread sees fresh initial values */
    return (void *)(long)(poke(1) * 1000 + exported_tls);
}
long run_worker(void) {
    pthread_t th;
    void *ret;
    if (pthread_create(&th, 0, worker, 0)) return -1;
    if (pthread_join(th, &ret)) return -2;
    return (long)ret;
}
",
        &[],
    );
    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        r#"
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    void *h = dlopen("./libdtls.so", RTLD_NOW);
    if (!h) { fprintf(stderr, "%s\n", dlerror()); return 1; }
    int (*poke)(int) = dlsym(h, "poke");
    long (*run_worker)(void) = dlsym(h, "run_worker");
    if (!poke || !run_worker) return 2;
    if (poke(3) != 10) return 3;          /* main thread: 7+3 */
    if (poke(0) != 10) return 4;          /* sticky in this thread */
    if (run_worker() != 8101) return 5;   /* fresh thread: (7+1)*1000 + 101 */
    if (poke(0) != 10) return 6;          /* untouched by the worker */
    puts("dynamic tls ok");
    return 0;
}
"#,
    )
    .unwrap();
    let exe = t.path("host.out");
    output_ok(Command::new("gcc").arg("-o").arg(&exe).arg(&mainsrc), "gcc");
    let res = Command::new(&exe)
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "dynamic tls ok\n",
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn tlsdesc_in_shared_library_stays_dynamic() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    // gnu2 descriptors in a bald-built .so stay R_X86_64_TLSDESC.
    let t = TestDir::new();
    let so = bald_shared_lib(
        &t,
        "libtd.so",
        "td.c",
        r"
static __thread int counter = 30;
__thread int exported_counter = 5;
int td_bump(int d) { counter += d; return counter; }
int td_bump_exported(int d) { exported_counter += d; return exported_counter; }
",
        &["-mtls-dialect=gnu2"],
    );
    let text = readelf_stdout(&["-d", "-r", "-W"], &so);
    assert!(
        text.contains("TLSDESC"),
        "expected R_X86_64_TLSDESC records:\n{text}"
    );
    assert!(
        !text.contains("STATIC_TLS"),
        "TLSDESC must not force static TLS:\n{text}"
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        r"
extern __thread int exported_counter;
int td_bump(int); int td_bump_exported(int);
int main(void) {
    if (td_bump(3) != 33) return 1;
    if (td_bump_exported(2) != 7) return 2;
    if (exported_counter != 7) return 3;
    return td_bump(9);  /* 42 */
}
",
    )
    .unwrap();
    let res = run_against(&t, &mainsrc, "td");
    assert_eq!(
        res.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}

#[test]
fn large_model_tls_sequences_relax_in_an_executable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    // gcc -mcmodel=large -fPIC calls __tls_get_addr as `movabs
    // $__tls_get_addr@PLTOFF,%rax; add %rbx,%rax; call *%rax` after the
    // GD/LD `lea`. GNU ld rewrites the 22 bytes to IE (the variable is in
    // a shared library) or LE (in the executable); bald used to refuse
    // the sequence as unrecognized.
    let t = TestDir::new();
    bald_shared_lib(&t, "libev.so", "ev.c", "__thread int ev = 100;\n", &[]);
    let dir = t.dir.path().to_str().unwrap();
    let src = t.path("main.c");
    std::fs::write(
        &src,
        r"
__thread int tv = 42;                        /* GD -> LE */
extern __thread int ev;                      /* GD -> IE */
static __thread int a = 3, b = 4;            /* LD -> LE */
__attribute__((noinline)) int gd(void) { return tv + ev; }
__attribute__((noinline)) int ld(int x) { a += x; b += x; return a + b; }
int main(int argc, char **argv) {
    (void)argv;
    return gd() == 142 && ld(argc) == 9 ? 42 : 1;
}
",
    )
    .unwrap();
    let exe = t.path("m.out");
    checked(
        Command::new("gcc")
            .arg(format!("-B{}", bald_as_ld(&t).display()))
            .args(["-O1", "-fPIC", "-mcmodel=large", "-pie", "-o"])
            .arg(&exe)
            .arg(&src)
            .args(["-L", dir, "-lev"]),
    );
    let res = run_with_library_path(&exe, dir);
    assert_eq!(
        res.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}
