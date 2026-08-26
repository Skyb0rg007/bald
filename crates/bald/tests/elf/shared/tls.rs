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
    // A __thread variable defined and used inside a bald-built .so. The
    // general/local-dynamic sequences are kept as real __tls_get_addr calls
    // against DTPMOD64/DTPOFF64 tls_index entries — no DF_STATIC_TLS, so the
    // library stays dlopen-able even when the static TLS reserve is spent.
    let t = TestDir::new();
    let so = bald_shared_lib(
        &t,
        "libtl.so",
        "tl.c",
        r#"
static __thread int counter = 30;    /* local-dynamic (module tls_index) */
__thread int shared_counter = 5;     /* exported: general-dynamic        */
int bump(int d) { counter += d; return counter; }
int bump_shared(int d) { shared_counter += d; return shared_counter; }
"#,
        &[],
    );
    let re = Command::new(readelf())
        .args(["-d", "-r", "-W"])
        .arg(&so)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&re.stdout);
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
        r#"
extern __thread int shared_counter;
int bump(int); int bump_shared(int);
int main(void) {
    if (bump(3) != 33) return 1;
    if (bump(1) != 34) return 2;
    if (bump_shared(2) != 7) return 3;
    if (shared_counter != 7) return 4;   /* same block from the exe side */
    return 42;
}
"#,
    )
    .unwrap();
    let dir = t.dir.path().to_str().unwrap().to_string();
    let exe = t.path("m.out");
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-ltl"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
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
    // dlopen is where real dynamic TLS matters: a module loaded at runtime
    // cannot count on space in the static TLS reserve, so its __thread
    // access must go through __tls_get_addr + DTPMOD64/DTPOFF64.
    let t = TestDir::new();
    bald_shared_lib(
        &t,
        "libdtls.so",
        "dtls.c",
        r#"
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
"#,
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
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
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
    // -mtls-dialect=gnu2 inside a bald-built .so: the descriptor sequence is
    // kept, resolved lazily via R_X86_64_TLSDESC — no static-TLS demand.
    let t = TestDir::new();
    let so = bald_shared_lib(
        &t,
        "libtd.so",
        "td.c",
        r#"
static __thread int counter = 30;
__thread int exported_counter = 5;
int td_bump(int d) { counter += d; return counter; }
int td_bump_exported(int d) { exported_counter += d; return exported_counter; }
"#,
        &["-mtls-dialect=gnu2"],
    );
    let re = Command::new(readelf())
        .args(["-d", "-r", "-W"])
        .arg(&so)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&re.stdout);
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
        r#"
extern __thread int exported_counter;
int td_bump(int); int td_bump_exported(int);
int main(void) {
    if (td_bump(3) != 33) return 1;
    if (td_bump_exported(2) != 7) return 2;
    if (exported_counter != 7) return 3;
    return td_bump(9);  /* 42 */
}
"#,
    )
    .unwrap();
    let dir = t.dir.path().to_str().unwrap().to_string();
    let exe = t.path("m.out");
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-ltd"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}
