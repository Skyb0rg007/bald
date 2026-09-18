use std::process::Command;

use crate::elf_core::TestDir;
use crate::elf_libc::bald_as_ld;

/// A cross-compiler command configured not to request linker passes that Bald
/// deliberately does not implement.
pub fn cross_link_command(compiler: &str) -> Command {
    let mut command = Command::new(compiler);
    if compiler
        .rsplit('/')
        .next()
        .is_some_and(|name| name.starts_with("aarch64"))
    {
        // Ubuntu's AArch64 GCC enables this rewrite in its built-in specs.
        // Disable it at the compiler-driver level so GCC does not inject the
        // unsupported linker option after the test's explicit arguments.
        command.arg("-mno-fix-cortex-a53-843419");
    }
    command
}

/// A C++ program that throws across a recursive call and catches by reference —
/// exercises the full unwinder: `.eh_frame` CFI, the `.eh_frame_hdr` search
/// table, the personality routine, and the `.gcc_except_table` LSDA (whose
/// typeinfo/personality pointers, on a PIE, resolve through `DW.ref.*` data
/// slots that need symbolic dynamic relocations against libstdc++).
pub const EXC_CPP: &str = r#"
#include <cstdio>
#include <stdexcept>
struct MyErr { int code; };
int deep(int n){ if(n==0) throw std::runtime_error("boom"); return deep(n-1); }
int level(int n){ if(n==2) throw MyErr{42}; return level(n+1); }
int main(){
    int score = 0;
    try { deep(5); } catch(const std::exception& e){ if(std::string(e.what())=="boom") score++; }
    try { level(0); } catch(const MyErr& e){ if(e.code==42) score++; }
    try { throw std::runtime_error("rt"); }
    catch(const std::logic_error&){ }
    catch(const std::runtime_error&){ score++; }
    printf("score=%d\n", score);
    return score==3 ? 0 : 1;
}
"#;

/// Cross-compile EXC_CPP with `<prefix>g++` using bald as `ld`, then run the
/// PIE under qemu-user. Skips cleanly when the cross toolchain or emulator is
/// absent. Covers the aarch64/riscv64 unwinder paths that x86-64 does not: the
/// symbolic `R_AARCH64_ABS64` / `R_RISCV_*` dynamic relocations for the
/// `DW.ref.*` exception slots, and (riscv64) the `R_RISCV_SET_ULEB128` /
/// `R_RISCV_SUB_ULEB128` label differences in `.gcc_except_table`.
pub fn cross_cxx_exceptions(prefix: &str, qemu: &str, sysroot: &str) {
    let gxx = format!("{prefix}g++");
    if Command::new(&gxx)
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: {gxx} not available");
        return;
    }
    if Command::new(qemu)
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: {qemu} not available");
        return;
    }
    let t = TestDir::new();
    let src = t.path("exc.cpp");
    std::fs::write(&src, EXC_CPP).unwrap();
    let exe = t.path("exc.out");
    let bdir = bald_as_ld(&t);
    let out = cross_link_command(&gxx)
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{gxx} -> bald link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = Command::new(qemu)
        .env("QEMU_LD_PREFIX", sysroot)
        .arg(&exe)
        .output()
        .expect("run under qemu");
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "score=3\n",
        "stderr:\n{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(
        res.status.code(),
        Some(0),
        "C++ exceptions should be caught, not terminate"
    );
}

/// A polymorphic type whose vtable/typeinfo live in a shared library, used
/// across the DSO boundary (a virtual call, a `dynamic_cast`, and an exception
/// thrown from the library and caught in the executable). The library link is
/// what this exercises: the vtable is a preemptible vague-linkage export, so
/// its own GOT slot (the constructor loads the vtable address through it) needs
/// a GLOB_DAT — a locally-defined-but-preemptible symbol, not a plain import.
pub const DSO_LIB_CPP: &str = r#"
#include <stdexcept>
struct Base { virtual ~Base(){} virtual int who(){ return 0; } };
struct Derived : Base { int v = 7; int who() override { return 1; } };
Base* make(){ return new Derived(); }
void do_throw(){ throw std::runtime_error("from-lib"); }
"#;

pub const DSO_MAIN_CPP: &str = r#"
#include <cstdio>
#include <stdexcept>
struct Base { virtual ~Base(){} virtual int who(){ return 0; } };
struct Derived : Base { int v = 7; int who() override { return 1; } };
extern Base* make();
extern void do_throw();
int main(){
    int score = 0;
    Base* b = make();
    if (b->who() == 1) score++;
    if (Derived* d = dynamic_cast<Derived*>(b)) { if (d->v == 7) score++; }
    delete b;
    try { do_throw(); } catch (const std::exception& e){ if (std::string(e.what())=="from-lib") score++; }
    printf("score=%d\n", score);
    return score == 3 ? 0 : 1;
}
"#;

/// Build a C++ shared library and an executable that uses its polymorphic type
/// across the DSO boundary, both linked by bald, then run under an emulator
/// (native when `prefix`/`qemu` are empty). Skips when tools are missing.
pub fn cross_dso_polymorphism(prefix: &str, qemu: &str, sysroot: &str) {
    let gxx = format!("{prefix}g++");
    if Command::new(&gxx)
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: {gxx} not available");
        return;
    }
    if !qemu.is_empty()
        && Command::new(qemu)
            .arg("--version")
            .output()
            .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: {qemu} not available");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let lib_src = t.path("dsolib.cpp");
    std::fs::write(&lib_src, DSO_LIB_CPP).unwrap();
    let so = t.path("libdso.so");
    let out = cross_link_command(&gxx)
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-fPIC", "-shared", "-o"])
        .arg(&so)
        .arg(&lib_src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{gxx} shared-lib link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let main_src = t.path("dsomain.cpp");
    std::fs::write(&main_src, DSO_MAIN_CPP).unwrap();
    let exe = t.path("dso.out");
    let out = cross_link_command(&gxx)
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(&main_src)
        .args(["-L", t.dir.path().to_str().unwrap(), "-ldso"])
        .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{gxx} executable link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let res = if qemu.is_empty() {
        Command::new(&exe)
            .env("LD_LIBRARY_PATH", t.dir.path())
            .output()
            .expect("run native")
    } else {
        Command::new(qemu)
            .env("QEMU_LD_PREFIX", sysroot)
            .env("LD_LIBRARY_PATH", t.dir.path())
            .arg(&exe)
            .output()
            .expect("run under qemu")
    };
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "score=3\n",
        "cross-DSO virtual call / dynamic_cast / throw failed; stderr:\n{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(res.status.code(), Some(0));
}

/// A shared library whose `compute` calls its own exported `helper`. Under
/// default (non-`-Bsymbolic`) ELF semantics that call is preemptible, so an
/// `LD_PRELOAD` must be able to redirect it: the intra-DSO call has to route
/// through `helper`'s PLT entry, not bind straight to the local definition.
/// This is what verifies the CALL26 / CALL_PLT scan+apply keyed on
/// interposable_gidx (a preemptible export, not just a cross-DSO import).
pub fn interpose_intra_dso_call(prefix: &str, qemu: &str, sysroot: &str) {
    let gxx = format!("{prefix}g++");
    if Command::new(&gxx)
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: {gxx} not available");
        return;
    }
    if !qemu.is_empty()
        && Command::new(qemu)
            .arg("--version")
            .output()
            .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: {qemu} not available");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path();
    let build_so = |src_name: &str, src: &str, out: &str| {
        let s = t.path(src_name);
        std::fs::write(&s, src).unwrap();
        let o = t.path(out);
        let r = cross_link_command(&gxx)
            .arg(format!("-B{}", bdir.display()))
            .args(["-O2", "-fPIC", "-shared", "-o"])
            .arg(&o)
            .arg(&s)
            .output()
            .unwrap();
        assert!(
            r.status.success(),
            "{gxx} {out} failed:\n{}",
            String::from_utf8_lossy(&r.stderr)
        );
        o
    };
    build_so(
        "ilib.cpp",
        "extern \"C\" int helper(int x){ return x + 1; }\n\
         extern \"C\" int compute(int x){ return helper(x) * 10; }\n",
        "libimain.so",
    );
    let pre = build_so(
        "ipre.cpp",
        "extern \"C\" int helper(int x){ return x + 1000; }\n",
        "libipre.so",
    );

    let main_src = t.path("imain.cpp");
    std::fs::write(
        &main_src,
        "#include <cstdio>\nextern \"C\" int compute(int);\n\
         int main(){ printf(\"r=%d\\n\", compute(5)); return 0; }\n",
    )
    .unwrap();
    let exe = t.path("imain.out");
    let r = cross_link_command(&gxx)
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(&main_src)
        .args(["-L", dir.to_str().unwrap(), "-limain"])
        .arg(format!("-Wl,-rpath,{}", dir.display()))
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "{gxx} exe failed:\n{}",
        String::from_utf8_lossy(&r.stderr)
    );

    let run = |preload: bool| -> String {
        let mut cmd = if qemu.is_empty() {
            Command::new(&exe)
        } else {
            let mut c = Command::new(qemu);
            c.env("QEMU_LD_PREFIX", sysroot).arg(&exe);
            c
        };
        cmd.env("LD_LIBRARY_PATH", dir);
        if preload {
            // qemu-user forwards the guest env; a host LD_PRELOAD would target
            // the emulator, so pass it through QEMU_SET_ENV for the cross runs.
            if qemu.is_empty() {
                cmd.env("LD_PRELOAD", &pre);
            } else {
                cmd.env("QEMU_SET_ENV", format!("LD_PRELOAD={}", pre.display()));
            }
        }
        String::from_utf8_lossy(&cmd.output().expect("run").stdout).into_owned()
    };
    // helper(5)=6 -> compute=60; interposed helper(5)=1005 -> compute=10050.
    assert_eq!(run(false), "r=60\n", "baseline call");
    assert_eq!(
        run(true),
        "r=10050\n",
        "intra-DSO call was not interposable (bound directly)"
    );
}

/// A non-PIE (`-no-pie`) executable dynamically linked against a shared library,
/// exercising lazy PLT binding and a copy relocation (reading the library's
/// exported data). The RELRO region must stop before `.got.plt` under lazy
/// binding, or the loader's first lazy PLT write faults on a read-only page —
/// which happens if a stray RELRO section (`.preinit_array`) is ordered after
/// `.got.plt`, stretching RELRO across it.
pub fn nopie_dynamic_lazy_binding(prefix: &str, qemu: &str, sysroot: &str) {
    let gxx = format!("{prefix}g++");
    if Command::new(&gxx)
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: {gxx} not available");
        return;
    }
    if !qemu.is_empty()
        && Command::new(qemu)
            .arg("--version")
            .output()
            .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: {qemu} not available");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path();
    let lib_src = t.path("nplib.cpp");
    std::fs::write(
        &lib_src,
        "extern \"C\" { int shared_val = 42; int add(int a,int b){ return a+b; } }\n",
    )
    .unwrap();
    let so = t.path("libnp.so");
    let r = cross_link_command(&gxx)
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-fPIC", "-shared", "-o"])
        .arg(&so)
        .arg(&lib_src)
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "{gxx} shared-lib failed:\n{}",
        String::from_utf8_lossy(&r.stderr)
    );

    let main_src = t.path("npmain.cpp");
    std::fs::write(
        &main_src,
        "#include <cstdio>\nextern \"C\" { extern int shared_val; int add(int,int); }\n\
         int main(){ int r = add(shared_val, 58); printf(\"r=%d\\n\", r); return r==100?0:1; }\n",
    )
    .unwrap();
    let exe = t.path("np.out");
    let r = cross_link_command(&gxx)
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&main_src)
        .args(["-L", dir.to_str().unwrap(), "-lnp"])
        .arg(format!("-Wl,-rpath,{}", dir.display()))
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "{gxx} -no-pie exe failed:\n{}",
        String::from_utf8_lossy(&r.stderr)
    );

    let res = if qemu.is_empty() {
        Command::new(&exe)
            .env("LD_LIBRARY_PATH", dir)
            .output()
            .expect("run native")
    } else {
        Command::new(qemu)
            .env("QEMU_LD_PREFIX", sysroot)
            .env("LD_LIBRARY_PATH", dir)
            .arg(&exe)
            .output()
            .expect("run under qemu")
    };
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "r=100\n",
        "non-PIE lazy binding / copy-reloc failed; stderr:\n{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(res.status.code(), Some(0));
}
