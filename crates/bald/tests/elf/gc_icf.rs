#![cfg(not(windows))]

//! ELF end-to-end tests: gc icf.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_elf::elf_cache::*;
use bald_test_support_elf::elf_fixtures::*;
use std::process::Command;

#[test]
fn gc_sections_with_absolute_defsym_uses_final_resolution() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A --defsym can override a section definition after resolve phase 2,
    // so links carrying one initialize GC's target table from final
    // resolution. Collection and symbol injection must both hold there.
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-ffunction-sections", "-fdata-sections"])
        .collect();
    let src = format!(
        "{EXIT_HELPERS}{GC_FODDER}
extern char marker;
void _start(void) {{ exit((long)&marker == 0x4242 ? used(41) : 9); }}"
    );
    let mut t = TestDir::new();
    t.compile("m.c", &src, &flags);
    let gcd = t.link_ok(&["--gc-sections", "--defsym", "marker=0x4242"]);
    assert_eq!(run(&gcd).status.code(), Some(42));

    let mut t2 = TestDir::new();
    t2.compile("m.c", &src, &flags);
    let kept = t2.link_ok(&["--defsym", "marker=0x4242"]);
    assert_eq!(run(&kept).status.code(), Some(42));
    let (k, g) = (
        std::fs::metadata(&kept).unwrap().len(),
        std::fs::metadata(&gcd).unwrap().len(),
    );
    assert!(
        g + 4096 <= k,
        "final-resolution gc did not collect ({k} -> {g})"
    );
}

#[test]
fn gc_sections_follows_defsym_aliases_from_final_resolution() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The phase-2 view sees `alias` as undefined. resolve_finish redirects it
    // to `target`; GC must use that final definition or it will collect the
    // only implementation reached by the entry point.
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-ffunction-sections", "-fdata-sections"])
        .collect();
    let mut t = TestDir::new();
    t.compile(
        "entry.c",
        &format!("{EXIT_HELPERS}\nextern int alias(void);\nvoid _start(void) {{ exit(alias()); }}"),
        &flags,
    );
    t.compile(
        "target.c",
        "int target(void) { return 42; } int unused_alias_fodder(void) { return 9; }",
        &flags,
    );
    let exe = t.link_ok(&["--gc-sections", "--defsym", "alias=target"]);
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn gc_precompute_cache_warm_link_is_identical() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The gc precompute tables are cached beside the output; on a relink
    // where SOME input changed, the unchanged files' tables are decoded
    // from the cache instead of rebuilt from the relocations. (A relink
    // where NOTHING changed null-links away without running gc at all, so
    // the edit is what forces the decode path.) The decoded tables must
    // reproduce a cache-disabled cold link byte for byte.
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-ffunction-sections", "-fdata-sections"])
        .collect();
    let stable = format!("{EXIT_HELPERS}{GC_FODDER}");
    let mut t = TestDir::new();
    t.compile("m.c", &stable, &flags);
    t.compile(
        "n.c",
        "extern int used(int); extern void exit(int); void _start(void) { exit(used(40)); }",
        &flags,
    );
    let link_nofork = |t: &TestDir, out_name: &str, cache: bool| -> Vec<u8> {
        let exe = t.path(out_name);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
        cmd.arg("-o")
            .arg(&exe)
            .args(["--no-fork", "--gc-sections"])
            .args(&t.objects);
        if !cache {
            cmd.env("BALD_CACHE", "0");
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read(&exe).unwrap()
    };
    // Cold link: populates the cache (including m.o's gc tables).
    link_nofork(&t, "out", true);
    assert!(
        t.path("out.bald-cache").exists(),
        "no cache written; the warm path cannot be under test"
    );
    // Edit n.c so the relink cannot null-link; m.o's tables come from cache.
    t.objects.retain(|o| !o.ends_with("n.o"));
    t.compile(
        "n.c",
        "extern int used(int); extern void exit(int); void _start(void) { exit(used(41)); }",
        &flags,
    );
    let warm = link_nofork(&t, "out", true);
    // Same inputs, cache disabled: everything recomputed from scratch.
    let cold = link_nofork(&t, "scratch", false);
    assert_eq!(cold, warm, "cache-decoded gc tables changed the output");
    assert_eq!(run(&t.path("out")).status.code(), Some(42));
}

#[test]
fn gc_eh_frame_fde_bound_to_global_symbol() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Compilers bind FDE pc_begin relocations to section symbols; nothing
    // stops hand-written assembly from binding one to the global function
    // symbol directly. The gc FDE walk must translate such a symbol through
    // the dense global-index table instead of the local shndx lookup.
    const HAND_FDE: &str = r#"
    .text
    .globl gfn
    .type gfn, @function
gfn:
    movl $7, %eax
    ret
    .size gfn, .-gfn

    .section .gcc_except_table.gfn,"a",@progbits
.Llsda:
    .quad 0x4242

    # Clang and rustc use the architecture-specific section type here. The
    # GC scanners must recognize it just like PROGBITS.
    .section .eh_frame,"a",@unwind
.Lcie:
    .long .Lcie_end - .Lcie_start
.Lcie_start:
    .long 0
    .byte 1
    .string "zR"
    .uleb128 1
    .sleb128 -8
    .byte 16
    .uleb128 1
    .byte 0x1b
    .byte 0x0c, 7, 8
    .p2align 3
.Lcie_end:
.Lfde:
    .long .Lfde_end - .Lfde_start
.Lfde_start:
    .long .Lfde_start - .Lcie
    .long gfn - .
    .long 3
    .uleb128 0
    .long .Llsda - .
    .p2align 3
.Lfde_end:
"#;
    let mut t = TestDir::new();
    t.compile("h.s", HAND_FDE, &[]);
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int gfn(void); void _start(void) {{ exit(gfn() + 35); }}"),
        &["-ffreestanding", "-fno-pic", "-ffunction-sections"],
    );
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let sections = Command::new(readelf())
        .args(["-SW"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&sections.stdout).contains(".gcc_except_table"),
        "GC discarded a live FDE conditional target"
    );
}

#[test]
fn gc_retain_and_pinned_sections_survive() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // SHF_GNU_RETAIN sections and the classic pinned names (.ctors,
    // .preinit_array) are gc roots even when nothing references them.
    const PINNED: &str = r#"
    .section .preinit_array,"aw"
    .quad 0
    .section .ctors,"aw"
    .quad 0
"#;
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-ffunction-sections", "-fdata-sections"])
        .collect();
    let src = format!(
        "{EXIT_HELPERS}{GC_FODDER}
__attribute__((used, retain)) int retained_fn(int x) {{ return x * 3; }}
void _start(void) {{ exit(used(41)); }}"
    );
    let mut t = TestDir::new();
    t.compile("m.c", &src, &flags);
    t.compile("pin.s", PINNED, &[]);
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let sym = Command::new(readelf())
        .arg("-sW")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&sym.stdout).contains("retained_fn"),
        "retain-attributed function was collected"
    );
    let secs = Command::new(readelf())
        .arg("-SW")
        .arg(&exe)
        .output()
        .unwrap();
    let secs = String::from_utf8_lossy(&secs.stdout);
    // `.ctors` is pinned against gc, and — as in ld — it is collected into
    // `.init_array` rather than kept under its own name, so what survives is
    // the entry, not the section name.
    assert!(secs.contains(".init_array"), ".ctors was collected: {secs}");
    assert!(
        secs.contains(".preinit_array"),
        ".preinit_array was collected"
    );
}

#[test]
fn shared_lib_keeps_local_dynamic_tls() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A shared library cannot relax the local-dynamic TLS sequence: TLSLD
    // must resolve to the module's shared tls_index GOT entry (DTPMOD64 + 0)
    // and each variable keeps its DTPOFF against that base. Verified by
    // running the sequence through the real loader.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("tls.c");
    std::fs::write(
        &libsrc,
        "static __thread int ta = 30;
static __thread int tb = 10;
int get(int x) { ta += x; return ta + tb; }
",
    )
    .unwrap();
    let so = t.path("libldtls.so");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fpic", "-O1", "-ftls-model=local-dynamic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        format!(
            r#"
#include <dlfcn.h>
int main(void) {{
    void *h = dlopen("{}", RTLD_NOW);
    if (!h) return 1;
    int (*get)(int) = (int (*)(int))dlsym(h, "get");
    if (!get) return 2;
    return get(2);
}}
"#,
            so.display()
        ),
    )
    .unwrap();
    let exe = t.path("main.out");
    let out = Command::new("gcc")
        .args(["-o"])
        .arg(&exe)
        .arg(&mainsrc)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(42),
        "local-dynamic TLS in bald-linked .so misresolved"
    );
}

#[test]
fn tlsdesc_against_dso_symbol_relaxes_to_ie() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // An executable referencing a DSO-defined TLS variable through a TLSDESC
    // sequence (-mtls-dialect=gnu2) cannot use LE (the offset is the
    // loader's) and cannot keep DESC pointing at a local descriptor: bald
    // rewrites lea->mov against a GOTTPOFF slot (initial-exec).
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("impl.c");
    std::fs::write(&libsrc, "__thread int tvar = 40;\n").unwrap();
    let so = t.path("libdesctls.so");
    let out = Command::new("gcc")
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        "extern __thread int tvar;\nint main(void) { tvar += 2; return tvar; }\n",
    )
    .unwrap();
    let mobj = t.path("main.o");
    let out = Command::new("gcc")
        .args(["-c", "-O1", "-fpic", "-mtls-dialect=gnu2", "-o"])
        .arg(&mobj)
        .arg(&mainsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let exe = t.path("main.out");
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path().to_str().unwrap().to_string();
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&mobj)
        .args(["-L", &dir, "-ldesctls"])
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
        "TLSDESC->IE relaxation misresolved"
    );
}

#[test]
fn version_script_and_versioned_imports_share_the_index_space() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The versym index space is shared between .gnu.version_d and
    // .gnu.version_r. A shared library carrying BOTH — its own version
    // script nodes AND versioned libc imports — must number them without
    // collision, and its UND imports must carry st_value 0 (the canonical
    // PLT convention is executable-only). Found by zlib: free@GLIBC_2.2.5
    // read back as free@ZLIB_1.2.0 and the loader refused to bind.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("v.c");
    std::fs::write(
        &libsrc,
        "#include <stdlib.h>\n#include <string.h>\n\
         void *api_alloc(int n){ void *p = malloc(n); memset(p, 0, n); return p; }\n\
         int api_probe(void){ char *p = api_alloc(8); int r = p ? 42 : 1; free(p); return r; }\n",
    )
    .unwrap();
    let map = t.path("v.map");
    std::fs::write(
        &map,
        "VLIB_1.0 { global: api_alloc; api_probe; local: *; };\n",
    )
    .unwrap();
    let so = t.path("libvboth.so");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fpic", "-O1", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .arg(format!("-Wl,--version-script={}", map.display()))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Structural: no UND import may resolve to the library's OWN version
    // node, and UND st_value must be 0.
    let dyn_syms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&so)
        .output()
        .unwrap();
    let dtext = String::from_utf8_lossy(&dyn_syms.stdout);
    for line in dtext
        .lines()
        .filter(|l| l.contains(" UND ") && l.contains('@'))
    {
        assert!(
            !line.contains("@VLIB"),
            "undefined import bound to the library's own version node:\n{line}"
        );
        let value = line.split_whitespace().nth(1).unwrap();
        assert!(
            value.chars().all(|c| c == '0'),
            "UND import carries a nonzero st_value:\n{line}"
        );
    }
    assert!(
        dtext.contains("@GLIBC"),
        "expected versioned libc imports:\n{dtext}"
    );
    assert!(
        dtext.contains("api_alloc@@VLIB_1.0"),
        "export lost its version:\n{dtext}"
    );

    // Functional: the loader must accept it.
    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        format!(
            r#"
#include <dlfcn.h>
int main(void) {{
    void *h = dlopen("{}", RTLD_NOW);
    if (!h) return 1;
    int (*probe)(void) = (int (*)(void))dlsym(h, "api_probe");
    if (!probe) return 2;
    return probe();
}}
"#,
            so.display()
        ),
    )
    .unwrap();
    let exe = t.path("main.out");
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(42),
        "loader rejected the versioned library"
    );
}

#[test]
fn shared_cache_serves_sibling_outputs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // BALD_CACHE=<path> pointed at ONE file by several different outputs
    // (a test-suite build: N binaries sharing most inputs) serves the
    // parse-layer tables cross-output. Outputs must stay byte-identical
    // to cache-off links, including when the shared file's null/patch
    // records describe some OTHER output (identity checks reject them).
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-ffunction-sections"])
        .collect();
    let mut t = TestDir::new();
    t.compile(
        "lib.c",
        "int shared_fn(int x) { return x * 3 + 1; }",
        &flags,
    );
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS} extern int shared_fn(int); void _start(void) {{ exit(shared_fn(13)); }}"
        ),
        &flags,
    );
    let shared = t.path("shared.cache");
    let link_to = |out_name: &str, cache: Option<&std::path::Path>| -> Vec<u8> {
        let exe = t.path(out_name);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
        cmd.arg("-o").arg(&exe).arg("--no-fork").args(&t.objects);
        match cache {
            Some(c) => cmd.env("BALD_CACHE", c),
            None => cmd.env("BALD_CACHE", "0"),
        };
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read(&exe).unwrap()
    };
    let a = link_to("outa", Some(&shared)); // primes the shared cache
    assert!(shared.exists(), "shared cache not written");
    let b = link_to("outb", Some(&shared)); // sibling: parse served, own output
    let cold = link_to("outc", None);
    assert_eq!(a, cold, "shared-cache prime link diverged");
    assert_eq!(b, cold, "shared-cache sibling link diverged");
    assert_eq!(run(&t.path("outb")).status.code(), Some(40));
}

#[test]
fn icf_folds_identical_and_keeps_distinct() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // clone_a/clone_b: identical bytes, identical (empty) reference sets —
    // MUST fold. caller_a/caller_b: identical bytes whose call targets are
    // the (folded) clones — MUST fold via refinement. differ_a/differ_b:
    // identical bytes but DIFFERENT call targets — must NOT fold.
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-O1", "-ffunction-sections"])
        .collect();
    let mut t = TestDir::new();
    t.compile(
        "a.c",
        "int clone_a(int x) { return x * 7 + 3; }
int helper_one(int x) { return x + 11; }
int helper_two(int x) { return x - 11; }
__attribute__((noinline)) int caller_a(int x) { return clone_a(x) + 1; }
__attribute__((noinline)) int differ_a(int x) { return helper_one(x) + 5; }",
        &flags,
    );
    t.compile(
        "b.c",
        "int clone_b(int x) { return x * 7 + 3; }
extern int helper_two(int);
__attribute__((noinline)) int caller_b(int x) { return clone_b(x) + 1; }
__attribute__((noinline)) int differ_b(int x) { return helper_two(x) + 5; }",
        &flags,
    );
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS}
extern int caller_a(int), caller_b(int), differ_a(int), differ_b(int);
void _start(void) {{ exit(caller_a(1) + caller_b(2) + differ_a(3) + differ_b(4)); }}"
        ),
        &flags,
    );
    let folded = t.link_ok(&["--icf=all"]);
    // caller_a(1)=11, caller_b(2)=18, differ_a(3)=19, differ_b(4)=-2 -> 46
    assert_eq!(run(&folded).status.code(), Some(46));
    let a = sym_addrs(
        &folded,
        &[
            "clone_a", "clone_b", "caller_a", "caller_b", "differ_a", "differ_b",
        ],
    );
    assert_eq!(a[0], a[1], "identical leaves did not fold");
    assert_eq!(a[2], a[3], "recursive case did not fold");
    assert_ne!(a[4], a[5], "different-target functions WRONGLY folded");
}

#[test]
fn icf_refinement_keeps_structural_seeds_in_recursive_classes() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The two recursive partitions have the same topology but different
    // instruction bytes. Rehashing the previous class together with its
    // target let h(x, x) erase that structural distinction. The exact check
    // prevented a direct wrong fold, but it also lost the legitimate fold
    // within the second partition; a caller must not inherit the collision.
    let mut t = TestDir::new();
    t.compile(
        "recursive-icf.s",
        r#"
.section .text.a1,"ax",@progbits
.globl a1
.type a1,@function
a1: mov $1,%eax; ret; .quad b1+1
.size a1,.-a1
.section .text.a2,"ax",@progbits
.globl a2
.type a2,@function
a2: mov $1,%eax; ret; .quad b2+1
.size a2,.-a2
.section .text.b1,"ax",@progbits
.globl b1
.type b1,@function
b1: mov $4,%eax; ret; .quad a1+1
.size b1,.-b1
.section .text.b2,"ax",@progbits
.globl b2
.type b2,@function
b2: mov $4,%eax; ret; .quad a2+1
.size b2,.-b2
.section .text.wa,"ax",@progbits
.globl wa
.type wa,@function
wa: call a1; ret
.size wa,.-wa
.section .text.wb,"ax",@progbits
.globl wb
.type wb,@function
wb: call b1; ret
.size wb,.-wb
.section .text.entry,"ax",@progbits
.globl _start
.type _start,@function
_start:
  call wa
  mov %eax,%ebx
  call wb
  add %eax,%ebx
  mov %ebx,%edi
  mov $60,%eax
  syscall
.size _start,.-_start
"#,
        &[],
    );
    let exe = t.link_ok(&["--icf=all"]);
    assert_eq!(run(&exe).status.code(), Some(5));
    let a = sym_addrs(&exe, &["a1", "a2", "b1", "b2", "wa", "wb"]);
    assert_eq!(a[0], a[1], "first recursive class did not fold");
    assert_eq!(a[2], a[3], "second recursive class did not fold");
    assert_ne!(a[0], a[2], "different structural seeds merged");
    assert_ne!(a[4], a[5], "callers of different recursive classes folded");
}

#[test]
fn icf_off_is_byte_identical_to_before() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The feature must be invisible when off: same inputs with and without
    // the bald-icf machinery present in the binary — plain link vs
    // --icf=none — byte-identical.
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-O1", "-ffunction-sections"])
        .collect();
    let mut t = TestDir::new();
    t.compile(
        "m.c",
        &format!("{EXIT_HELPERS} int f(int x){{return x+1;}} int g(int x){{return x+1;}} void _start(void){{ exit(f(20)+g(20)); }}"),
        &flags,
    );
    let plain = t.link_ok(&[]);
    let bytes_plain = std::fs::read(&plain).unwrap();
    let off = t.link_ok(&["--icf=none"]);
    assert_eq!(bytes_plain, std::fs::read(&off).unwrap());
    assert_eq!(run(&plain).status.code(), Some(42));
}

#[test]
fn icf_safe_honors_address_significance() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // clang emits SHT_LLVM_ADDRSIG; a function whose address is taken is
    // listed there and must NOT fold under --icf=safe even when an
    // identical twin exists. The unlisted identical pair still folds.
    let have_clang = Command::new("clang").arg("--version").output().is_ok();
    if !have_clang {
        eprintln!("skipping: clang not available");
        return;
    }
    let t = TestDir::new();
    let src = t.path("s.c");
    std::fs::write(
        &src,
        "int taken_a(int x) { return x * 5 + 2; }
int taken_b(int x) { return x * 5 + 2; }
int plain_a(int x) { return x * 6 + 9; }
int plain_b(int x) { return x * 6 + 9; }
int (*volatile pa)(int) = taken_a;
int (*volatile pb)(int) = taken_b;
void exit(int c){ __asm__ volatile(\"syscall\"::\"a\"(60),\"D\"(c)); __builtin_unreachable(); }
void _start(void){ exit(pa(1) + pb(2) + plain_a(0) + plain_b(1)); }
",
    )
    .unwrap();
    let obj = t.path("s.o");
    let out = Command::new("clang")
        .args([
            "-c",
            "-O1",
            "-ffunction-sections",
            "-fno-pic",
            "-faddrsig",
            "-o",
        ])
        .arg(&obj)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exe = t.path("out");
    let link = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--icf=safe", "-o"])
        .arg(&exe)
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "{}",
        String::from_utf8_lossy(&link.stderr)
    );
    // taken_a(1)=7, taken_b(2)=12, plain_a(0)=9, plain_b(1)=15 -> 43
    assert_eq!(run(&exe).status.code(), Some(43));
    let a = sym_addrs(&exe, &["taken_a", "taken_b", "plain_a", "plain_b"]);
    assert_ne!(a[0], a[1], "address-taken functions folded under safe");
    assert_eq!(
        a[2], a[3],
        "address-insignificant twins did not fold under safe"
    );
}

#[test]
fn icf_folds_exception_code_and_unwinding_survives() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Folded functions keep exactly one FDE (the representative's); a
    // C++ exception thrown through a folded frame must still unwind.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("e.cpp");
    std::fs::write(
        &src,
        r#"
struct P { int v; };
__attribute__((noinline)) int thrower_a(int x) { if (x > 0) throw P{x}; return x; }
__attribute__((noinline)) int thrower_b(int x) { if (x > 0) throw P{x}; return x; }
int main() {
    int got = 0;
    try { thrower_a(40); } catch (const P &p) { got += p.v; }
    try { thrower_b(2); } catch (const P &p) { got += p.v; }
    return got;
}
"#,
    )
    .unwrap();
    let exe = t.path("out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O1", "-ffunction-sections", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-Wl,--icf=all")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(42),
        "exception through folded frame broke"
    );
    let a = sym_addrs(&exe, &["_Z9thrower_ai", "_Z9thrower_bi"]);
    assert_eq!(a[0], a[1], "identical throwers did not fold");
}

#[test]
fn icf_never_folds_across_different_catch_types() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Byte-identical functions catching DIFFERENT types differ only in
    // their LSDA's typeinfo reference — the code is identical. Folding
    // them rewrites catch behavior (found live in round 85: the folded
    // twin's exception escaped its own handler). The LSDA is part of the
    // fold identity.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("l.cpp");
    std::fs::write(
        &src,
        r#"
struct A { int v; };
struct B { int v; };
__attribute__((noinline)) int catch_a(int x) {
    try { if (x > 0) throw B{x}; } catch (const A &e) { return 50 + e.v; }
    return 1;
}
__attribute__((noinline)) int catch_b(int x) {
    try { if (x > 0) throw B{x}; } catch (const B &e) { return 50 + e.v; }
    return 1;
}
int main() {
    int r = 0;
    try { r += catch_b(5); } catch (...) { r += 1000; }
    try { r += catch_a(7); } catch (...) { r += 10; }
    return r;
}
"#,
    )
    .unwrap();
    let exe = t.path("out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O1", "-ffunction-sections", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-Wl,--icf=all")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(65),
        "fold across catch types changed behavior"
    );
    let a = sym_addrs(&exe, &["_Z7catch_ai", "_Z7catch_bi"]);
    assert_ne!(a[0], a[1], "different-LSDA functions must not fold");
}

#[test]
fn icf_all_folds_identical_rodata() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Identical const tables (different names, different TUs) fold under
    // --icf=all; a byte-identical FUNCTION must never alias a data table
    // even if the bytes matched (kind partitioning).
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-O1", "-ffunction-sections", "-fdata-sections"])
        .collect();
    let mut t = TestDir::new();
    t.compile(
        "a.c",
        "const int table_a[8] = {1,2,3,4,5,6,7,8};
const int table_x[8] = {9,9,9,9,9,9,9,8};",
        &flags,
    );
    t.compile("b.c", "const int table_b[8] = {1,2,3,4,5,6,7,8};", &flags);
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS}
extern const int table_a[8], table_b[8], table_x[8];
void _start(void) {{ exit(table_a[2] + table_b[3] + table_x[7] + 27); }}"
        ),
        &flags,
    );
    let exe = t.link_ok(&["--icf=all"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let a = sym_addrs(&exe, &["table_a", "table_b", "table_x"]);
    assert_eq!(a[0], a[1], "identical const tables did not fold");
    assert_ne!(a[0], a[2], "different tables wrongly folded");
}

#[test]
fn icf_never_folds_across_different_cfi() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Two functions with IDENTICAL machine code but DIFFERENT unwind rules
    // (hand-written .cfi directives) must not fold: the folded twin would
    // inherit the representative's FDE and unwind through wrong CFA rules.
    // Found live in round 86 (a legitimate unwind aborted). The FDE+CIE
    // opcodes are part of the fold identity.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let asm = t.path("f.s");
    std::fs::write(
        &asm,
        r#"
    .section .text.cfi_good,"ax",@progbits
    .globl cfi_good
    .type cfi_good, @function
cfi_good:
    .cfi_startproc
    subq $24, %rsp
    .cfi_adjust_cfa_offset 24
    call helper@PLT
    addq $24, %rsp
    .cfi_adjust_cfa_offset -24
    ret
    .cfi_endproc
    .size cfi_good, .-cfi_good

    .section .text.cfi_bad,"ax",@progbits
    .globl cfi_bad
    .type cfi_bad, @function
cfi_bad:
    .cfi_startproc
    subq $24, %rsp
    call helper@PLT
    addq $24, %rsp
    ret
    .cfi_endproc
    .size cfi_bad, .-cfi_bad
"#,
    )
    .unwrap();
    let fobj = t.path("f.o");
    assert!(
        Command::new("gcc")
            .args(["-c"])
            .arg(&asm)
            .arg("-o")
            .arg(&fobj)
            .output()
            .unwrap()
            .status
            .success()
    );
    let src = t.path("m.cpp");
    std::fs::write(
        &src,
        r#"
struct E { int v; };
extern "C" void helper();
extern "C" void cfi_good();
void helper() { throw E{42}; }
int main() { try { cfi_good(); } catch (const E &e) { return e.v; } return 0; }
"#,
    )
    .unwrap();
    let exe = t.path("out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O1", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg(&fobj)
        .arg("-Wl,--icf=all")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(42),
        "unwind through wrong-CFI fold broke"
    );
    let a = sym_addrs(&exe, &["cfi_good", "cfi_bad"]);
    assert_ne!(a[0], a[1], "different-CFI functions must not fold");
}

#[test]
fn icf_folds_functions_carrying_unwind_tables() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The FDE-identity machinery must not become so strict it blocks
    // LEGITIMATE folds: two identical functions WITH default unwind tables
    // (the common case — no -fno-asynchronous-unwind-tables) must still
    // fold. Guards against the round-86 CIE-back-pointer regression, where
    // the position-dependent FDE->CIE distance wrongly distinguished twins.
    let flags: Vec<&str> = ["-O1", "-ffunction-sections", "-fno-pic"].to_vec();
    let mut t = TestDir::new();
    t.compile("a.c", "int ua(int x) { return x + 21; }", &flags);
    t.compile("b.c", "int ub(int x) { return x + 21; }", &flags);
    t.compile(
        "main.c",
        &format!("{EXIT_HELPERS} extern int ua(int), ub(int); void _start(void) {{ exit(ua(0) + ub(0)); }}"),
        &flags,
    );
    let exe = t.link_ok(&["--icf=all"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let a = sym_addrs(&exe, &["ua", "ub"]);
    assert_eq!(a[0], a[1], "identical FDE-bearing functions did not fold");
}

#[test]
fn icf_folds_functions_referencing_equal_string_literals() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Two byte-identical functions that reference DISTINCT string literals
    // via named local symbols (.LC*) in per-function merge sections must
    // fold ONLY when the referenced strings are equal. Round 88: the
    // merge-fragment lookup for a named symbol locates the fragment by the
    // symbol's st_value (the -4 PC-correction addend applies after), so
    // clones referencing equal literals across TUs tokenize identically —
    // the fold-volume gap to mold was almost entirely these.
    let flags: Vec<&str> = [
        "-O1",
        "-ffunction-sections",
        "-fdata-sections",
        "-fmerge-all-constants",
        "-fno-pic",
    ]
    .to_vec();
    let mut t = TestDir::new();
    t.compile(
        "s.c",
        "int checksum(const char *p){ int s=0; while(*p) s+=(unsigned char)*p++; return s; }
__attribute__((noinline)) int sum_a(void){ return checksum(\"ABC\"); }
__attribute__((noinline)) int sum_b(void){ return checksum(\"XYZ\"); }
__attribute__((noinline)) int sum_c(void){ return checksum(\"ABC\"); }",
        &flags,
    );
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS} extern int sum_a(void), sum_b(void), sum_c(void);
void _start(void) {{ exit(sum_a() - sum_b() + sum_c() - 131); }}"
        ),
        &flags,
    );
    let exe = t.link_ok(&["--icf=all"]);
    // ABC=198, XYZ=267 -> 198-267+198-131 = -2 -> 254; a wrong a/b fold gives 67.
    assert_eq!(
        run(&exe).status.code(),
        Some(254),
        "wrong-string fold changed behavior"
    );
    let a = sym_addrs(&exe, &["sum_a", "sum_b", "sum_c"]);
    assert_eq!(a[0], a[2], "equal-string-literal clones did not fold");
    assert_ne!(
        a[0], a[1],
        "distinct-string-literal functions WRONGLY folded"
    );
}

#[test]
fn icf_deep_chains_converge_without_losing_valid_folds() {
    use std::fmt::Write as _;
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let depth = 64;
    let mut source = String::from(
        ".section .text._start,\"ax\",@progbits\n.globl _start\n_start:\n\
         call a0\nmov %eax,%ebx\ncall b0\nadd %eax,%ebx\n\
         call c0\nadd %ebx,%eax\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
    );
    // A and C are equivalent all the way down. B differs only at its leaf.
    // No two different depths are equivalent: folding one creates a cycle.
    for (prefix, leaf) in [('a', 1), ('b', 2), ('c', 1)] {
        for i in 0..depth {
            writeln!(
                source,
                ".section .text.{prefix}{i},\"ax\",@progbits\n\
                .globl {prefix}{i}\n.type {prefix}{i},@function\n{prefix}{i}:"
            )
            .unwrap();
            if i + 1 < depth {
                writeln!(source, "jmp {prefix}{}", i + 1).unwrap();
            } else {
                writeln!(source, "mov ${leaf},%eax\nret").unwrap();
            }
            writeln!(source, ".size {prefix}{i},.-{prefix}{i}").unwrap();
        }
    }
    t.compile("deep-icf.s", &source, &[]);
    let names: Vec<_> = ['a', 'b', 'c']
        .into_iter()
        .flat_map(|prefix| (0..depth).map(move |i| format!("{prefix}{i}")))
        .collect();
    let refs: Vec<_> = names.iter().map(String::as_str).collect();
    let mut previous = None;
    for threads in ["--threads=1", "--threads=4"] {
        let exe = t.link_ok(&["--icf=all", threads]);
        let addresses = sym_addrs(&exe, &refs);
        // Check addresses before running: a regression must fail, not hang.
        let unique: std::collections::HashSet<_> = addresses[..2 * depth].iter().collect();
        assert_eq!(unique.len(), 2 * depth, "different depths or leaves folded");
        assert_eq!(
            &addresses[..depth],
            &addresses[2 * depth..],
            "identical chains did not fold"
        );
        assert_eq!(run(&exe).status.code(), Some(4));
        if let Some(previous) = previous {
            assert_eq!(addresses, previous, "thread count changed folding");
        }
        previous = Some(addresses);
    }
}

#[test]
fn icf_target_fields_keep_registers_and_implicit_addends() {
    let available = |program: &str| {
        Command::new(program)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    };
    if !available("clang") || !available(readelf()) {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // Apple's clang registers no RISC-V backend.
    let registered = Command::new("clang")
        .arg("-print-targets")
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    for (target, first, different) in [
        (
            "x86_64-linux-gnu",
            ".long _GLOBAL_OFFSET_TABLE_ - .\n.long 1",
            ".long _GLOBAL_OFFSET_TABLE_ - .\n.long 2",
        ),
        (
            "aarch64-linux-gnu",
            "adrp x0, datum\nret",
            "adrp x1, datum\nret",
        ),
        (
            "i386-linux-gnu",
            "mov $datum, %eax\nret",
            "mov $datum+4, %eax\nret",
        ),
        (
            "riscv64-linux-gnu",
            "lui a0, %hi(datum)\nret",
            "lui a1, %hi(datum)\nret",
        ),
    ] {
        let backend = match target.split('-').next().unwrap() {
            "x86_64" => "x86-64",
            "i386" => "x86",
            other => other,
        };
        if !registered
            .lines()
            .any(|line| line.split_whitespace().next() == Some(backend))
        {
            eprintln!("skipping: clang has no {backend} backend");
            continue;
        }
        let mut t = TestDir::new();
        let mut source = String::new();
        for (name, body) in [("a", first), ("b", different), ("c", first)] {
            source.push_str(&format!(
                ".section .text.{name},\"ax\",@progbits\n.globl {name}\n{name}:\n{body}\n"
            ));
        }
        source.push_str(".data\n.globl datum\ndatum: .quad 0\n");
        let src = t.path("fields.s");
        let obj = t.path("fields.o");
        std::fs::write(&src, source).unwrap();
        let output = Command::new("clang")
            .args(["-target", target, "-c"])
            .arg(src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        t.objects.push(obj);
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.link_ok(&["--icf=all", "-e", "a", threads]);
            let addresses = sym_addrs(&image, &["a", "b", "c"]);
            assert_eq!(addresses[0], addresses[2], "{target}: clones not folded");
            assert_ne!(
                addresses[0], addresses[1],
                "{target}: different register/addend folded"
            );
        }
    }
}
