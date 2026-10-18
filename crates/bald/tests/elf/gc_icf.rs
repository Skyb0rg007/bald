#![cfg(not(windows))]

//! ELF end-to-end tests: gc icf.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::{available, readelf, readelf_stdout};
use bald_test_support_elf::elf_cache::{GC_FODDER, sym_addrs, sym_addrs_opt};
use bald_test_support_elf::elf_fixtures::EXIT_HELPERS;
use bald_test_support_elf::elf_harness::{driver, link_image, plain_with, write_file, x86_64_host};
use std::path::PathBuf;
use std::process::Command;

/// Build a C++ program with g++ and bald under `--icf=all`.
fn gxx_icf(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = write_file(t, name, source);
    let exe = t.path("out");
    output_ok(
        driver(t, "g++")
            .args(["-O1", "-ffunction-sections", "-no-pie", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg("-Wl,--icf=all"),
        "g++/bald",
    );
    exe
}

/// Address of the one symbol of an ICF-folded group still in `.symtab`:
/// symbols of a folded-away copy are omitted, the kept copy's remain.
#[track_caller]
fn sole_survivor(addrs: &[Option<u64>], group: &[usize], what: &str) -> u64 {
    let present: Vec<u64> = group.iter().filter_map(|&i| addrs[i]).collect();
    assert_eq!(present.len(), 1, "{what}: {group:?} -> {addrs:x?}");
    present[0]
}

/// Address of an unfolded symbol, which must stay in `.symtab`.
#[track_caller]
fn kept(addrs: &[Option<u64>], i: usize, what: &str) -> u64 {
    addrs[i].unwrap_or_else(|| panic!("{what}: symbol #{i} missing -> {addrs:x?}"))
}

#[test]
fn gc_sections_with_absolute_defsym_uses_final_resolution() {
    if !x86_64_host() {
        return;
    }
    // A --defsym can override a section definition after resolve phase 2,
    // so links carrying one initialize GC's target table from final
    // resolution. Collection and symbol injection must both hold there.
    let flags = plain_with(&["-ffunction-sections", "-fdata-sections"]);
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
    if !x86_64_host() {
        return;
    }
    // The phase-2 view sees `alias` as undefined. resolve_finish redirects it
    // to `target`; GC must use that final definition or it will collect the
    // only implementation reached by the entry point.
    let flags = plain_with(&["-ffunction-sections", "-fdata-sections"]);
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
    if !x86_64_host() {
        return;
    }
    // After an edit, the unchanged inputs' gc tables are decoded from the
    // cache and must reproduce a cache-disabled link byte for byte.
    let flags = plain_with(&["-ffunction-sections", "-fdata-sections"]);
    let stable = format!("{EXIT_HELPERS}{GC_FODDER}");
    let mut t = TestDir::new();
    t.compile("m.c", &stable, &flags);
    t.compile(
        "n.c",
        "extern int used(int); extern void exit(int); void _start(void) { exit(used(40)); }",
        &flags,
    );
    let args = ["--no-fork", "--gc-sections"];
    // Cold link: populates the cache (including m.o's gc tables).
    link_image(&t, "out", &args, &[]);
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
    let warm = link_image(&t, "out", &args, &[]);
    let cold = link_image(&t, "scratch", &args, &[("BALD_CACHE", "0")]);
    assert_eq!(cold, warm, "cache-decoded gc tables changed the output");
    assert_eq!(run(&t.path("out")).status.code(), Some(42));
}

#[test]
fn gc_eh_frame_fde_bound_to_global_symbol() {
    if !x86_64_host() {
        return;
    }
    // Hand-written assembly may bind an FDE's pc_begin to a global symbol
    // rather than the section symbol compilers use.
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
    assert!(
        readelf_stdout(&["-SW"], &exe).contains(".gcc_except_table"),
        "GC discarded a live FDE conditional target"
    );
}

#[test]
fn gc_retain_and_pinned_sections_survive() {
    if !x86_64_host() {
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
    let flags = plain_with(&["-ffunction-sections", "-fdata-sections"]);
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
    assert!(
        readelf_stdout(&["-sW"], &exe).contains("retained_fn"),
        "retain-attributed function was collected"
    );
    let secs = readelf_stdout(&["-SW"], &exe);
    // As in ld, the pinned `.ctors` survives inside `.init_array`.
    assert!(secs.contains(".init_array"), ".ctors was collected: {secs}");
    assert!(
        secs.contains(".preinit_array"),
        ".preinit_array was collected"
    );
}

/// SHF_LINK_ORDER metadata (`__patchable_function_entries` and the like)
/// lives exactly as long as the section it describes, as in lld: a dead
/// function's entry goes, a live one's stays even with nothing referring to
/// it, and `__start_`/`__stop_` references keep no entry (or its function)
/// alive by themselves.
#[test]
fn gc_link_order_sections_follow_their_linked_section() {
    if !x86_64_host() {
        return;
    }
    const META: &str = r#"
    .section .text.live,"ax",@progbits
live: ret
    .section .text.dead,"ax",@progbits
dead: ret
    .section meta,"awo",@progbits,_start
    .quad _start
    .section meta,"awo",@progbits,live
    .quad live
    .section meta,"awo",@progbits,dead
    .quad dead
"#;
    // Exits with the number of `meta` entries the image kept.
    let counted = format!(
        "{META}
    .section .text._start,\"ax\",@progbits
    .globl _start
_start: call live
    lea __start_meta(%rip), %rsi
    lea __stop_meta(%rip), %rdi
    sub %rsi, %rdi
    shr $3, %rdi
    mov $60, %eax
    syscall
"
    );
    let mut t = TestDir::new();
    t.compile("counted.s", &counted, &[]);
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(2));
    assert!(!readelf_stdout(&["-sW"], &exe).contains(" dead"));

    // Through -r each entry stays a section of its own, linked to the one
    // it describes, as in ld and lld, so a later collecting link still
    // keeps exactly the live functions' entries.
    let partial = t.path("partial.o");
    std::fs::rename(t.link_ok(&["-r"]), &partial).unwrap();
    let sections = readelf_stdout(&["-SW"], &partial);
    assert_eq!(sections.matches(" meta ").count(), 3, "{sections}");
    t.objects = vec![partial];
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(2));
    assert!(!readelf_stdout(&["-sW"], &exe).contains(" dead"));

    let unreferenced = format!(
        "{META}
    .section .text._start,\"ax\",@progbits
    .globl _start
_start: call live
    xor %edi, %edi
    mov $60, %eax
    syscall
"
    );
    let mut t = TestDir::new();
    t.compile("unreferenced.s", &unreferenced, &[]);
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let sections = readelf_stdout(&["-SW"], &exe);
    let meta = sections
        .lines()
        .find(|line| line.contains(" meta "))
        .unwrap_or_else(|| panic!("live functions lost their entries:\n{sections}"));
    // Name, type, address, offset, size.
    let size = meta
        .split_whitespace()
        .skip_while(|f| *f != "meta")
        .nth(4)
        .unwrap();
    assert_eq!(size, "000010", "{meta}");
}

/// A `__start_`/`__stop_` reference keeps the sections it selects only
/// from a section that is itself kept, as in GNU ld: a dead function's
/// reference keeps nothing.
#[test]
fn gc_start_stop_references_count_only_from_live_sections() {
    if !x86_64_host() {
        return;
    }
    let source = |reference: &str| {
        format!(
            ".globl _start\n_start: {reference}\nret\n\
             .section myset,\"a\"\n.quad 1\n\
             .section .text.dead,\"ax\"\nlea __start_myset(%rip), %rax\nret\n"
        )
    };
    for (reference, args, kept) in [
        ("nop", &[][..], false),
        ("lea __stop_myset(%rip), %rax", &[], true),
        (
            "lea __stop_myset(%rip), %rax",
            &["-z", "nostart-stop-gc"],
            true,
        ),
    ] {
        let mut t = TestDir::new();
        t.compile("ss.s", &source(reference), &[]);
        let mut all = vec!["--gc-sections"];
        all.extend_from_slice(args);
        let exe = t.link_ok(&all);
        let sections = readelf_stdout(&["-SW"], &exe);
        assert_eq!(
            sections.contains(" myset "),
            kept,
            "{reference} {args:?}:\n{sections}"
        );
    }
}

/// `--gc-sections` keeps or drops a COMDAT group whole, as GNU ld and lld
/// do: a reference to one member keeps the others.
#[test]
fn gc_keeps_comdat_groups_whole() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "g.s",
        ".globl _start\n_start: call gf\nret\n\
         .section .text.gf,\"axG\",@progbits,grp,comdat\n.globl gf\ngf: ret\n\
         .section .data.gd,\"awG\",@progbits,grp,comdat\n.quad 7\n\
         .section .text.unrelated,\"ax\"\nur: ret\n",
        &[],
    );
    let exe = t.link_ok(&["--gc-sections"]);
    let sections = readelf_stdout(&["-SW"], &exe);
    assert!(
        sections.contains(" .data "),
        "the group's data was collected:\n{sections}"
    );
    let symbols = readelf_stdout(&["-sW"], &exe);
    assert!(
        !symbols.contains(" ur\n"),
        "an unreferenced section was kept"
    );
}

#[test]
fn shared_lib_keeps_local_dynamic_tls() {
    // A shared library keeps local-dynamic TLS: TLSLD resolves to the module's
    // tls_index GOT entry, each variable to its DTPOFF from there.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = write_file(
        &t,
        "tls.c",
        "static __thread int ta = 30;
static __thread int tb = 10;
int get(int x) { ta += x; return ta + tb; }
",
    );
    let so = t.path("libldtls.so");
    output_ok(
        driver(&t, "gcc")
            .args(["-shared", "-fpic", "-O1", "-ftls-model=local-dynamic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc/bald",
    );

    let mainsrc = write_file(
        &t,
        "main.c",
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
    );
    let exe = t.path("main.out");
    output_ok(
        Command::new("gcc")
            .args(["-o"])
            .arg(&exe)
            .arg(&mainsrc)
            .arg("-ldl"),
        "gcc",
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(42),
        "local-dynamic TLS in bald-linked .so misresolved"
    );
}

#[test]
fn tlsdesc_against_dso_symbol_relaxes_to_ie() {
    // TLSDESC against a DSO's variable relaxes to initial-exec: lea becomes
    // mov from a GOTTPOFF slot.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = write_file(&t, "impl.c", "__thread int tvar = 40;\n");
    let so = t.path("libdesctls.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc",
    );

    let mainsrc = write_file(
        &t,
        "main.c",
        "extern __thread int tvar;\nint main(void) { tvar += 2; return tvar; }\n",
    );
    let mobj = t.path("main.o");
    output_ok(
        Command::new("gcc")
            .args(["-c", "-O1", "-fpic", "-mtls-dialect=gnu2", "-o"])
            .arg(&mobj)
            .arg(&mainsrc),
        "gcc",
    );

    let exe = t.path("main.out");
    let dir = t.dir.path().to_str().unwrap().to_string();
    output_ok(
        driver(&t, "gcc")
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&mobj)
            .args(["-L", &dir, "-ldesctls"]),
        "gcc/bald",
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
    // Version definitions and versioned imports share one versym index
    // space, and a library's UND imports carry st_value 0.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = write_file(
        &t,
        "v.c",
        "#include <stdlib.h>\n#include <string.h>\n\
         void *api_alloc(int n){ void *p = malloc(n); memset(p, 0, n); return p; }\n\
         int api_probe(void){ char *p = api_alloc(8); int r = p ? 42 : 1; free(p); return r; }\n",
    );
    let map = write_file(
        &t,
        "v.map",
        "VLIB_1.0 { global: api_alloc; api_probe; local: *; };\n",
    );
    let so = t.path("libvboth.so");
    output_ok(
        driver(&t, "gcc")
            .args(["-shared", "-fpic", "-O1", "-o"])
            .arg(&so)
            .arg(&libsrc)
            .arg(format!("-Wl,--version-script={}", map.display())),
        "gcc/bald",
    );

    // Structural: no UND import may resolve to the library's OWN version
    // node, and UND st_value must be 0.
    let dtext = readelf_stdout(&["--dyn-syms", "-W"], &so);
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
    let mainsrc = write_file(
        &t,
        "main.c",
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
    );
    let exe = t.path("main.out");
    output_ok(
        Command::new("gcc")
            .arg("-o")
            .arg(&exe)
            .arg(&mainsrc)
            .arg("-ldl"),
        "gcc",
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(42),
        "loader rejected the versioned library"
    );
}

#[test]
fn shared_cache_serves_sibling_outputs() {
    if !x86_64_host() {
        return;
    }
    // One BALD_CACHE=<path> file shared by several outputs must not change
    // any of them, even when its records describe another output.
    let flags = plain_with(&["-ffunction-sections"]);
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
    let cache = [("BALD_CACHE", shared.to_str().unwrap())];
    let a = link_image(&t, "outa", &["--no-fork"], &cache); // primes the shared cache
    assert!(shared.exists(), "shared cache not written");
    let b = link_image(&t, "outb", &["--no-fork"], &cache); // sibling: parse served
    let cold = link_image(&t, "outc", &["--no-fork"], &[("BALD_CACHE", "0")]);
    assert_eq!(a, cold, "shared-cache prime link diverged");
    assert_eq!(b, cold, "shared-cache sibling link diverged");
    assert_eq!(run(&t.path("outb")).status.code(), Some(40));
}

#[test]
fn icf_folds_identical_and_keeps_distinct() {
    if !x86_64_host() {
        return;
    }
    // clone_a/clone_b: identical bytes, identical (empty) reference sets —
    // MUST fold. caller_a/caller_b: identical bytes whose call targets are
    // the (folded) clones — MUST fold via refinement. differ_a/differ_b:
    // identical bytes but DIFFERENT call targets — must NOT fold.
    let flags = plain_with(&["-O1", "-ffunction-sections"]);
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
    let a = sym_addrs_opt(
        &folded,
        &[
            "clone_a", "clone_b", "caller_a", "caller_b", "differ_a", "differ_b",
        ],
    );
    sole_survivor(&a, &[0, 1], "identical leaves did not fold");
    sole_survivor(&a, &[2, 3], "recursive case did not fold");
    assert_ne!(
        kept(&a, 4, "differ_a"),
        kept(&a, 5, "differ_b"),
        "different-target functions WRONGLY folded"
    );
}

#[test]
fn icf_drops_folded_symbols_from_symtab_unless_emit_relocs() {
    if !x86_64_host() {
        return;
    }
    // Folding twin_b into twin_a omits twin_b's .symtab record (the kept
    // copy still names the address). --emit-relocs keeps it: emitted
    // relocations reference .symtab indices.
    let flags = plain_with(&["-O1", "-ffunction-sections"]);
    let mut t = TestDir::new();
    t.compile("a.c", "int twin_a(int x) { return x * 3 + 4; }", &flags);
    t.compile("b.c", "int twin_b(int x) { return x * 3 + 4; }", &flags);
    t.compile(
        "main.c",
        &format!(
            "{EXIT_HELPERS}
extern int twin_a(int), twin_b(int);
void _start(void) {{ exit(twin_a(5) + twin_b(6)); }}"
        ),
        &flags,
    );
    let names = ["twin_a", "twin_b"];
    // twin_a(5)=19, twin_b(6)=22 -> 41
    let exe = t.link_ok(&["--icf=all"]);
    assert_eq!(run(&exe).status.code(), Some(41));
    let a = sym_addrs_opt(&exe, &names);
    assert!(a[0].is_some(), "kept twin_a lost its name: {a:x?}");
    assert_eq!(a[1], None, "folded twin_b still in .symtab");
    let exe = t.link_ok(&["--icf=all", "--emit-relocs"]);
    assert_eq!(run(&exe).status.code(), Some(41));
    let a = sym_addrs(&exe, &names);
    assert_eq!(a[0], a[1], "--emit-relocs: twins not folded to one address");
}

/// --emit-relocs describes each byte of the output once: a folded copy's
/// relocations would repeat the representative's at its offsets, so they
/// are dropped, as lld drops them.
#[test]
fn icf_emits_relocations_of_the_kept_copy_only() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "twins.s",
        ".section .text.f1,\"ax\",@progbits\n.globl f1\nf1: movabs $x, %rax\nret\n\
         .section .text.f2,\"ax\",@progbits\n.globl f2\nf2: movabs $x, %rax\nret\n\
         .text\n.globl _start\n_start: call f1\ncall f2\n\
         mov $60, %eax\nxor %edi, %edi\nsyscall\n\
         .data\n.globl x\nx: .quad 0\n",
        &[],
    );
    let exe = t.link_ok(&["--icf=all", "--emit-relocs"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let a = sym_addrs(&exe, &["f1", "f2"]);
    assert_eq!(a[0], a[1], "twins not folded");
    let relocs = readelf_stdout(&["-r", "-W"], &exe);
    assert_eq!(relocs.matches("R_X86_64_64").count(), 1, "{relocs}");
    assert!(relocs.contains("contains 3 entries"), "{relocs}");
}

#[test]
fn icf_refinement_keeps_structural_seeds_in_recursive_classes() {
    if !x86_64_host() {
        return;
    }
    // Two recursive partitions with the same topology but different bytes:
    // each folds internally, and neither they nor their callers merge.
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
    let a = sym_addrs_opt(&exe, &["a1", "a2", "b1", "b2", "wa", "wb"]);
    let first = sole_survivor(&a, &[0, 1], "first recursive class did not fold");
    let second = sole_survivor(&a, &[2, 3], "second recursive class did not fold");
    assert_ne!(first, second, "different structural seeds merged");
    assert_ne!(
        kept(&a, 4, "wa"),
        kept(&a, 5, "wb"),
        "callers of different recursive classes folded"
    );
}

#[test]
fn icf_off_is_byte_identical_to_before() {
    if !x86_64_host() {
        return;
    }
    // --icf=none must be byte-identical to a plain link.
    let flags = plain_with(&["-O1", "-ffunction-sections"]);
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
    if !x86_64_host() {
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
    let src = write_file(
        &t,
        "s.c",
        "int taken_a(int x) { return x * 5 + 2; }
int taken_b(int x) { return x * 5 + 2; }
int plain_a(int x) { return x * 6 + 9; }
int plain_b(int x) { return x * 6 + 9; }
int (*volatile pa)(int) = taken_a;
int (*volatile pb)(int) = taken_b;
void exit(int c){ __asm__ volatile(\"syscall\"::\"a\"(60),\"D\"(c)); __builtin_unreachable(); }
void _start(void){ exit(pa(1) + pb(2) + plain_a(0) + plain_b(1)); }
",
    );
    let obj = t.path("s.o");
    output_ok(
        Command::new("clang")
            .args([
                "-c",
                "-O1",
                "-ffunction-sections",
                "-fno-pic",
                "-faddrsig",
                "-o",
            ])
            .arg(&obj)
            .arg(&src),
        "clang",
    );
    let exe = t.path("out");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--icf=safe", "-o"])
            .arg(&exe)
            .arg(&obj),
        "bald",
    );
    // taken_a(1)=7, taken_b(2)=12, plain_a(0)=9, plain_b(1)=15 -> 43
    assert_eq!(run(&exe).status.code(), Some(43));
    let a = sym_addrs_opt(&exe, &["taken_a", "taken_b", "plain_a", "plain_b"]);
    assert_ne!(
        kept(&a, 0, "taken_a"),
        kept(&a, 1, "taken_b"),
        "address-taken functions folded under safe"
    );
    sole_survivor(
        &a,
        &[2, 3],
        "address-insignificant twins did not fold under safe",
    );
}

#[test]
fn icf_folds_exception_code_and_unwinding_survives() {
    // Folded functions keep exactly one FDE (the representative's); a
    // C++ exception thrown through a folded frame must still unwind.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let exe = gxx_icf(
        &t,
        "e.cpp",
        r"
struct P { int v; };
__attribute__((noinline)) int thrower_a(int x) { if (x > 0) throw P{x}; return x; }
__attribute__((noinline)) int thrower_b(int x) { if (x > 0) throw P{x}; return x; }
int main() {
    int got = 0;
    try { thrower_a(40); } catch (const P &p) { got += p.v; }
    try { thrower_b(2); } catch (const P &p) { got += p.v; }
    return got;
}
",
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(42),
        "exception through folded frame broke"
    );
    let a = sym_addrs_opt(&exe, &["_Z9thrower_ai", "_Z9thrower_bi"]);
    sole_survivor(&a, &[0, 1], "identical throwers did not fold");
}

#[test]
fn icf_never_folds_across_different_catch_types() {
    // Identical code catching different types differs only in the LSDA,
    // which is part of the fold identity.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let exe = gxx_icf(
        &t,
        "l.cpp",
        r"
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
",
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
fn icf_all_hashes_cie_personality_kept_in_another_object() {
    if !x86_64_host() || !available("g++") {
        return;
    }
    // Both objects' CIEs point at DW.ref.__gxx_personality_v0; the COMDAT
    // copy kept is big.o's, whose section index does not exist in small.o.
    // Hashing small.o's FDEs must name that section in big.o.
    let t = TestDir::new();
    let mut big = String::new();
    for i in 0..300 {
        big.push_str(&format!("int f{i}(int x) {{ return x * {i} + 1; }}\n"));
    }
    big.push_str(
        "struct S { ~S(); };\nvoid may_throw();\nint big_user() { S s; may_throw(); return 1; }\n",
    );
    let small = r"
struct S { ~S(); };
void may_throw();
int small_user() { S s; may_throw(); return 2; }
int small_user2() { S s; may_throw(); return 2; }
";
    let mut objects = Vec::new();
    for (name, source) in [("big.cc", big.as_str()), ("small.cc", small)] {
        let src = write_file(&t, name, source);
        let obj = t.path(&format!("{name}.o"));
        output_ok(
            Command::new("g++")
                .args(["-O2", "-fPIC", "-ffunction-sections", "-c", "-o"])
                .arg(&obj)
                .arg(&src),
            "g++ -c",
        );
        objects.push(obj);
    }
    let lib = t.path("out.so");
    output_ok(
        Command::new(bald_executable())
            .args(["-shared", "--icf=all", "-o"])
            .arg(&lib)
            .args(&objects),
        "bald -shared --icf=all",
    );
    let a = sym_addrs(&lib, &["_Z10small_userv", "_Z11small_user2v"]);
    assert_eq!(a[0], a[1], "identical EH functions did not fold");
}

#[test]
fn icf_all_folds_identical_rodata() {
    if !x86_64_host() {
        return;
    }
    // Identical const tables in different TUs fold under --icf=all. These
    // objects carry no address-significance table, so every table they name
    // counts as significant, as in lld: data folds only once
    // --ignore-data-address-equality allows it.
    let flags = plain_with(&["-O1", "-ffunction-sections", "-fdata-sections"]);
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
    let exe = t.link_ok(&["--icf=all", "--ignore-data-address-equality"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let a = sym_addrs_opt(&exe, &["table_a", "table_b", "table_x"]);
    let table = sole_survivor(&a, &[0, 1], "identical const tables did not fold");
    assert_ne!(
        table,
        kept(&a, 2, "table_x"),
        "different tables wrongly folded"
    );
}

#[test]
fn icf_never_folds_across_different_cfi() {
    // Identical code with different CFI must not fold: the FDE and CIE
    // opcodes are part of the fold identity.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let asm = write_file(
        &t,
        "f.s",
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
    );
    let fobj = t.path("f.o");
    output_ok(
        Command::new("gcc").arg("-c").arg(&asm).arg("-o").arg(&fobj),
        "gcc -c",
    );
    let src = write_file(
        &t,
        "m.cpp",
        r#"
struct E { int v; };
extern "C" void helper();
extern "C" void cfi_good();
void helper() { throw E{42}; }
int main() { try { cfi_good(); } catch (const E &e) { return e.v; } return 0; }
"#,
    );
    let exe = t.path("out");
    output_ok(
        driver(&t, "g++")
            .args(["-O1", "-no-pie", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg(&fobj)
            .arg("-Wl,--icf=all"),
        "g++/bald",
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
    if !x86_64_host() {
        return;
    }
    // Identical functions with default unwind tables still fold: the FDE's
    // position-dependent CIE pointer is not part of the identity.
    let flags = ["-O1", "-ffunction-sections", "-fno-pic"];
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
    let a = sym_addrs_opt(&exe, &["ua", "ub"]);
    sole_survivor(&a, &[0, 1], "identical FDE-bearing functions did not fold");
}

#[test]
fn icf_folds_functions_referencing_equal_string_literals() {
    if !x86_64_host() {
        return;
    }
    // Identical code referencing string literals through .LC* symbols folds
    // exactly when the strings are equal.
    let flags = [
        "-O1",
        "-ffunction-sections",
        "-fdata-sections",
        "-fmerge-all-constants",
        "-fno-pic",
    ];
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
    let a = sym_addrs_opt(&exe, &["sum_a", "sum_b", "sum_c"]);
    let clone = sole_survivor(&a, &[0, 2], "equal-string-literal clones did not fold");
    assert_ne!(
        clone,
        kept(&a, 1, "sum_b"),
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
        let addresses = sym_addrs_opt(&exe, &refs);
        // Check addresses before running: a regression must fail, not hang.
        // Each a/c pair keeps one name; every b link is distinct and kept.
        let unique: std::collections::HashSet<_> = (0..depth)
            .map(|i| {
                sole_survivor(
                    &addresses,
                    &[i, 2 * depth + i],
                    "identical chains did not fold",
                )
            })
            .chain((depth..2 * depth).map(|i| kept(&addresses, i, "b chain")))
            .collect();
        assert_eq!(unique.len(), 2 * depth, "different depths or leaves folded");
        assert_eq!(run(&exe).status.code(), Some(4));
        if let Some(previous) = previous {
            assert_eq!(addresses, previous, "thread count changed folding");
        }
        previous = Some(addresses);
    }
}

#[test]
fn icf_target_fields_keep_registers_and_implicit_addends() {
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
        let src = write_file(&t, "fields.s", source);
        let obj = t.path("fields.o");
        output_ok(
            Command::new("clang")
                .args(["-target", target, "-c"])
                .arg(src)
                .arg("-o")
                .arg(&obj),
            "clang",
        );
        t.objects.push(obj);
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.link_ok(&["--icf=all", "-e", "a", threads]);
            let addresses = sym_addrs_opt(&image, &["a", "b", "c"]);
            let clone = sole_survivor(&addresses, &[0, 2], &format!("{target}: clones not folded"));
            assert_ne!(
                clone,
                kept(&addresses, 1, target),
                "{target}: different register/addend folded"
            );
        }
    }
}

#[test]
fn gc_sections_keeps_definitions_shared_libraries_bind_to() {
    if !x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: needs an x86-64 glibc host");
        return;
    }
    // libc calls back into the executable's malloc/free, and lib.so calls
    // hook(): nothing in the executable references either, yet the loader
    // binds the libraries' references to them. They must survive
    // --gc-sections and be exported at their real addresses.
    let t = TestDir::new();
    let lib = write_file(
        &t,
        "lib.c",
        "int hook(void); int call_hook(void) { return hook(); }",
    );
    let so = t.path("libhook.so");
    output_ok(
        driver(&t, "gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&lib),
        "gcc/bald -shared",
    );
    let main = write_file(
        &t,
        "main.c",
        r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char pool[1 << 16]; static size_t used; static int calls;
void *malloc(size_t n) { calls++; void *p = pool + used; used += (n + 15) & ~15; return p; }
void free(void *p) { (void)p; }
void *calloc(size_t a, size_t b) { void *p = malloc(a * b); memset(p, 0, a * b); return p; }
void *realloc(void *p, size_t n) { void *q = malloc(n); if (p) memcpy(q, p, n); return q; }
int hook(void) { return 40; }
int call_hook(void);
int main(void) { char *s = strdup("hi"); printf("%s %d\n", s, calls > 0); return call_hook() + 2; }
"#,
    );
    let exe = t.path("out");
    let dir = t.path("").display().to_string();
    output_ok(
        driver(&t, "gcc")
            .args(["-O2", "-ffunction-sections", "-Wl,--gc-sections", "-o"])
            .arg(&exe)
            .arg(&main)
            .args(["-L", &dir, "-lhook"])
            .arg(format!("-Wl,-rpath,{dir}")),
        "gcc/bald --gc-sections",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "hi 1\n");
    assert_eq!(res.status.code(), Some(42));
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    for name in ["malloc", "free", "hook"] {
        let line = dynsyms
            .lines()
            .find(|line| line.split_whitespace().last() == Some(name))
            .unwrap_or_else(|| panic!("{name} not exported:\n{dynsyms}"));
        assert!(!line.contains(" ABS "), "{name} exported absolute: {line}");
    }
}

#[test]
fn stats_separates_enabled_icf_without_changing_the_image() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "stats.s",
        ".globl _start\n_start: mov $60,%eax\nmov $42,%edi\nsyscall\n\
         .section .text.a,\"ax\"\n.globl a\n.type a,@function\na: ret\n\
         .section .text.b,\"ax\"\n.globl b\n.type b,@function\nb: ret\n",
        &[],
    );
    for (mode, enabled) in [("--icf=none", false), ("--icf=all", true)] {
        let expected = link_image(&t, "plain", &[mode], &[("BALD_CACHE", "0")]);
        let image = t.path("stats");
        let result = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args([mode, "--stats", "-o"])
            .arg(&image)
            .args(&t.objects)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(std::fs::read(&image).unwrap(), expected);
        assert_eq!(run(&image).status.code(), Some(42));
        let stderr = String::from_utf8_lossy(&result.stderr);
        let phases: Vec<_> = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("bald: "))
            .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
            .collect();
        let icf = phases.iter().position(|&name| name == "icf");
        assert_eq!(icf.is_some(), enabled, "{stderr}");
        if let Some(icf) = icf {
            assert!(phases.iter().position(|&name| name == "gc").unwrap() < icf);
            assert!(icf < phases.iter().position(|&name| name == "layout").unwrap());
            sole_survivor(
                &sym_addrs_opt(&image, &["a", "b"]),
                &[0, 1],
                "ICF did not fold",
            );
        }
    }
}
