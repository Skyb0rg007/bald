#![cfg(target_os = "linux")]
//! Round-26 audit of ELF section garbage collection, identical code folding
//! and section ordering (`--gc-sections` roots, `--icf`, call-graph and
//! symbol ordering) against GNU ld 2.44 and LLD 23 on x86-64, AArch64 and
//! RISC-V.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;
use std::process::Command;

fn have(tool: &str) -> bool {
    let found = Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success());
    if !found {
        eprintln!("skipping: {tool} missing");
    }
    found
}

/// The `--ld-path` for the reference LLD, or bald run as `ld.lld`.
fn lld_path(t: &TestDir, reference: bool) -> PathBuf {
    if reference {
        return reference_lld_path(Flavor::LdLld);
    }
    let path = t.path("ld.lld");
    if !path.exists() {
        std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
    }
    path
}

/// Links with `driver` (`clang`/`clang++`) through the reference LLD or bald.
fn lld_link(t: &TestDir, driver: &str, reference: bool, output: &str, args: &[&str]) {
    let ld = lld_path(t, reference);
    output_ok(
        Command::new(driver)
            .current_dir(t.dir.path())
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", ld.display()))
            .args(args)
            .args(["-o", output]),
        if reference { "reference link" } else { "bald link" },
    );
}

fn stdout(command: &mut Command, what: &str) -> String {
    String::from_utf8_lossy(&output_ok(command, what).stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated (clang++ -O1
/// -ffunction-sections; a program with an unused function that catches an
/// exception type defined in a shared library, linked with the Ubuntu
/// default `--as-needed` and `--gc-sections`; found by C++ GC probes).
/// LLD 23's MarkLive treats every `.eh_frame` FDE's LSDA reference as an
/// edge (unless the LSDA is in a section group or SHF_LINK_ORDER), even
/// when the FDE's function is collected: the plain `.gcc_except_table.*`
/// of the dead `dead_catcher` stays, so its typeinfo reference
/// (`_ZTI8FooError` from `libexc.so`) stays live, `libexc.so` stays in
/// DT_NEEDED and its constructor runs. bald applies GNU's rule in the
/// ld.lld personality (only a live function's FDE keeps its LSDA,
/// `bald-gc-unwind`/`bald-gc-mark`), drops the LSDA, the undefined
/// `_ZTI8FooError` from `.dynsym` and the `libexc.so` DT_NEEDED entry, so
/// the program no longer prints `libexc loaded`. On RISC-V the LSDA's
/// call-site relocations even keep the dead function itself in LLD.
#[test]
fn lld_keeps_the_lsda_of_a_collected_function_and_what_it_references() {
    if !have("clang++") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("e.h"), "struct FooError { virtual ~FooError(); int code; };\n").unwrap();
    std::fs::write(
        t.path("e.cc"),
        "#include <cstdio>\n#include \"e.h\"\nFooError::~FooError() {}\n\
         __attribute__((constructor)) static void hello() { std::puts(\"libexc loaded\"); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("m.cc"),
        "#include <cstdio>\n#include \"e.h\"\nint may(int);\n\
         int dead_catcher(int x) { try { return may(x); } catch (FooError &e) { return e.code; } }\n\
         int may(int x) { if (x > 100) throw 5; return x; }\n\
         int main(int c, char **) { std::printf(\"%d\\n\", may(c)); return 0; }\n",
    )
    .unwrap();
    output_ok(
        Command::new("clang++").current_dir(t.dir.path()).args(["-O1", "-fPIC", "-shared", "e.cc", "-o", "libexc.so"]),
        "clang++ -shared",
    );
    output_ok(
        Command::new("clang++").current_dir(t.dir.path()).args([
            "-O1",
            "-ffunction-sections",
            "-c",
            "m.cc",
            "-o",
            "m.o",
        ]),
        "clang++ -c",
    );
    let rpath = format!("-Wl,-rpath,{}", t.dir.path().display());
    let args = ["m.o", "-Wl,--gc-sections", "-Wl,--as-needed", "-L.", "-lexc", rpath.as_str()];
    let mut results = Vec::new();
    for (reference, output) in [(true, "ref"), (false, "bald")] {
        lld_link(&t, "clang++", reference, output, &args);
        let run = stdout(&mut Command::new(t.path(output)), output);
        let dynamic = stdout(Command::new("readelf").args(["-dW"]).arg(t.path(output)), "readelf -d");
        let needed = dynamic.contains("[libexc.so]");
        let dynsym = stdout(Command::new("nm").args(["-D"]).arg(t.path(output)), "nm -D");
        results.push((run, needed, dynsym.contains("_ZTI8FooError")));
    }
    assert_eq!(results[0], ("libexc loaded\n1\n".to_owned(), true, true), "LLD 23 behaviour changed");
    assert_eq!(
        results[1], results[0],
        "(run output, libexc.so needed, _ZTI8FooError in .dynsym): bald vs LLD 23 — LLD keeps the LSDA of the \
         collected dead_catcher and everything it references"
    );
}

/// Severity: wrong-output. Input: compiler-generated (clang -O1
/// -ffunction-sections with a `.cg_profile` call-graph profile, as
/// `-fprofile-use` writes it, linked with `--icf=all`; found by
/// call-graph-sort probes combining ICF and profiles).
/// LLD 23 sorts by the call-graph profile after ICF and maps each edge's
/// endpoints through `repl`, so an edge to a function that ICF folded
/// (`main -> y`, `y` folded into the identical `x`) becomes an edge to the
/// survivor and `x` is placed next to `main` (`x main pad2 pad1`). bald's
/// `collect_call_graph` (`bald-layout-bin-order`) looks up the folded
/// section's placement, finds none and drops the edge, so the hottest call
/// of the profile is ignored and the text order differs
/// (`pad2 main x pad1`).
#[test]
fn lld_call_graph_edge_to_a_folded_function_counts_for_its_survivor() {
    if !have("clang") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("i.c"),
        "__attribute__((noinline)) int x(int v) { return v * 3 + 1; }\n\
         __attribute__((noinline)) int pad1(int v) { return v * 5 + 7; }\n\
         __attribute__((noinline)) int pad2(int v) { return v * 9 + 2; }\n\
         __attribute__((noinline)) int y(int v) { return v * 3 + 1; }\n\
         int main(int argc, char **a) { return pad1(argc) + pad2(argc) + y(argc); }\n\
         __asm__(\".cg_profile main, y, 1000\\n.cg_profile main, pad2, 10\\n\");\n",
    )
    .unwrap();
    output_ok(
        Command::new("clang").current_dir(t.dir.path()).args(["-O1", "-ffunction-sections", "-c", "i.c", "-o", "c.o"]),
        "clang -c",
    );
    let mut orders = Vec::new();
    for (reference, output) in [(true, "ref"), (false, "bald")] {
        lld_link(&t, "clang", reference, output, &["c.o", "-Wl,--icf=all"]);
        let nm = stdout(Command::new("nm").args(["-n"]).arg(t.path(output)), "nm -n");
        let order: Vec<String> = nm
            .lines()
            .filter_map(|line| line.split_whitespace().nth(2))
            .filter(|name| ["x", "pad1", "pad2", "main"].contains(name))
            .map(str::to_owned)
            .collect();
        orders.push(order);
    }
    assert_eq!(orders[0], ["x", "main", "pad2", "pad1"], "LLD 23 behaviour changed");
    assert_eq!(orders[1], orders[0], "text order: bald vs LLD 23");
}

/// Severity: runtime. Input: compiler-generated (clang -O2 -flto; a program
/// that walks a `__start_ds_a`/`__stop_ds_a` linker set and keeps two
/// handlers in a named `handlers` section, linked with `--gc-sections`;
/// reduced from a random GC fuzz case with LTO).
/// LLD 23 marks an IR symbol visible to regular objects
/// (`VisibleToRegularObj`, the `x` in `--save-temps` resolutions) because
/// of its section only when that section's `__start_`/`__stop_` symbol is
/// in the symbol table (`usedStartStop`): `unused_handler` in `handlers`,
/// which has no such reference, is internalized and deleted by LTO, so
/// nothing references the `ds_a` entry `g`, start-stop GC drops `ds_a`
/// and the program prints `ds_a 0 2`. bald marks every symbol defined in
/// any C-identifier-named section visible (`-r=c.o,unused_handler,plx`),
/// so the unused handler survives LTO as a global, lives in the same
/// `handlers` section as the used one, keeps `g` and therefore `ds_a`
/// alive, and the program prints `ds_a 4 2`.
#[test]
fn lld_lto_keeps_c_identifier_section_symbols_visible_only_for_referenced_start_stop() {
    if !have("clang") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("c.c"),
        "#include <stdio.h>\n\
         __attribute__((section(\"ds_a\"))) int g = 7;\n\
         __attribute__((noinline, section(\"handlers\"))) int used_handler(int x) { return x + 1; }\n\
         __attribute__((noinline, section(\"handlers\"))) int unused_handler(void) { return g; }\n\
         extern char __start_ds_a[] __attribute__((weak)), __stop_ds_a[] __attribute__((weak));\n\
         int main(int c, char **v) {\n\
         printf(\"ds_a %d %d\\n\", (int)(__stop_ds_a - __start_ds_a), used_handler(c));\n\
         return 0;\n}\n",
    )
    .unwrap();
    output_ok(
        Command::new("clang").current_dir(t.dir.path()).args(["-O2", "-flto", "-c", "c.c", "-o", "c.o"]),
        "clang -flto -c",
    );
    let mut runs = Vec::new();
    for (reference, output) in [(true, "ref"), (false, "bald")] {
        lld_link(&t, "clang", reference, output, &["-flto", "c.o", "-Wl,--gc-sections"]);
        runs.push(stdout(&mut Command::new(t.path(output)), output));
    }
    assert_eq!(runs[0], "ds_a 0 2\n", "LLD 23 behaviour changed");
    assert_eq!(runs[1], runs[0], "linker-set walk: bald vs LLD 23");
}

/// Severity: wrong-output. Input: compiler-generated (clang -O1
/// -ffunction-sections with an order file naming `pad2`, `y`, `main`,
/// linked with `--icf=all`; found while probing ordering files with ICF).
/// LLD 23 redirects every symbol of a folded section to the survivor
/// before it builds the section order, so the order file's `y` (folded
/// into the identical `x`) places `x` second: `pad2 x main pad1`. bald's
/// `symbol_order_sections` (`bald-layout-bin-ordering`) ranks `y`'s own,
/// now discarded, section and never the survivor, so `x` keeps its input
/// place after the listed sections: `pad2 main x pad1`. A separate code
/// path from the call-graph edge lookup above (same rule, its own fix).
#[test]
fn lld_ordering_file_entry_for_a_folded_function_orders_its_survivor() {
    if !have("clang") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("o.c"),
        "__attribute__((noinline)) int x(int v) { return v * 3 + 1; }\n\
         __attribute__((noinline)) int pad1(int v) { return v * 5 + 7; }\n\
         __attribute__((noinline)) int pad2(int v) { return v * 9 + 2; }\n\
         __attribute__((noinline)) int y(int v) { return v * 3 + 1; }\n\
         int main(int argc, char **a) { return pad1(argc) + pad2(argc) + y(argc) + x(argc); }\n",
    )
    .unwrap();
    std::fs::write(t.path("order.txt"), "pad2\ny\nmain\n").unwrap();
    output_ok(
        Command::new("clang").current_dir(t.dir.path()).args(["-O1", "-ffunction-sections", "-c", "o.c", "-o", "o.o"]),
        "clang -c",
    );
    let mut orders = Vec::new();
    for (reference, output) in [(true, "ref"), (false, "bald")] {
        lld_link(&t, "clang", reference, output, &["o.o", "-Wl,--icf=all,--symbol-ordering-file=order.txt"]);
        let nm = stdout(Command::new("nm").args(["-n"]).arg(t.path(output)), "nm -n");
        let order: Vec<String> = nm
            .lines()
            .filter_map(|line| line.split_whitespace().nth(2))
            .filter(|name| ["x", "pad1", "pad2", "main"].contains(name))
            .map(str::to_owned)
            .collect();
        orders.push(order);
    }
    assert_eq!(orders[0], ["pad2", "x", "main", "pad1"], "LLD 23 behaviour changed");
    assert_eq!(orders[1], orders[0], "text order: bald vs LLD 23");
}

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

/// Severity: rejection. Input: realistic-asm (a project-wide GNU ld 2.44
/// `--section-ordering-file` that orders hot code and hot thread-local data,
/// applied to a program of the project that has no TLS; probed after the
/// d18a657d6 repair that made the file a script fragment).
/// GNU ld 2.44 requires each output section the fragment names to be a
/// statement of the link's script; the default script has `.tdata` and
/// `.tbss`, so the link succeeds and `c_fn`, `a_fn` go first in `.text`.
/// bald checks the names against the output sections the inputs actually
/// created (`bald-layout-bin-ordering/src/section_order.rs`, `fragment`)
/// and refuses: "section-ordering-file: output section .tdata must already
/// exist". The same happens when `--gc-sections` empties a named output
/// section (e.g. every `.rodata` input collected).
#[test]
fn gnu_section_ordering_fragment_may_name_an_empty_default_output_section() {
    if !gnu_ld().exists() || !have("gcc") || !have("nm") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("fo.c"),
        "int a_fn(int x){return x+1;}\nint b_fn(int x){return x*3;}\nint c_fn(int x){return x-7;}\n\
         void _start(void){ for(;;){ a_fn(b_fn(c_fn(1))); } }\n",
    )
    .unwrap();
    output_ok(
        Command::new("gcc").current_dir(t.dir.path()).args([
            "-O1",
            "-ffunction-sections",
            "-fno-pic",
            "-c",
            "fo.c",
            "-o",
            "fo.o",
        ]),
        "gcc -c",
    );
    std::fs::write(
        t.path("order.t"),
        ".text : {\n  *(.text.c_fn)\n  *(.text.a_fn)\n}\n.tdata : { *(.tdata.tls_hot) }\n.tbss : { *(.tbss.tls_cold) }\n",
    )
    .unwrap();
    let ld = t.path("ld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    let mut orders = Vec::new();
    for (linker, output) in [(gnu_ld(), "ref"), (ld, "bald")] {
        output_ok(
            Command::new(linker).current_dir(t.dir.path()).env("BALD_CACHE", "0").args([
                "fo.o",
                "--section-ordering-file",
                "order.t",
                "-o",
                output,
            ]),
            output,
        );
        let nm = stdout(Command::new("nm").args(["-n"]).arg(t.path(output)), "nm -n");
        let order: Vec<String> = nm
            .lines()
            .filter_map(|line| line.split_whitespace().nth(2))
            .filter(|name| name.ends_with("_fn"))
            .map(str::to_owned)
            .collect();
        orders.push(order);
    }
    assert_eq!(orders[0], ["c_fn", "a_fn", "b_fn"], "GNU ld 2.44 behaviour changed");
    assert_eq!(orders[1], orders[0]);
}

/// Severity: wrong-output. Input: realistic-asm (a GNU ld 2.44
/// `--section-ordering-file` that pulls a named code section, `fastpath`
/// from `__attribute__((section("fastpath")))`, to the front of `.text`
/// and the `hotvars` data section into `.data`; incomplete repair of
/// d18a657d6).
/// GNU ld 2.44 inserts the fragment's statements into the default script's
/// output sections, so they capture any matching input, including sections
/// that would otherwise be orphans: `fast_fn` is placed first in `.text`
/// and `hot` in `.data`, and no `fastpath`/`hotvars` output section exists.
/// bald's `fragment` (`bald-layout-bin-ordering/src/section_order.rs`) only
/// reorders inputs whose own placement already is the named output section,
/// so both stay orphan output sections (`fastpath` after `.text`, `hotvars`
/// after `.data`) and the requested layout is not produced.
#[test]
fn gnu_section_ordering_fragment_captures_orphan_inputs() {
    if !gnu_ld().exists() || !have("gcc") || !have("readelf") {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("fp.c"),
        "__attribute__((section(\"hotvars\"))) int hot = 5;\nint cold = 1;\n\
         int slow_fn(int x) { return x + cold; }\n\
         __attribute__((section(\"fastpath\"))) int fast_fn(int x) { return x * 2 + hot; }\n\
         void _start(void) { for (;;) { slow_fn(fast_fn(1)); } }\n",
    )
    .unwrap();
    output_ok(
        Command::new("gcc").current_dir(t.dir.path()).args([
            "-O1",
            "-ffunction-sections",
            "-fdata-sections",
            "-fno-pic",
            "-c",
            "fp.c",
            "-o",
            "fp.o",
        ]),
        "gcc -c",
    );
    std::fs::write(t.path("order.t"), ".text : { *(fastpath) }\n.data : { *(hotvars) }\n").unwrap();
    let ld = t.path("ld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
    let mut layouts = Vec::new();
    for (linker, output) in [(gnu_ld(), "ref"), (ld, "bald")] {
        output_ok(
            Command::new(linker).current_dir(t.dir.path()).env("BALD_CACHE", "0").args([
                "fp.o",
                "--section-ordering-file",
                "order.t",
                "-o",
                output,
            ]),
            output,
        );
        let sections = stdout(Command::new("readelf").args(["-SW"]).arg(t.path(output)), "readelf -S");
        let orphans = ["fastpath", "hotvars"]
            .into_iter()
            .filter(|name| sections.contains(&format!(" {name} ")))
            .collect::<Vec<_>>();
        let nm = stdout(Command::new("nm").args(["-n"]).arg(t.path(output)), "nm -n");
        let first_text = nm.lines().find(|line| line.contains(" T ")).and_then(|line| line.split_whitespace().nth(2));
        layouts.push((orphans.join(","), first_text.unwrap_or("").to_owned()));
    }
    assert_eq!(layouts[0], (String::new(), "fast_fn".to_owned()), "GNU ld 2.44 behaviour changed");
    assert_eq!(layouts[1], layouts[0], "(orphan output sections, first .text function): bald vs GNU ld 2.44");
}
