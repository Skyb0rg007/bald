#![cfg(not(windows))]

//! ELF end-to-end tests: ordering debug.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{readelf, readelf_stdout};
use bald_test_support_dynamic::driver::{assert_success, with_bald};
use bald_test_support_elf::elf_fixtures::PLAIN;
use bald_test_support_elf::elf_harness::write_file;
use bald_test_support_elf::elf_metadata::crc32;
use bald_test_support_elf::elf_script::symbol_value;
use bald_test_support_lld::{Flavor, reference_lld};
use std::{
    path::Path,
    process::Command,
    time::{Duration, SystemTime},
};

/// Freestanding debug-info fixture flags.
const DEBUG_FLAGS: &[&str] = &[
    "-g",
    "-O0",
    "-ffreestanding",
    "-fno-pic",
    "-fno-asynchronous-unwind-tables",
];

/// A `_start` that exits 0 through a call to `helper`.
const HELPER_START: &str = r#"
int helper(int x) { return x + 1; }
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(helper(6) - 7));
    __builtin_unreachable();
}
"#;

/// Text symbols in address order, as `nm -n` lists them.
fn text_symbol_order(exe: &Path) -> Vec<String> {
    let out = Command::new("nm").arg("-n").arg(exe).output().expect("nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains(" T "))
        .filter_map(|l| l.split_whitespace().nth(2).map(str::to_string))
        .collect()
}

/// Call-graph ordering from the `.cg_profile` records in the objects puts the
/// two ends of a hot call next to each other.
/// gold's `--section-ordering-file`: input sections a line names (exactly,
/// else by the first glob that matches) follow the unnamed ones in their
/// output section, in the order of the lines. The bytes are gold's.
#[test]
fn section_ordering_file_orders_named_sections_last() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("so.s", ".globl _start\n.section .text.a,\"ax\"\n_start: .byte 0xa\n.section .text.b,\"ax\"\n.byte 0xb\n.section .text.c,\"ax\"\n.byte 0xc\n.section .text.d,\"ax\"\n.byte 0xd\n.section .data.x,\"aw\"\n.byte 1\n.section .data.y,\"aw\"\n.byte 2\n", &[]);
    let bytes = |exe: &Path, section: &str| {
        let dump = readelf_stdout(&["-x", section], exe);
        let line = dump
            .lines()
            .find(|l| l.trim_start().starts_with("0x"))
            .unwrap();
        line.split_whitespace().nth(1).unwrap().to_string()
    };
    for (lines, text, data) in [
        (".text.c\n.data.y\n.text.b*\n", "0a0d0c0b", "0102"),
        (".text.*\n.text.a\n", "0b0c0d0a", "0102"),
    ] {
        let file = t.path("order.txt");
        std::fs::write(&file, lines).unwrap();
        let exe = t.link_ok(&[&format!("--section-ordering-file={}", file.display())]);
        assert_eq!(bytes(&exe, ".text"), text, "{lines}");
        assert_eq!(bytes(&exe, ".data"), data, "{lines}");
    }
}

#[test]
fn call_graph_profile_puts_hot_callers_next_to_their_callees() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let source = r#"
    .section .text.cold1,"ax",@progbits
    .globl cold1
cold1: ret
    .section .text.hot_a,"ax",@progbits
    .globl hot_a
hot_a: ret
    .section .text.cold2,"ax",@progbits
    .globl cold2
cold2: ret
    .section .text.hot_b,"ax",@progbits
    .globl hot_b
hot_b: ret
    .section .text._start,"ax",@progbits
    .globl _start
_start:
    mov $60, %eax
    xor %edi, %edi
    syscall
    .cg_profile hot_a, hot_b, 5000
    .cg_profile cold1, cold2, 3
"#;
    let src = t.path("cg.s");
    std::fs::write(&src, source).expect("write");
    let obj = t.path("cg.o");
    let out = Command::new("cc")
        .args(["-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("cc");
    if !out.status.success() {
        eprintln!("note: this assembler has no .cg_profile directive, skipping");
        return;
    }
    // Some assemblers accept the directive and emit nothing.
    let sections = readelf_stdout(&["-S", "-W"], &obj);
    if !sections.contains("call") {
        eprintln!("note: assembler emitted no call-graph profile section, skipping");
        return;
    }
    t.objects.push(obj);

    let order = text_symbol_order;
    let plain = t.path("plain");
    let (_, out) = t.link(&[
        "--no-call-graph-profile-sort",
        "-o",
        plain.to_str().unwrap(),
    ]);
    assert_success(&out);
    assert_eq!(
        order(&plain),
        ["cold1", "hot_a", "cold2", "hot_b", "_start"],
        "without the sort the input order stands"
    );
    // The default is on, as it is in lld.
    let sorted = t.link_ok(&[]);
    assert_eq!(
        order(&sorted),
        ["hot_a", "hot_b", "cold1", "cold2", "_start"],
        "the hot pair should lead, and be adjacent"
    );
    assert_eq!(run(&sorted).status.code(), Some(0));
    let code_order = order(&sorted);
    let with_data_compression = t.link_ok(&["--bp-compression-sort=data"]);
    assert_eq!(
        order(&with_data_compression),
        code_order,
        "data compression must preserve profile-guided code order"
    );

    // The profile section and its relocations are not copied to the output.
    let sections = readelf_stdout(&["-S", "-W"], &sorted);
    assert!(!sections.contains("call-graph"), "{sections}");
    assert!(!sections.contains("call_graph"), "{sections}");
}

/// As in lld, an ordering file is the whole order: the objects' call-graph
/// profile no longer sorts, and a call-graph file alongside it is refused.
#[test]
fn symbol_ordering_file_turns_call_graph_profile_sort_off() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let source = r#"
    .section .text.cold1,"ax",@progbits
    .globl cold1
cold1: ret
    .section .text.hot_a,"ax",@progbits
    .globl hot_a
hot_a: ret
    .section .text.hot_b,"ax",@progbits
    .globl hot_b
hot_b: ret
    .section .text._start,"ax",@progbits
    .globl _start
_start:
    mov $60, %eax
    xor %edi, %edi
    syscall
    .cg_profile hot_a, hot_b, 5000
"#;
    let src = t.path("cg.s");
    std::fs::write(&src, source).expect("write");
    let obj = t.path("cg.o");
    // GNU as has no .cg_profile; clang's integrated assembler does.
    let Ok(out) = Command::new("clang")
        .args(["-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
    else {
        eprintln!("skipping: clang not installed");
        return;
    };
    if !out.status.success() || !readelf_stdout(&["-S", "-W"], &obj).contains("call") {
        eprintln!("skipping: clang emitted no call-graph profile section");
        return;
    }
    t.objects.push(obj);
    let sorted = t.link_ok(&[]);
    assert_eq!(text_symbol_order(&sorted)[..2], ["hot_a", "hot_b"]);
    let list = t.path("order.txt");
    std::fs::write(&list, "hot_b\n").expect("write");
    let ordered = t.link_ok(&[&format!("--symbol-ordering-file={}", list.display())]);
    assert_eq!(
        text_symbol_order(&ordered),
        ["hot_b", "cold1", "hot_a", "_start"],
        "the ordering file should override the call-graph profile"
    );
    let graph = t.path("cg.txt");
    std::fs::write(&graph, "hot_a hot_b 10\n").expect("write");
    let (_, out) = t.link(&[
        &format!("--symbol-ordering-file={}", list.display()),
        &format!("--call-graph-ordering-file={}", graph.display()),
    ]);
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains(
                "--symbol-ordering-file and --call-graph-ordering-file may not be used together"
            ),
        "{out:?}"
    );
}

/// Assemble functions `f0..` of the given sizes, each in its own section,
/// plus a `_start`, and return the test directory with the object added.
fn sized_functions(sizes: &[u32]) -> TestDir {
    let mut t = TestDir::new();
    let mut source = String::new();
    for (i, size) in sizes.iter().enumerate() {
        source.push_str(&format!(
            ".section .text.f{i},\"ax\",@progbits\n.globl f{i}\nf{i}: .skip {size},0x90\n"
        ));
    }
    source.push_str(".section .text._start,\"ax\",@progbits\n.globl _start\n_start: ret\n");
    t.compile("f.s", &source, &[]);
    t
}

/// Both of lld's algorithms give lld's order, ties and self-calls included:
/// the written orders are ld.lld's (18.1.3 and 23.1.1 agree), and the
/// reference ld.lld must still produce them.
#[test]
fn call_graph_profile_sort_algorithms_match_lld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = sized_functions(&[16, 300, 64, 1000, 4, 100, 5000, 1]);
    let graph = t.path("cg.txt");
    std::fs::write(
        &graph,
        "f7 f7 1000\nf3 f6 100\nf1 f2 5\nf2 f1 7\nf4 f5 1000\nf5 f0 900\nf0 f3 10\nf6 f6 3\n",
    )
    .expect("write");
    let graph = format!("--call-graph-ordering-file={}", graph.display());
    for (algorithm, expected) in [
        ("hfsort", "f7 f4 f5 f0 f1 f2 f3 f6 _start"),
        ("cdsort", "f4 f5 f0 f3 f6 f2 f1 f7 _start"),
    ] {
        let exe = t.link_ok(&[&graph, &format!("--call-graph-profile-sort={algorithm}")]);
        assert_eq!(text_symbol_order(&exe).join(" "), expected, "{algorithm}");
        let lld = t.path("lld");
        output_ok(
            reference_lld(Flavor::LdLld)
                .args([
                    graph.as_str(),
                    &format!("--call-graph-profile-sort={algorithm}"),
                    "-o",
                ])
                .arg(&lld)
                .args(&t.objects),
            "ld.lld",
        );
        assert_eq!(
            text_symbol_order(&lld).join(" "),
            expected,
            "lld {algorithm}"
        );
    }
}

/// Random call graphs give ld.lld's order under both algorithms.
#[test]
fn call_graph_profile_sort_agrees_with_lld_on_random_graphs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs x86-64");
        return;
    }
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = |bound: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) % bound
    };
    for round in 0..12 {
        let n = 3 + next(60);
        let sizes: Vec<u32> = (0..n)
            .map(|_| [1, 4, 16, 64, 300, 1000, 5000][next(7) as usize])
            .collect();
        let t = sized_functions(&sizes);
        let mut graph = String::new();
        for _ in 0..1 + next(3 * n) {
            let (from, to) = (next(n), next(n));
            let weight = [0, 1, 5, 100, 1000, next(100_000)][next(6) as usize];
            graph.push_str(&format!("f{from} f{to} {weight}\n"));
        }
        let path = t.path("cg.txt");
        std::fs::write(&path, &graph).expect("write");
        let graph_arg = format!("--call-graph-ordering-file={}", path.display());
        for algorithm in ["hfsort", "cdsort"] {
            let algorithm = format!("--call-graph-profile-sort={algorithm}");
            let ours = text_symbol_order(&t.link_ok(&[&graph_arg, &algorithm]));
            let lld = t.path("lld");
            output_ok(
                reference_lld(Flavor::LdLld)
                    .args([graph_arg.as_str(), algorithm.as_str(), "-o"])
                    .arg(&lld)
                    .args(&t.objects),
                "ld.lld",
            );
            assert_eq!(
                ours,
                text_symbol_order(&lld),
                "round {round}, {algorithm}, graph:\n{graph}"
            );
        }
    }
}

/// The same ordering from a text file, and `--print-symbol-order`, which
/// writes the result in the form `--symbol-ordering-file` reads.
#[test]
fn call_graph_ordering_file_orders_and_can_be_replayed() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::new();
    for f in ["f1", "f2", "f3", "f4"] {
        source.push_str(&format!(
            "    .section .text.{f},\"ax\",@progbits\n    .globl {f}\n{f}: ret\n"
        ));
    }
    source.push_str(
        "    .section .text._start,\"ax\",@progbits\n    .globl _start\n         _start: mov $60,%eax\n    xor %edi,%edi\n    syscall\n",
    );
    t.compile("cgt.s", &source, &[]);
    let graph = t.path("cg.txt");
    std::fs::write(&graph, "f3 f1 1000\nf1 f4 900\nf2 f3 10\n").expect("write");
    let printed = t.path("order.txt");
    let exe = t.link_ok(&[
        &format!("--call-graph-ordering-file={}", graph.display()),
        &format!("--print-symbol-order={}", printed.display()),
    ]);
    let sorted = text_symbol_order(&exe);
    // The chain f3 -> f1 -> f4 is contiguous and in call order.
    let at = |n: &str| sorted.iter().position(|s| s == n).unwrap();
    assert_eq!(at("f1") + 1, at("f4"), "{sorted:?}");
    assert_eq!(at("f3") + 1, at("f1"), "{sorted:?}");

    // Replaying the printed order reproduces it.
    let text = std::fs::read_to_string(&printed).expect("no --print-symbol-order file");
    assert!(text.contains("f1\n"), "{text}");
    let replayed = t.path("replayed");
    let (_, out) = t.link(&[
        "--no-call-graph-profile-sort",
        &format!("--symbol-ordering-file={}", printed.display()),
        "-o",
        replayed.to_str().unwrap(),
    ]);
    assert_success(&out);
    assert_eq!(text_symbol_order(&replayed), sorted);
}

/// `--no-define-common` makes a library import its common symbols, so at run
/// time it writes through the executable's definition.
#[test]
fn no_define_common_makes_commons_imports_of_a_shared_library() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "ndc.c",
        "int shared_counter;\nvoid bump(void){ shared_counter += 1; }\n",
        &["-fPIC", "-fcommon"],
    );
    let lib = t.path("libndc.so");
    let (_, out) = t.link(&["-shared", "--no-define-common", "-o", lib.to_str().unwrap()]);
    assert_success(&out);
    // Undefined in the library, with a dynamic relocation to bind it.
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &lib);
    let line = syms
        .lines()
        .find(|l| l.ends_with(" shared_counter"))
        .unwrap_or_else(|| panic!("no shared_counter in:\n{syms}"));
    assert!(line.contains("UND"), "{line}");
    let relocs = readelf_stdout(&["-r", "-W"], &lib);
    assert!(relocs.contains("shared_counter"), "{relocs}");

    // And it binds at run time to the executable's definition.
    let main = t.path("ndcmain.c");
    std::fs::write(
        &main,
        "extern int shared_counter;\nextern void bump(void);\n         int main(void){ bump(); bump(); return shared_counter - 2; }\n",
    )
    .expect("write");
    let exe = t.path("ndcexe");
    let out = Command::new("cc")
        .arg(&main)
        .arg(&lib)
        .arg("-o")
        .arg(&exe)
        .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
        .output()
        .expect("cc");
    if !out.status.success() {
        eprintln!(
            "note: system cc could not link against the library: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    assert_eq!(run(&exe).status.code(), Some(0));

    // Like ld, reject the option outside a shared library.
    let (_, out) = t.link(&["--no-define-common"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("without -shared"), "{stderr}");
}

/// `--default-symver` gives every unversioned export a version named after
/// the soname, with the version definition table ld writes.
#[test]
fn default_symver_versions_exports_with_the_soname() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("dsv.c", "int exported(void){return 1;}\n", &["-fPIC"]);
    let lib = t.path("libdsv.so");
    let (_, out) = t.link(&[
        "-shared",
        "-soname",
        "libdsv.so.3",
        "--default-symver",
        "-o",
        lib.to_str().unwrap(),
    ]);
    assert_success(&out);
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &lib);
    assert!(syms.contains("exported@@libdsv.so.3"), "{syms}");
    let versions = readelf_stdout(&["-V", "-W"], &lib);
    assert!(versions.contains("Flags: BASE"), "{versions}");
    // GNU 2.44 versions the synthesized ABS name under its own node too.
    assert!(syms.contains("libdsv.so.3@@libdsv.so.3"), "{syms}");
    assert_eq!(versions.matches("libdsv.so.3").count(), 4, "{versions}");

    // Without a soname, ld names the version after the output file.
    let bare = t.path("libbare.so");
    let (_, out) = t.link(&["-shared", "--default-symver", "-o", bare.to_str().unwrap()]);
    assert_success(&out);
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &bare);
    assert!(syms.contains("exported@@libbare.so"), "{syms}");
}

/// Bare `--unique` gives every orphan input section an output section of its
/// own, and leaves the sections a script names alone.
#[test]
fn unique_splits_orphan_sections_and_nothing_else() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let source = |n: u32| {
        format!(
            "__attribute__((section(\"orphaned\"))) int v{n} = {n};\n             int f{n}(void){{ return v{n}; }}\n"
        )
    };
    t.compile("uq1.c", &source(1), PLAIN);
    t.compile("uq2.c", &source(2), PLAIN);
    let count = |path: &Path, name: &str| -> usize {
        readelf_stdout(&["-S", "-W"], path)
            .lines()
            .filter(|l| l.contains(&format!(" {name} ")))
            .count()
    };
    let plain = t.link_ok(&["-e", "f1"]);
    assert_eq!(count(&plain, "orphaned"), 1);
    assert_eq!(count(&plain, ".text"), 1);

    let unique = t.path("unique");
    let (_, out) = t.link(&["-e", "f1", "--unique", "-o", unique.to_str().unwrap()]);
    assert_success(&out);
    // One per input section; .text is named by the default layout.
    assert_eq!(count(&unique, "orphaned"), 2);
    assert_eq!(count(&unique, ".text"), 1);
}

/// `--remap-inputs` rewrites a path just before it is opened, so the same
/// command line links a different program.
#[test]
fn remap_inputs_substitutes_a_file_at_open_time() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "rmmain.c",
        r#"
extern int value(void);
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(value()));
    __builtin_unreachable();
}
"#,
        PLAIN,
    );
    t.compile("rmvalue.c", "int value(void){return 4;}\n", PLAIN);
    let other = t.obj("rmother.c", "int value(void){return 9;}\n", PLAIN);
    assert_eq!(run(&t.link_ok(&[])).status.code(), Some(4));
    let rule = format!("*rmvalue.o={}", other.display());
    assert_eq!(
        run(&t.link_ok(&[&format!("--remap-inputs={rule}")]))
            .status
            .code(),
        Some(9)
    );
    // The same rules from a file, comments and all.
    let rules = t.path("rules.txt");
    std::fs::write(&rules, format!("# swap it\n\n{rule}\n")).expect("write");
    assert_eq!(
        run(&t.link_ok(&[&format!("--remap-inputs-file={}", rules.display())]))
            .status
            .code(),
        Some(9)
    );
}

/// `--gdb-index` agrees with the CU and address tables `gdb-add-index` writes
/// for the same binary.
#[test]
fn gdb_index_agrees_with_the_index_gdb_writes_itself() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let flags = [DEBUG_FLAGS, &["-ggnu-pubnames"]].concat();
    t.compile("gi1.c", "int one(int x){return x+1;}\n", &flags);
    t.compile("gi2.c", "int two(int x){return x+2;}\n", &flags);
    t.compile(
        "gi3.c",
        r#"
extern int one(int), two(int);
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(one(1) + two(2) - 6));
    __builtin_unreachable();
}
"#,
        &flags,
    );
    let exe = t.link_ok(&["--gdb-index"]);
    assert_eq!(run(&exe).status.code(), Some(0));

    let dump = |path: &Path| readelf_stdout(&["--debug-dump=gdb_index"], path);
    let ours = dump(&exe);
    assert!(ours.contains("Version 7"), "{ours}");
    for symbol in ["one:", "two:", "int:"] {
        assert!(ours.contains(symbol), "{symbol} missing from:\n{ours}");
    }
    // As in lld, the pubnames sections are consumed by the index.
    let sections = readelf_stdout(&["-S", "-W"], &exe);
    assert!(sections.contains(" .gdb_index "), "{sections}");
    assert!(!sections.contains(".debug_gnu_pubnames"), "{sections}");
    // The rewritten tail's name table replaces the image's own.
    assert_eq!(sections.matches(" .shstrtab ").count(), 1, "{sections}");

    // The same layout without the index, for gdb-add-index to index.
    let plain = t.path("plain");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(&plain)
            .args(&t.objects),
        "bald",
    );
    let added = Command::new("gdb-add-index").arg(&plain).output();
    match added {
        Ok(out) if out.status.success() => {}
        _ => {
            eprintln!("note: gdb-add-index not available, index checked structurally only");
            return;
        }
    }
    let theirs = dump(&plain);
    let table = |text: &str, from: &str, to: &str| -> Vec<String> {
        text.lines()
            .skip_while(|l| !l.starts_with(from))
            .skip(1)
            .take_while(|l| !l.starts_with(to))
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" "))
            .collect()
    };
    assert_eq!(
        table(&ours, "CU table", "TU table"),
        table(&theirs, "CU table", "TU table"),
        "CU tables differ\nbald:\n{ours}\ngdb:\n{theirs}"
    );
    assert_eq!(
        table(&ours, "Address table", "Symbol table"),
        table(&theirs, "Address table", "Symbol table"),
        "address tables differ\nbald:\n{ours}\ngdb:\n{theirs}"
    );
}

/// Without `-ggnu-pubnames` the index has no symbol table, and bald says why.
#[test]
fn gdb_index_says_so_when_the_inputs_have_no_pubnames() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("gnp.c", HELPER_START, DEBUG_FLAGS);
    let (exe, out) = t.link(&["--gdb-index"]);
    let stderr = assert_success(&out);
    assert!(stderr.contains("-ggnu-pubnames"), "{stderr}");
    assert_eq!(run(&exe).status.code(), Some(0));
    let dump = readelf_stdout(&["--debug-dump=gdb_index"], &exe);
    // One unit, one address range, no symbols.
    assert!(dump.contains("Version 7"), "{dump}");
    assert!(dump.contains("[  0]"), "{dump}");
}

/// `--gdb-index` indexes DWARF 5 `-gsplit-dwarf` skeleton units, whose
/// header carries a dwo id, and keeps a range that starts at address 0 when
/// code is placed there (only a discarded function's range is dropped).
#[test]
fn gdb_index_reads_split_dwarf5_units_and_code_at_zero() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let flags = [DEBUG_FLAGS, &["-gdwarf-5", "-gsplit-dwarf"]].concat();
    t.compile("split.c", HELPER_START, &flags);
    let (exe, out) = t.link(&["--gdb-index"]);
    assert_success(&out);
    assert_eq!(run(&exe).status.code(), Some(0));
    let dump = readelf_stdout(&["--debug-dump=gdb_index"], &exe);
    let addresses = |dump: &str| -> Vec<String> {
        dump.lines()
            .skip_while(|l| !l.starts_with("Address table"))
            .skip(1)
            .take_while(|l| !l.starts_with("Symbol table"))
            .filter(|l| !l.trim().is_empty())
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(addresses(&dump).len(), 1, "{dump}");

    let mut t = TestDir::new();
    t.compile("zero.c", HELPER_START, DEBUG_FLAGS);
    let (exe, out) = t.link(&["--gdb-index", "-Ttext=0"]);
    assert_success(&out);
    let dump = readelf_stdout(&["--debug-dump=gdb_index"], &exe);
    let ranges = addresses(&dump);
    assert_eq!(ranges.len(), 1, "{dump}");
    assert!(ranges[0].starts_with("0000000000000000 "), "{dump}");
}

/// `--gdb-index` reads the DWARF that `--compress-debug-sections` compressed
/// in the output: the index matches the uncompressed link's.
#[test]
fn gdb_index_reads_compressed_debug_sections() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // Enough repetitive DWARF that compressing .debug_info pays, so the
    // output keeps it compressed.
    let source: String = (0..64)
        .map(|i| {
            format!("struct s{i} {{ int a; }};\nint f{i}(struct s{i} *p) {{ return p->a; }}\n")
        })
        .collect();
    t.compile("gz.c", &source, &["-g", "-ggnu-pubnames", "-fPIC"]);
    let dump = |path: &Path| readelf_stdout(&["--debug-dump=gdb_index"], path);
    let plain = dump(&t.link_ok(&["-shared", "--gdb-index"]));
    assert!(plain.contains("f63:"), "{plain}");
    for scheme in ["zlib", "zstd"] {
        let flag = format!("--compress-debug-sections={scheme}");
        let lib = t.link_ok(&["-shared", "--gdb-index", &flag]);
        let sections = readelf_stdout(&["-S", "-W"], &lib);
        let info = sections.lines().find(|l| l.contains(" .debug_info "));
        let flags = info.and_then(|l| l.split_whitespace().rev().nth(3));
        assert_eq!(
            flags,
            Some("C"),
            "{scheme}: .debug_info not compressed:\n{sections}"
        );
        assert_eq!(
            dump(&lib),
            plain,
            "{scheme}: index differs from the uncompressed link's"
        );
    }
}

/// `--separate-debug-file` writes a debug file and a `.gnu_debuglink` that
/// gdb can follow from the stripped program.
#[test]
fn separate_debug_file_is_a_debuglink_gdb_can_follow() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("sdf.c", HELPER_START, DEBUG_FLAGS);
    let exe = t.link_ok(&["--separate-debug-file"]);
    let debug = exe.with_file_name("out.dbg");
    assert!(debug.exists(), "no debug file beside the output");

    // The program still runs and no longer carries DWARF.
    assert_eq!(run(&exe).status.code(), Some(0));
    let sections = readelf_stdout(&["-S", "-W"], &exe);
    assert!(!sections.contains(" .debug_info "), "{sections}");
    assert!(sections.contains(" .gnu_debuglink "), "{sections}");
    // readelf finds nothing structurally wrong with either file.
    for file in [&exe, &debug] {
        let out = Command::new(readelf())
            .args(["-a", "-W"])
            .arg(file)
            .output()
            .expect("readelf");
        let text = String::from_utf8_lossy(&out.stderr);
        // Only the NOBITS .interp remark, as for objcopy's output, is allowed.
        let complaints: Vec<&str> = text
            .lines()
            .filter(|l| !l.contains("program interpreter"))
            .collect();
        assert!(complaints.is_empty(), "{}: {complaints:?}", file.display());
        // The rewrite's fresh name table replaces the image's own.
        let headers = readelf_stdout(&["-S", "-W"], file);
        assert_eq!(
            headers.matches(" .shstrtab ").count(),
            1,
            "{}: {headers}",
            file.display()
        );
    }

    // The debuglink names the file and carries its CRC.
    let dump = readelf_stdout(&["-x", ".gnu_debuglink", "-W"], &exe);
    assert!(dump.contains("out.dbg"), "{dump}");
    // Take hex-dump groups while they are exactly eight hex digits; the text
    // column after them can look like hex too.
    let bytes: Vec<u8> = dump
        .lines()
        .filter_map(|l| l.trim().strip_prefix("0x"))
        .flat_map(|l| {
            l.split_whitespace()
                .skip(1)
                .take_while(|w| w.len() == 8 && w.bytes().all(|b| b.is_ascii_hexdigit()))
                .flat_map(|w| {
                    (0..4)
                        .map(|i| u8::from_str_radix(&w[i * 2..i * 2 + 2], 16).unwrap())
                        .collect::<Vec<u8>>()
                })
                .collect::<Vec<u8>>()
        })
        .collect();
    let crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
    assert_eq!(crc, crc32(&std::fs::read(&debug).expect("debug file")));

    let gdb = Command::new("gdb")
        .args(["-batch", "-ex", "info line helper"])
        .arg(&exe)
        .output();
    match gdb {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                text.contains("sdf.c"),
                "gdb did not follow the debuglink:\n{text}"
            );
        }
        _ => eprintln!("note: gdb not available, debuglink followed only structurally"),
    }
}

/// An output of more than 0xff00 sections keeps its count in section 0
/// (`e_shnum` is 0) and its name table's index there too (`e_shstrndx` is
/// SHN_XINDEX); `--gdb-index` and `--separate-debug-file` read and write
/// that numbering.
#[test]
fn debug_rewriters_handle_extended_section_numbering() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("xn.c", HELPER_START, DEBUG_FLAGS);
    let sections: String = (0..0xff10)
        .map(|i| format!(".section sec{i},\"a\",@progbits\n.byte 1\n"))
        .collect();
    t.compile("xn_sections.s", &sections, &[]);
    let count = |file: &Path| {
        let header = readelf_stdout(&["-h", "-W"], file);
        let count = (header.lines())
            .find_map(|l| l.split_once("Number of section headers:"))
            .map(|(_, count)| count.trim().to_string());
        let extended = count.is_some_and(|count| count.starts_with("0 ("));
        assert!(extended, "{}: {header}", file.display());
        readelf_stdout(&["-S", "-W"], file)
    };
    let exe = t.link_ok(&["--gdb-index"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let headers = count(&exe);
    assert!(headers.contains(" .gdb_index "), "no .gdb_index");
    assert_eq!(headers.matches(" .shstrtab ").count(), 1);
    // The old name table's slot goes to .gdb_index: section 0's sh_link
    // (the name table's index here) is no link to it, so no hole is left.
    let holes = (headers.lines()).filter(|l| l.contains(" NULL ")).count();
    assert_eq!(holes, 1, "{headers}");
    let exe = t.link_ok(&["--separate-debug-file"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    assert!(count(&exe).contains(" .gnu_debuglink "));
    assert!(count(&exe.with_file_name("out.dbg")).contains(" .debug_info "));
}

/// gcc -g3 puts each header's macros in a COMDAT group (`wm4.*`) that a
/// unit's `DW_MACRO_import` names. Importers of a discarded copy name the
/// kept copy of the same group, as GNU ld resolves them, never offset 0
/// (the first unit's own macros), whether linked or partially linked.
#[test]
fn macro_imports_name_the_kept_copy_of_their_group() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if Command::new("llvm-dwarfdump")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipping: llvm-dwarfdump not available");
        return;
    }
    let mut t = TestDir::new();
    std::fs::write(
        t.path("m.h"),
        "#define MACRO_COMMON 7\n#define MACRO_TWICE(x) ((x) * 2)\n",
    )
    .unwrap();
    let flags = [
        "-g3",
        "-gdwarf-5",
        "-O0",
        "-ffreestanding",
        "-fno-pic",
        "-fno-asynchronous-unwind-tables",
    ];
    t.compile(
        "ma.c",
        &format!("#define MACRO_A 42\n#include \"m.h\"\n{HELPER_START}"),
        &flags,
    );
    t.compile(
        "mb.c",
        "#include \"m.h\"\nint other(int x) { return MACRO_TWICE(x) + MACRO_COMMON; }\n",
        &flags,
    );
    let exe = t.link_ok(&[]);
    let partial = t.path("partial.o");
    let relinked = t.path("relinked");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["-r", "-o"])
            .arg(&partial)
            .args(&t.objects),
        "bald -r",
    );
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(&relinked)
            .arg(&partial),
        "bald",
    );
    for file in [&exe, &relinked] {
        let dump = output_ok(
            Command::new("llvm-dwarfdump")
                .arg("--debug-macro")
                .arg(file),
            "llvm-dwarfdump",
        );
        let dump = String::from_utf8_lossy(&dump.stdout);
        let hex = |s: &str| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap();
        let units: Vec<u64> = dump
            .lines()
            .filter_map(|l| l.strip_suffix(':').filter(|l| l.starts_with("0x")))
            .map(hex)
            .collect();
        let imports: Vec<u64> = dump
            .lines()
            .filter_map(|l| l.split("import offset:").nth(1))
            .map(hex)
            .collect();
        assert!(!imports.is_empty(), "{}: {dump}", file.display());
        for import in imports {
            assert!(
                import != 0 && units.contains(&import),
                "{}: import of {import:#x}\n{dump}",
                file.display()
            );
        }
    }
}

/// Each `.symtab` row as (name, value, section name), the section looked up
/// by the symbol's index; the index itself when it names no section.
fn symbols_by_section(file: &Path) -> Vec<(String, String, String)> {
    let headers = readelf_stdout(&["-S", "-W"], file);
    let section = |index: &str| -> String {
        let key = format!("[{index:>2}]");
        (headers.lines())
            .find_map(|l| {
                let l = l.trim_start();
                l.strip_prefix(&key)
                    .map(|rest| rest.split_whitespace().next().unwrap_or("").to_string())
            })
            .unwrap_or_else(|| index.to_string())
    };
    readelf_stdout(&["-s", "-W"], file)
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 8 && f[0].ends_with(':')).then(|| {
                let ndx = section(f[6]);
                (f[7].to_string(), f[1].to_string(), ndx)
            })
        })
        .collect()
}

/// With `--emit-relocs` the symbol table has a symbol for each section, the
/// debug sections' included. The program file drops those sections, and
/// with them their symbols, as `strip --strip-debug` does; the other
/// symbols, and the relocations and section groups that index them, follow
/// to the new indices. They kept the old ones: readelf saw `BAD[0xa]`
/// sections and wrong relocation symbols.
#[test]
fn separate_debug_file_renumbers_the_symbols_it_keeps() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("sds.c", HELPER_START, DEBUG_FLAGS);
    let full = t.link_ok(&["--emit-relocs"]);
    let full_symbols = symbols_by_section(&full);
    // Each relocation's offset, type and symbol name.
    let relocs = |file: &Path, text_only: bool| -> Vec<String> {
        let mut keep = !text_only;
        readelf_stdout(&["-r", "-W"], file)
            .lines()
            .filter_map(|line| {
                if line.starts_with("Relocation section ") {
                    keep = !text_only || line.split('\'').nth(1) == Some(".rela.text");
                    return None;
                }
                if !keep || !line.contains("R_X86_64") {
                    return None;
                }
                let f: Vec<&str> = line.split_whitespace().collect();
                Some(format!("{} {} {}", f[0], f[2], f.get(4).unwrap_or(&"")))
            })
            .collect()
    };
    let full_relocs = relocs(&full, true);
    let split = t.link_ok(&["--emit-relocs", "--separate-debug-file"]);
    assert_eq!(run(&split).status.code(), Some(0));
    let symbols = symbols_by_section(&split);
    let expected: Vec<_> = (full_symbols.into_iter())
        .filter(|s| !s.2.starts_with(".debug_"))
        .collect();
    assert_eq!(symbols, expected);
    // Only .rela.text is left, its symbols the same.
    // Select by relocation section, independent of the image base/page size.
    assert!(!full_relocs.is_empty());
    assert_eq!(relocs(&split, false), full_relocs);

    // A partial link's section groups: gcc -g3 puts each header's macros
    // in a `wm4.*` group of .debug_macro alone, which goes with it; a
    // code group keeps its member under its new index.
    let mut t = TestDir::new();
    std::fs::write(t.path("m.h"), "#define MACRO_COMMON 7\n").unwrap();
    t.compile(
        "grp.cc",
        "#include \"m.h\"\ninline int inl(int x) { return x + MACRO_COMMON; }\n\
         int f1(int y) { return inl(y); }\n",
        &["-g3", "-O0"],
    );
    let obj = t.link_ok(&["-r", "--separate-debug-file"]);
    let out = Command::new(readelf())
        .args(["-g", "-W"])
        .arg(&obj)
        .output()
        .expect("readelf");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.is_empty(), "{stderr}");
    let groups = String::from_utf8_lossy(&out.stdout);
    assert!(!groups.contains("wm4."), "{groups}");
    assert!(
        groups.contains("contains 1 sections") && groups.contains(".text._Z3inli"),
        "{groups}"
    );
    let groups = readelf_stdout(&["-g", "-W"], &obj.with_file_name("out.dbg"));
    assert!(groups.contains("[wm4."), "{groups}");
}

/// A split partial link moves each debug section's relocations with it.
#[test]
fn separate_debug_file_takes_the_debug_relocations_with_it() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("sdr1.c", "int helper(int x){return x+1;}\n", &["-g", "-O0"]);
    t.compile(
        "sdr2.c",
        "extern int helper(int);\nint start_here(void){return helper(6)-7;}\n",
        &["-g", "-O0"],
    );
    let obj = t.link_ok(&["-r", "--separate-debug-file"]);
    let out = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(&obj)
        .output()
        .expect("readelf");
    assert!(
        out.stderr.is_empty(),
        "readelf complained: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains(".debug_info"), "{text}");
    assert!(!text.contains(".rela.debug_info"), "{text}");
    // The debug file keeps both halves, still pointing at each other.
    let dbg = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(obj.with_file_name("out.dbg"))
        .output()
        .expect("readelf");
    assert!(
        dbg.stderr.is_empty(),
        "readelf complained about the debug file: {}",
        String::from_utf8_lossy(&dbg.stderr)
    );
    let dbg = String::from_utf8_lossy(&dbg.stdout);
    assert!(dbg.contains(".debug_info"), "{dbg}");
    assert!(dbg.contains(".rela.debug_info"), "{dbg}");
}

/// `--why-extract` names the reference that pulled each member, including a
/// member pulled in by another member.
#[test]
fn why_extract_names_the_reference_that_pulled_each_member() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let deep = t.obj("wdeep.c", "int deep(void){return 4;}\n", &[]);
    let mid = t.obj(
        "wmid.c",
        "extern int deep(void);\nint mid(void){return deep();}\n",
        &[],
    );
    let unused = t.obj("wunused.c", "int unused(void){return 5;}\n", &[]);
    t.compile(
        "wmain.c",
        "extern int mid(void);\nint main(void){return mid()-4;}\n",
        &[],
    );
    let archive = t.archive("libwhy.a", &[&mid, &deep, &unused], "crs");
    let report = t.path("why.txt");
    t.link_ok(&["-e", "main", &format!("--why-extract={}", report.display())]);
    let text = std::fs::read_to_string(&report).expect("no --why-extract report");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("reference\textracted\tsymbol"));
    let rows: Vec<&str> = lines.collect();
    let main_o = t.path("wmain.o");
    let mid_row = format!("{}\t{}(wmid.o)\tmid", main_o.display(), archive.display());
    // The reference to `deep` comes from the member, not from wmain.o.
    let deep_row = format!(
        "{}(wmid.o)\t{}(wdeep.o)\tdeep",
        archive.display(),
        archive.display()
    );
    assert!(rows.contains(&mid_row.as_str()), "{text}");
    assert!(rows.contains(&deep_row.as_str()), "{text}");
    assert!(!text.contains("wunused.o"), "{text}");
    assert_eq!(rows.len(), 2, "{text}");
}

/// A `-u NAME` extraction has no referring file, which lld reports as
/// `<internal>`.
#[test]
fn why_extract_reports_a_command_line_undefined_as_internal() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj("uforce.c", "int forced(void){return 1;}\n", &[]);
    t.compile("umain.c", "int main(void){return 0;}\n", &[]);
    let archive = t.archive("libforce.a", &[&member], "crs");
    let report = t.path("why.txt");
    t.link_ok(&[
        "-e",
        "main",
        "-u",
        "forced",
        &format!("--why-extract={}", report.display()),
    ]);
    let text = std::fs::read_to_string(&report).expect("no --why-extract report");
    assert!(
        text.contains(&format!(
            "<internal>\t{}(uforce.o)\tforced",
            archive.display()
        )),
        "{text}"
    );
}

/// `--print-archive-stats` counts each archive's members against its
/// extractions, including an archive nothing was taken from.
#[test]
fn print_archive_stats_counts_members_against_extractions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let used = t.obj("saused.c", "int used(void){return 1;}\n", &[]);
    let spare = t.obj("saspare.c", "int spare(void){return 2;}\n", &[]);
    let untouched = t.obj("saoff.c", "int off(void){return 3;}\n", &[]);
    t.compile(
        "samain.c",
        "extern int used(void);\nint main(void){return used()-1;}\n",
        &[],
    );
    let a = t.archive("libtaken.a", &[&used, &spare], "crs");
    let b = t.archive("libnothing.a", &[&untouched], "crs");
    let report = t.path("stats.txt");
    t.link_ok(&[
        "-e",
        "main",
        &format!("--print-archive-stats={}", report.display()),
    ]);
    let text = std::fs::read_to_string(&report).expect("no --print-archive-stats report");
    let expected = format!(
        "members\textracted\tarchive\n2\t1\t{}\n1\t0\t{}\n",
        a.display(),
        b.display()
    );
    assert_eq!(text, expected, "{text}");
}

/// `--print-symbol-counts` in gold's format: what each input brought and
/// what the link took from it.
#[test]
fn print_symbol_counts_reports_definitions_offered_and_taken() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "scmem.c",
        "int taken(void){return 1;}\nint spare(void){return 2;}\n",
        &[],
    );
    t.compile(
        "scmain.c",
        "extern int taken(void);\nint main(void){return taken()-1;}\n",
        &[],
    );
    let archive = t.archive("libcounts.a", &[&member], "crs");
    let report = t.path("counts.txt");
    t.link_ok(&[
        "-e",
        "main",
        &format!("--print-symbol-counts={}", report.display()),
    ]);
    let text = std::fs::read_to_string(&report).expect("no --print-symbol-counts report");
    assert!(
        text.contains(&format!("symbols {} 1 1\n", t.path("scmain.o").display())),
        "{text}"
    );
    assert!(
        text.contains(&format!("symbols {}(scmem.o) 2 2\n", archive.display())),
        "{text}"
    );
    assert!(
        text.contains(&format!("archive {} 1 1\n", archive.display())),
        "{text}"
    );
}

/// `--time-trace` writes a Chrome trace whose phases fall inside the link.
#[test]
fn time_trace_writes_phase_spans_inside_the_link() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("tt.c", "int main(void){return 0;}\n", &[]);
    let trace = t.path("trace.json");
    t.link_ok(&[
        "-e",
        "main",
        &format!("--time-trace={}", trace.display()),
        "--time-trace-granularity=0",
    ]);
    let text = std::fs::read_to_string(&trace).expect("no --time-trace file");
    assert!(text.starts_with("{\"traceEvents\":["), "{text}");
    assert!(text.contains("\"beginningOfTime\":"), "{text}");
    let total: u64 = text
        .split("\"name\":\"link\"")
        .next()
        .and_then(|head| head.rsplit("\"dur\":").next())
        .and_then(|d| d.trim_end_matches(',').parse().ok())
        .expect("no link event");
    let mut phases = 0;
    for event in text.split("{\"pid\":").skip(1) {
        let field = |name: &str| -> Option<u64> {
            event
                .split(&format!("\"{name}\":"))
                .nth(1)?
                .split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        };
        let (Some(ts), Some(dur)) = (field("ts"), field("dur")) else {
            continue;
        };
        assert!(ts + dur <= total + 1, "{event} runs past the link: {total}");
        phases += 1;
    }
    assert!(phases > 2, "only {phases} events:\n{text}");
    // The default path is the output's, with the suffix appended.
    let mut t2 = TestDir::new();
    t2.compile("tt2.c", "int main(void){return 0;}\n", &[]);
    let exe = t2.link_ok(&["-e", "main", "--time-trace"]);
    assert!(
        exe.with_file_name("out.time-trace").exists(),
        "no default trace beside the output"
    );
}

/// Required output artifacts are one transaction: if a report written after
/// the link fails, earlier reports and reports emitted during layout return to
/// their previous contents, and the unusable executable disappears.
#[test]
fn side_artifacts_roll_back_together() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "transaction.c",
        "int f1(void){return 1;}\n\
         int f2(void){return 2;}\n\
         int main(void){return f1()+f2()-3;}\n",
        &["-ffunction-sections"],
    );
    let graph = t.path("transaction.cg");
    std::fs::write(&graph, "f1 f2 10\n").expect("write call graph");
    let order = t.path("transaction.order");
    let trace = t.path("transaction.trace");
    std::fs::write(&order, "previous order\n").expect("seed symbol order");
    std::fs::write(&trace, "previous trace\n").expect("seed time trace");
    let missing_reproducer = t.path("missing/reproducer.tar");

    let (exe, result) = t.link(&[
        "-e",
        "main",
        &format!("--call-graph-ordering-file={}", graph.display()),
        &format!("--print-symbol-order={}", order.display()),
        &format!("--time-trace={}", trace.display()),
        &format!("--reproduce={}", missing_reproducer.display()),
    ]);
    assert!(
        !result.status.success(),
        "missing report parent should fail"
    );
    assert!(!exe.exists(), "failed transaction left an executable");
    assert_eq!(std::fs::read(&order).unwrap(), b"previous order\n");
    assert_eq!(std::fs::read(&trace).unwrap(), b"previous trace\n");
    assert!(!missing_reproducer.exists());
}

/// A `--reproduce` tar relinks to the same bytes from its response file.
#[test]
fn reproduce_tar_relinks_byte_identically() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj("rpmem.c", "int helper(void){return 3;}\n", &[]);
    t.compile(
        "rpmain.c",
        "extern int helper(void);\nint main(void){return helper()-3;}\n",
        &[],
    );
    t.archive("librp.a", &[&member], "crs");
    let script = t.path("rp.ld");
    std::fs::write(&script, "PROVIDE(from_the_script = 0x1234);\n").expect("write script");
    let tar = t.path("rp.tar");
    let exe = t.link_ok(&[
        "-e",
        "main",
        "-T",
        script.to_str().unwrap(),
        &format!("--reproduce={}", tar.display()),
    ]);
    let original = std::fs::read(&exe).expect("read output");

    let unpacked = t.path("unpacked");
    std::fs::create_dir_all(&unpacked).expect("mkdir");
    let out = Command::new("tar")
        .arg("xf")
        .arg(&tar)
        .arg("-C")
        .arg(&unpacked)
        .output()
        .expect("run tar");
    assert!(
        out.status.success(),
        "tar failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Everything lives under one directory named for the tarball.
    let root = unpacked.join("rp");
    assert!(root.join("response.txt").exists(), "no response file");
    assert!(root.join("version.txt").exists(), "no version file");
    // The linker script, read by the argument parser, is included too.
    let response = std::fs::read_to_string(root.join("response.txt")).expect("response");
    assert!(response.contains("rp.ld"), "{response}");

    // Relink to a new file rather than over the original's absolute path.
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .current_dir(&root)
        .arg("@response.txt")
        .arg("-o")
        .arg("again")
        .output()
        .expect("run bald in the unpacked tree");
    assert!(
        out.status.success(),
        "reproduction failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let again = std::fs::read(root.join("again")).expect("reproduced output");
    assert_eq!(original, again, "the reproduction is a different binary");
}

/// `-b binary` embeds a data file bracketed by the `_binary_*` symbols ld
/// defines.
#[test]
fn binary_input_embeds_a_data_file() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let blob = t.path("blob.txt");
    std::fs::write(&blob, "hello blob\n").unwrap();
    let src = t.path("bm.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n\
         extern char _binary_blob_txt_start[], _binary_blob_txt_end[];\n\
         int main(void){\n\
           fwrite(_binary_blob_txt_start, 1, _binary_blob_txt_end - _binary_blob_txt_start, stdout);\n\
           return 0;\n\
         }\n",
    )
    .unwrap();
    let exe = t.path("bm.out");
    // The symbol names come from the path as written.
    output_ok(
        with_bald("gcc", &t)
            .current_dir(t.dir.path())
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .args(["-Xlinker", "-b", "-Xlinker", "binary", "blob.txt"])
            .args(["-Xlinker", "-b", "-Xlinker", "default"]),
        "gcc",
    );
    let r = run(&exe);
    assert_eq!(String::from_utf8_lossy(&r.stdout), "hello blob\n");
    // The size symbol is absolute and equal to the length.
    assert_eq!(symbol_value(&exe, "_binary_blob_txt_size"), Some(11));

    let obj = t.path("blob.o");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(t.dir.path())
            .args(["--no-fork", "-r", "-b", "binary", "-o"])
            .arg(&obj)
            .arg("blob.txt"),
        "bald",
    );
    let syms = Command::new("nm").arg(&obj).output().unwrap();
    let text = String::from_utf8_lossy(&syms.stdout);
    for want in [
        "0000000000000000 D _binary_blob_txt_start",
        "000000000000000b D _binary_blob_txt_end",
        "000000000000000b A _binary_blob_txt_size",
    ] {
        assert!(text.contains(want), "missing `{want}` in:\n{text}");
    }
}

#[test]
fn call_graph_profiles_support_normalized_elf32_and_check_record_counts() {
    if !elf_x86_64_host() {
        return;
    }
    let source = r#"
.section .text.cold,"ax",@progbits
.globl _start
_start: ret
.section .text.hot_a,"ax",@progbits
.globl hot_a
hot_a: ret
.section .text.hot_b,"ax",@progbits
.globl hot_b
hot_b: ret
.cg_profile hot_a, hot_b, 5000
"#;
    for target in ["i386-linux-gnu", "x86_64-linux-gnu"] {
        let mut t = TestDir::new();
        let src = t.path("cg.s");
        let obj = t.path("cg.o");
        std::fs::write(&src, source).unwrap();
        output_ok(
            Command::new("clang")
                .args(["-target", target, "-c"])
                .arg(&src)
                .arg("-o")
                .arg(&obj),
            "clang",
        );
        t.objects.push(obj.clone());
        // cdsort, which (unlike C3, as in lld) leaves a zero-weight call
        // unordered, so zeroing the weight below changes the order.
        let cdsort = ["--call-graph-profile-sort=cdsort"];
        let image = t.link_ok(&cdsort);
        assert_eq!(
            text_symbol_order(&image),
            ["hot_a", "hot_b", "_start"],
            "{target}"
        );
        if target.starts_with("x86_64") {
            // Zero the profile weights (a changed profile must relink), then
            // corrupt the entry size (a record-count mismatch must fail).
            let touch = || {
                std::fs::File::open(&obj)
                    .unwrap()
                    .set_modified(SystemTime::now() + Duration::from_secs(1))
                    .unwrap();
            };
            let mut bytes = std::fs::read(&obj).unwrap();
            let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
            let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
            for i in 0..count {
                let header = shoff + i * 64;
                let kind = u32::from_le_bytes(bytes[header + 4..header + 8].try_into().unwrap());
                if kind == 0x6fff4c09 {
                    let payload =
                        u64::from_le_bytes(bytes[header + 24..header + 32].try_into().unwrap())
                            as usize;
                    bytes[payload..payload + 8].copy_from_slice(&0u64.to_le_bytes());
                    std::fs::write(&obj, &bytes).unwrap();
                    touch();
                    let reordered = t.link_ok(&cdsort);
                    let symbols = Command::new("nm")
                        .arg("-n")
                        .arg(reordered)
                        .output()
                        .unwrap();
                    let symbols = String::from_utf8(symbols.stdout).unwrap();
                    let first = symbols.lines().find(|line| line.contains(" T ")).unwrap();
                    assert!(
                        first.ends_with("_start"),
                        "changed profile reused old ordering: {symbols}"
                    );
                    bytes[header + 32..header + 40].copy_from_slice(&7u64.to_le_bytes());
                }
            }
            std::fs::write(&obj, bytes).unwrap();
            touch();
            let (_, output) = t.link(&cdsort);
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("call-graph profile weight"));
        }
    }
}

/// Read the serialized section through binutils, independently of bald's reader.
fn cross_debug_bytes(
    t: &bald_test_support_base::cross::Cross,
    image: &str,
    section: &str,
) -> Vec<u8> {
    let dump = t.path("section.bytes");
    output_ok(
        Command::new(format!("{}objcopy", t.prefix))
            .current_dir(t.dir.path())
            .arg("--dump-section")
            .arg(format!("{section}={}", dump.display()))
            .arg(image)
            .arg(t.path("section-copy.elf")),
        "cross objcopy section dump",
    );
    std::fs::read(dump).unwrap()
}

// GNU objcopy --only-keep-debug also leaves an empty PT_INTERP. Binutils
// reports that when inspecting its symbol file; every other diagnostic fails.
fn cross_debug_view(
    t: &bald_test_support_base::cross::Cross,
    image: &str,
    flags: &[&str],
) -> String {
    let result = t.tool("readelf", &[flags, &[image]].concat());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.lines().all(|line| image.ends_with(".debug")
            && line.ends_with("Error: Unable to find program interpreter name")),
        "{stderr}"
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn big_endian_debug_indexes_and_split_files_keep_their_byte_order_and_run() {
    use bald_test_support_base::cross::Cross;
    for (prefix, sysroot, qemus) in [
        (
            "s390x-linux-gnu-",
            "/usr/s390x-linux-gnu",
            ["qemu-s390x-static", "qemu-s390x"],
        ),
        (
            "powerpc-linux-gnu-",
            "/usr/powerpc-linux-gnu",
            ["qemu-ppc-static", "qemu-ppc"],
        ),
        (
            "powerpc64-linux-gnu-",
            "/usr/powerpc64-linux-gnu",
            ["qemu-ppc64-static", "qemu-ppc64"],
        ),
        (
            "sparc64-linux-gnu-",
            "/usr/sparc64-linux-gnu",
            ["qemu-sparc64-static", "qemu-sparc64"],
        ),
        (
            "m68k-linux-gnu-",
            "/usr/m68k-linux-gnu",
            ["qemu-m68k-static", "qemu-m68k"],
        ),
    ] {
        let Some(t) = Cross::glibc(
            prefix,
            &qemus,
            sysroot,
            false,
            "skipping missing cross debug toolchain",
        ) else {
            continue;
        };
        t.write(
            "helper.c",
            "__attribute__((noinline)) int helper(int x) { return x + 2; }\n",
        );
        t.write("main.c", "extern int printf(const char *, ...);\nextern int helper(int);\nint main(void) { printf(\"debug ok %d\\n\", helper(41)); return 0; }\n");
        for dwarf in ["-gdwarf-4", "-gdwarf-5"] {
            t.cc(&[
                "-c",
                "-O1",
                "-g",
                dwarf,
                "-ggnu-pubnames",
                "helper.c",
                "main.c",
            ]);
            t.cc(&[
                "-no-pie",
                "helper.o",
                "main.o",
                "-Wl,--emit-relocs",
                "-o",
                "plain",
            ]);
            let text = cross_debug_bytes(&t, "plain", ".text");
            for compression in [
                "--compress-debug-sections=none",
                "--compress-debug-sections=zlib",
                "--compress-debug-sections=zstd",
            ] {
                let compression = format!("-Wl,{compression}");
                for (index, split) in [(true, false), (false, true), (true, true)] {
                    let mut flags = vec![
                        "-no-pie",
                        "helper.o",
                        "main.o",
                        "-Wl,--emit-relocs",
                        compression.as_str(),
                        "-o",
                        "program",
                    ];
                    if index {
                        flags.push("-Wl,--gdb-index");
                    }
                    if split {
                        flags.push("-Wl,--separate-debug-file=program.debug");
                    }
                    t.cc(&flags);
                    t.expect("program", "debug ok 43\n");
                    assert_eq!(
                        cross_debug_bytes(&t, "program", ".text"),
                        text,
                        "{prefix} {dwarf} {compression}"
                    );
                    assert_eq!(t.symbol("program", "helper"), t.symbol("plain", "helper"));
                    let debug = if split { "program.debug" } else { "program" };
                    let header = t.readelf(&["-h"], "program");
                    assert!(header.contains("big endian"), "{header}");
                    let verified = Command::new("llvm-dwarfdump")
                        .arg("--verify")
                        .arg(t.path(debug))
                        .output()
                        .unwrap();
                    assert!(
                        verified.status.success(),
                        "{prefix} {dwarf} {compression} index={index} split={split}:\n{}\n{}",
                        String::from_utf8_lossy(&verified.stdout),
                        String::from_utf8_lossy(&verified.stderr)
                    );
                    if index {
                        let dump = cross_debug_view(&t, debug, &["--debug-dump=gdb_index"]);
                        for want in ["Version 7", "helper:", "main:", "int:"] {
                            assert!(dump.contains(want), "{prefix}: missing {want}:\n{dump}");
                        }
                        assert_eq!(
                            &cross_debug_bytes(&t, debug, ".gdb_index")[..4],
                            &7u32.to_le_bytes()
                        );
                    }
                    if split {
                        let bytes = std::fs::read(t.path(debug)).unwrap();
                        let program = std::fs::read(t.path("program")).unwrap();
                        assert_eq!(&bytes[..16], &program[..16]);
                        let link = cross_debug_bytes(&t, "program", ".gnu_debuglink");
                        assert_eq!(&link[link.len() - 4..], &crc32(&bytes).to_be_bytes());
                        assert!(t.section("program", ".debug_info").is_none());
                        let symbols = cross_debug_view(&t, debug, &["-s"]);
                        let address = symbols.lines().find_map(|line| {
                            let fields: Vec<_> = line.split_whitespace().collect();
                            (fields.last() == Some(&"helper"))
                                .then(|| u64::from_str_radix(fields[1], 16).unwrap())
                        });
                        assert_eq!(address, t.symbol("plain", "helper"));
                    }
                }
            }
        }
    }
}

#[test]
fn clang_dwarf5_indexes_follow_big_endian_indexed_addresses_and_range_lists() {
    if !bald_test_support_base::elf_tools::available("clang") {
        return;
    }
    for (target, machine) in [
        ("aarch64_be-linux-gnu", None),
        ("armeb-linux-gnueabi", Some("-march=armv7-a")),
        ("powerpc-linux-gnu", None),
    ] {
        let t = TestDir::new();
        let mut objects = Vec::new();
        for (name, source) in [
            (
                "one",
                "__attribute__((noinline)) int one(int x) { return x + 1; }\n__attribute__((noinline)) int spare(int x) { return x + 3; }\n",
            ),
            (
                "main",
                "int one(int), spare(int);\nint main(void) { return one(2) + spare(3); }\n",
            ),
        ] {
            let src = write_file(&t, &format!("{name}.c"), source);
            let obj = t.path(&format!("{name}.o"));
            let mut compiler = Command::new("clang");
            compiler.args([
                "-target",
                target,
                "-O2",
                "-g",
                "-gdwarf-5",
                "-ggnu-pubnames",
                "-ffunction-sections",
                "-ffreestanding",
                "-c",
            ]);
            if let Some(machine) = machine {
                compiler.arg(machine);
            }
            output_ok(
                compiler.arg(src).arg("-o").arg(&obj),
                "clang big-endian DWARF 5",
            );
            objects.push(obj);
        }
        let executable = t.path("indexed");
        let reference = t.path("reference");
        for (mut linker, output) in [
            (Command::new(env!("CARGO_BIN_EXE_bald")), &executable),
            (reference_lld(Flavor::LdLld), &reference),
        ] {
            linker.args(["--gdb-index", "--compress-debug-sections=zlib", "-e", "one"]);
            if target.starts_with("armeb") {
                linker.arg("--be8");
            }
            output_ok(
                linker.args(&objects).arg("-o").arg(output),
                "big-endian DWARF 5 index",
            );
            output_ok(
                Command::new("llvm-dwarfdump").arg("--verify").arg(output),
                "clang DWARF verification",
            );
        }
        let dump = |image: &Path| {
            let output = output_ok(
                Command::new("llvm-dwarfdump").arg("--gdb-index").arg(image),
                "dump GDB index",
            );
            String::from_utf8(output.stdout).unwrap()
        };
        let ours = dump(&executable);
        let theirs = dump(&reference);
        for name in [
            "String name: one,",
            "String name: spare,",
            "String name: main,",
        ] {
            assert!(
                ours.contains(name) && theirs.contains(name),
                "{target}: {ours}\n{theirs}"
            );
        }
        let unit_table = |dump: &str| {
            dump.split("CU list offset =")
                .nth(1)
                .unwrap()
                .split("Types CU list offset =")
                .next()
                .unwrap()
                .lines()
                .skip(1)
                .flat_map(str::split_whitespace)
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(unit_table(&ours), unit_table(&theirs), "{target}");
        let one = symbol_value(&executable, "one").unwrap();
        let main = symbol_value(&executable, "main").unwrap();
        for address in [one, main] {
            assert!(
                ours.contains(&format!("{address:x}")),
                "{target}: address {address:x} absent:\n{ours}"
            );
        }
    }
}

#[test]
fn compiler_debug_names_merge_units_names_and_parent_references() {
    if !elf_x86_64_host() || !bald_test_support_base::elf_tools::available("clang++") {
        return;
    }
    let t = TestDir::new();
    let mut objects = Vec::new();
    for (name, source) in [
        (
            "first",
            "namespace N { struct Thing { int x; int value() const; }; int Thing::value() const { return x; } int answer(Thing t) { return t.value(); } }\nextern int other(); extern \"C\" void _start() { int code = N::answer({40}) + other() - 42; __asm__ volatile(\"syscall\" :: \"a\"(60), \"D\"(code)); __builtin_unreachable(); }\n",
        ),
        (
            "second",
            "namespace N { struct Thing { int x; int value() const; }; }\nusing Alias = N::Thing; int other() { Alias t{2}; return t.x; }\nnamespace Ω { int café() { return 7; } }\n",
        ),
    ] {
        let source = write_file(&t, &format!("{name}.cc"), source);
        let object = t.path(&format!("{name}.o"));
        output_ok(
            Command::new("clang++")
                .args([
                    "-g",
                    "-gdwarf-5",
                    "-gpubnames",
                    "-O1",
                    "-ffunction-sections",
                    "-fno-exceptions",
                    "-fno-rtti",
                    "-c",
                ])
                .arg(source)
                .arg("-o")
                .arg(&object),
            "compiler name index",
        );
        objects.push(object);
    }
    for compression in [
        "--compress-debug-sections=none",
        "--compress-debug-sections=zlib",
        "--compress-debug-sections=zstd",
    ] {
        for split in [false, true] {
            let program = t.path("names");
            let symbols = t.path("names.debug");
            let mut bald = Command::new(env!("CARGO_BIN_EXE_bald"));
            bald.args(["--debug-names", "--emit-relocs", "--build-id", compression])
                .args(&objects)
                .arg("-o")
                .arg(&program);
            if split {
                bald.arg(format!("--separate-debug-file={}", symbols.display()));
            }
            output_ok(&mut bald, "merge compiler name indexes");
            assert_eq!(run(&program).status.code(), Some(0));
            let debug = if split { &symbols } else { &program };
            let verified = Command::new("llvm-dwarfdump")
                .arg("--verify")
                .arg(debug)
                .output()
                .unwrap();
            assert!(
                verified.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&verified.stdout),
                String::from_utf8_lossy(&verified.stderr)
            );
            let dump = output_ok(
                Command::new("llvm-dwarfdump")
                    .arg("--debug-names")
                    .arg(debug),
                "merged name index",
            );
            let dump = String::from_utf8(dump.stdout).unwrap();
            assert_eq!(dump.matches("Name Index @").count(), 1, "{dump}");
            assert!(dump.contains("CU count: 2"), "{dump}");
            let reference = t.path("names-lld");
            output_ok(
                reference_lld(Flavor::LdLld)
                    .args(["--debug-names", compression])
                    .args(&objects)
                    .arg("-o")
                    .arg(&reference),
                "LLD name index",
            );
            for name in ["Thing", "N", "answer", "Ω", "café"] {
                for image in [debug, &reference] {
                    let found = output_ok(
                        Command::new("llvm-dwarfdump")
                            .arg(format!("--find={name}"))
                            .arg(image),
                        "index lookup",
                    );
                    assert!(
                        String::from_utf8_lossy(&found.stdout).contains("DW_TAG_"),
                        "missing {name}: {found:?}"
                    );
                }
            }
            if !split {
                // Recreating a deleted output retains the synthesized index.
                std::fs::remove_file(&program).unwrap();
                output_ok(&mut bald, "repeat name index link");
            }
        }
    }
    for flags in [
        ["--debug-names", "--no-debug-names"],
        ["--no-debug-names", "--debug-names"],
    ] {
        let output = t.path("last-option");
        output_ok(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(flags)
                .args(&objects)
                .arg("-o")
                .arg(&output),
            "name index switch order",
        );
        let dump = output_ok(
            Command::new("llvm-dwarfdump")
                .arg("--debug-names")
                .arg(output),
            "name index switch dump",
        );
        let count = String::from_utf8_lossy(&dump.stdout)
            .matches("Name Index @")
            .count();
        assert_eq!(count, if flags[1] == "--debug-names" { 1 } else { 2 });
    }
}

#[test]
fn merged_debug_names_widen_cu_indexes_and_support_big_endian_targets() {
    if !bald_test_support_base::elf_tools::available("clang++") {
        return;
    }
    for (target, copies) in [
        ("x86_64-linux-gnu", 260),
        ("aarch64_be-linux-gnu", 2),
        ("powerpc-linux-gnu", 2),
    ] {
        let t = TestDir::new();
        let source = write_file(
            &t,
            "local.cc",
            "namespace Types { struct Thing { int value; }; __attribute__((used,noinline)) static int value(Thing x) { return x.value; } }\n",
        );
        let object = t.path("original.o");
        output_ok(
            Command::new("clang++")
                .args([
                    "-target",
                    target,
                    "-g",
                    "-gdwarf-5",
                    "-gpubnames",
                    "-O0",
                    "-c",
                ])
                .arg(source)
                .arg("-o")
                .arg(&object),
            "name-index units",
        );
        let mut objects = Vec::new();
        for i in 0..copies {
            let copy = t.path(&format!("copy-{i}.o"));
            std::fs::copy(&object, &copy).unwrap();
            objects.push(copy);
        }
        let output = t.path("merged");
        output_ok(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--debug-names", "--compress-debug-sections=zstd", "-e", "0"])
                .args(&objects)
                .arg("-o")
                .arg(&output),
            "merged name-index units",
        );
        let verified = Command::new("llvm-dwarfdump")
            .arg("--verify")
            .arg(&output)
            .output()
            .unwrap();
        assert!(
            verified.status.success(),
            "{target}: {}\n{}",
            String::from_utf8_lossy(&verified.stdout),
            String::from_utf8_lossy(&verified.stderr)
        );
        let names = output_ok(
            Command::new("llvm-dwarfdump")
                .arg("--debug-names")
                .arg(&output),
            "widened name-index fields",
        );
        let text = String::from_utf8(names.stdout).unwrap();
        assert!(text.contains(&format!("CU count: {copies}")), "{text}");
        if copies > 255 {
            assert!(
                text.contains("DW_IDX_compile_unit: DW_FORM_data2"),
                "{text}"
            );
        }
        let reference = t.path("reference");
        output_ok(
            reference_lld(Flavor::LdLld)
                .args(["--debug-names", "-e", "0"])
                .args(&objects)
                .arg("-o")
                .arg(&reference),
            "LLD merged name-index units",
        );
        for image in [&output, &reference] {
            let found = output_ok(
                Command::new("llvm-dwarfdump")
                    .arg("--find=Thing")
                    .arg(image),
                "type lookup across CUs",
            );
            assert_eq!(
                String::from_utf8_lossy(&found.stdout)
                    .matches("DW_TAG_structure_type")
                    .count(),
                copies,
                "{target}: {found:?}"
            );
        }
        let partial = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["-r", "--debug-names"])
            .arg(&object)
            .arg("-o")
            .arg(t.path("partial.o"))
            .output()
            .unwrap();
        assert!(!partial.status.success());
        assert!(String::from_utf8_lossy(&partial.stderr).contains("-r and --debug-names"));
    }
}

#[test]
fn debug_names_keep_dwarf_lookup_when_gdb_index_would_be_partial() {
    if !elf_x86_64_host() || !bald_test_support_base::elf_tools::available("clang") {
        return;
    }
    let mut t = TestDir::new();
    let foreign = t.obj(
        "foreign.c",
        "int foreign(int x) { return x + 1; }\n",
        &["-g", "-gdwarf-4", "-ggnu-pubnames", "-O0"],
    );
    let src = t.path("entry.c");
    let object = t.path("entry.o");
    for name in ["before", "afterr"] {
        std::fs::write(&src, format!("int foreign(int); int {name}(int x) {{ return foreign(x); }}\nvoid _start(void) {{ __asm__ volatile(\"syscall\" :: \"a\"(60), \"D\"({name}(6) - 7)); __builtin_unreachable(); }}\n")).unwrap();
        output_ok(
            Command::new("clang")
                .args(["-g", "-gdwarf-5", "-gpubnames", "-O0", "-c"])
                .arg(&src)
                .arg("-o")
                .arg(&object),
            "edited compiler name index",
        );
        for split in [false, true] {
            let output = t.path(if split { "combined-split" } else { "combined" });
            let symbols = t.path("combined.debug");
            let mut link = Command::new(env!("CARGO_BIN_EXE_bald"));
            link.args([
                "--incremental",
                "--debug-names",
                "--gdb-index",
                "--compress-debug-sections=zlib",
                "--build-id",
            ])
            .arg(&object)
            .arg(&foreign)
            .arg("-o")
            .arg(&output);
            if split {
                link.arg(format!("--separate-debug-file={}", symbols.display()));
            }
            let linked = output_ok(&mut link, "combined debug indexes");
            assert!(
                String::from_utf8_lossy(&linked.stderr).contains("omitting the incomplete index")
            );
            assert_eq!(run(&output).status.code(), Some(0));
            let debug = if split { &symbols } else { &output };
            let names = output_ok(
                Command::new("llvm-dwarfdump")
                    .arg(format!("--find={name}"))
                    .arg(debug),
                "edited name lookup",
            );
            assert!(String::from_utf8_lossy(&names.stdout).contains("DW_TAG_subprogram"));
            if name == "afterr" {
                let old = output_ok(
                    Command::new("llvm-dwarfdump")
                        .arg("--find=before")
                        .arg(debug),
                    "removed name lookup",
                );
                assert!(!String::from_utf8_lossy(&old.stdout).contains("DW_TAG_"));
            }
            // Clang supplies .debug_names, while only the foreign GCC unit
            // has GNU pubnames. Publishing that partial GDB symbol index hid
            // the Clang unit's types even when both index formats were present.
            let sections = readelf_stdout(&["-SW"], debug);
            assert!(!sections.contains(" .gdb_index "), "{sections}");
            let info = readelf_stdout(&["--debug-dump=info"], debug);
            assert!(info.contains("foreign"), "{info}");
        }
    }
}
