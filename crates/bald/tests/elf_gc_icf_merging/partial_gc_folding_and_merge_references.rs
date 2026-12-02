//! Garbage collection in relocatable links, folded functions' aliases and
//! debug addresses, merge-string temporaries and terminators, and call-graph
//! edges between output sections, compared with LLD and GNU ld 2.44.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

#[test]
fn relocatable_gc_keeps_only_what_its_roots_reach() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    let dead = t.obj(
        "dead",
        ".section .text.dead,\"ax\",@progbits\n.globl dead\ndead: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let [gnu, lld] = t.pairs();
    for (linker, lld) in gnu.iter().map(|linker| (linker, false)).chain(lld.iter().map(|linker| (linker, true))) {
        let case = linker.display();
        t.link_ok(linker, &["-r", "--gc-sections", "-u", "_start", "entry.o", &dead]);
        let symbols = t.symbols();
        assert!(symbols.contains_key("_start") && !symbols.contains_key("dead"), "{case}");
        assert!(!t.readelf("-SW").contains(".text.dead"), "{case}");
        t.link_ok(linker, &["-r", "entry.o", &dead]);
        assert!(t.symbols().contains_key("dead"), "{case}");
        t.link_ok(linker, &["-r", "--gc-sections", "-e", "_start", "entry.o", &dead]);
        assert!(!t.symbols().contains_key("dead"), "{case}");
        if lld {
            t.link_ok(linker, &["-r", "--gc-sections", "entry.o", &dead]);
            assert!(!t.symbols().contains_key("_start"), "{case}");
        }
    }
    assert_eq!(t.link(&t.bald("ld.bfd"), &["-r", "--gc-sections", "entry.o", &dead]).status.code(), Some(1));
}

#[test]
fn lld_defsym_of_a_folded_function_follows_the_fold() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    let obj = t.obj(
        "fold",
        ".section .text.g1,\"ax\",@progbits\n.globl g1\n.type g1,@function\ng1: ret\n.section .text.g2,\"ax\",@progbits\n\
         .globl g2\n.type g2,@function\ng2: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_ok(&linker, &["--icf=all", "--defsym=alias=g2", "entry.o", &obj]);
        let symbols = t.symbols();
        assert_eq!(symbols.get("alias"), Some(&symbols["_start"]), "{}", linker.display());
    }
}

/// The parenthesized value of a record's attribute `name`.
fn attribute<'a>(record: &'a str, name: &str) -> Option<&'a str> {
    let line = record.lines().find(|line| line.trim_start().starts_with(name))?;
    Some(line.split_once('(')?.1.rsplit_once(')')?.0)
}

#[test]
fn lld_tombstones_debug_addresses_of_a_folded_function() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-dwarfdump"], false) else { return };
    let obj = t.compile(
        "clang",
        "debug.c",
        &[
            "--target=x86_64-linux-gnu",
            "-g",
            "-gdwarf-4",
            "-O1",
            "-ffunction-sections",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
        "int g1(void){return 42;} int g2(void){return 42;}\
         void _start(void){__asm__ volatile(\"syscall\"::\"a\"(60),\"D\"(0));__builtin_unreachable();}",
    );
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_ok(&linker, &["--icf=all", &obj]);
        let info = t.tool("llvm-dwarfdump", &["--debug-info", "out"]);
        let pcs: Vec<u64> = info
            .split("DW_TAG_subprogram")
            .skip(1)
            .filter(|record| matches!(attribute(record, "DW_AT_name"), Some("\"g1\"" | "\"g2\"")))
            .map(|record| {
                u64::from_str_radix(attribute(record, "DW_AT_low_pc").unwrap().trim_start_matches("0x"), 16).unwrap()
            })
            .collect();
        assert_eq!(pcs.len(), 2, "{}:\n{info}", linker.display());
        assert_eq!(pcs.iter().filter(|pc| **pc == 0).count(), 1, "{}:\n{info}", linker.display());
        let ranges = t.tool("llvm-dwarfdump", &["--debug-ranges", "out"]);
        let words: Vec<&str> = ranges.split_whitespace().collect();
        let tombstone = words.windows(2).any(|pair| pair == ["0000000000000001"; 2]);
        assert!(tombstone, "{}:\n{ranges}", linker.display());
        assert!(
            !t.tool("llvm-dwarfdump", &["--debug-line", "out"]).contains("0x0000000000000000"),
            "{}",
            linker.display()
        );
    }
}

#[test]
fn lld_relocatable_links_drop_merge_string_temporaries() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    t.write(
        "strings.s",
        ".section .rodata.str1.1,\"aMS\",@progbits,1\n.Lstr: .asciz \"string\"\n.data\n.quad .Lstr\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    t.tool("clang", &["--target=x86_64-linux-gnu", "-c", "-Wa,-L", "strings.s", "-o", "strings.o"]);
    assert!(t.tool("readelf", &["-sW", "strings.o"]).contains(".Lstr"));
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_ok(&linker, &["-r", "strings.o"]);
        assert!(!t.symbols().contains_key(".Lstr"), "{}", linker.display());
        let relocations = t.readelf("-rW");
        assert!(
            relocations.lines().any(|line| line.contains("R_X86_64_64") && line.contains(".rodata.str1.1")),
            "{relocations}"
        );
        t.link_ok(&linker, &["entry.o", "out"]);
        assert!(t.readelf("-x.rodata").contains("73747269"), "{}", linker.display());
    }
}

#[test]
fn lld_rejects_unterminated_merge_strings() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    for (width, body) in [(1, ".ascii \"unterminated\""), (2, ".short 0x4100")] {
        let obj = t.obj("strings", &format!(".section .rodata.str,\"aMS\",@progbits,{width}\n{body}\n"));
        for linker in t.lld_pair(Flavor::LdLld) {
            let output = t.link(&linker, &["entry.o", &obj]);
            assert!(!output.status.success(), "{} {width}", linker.display());
            assert!(
                String::from_utf8_lossy(&output.stderr).to_lowercase().contains("terminat"),
                "{}",
                linker.display()
            );
        }
        t.link_ok(&t.bald("ld.bfd"), &["entry.o", &obj]);
    }
}

#[test]
fn lld_call_graph_edges_into_another_output_section_do_not_reorder() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    let obj = t.obj(
        "graph",
        ".section .text.b,\"ax\",@progbits\n.globl b\nb: ret\n.section .text.a,\"ax\",@progbits\n.globl a\na: ret\n\
         .section other,\"ax\",@progbits\n.globl other_fn\nother_fn: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    t.write("graph.txt", "a other_fn 10000\n");
    for linker in t.lld_pair(Flavor::LdLld) {
        for algorithm in ["hfsort", "cdsort"] {
            let sort = format!("--call-graph-profile-sort={algorithm}");
            t.link_ok(&linker, &["entry.o", &obj, "--call-graph-ordering-file=graph.txt", &sort]);
            let symbols = t.symbols();
            assert!(symbols["b"] < symbols["a"], "{} {algorithm}", linker.display());
        }
    }
}
