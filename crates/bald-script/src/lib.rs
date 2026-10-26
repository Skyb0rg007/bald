//! Linker scripts (`-T`/`--script`), and the `SECTIONS` command in particular.
//!
//! A linker script replaces the linker's built-in idea of where output
//! sections come from and where they go: which input sections each output
//! section collects, in what order, at what address, and which symbols the
//! script defines along the way. Kernels, bootloaders and firmware are linked
//! this way; so is anything that needs a section at a fixed address.
//!
//! The grammar here is the one real scripts use — `SECTIONS` with output
//! section descriptions, input section patterns, `.` arithmetic, symbol
//! assignments and the expression functions those need, plus `MEMORY`,
//! `PHDRS`, `OVERLAY` and data commands. Constructs whose semantics we
//! cannot honor are rejected with a message that names them, rather than
//! parsed and quietly ignored: a script that is silently half-applied
//! produces an image that looks right and boots wrong.
//!
//! Parsing is one pass over the text with a hand-written scanner. The scanner
//! is mode-switched the way GNU ld's is: `*` is a glob where a file or
//! section pattern is expected and multiplication where an expression is,
//! and `-` likewise splits between a filename character and an operator.

use bald_script_types::{IncludeLoader, Script};

/// Parse a script that includes no other file.
pub fn parse(text: &str) -> bald_error::Result<Script> {
    parse_with(text, None)
}

/// Parse a script, resolving `INCLUDE "file"` through `load`.
pub fn parse_with(text: &str, load: Option<&IncludeLoader<'_>>) -> bald_error::Result<Script> {
    bald_script_parse::parse_with(text, load)
}

/// Parse a `-T` script, which writes the linker's version for
/// `LINKER_VERSION` when `--enable-linker-version` came before it.
pub fn parse_linking(
    text: &str,
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
) -> bald_error::Result<Script> {
    bald_script_parse::parse_linking(text, load, linker_version)
}

pub fn parse_linking_for(
    text: &str,
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
) -> bald_error::Result<Script> {
    bald_script_parse::parse_linking_for(text, load, linker_version, lld)
}

pub fn parse_linking_bytes_for(
    text: &[u8],
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
) -> bald_error::Result<Script> {
    bald_script_parse::parse_linking_bytes_for(text, load, linker_version, lld)
}

pub fn parse_linking_bytes_with_pages(
    text: &[u8],
    load: Option<&IncludeLoader<'_>>,
    linker_version: bool,
    lld: bool,
    pages: (Option<u64>, Option<u64>),
    default_max_page_size: u64,
) -> bald_error::Result<Script> {
    bald_script_parse::parse_linking_bytes_with_pages(
        text,
        load,
        linker_version,
        lld,
        pages,
        default_max_page_size,
    )
}

pub fn parse_expression_for(text: &str, lld: bool) -> bald_error::Result<bald_script_expr::Expr> {
    bald_script_parse::parse_expression_for(text, lld)
}

/// See [`bald_script_parse::parse_expression`].
pub fn parse_expression(text: &str) -> bald_error::Result<bald_script_expr::Expr> {
    bald_script_parse::parse_expression(text)
}

#[cfg(test)]
mod tests {
    use bald_script_expr::{Env, Expr, eval};
    use bald_script_parse_expr::ExprParser;
    use bald_script_parse_state::{Parser, State};
    use bald_script_sections::{Command, Place, SecCommand, SortKind};
    use bald_script_types::{Script, ScriptInput};

    struct TestEnv {
        dot: u64,
    }
    impl Env for TestEnv {
        fn dot(&self) -> u64 {
            self.dot
        }
        fn symbol(&self, name: &[u8]) -> Option<u64> {
            (name == b"known").then_some(0x40)
        }
        fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
            (name == b".text").then_some((0x1000, 0x200))
        }
        fn headers_size(&self) -> u64 {
            0x40 + 3 * 56
        }
        fn max_page_size(&self) -> u64 {
            0x1000
        }
        fn common_page_size(&self) -> u64 {
            0x1000
        }
    }

    fn parse_expr(src: &str) -> Expr {
        let mut st = State::default();
        let mut p = Parser {
            src: src.as_bytes(),
            pos: 0,
            st: &mut st,
            load: None,
            include_eof: false,
            output_address: false,
        };
        p.expr().unwrap_or_else(|e| panic!("{src}: {e}"))
    }

    fn ev(src: &str) -> u64 {
        eval(&parse_expr(src), &TestEnv { dot: 0x1234 }).unwrap_or_else(|e| panic!("{src}: {e}"))
    }

    #[test]
    fn expressions_evaluate_like_ld() {
        assert_eq!(ev("1 + 2 * 3"), 7);
        assert_eq!(ev("(1 + 2) * 3"), 9);
        assert_eq!(ev("0x1000"), 0x1000);
        assert_eq!(ev("4K"), 4096);
        assert_eq!(ev("2M + 1"), (2 << 20) + 1);
        assert_eq!(ev("010"), 8);
        assert_eq!(ev("."), 0x1234);
        assert_eq!(ev("ALIGN(0x1000)"), 0x2000);
        assert_eq!(ev("ALIGN(0x1001, 16)"), 0x1010);
        assert_eq!(ev("ALIGN(0)"), 0x1234);
        assert_eq!(ev(". + 4"), 0x1238);
        assert_eq!(ev("known"), 0x40);
        assert_eq!(ev("DEFINED(known)"), 1);
        assert_eq!(ev("DEFINED(unknown)"), 0);
        assert_eq!(ev("ADDR(.text)"), 0x1000);
        assert_eq!(ev("SIZEOF(.text)"), 0x200);
        assert_eq!(ev("SIZEOF(.nothing)"), 0);
        assert_eq!(ev("SIZEOF_HEADERS"), 0x40 + 3 * 56);
        assert_eq!(ev("CONSTANT(MAXPAGESIZE)"), 0x1000);
        assert_eq!(ev("MAX(3, 9) - MIN(3, 9)"), 6);
        assert_eq!(ev("1 ? 2 : 3"), 2);
        assert_eq!(ev("0 ? 2 : 3"), 3);
        assert_eq!(ev("1 << 12"), 4096);
        assert_eq!(ev("0xff & 0x0f | 0x30"), 0x3f);
        assert_eq!(ev("!0"), 1);
        assert_eq!(ev("-1 + 2"), 1);
        assert_eq!(ev("~0 >> 60"), 15);
        assert_eq!(ev("SEGMENT_START(\"text-segment\", 0x400000)"), 0x400000);
        assert_eq!(ev("3 > 2"), 1);
        assert_eq!(ev("3 <= 2"), 0);
    }

    /// A long run of one operator is a flat chain, not a tree as deep as the
    /// run, and nesting stops at a clean error before it can exhaust the
    /// stack: within the main thread's 8 MiB even unoptimized, whose frames
    /// are several times the size of a release build's.
    #[test]
    fn deep_expressions_parse_fold_and_evaluate_without_overflow() {
        use bald_script_parse_expr::MAX_EXPR_DEPTH;
        let depth = MAX_EXPR_DEPTH as usize - 1;
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(move || {
                let sum = ["1"; 100_000].join("+");
                assert_eq!(ev(&sum), 100_000);
                let sum = format!("known{}", " - 1".repeat(100_000));
                assert_eq!(ev(&sum), 0x40u64.wrapping_sub(100_000));
                let parens = format!("{}known{}", "(".repeat(depth), ")".repeat(depth));
                assert_eq!(ev(&parens), 0x40);
                let negs = format!("{}known", "-~".repeat(depth / 2));
                assert_eq!(ev(&negs), 0x40 + depth as u64 / 2);
                let calls = format!("{}known{}", "MAX(1, ".repeat(depth), ")".repeat(depth));
                assert_eq!(ev(&calls), 0x40);
                for deep in [
                    format!("{}1{}", "(".repeat(depth + 1), ")".repeat(depth + 1)),
                    format!("{}1", "-".repeat(20_000)),
                ] {
                    let mut st = State::default();
                    let mut p = Parser {
                        src: deep.as_bytes(),
                        pos: 0,
                        st: &mut st,
                        load: None,
                        include_eof: false,
                        output_address: false,
                    };
                    let error = p.expr().unwrap_err().to_string();
                    assert!(error.contains("nested more than"), "{error}");
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// An environment with `.text` at 0x1000 and `.data` at 0x2000, a
    /// section-relative `start` (`.data` + 0) and an absolute `abs_sym`.
    struct SectionEnv {
        dot: u64,
    }
    impl Env for SectionEnv {
        fn dot(&self) -> u64 {
            self.dot
        }
        fn symbol(&self, name: &[u8]) -> Option<u64> {
            match name {
                b"start" => Some(0x2000),
                b"abs_sym" => Some(0x500),
                _ => None,
            }
        }
        fn symbol_section(&self, name: &[u8]) -> Option<bald_script_expr::SectionRef> {
            (name == b"start").then(|| ".data".into())
        }
        fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
            match name {
                b".text" => Some((0x1000, 1)),
                b".data" => Some((0x2000, 3)),
                _ => None,
            }
        }
        fn headers_size(&self) -> u64 {
            0
        }
        fn max_page_size(&self) -> u64 {
            0x1000
        }
        fn common_page_size(&self) -> u64 {
            0x1000
        }
    }

    #[test]
    fn values_carry_sections_as_in_ld() {
        use bald_script_expr::eval::{SymbolSection, eval_in};
        let data = Some(".data");
        let at = |src: &str, section: Option<&str>| {
            eval_in(&parse_expr(src), &SectionEnv { dot: 0x2003 }, section)
                .unwrap_or_else(|e| panic!("{src}: {e}"))
        };
        let rel = |name: &str| SymbolSection::Section(name.into());
        // Inside a section a number is an offset into it, and so is the
        // difference of two addresses in it; GNU ld writes 0x2003 for
        // `size = . - start;` in a `.data` at 0x2000.
        assert_eq!(at("0x10", data), (0x2010, rel(".data")));
        assert_eq!(at(". - start", data), (0x2003, rel(".data")));
        assert_eq!(at("start > 5", data), (0x2000, rel(".data")));
        assert_eq!(at("abs_sym + 1", data), (0x2501, rel(".data")));
        assert_eq!(
            at("ADDR(.text) - ADDR(.data)", data),
            (0x1000, rel(".data"))
        );
        assert_eq!(at("ABSOLUTE(0x10)", data), (0x10, SymbolSection::Absolute));
        assert_eq!(at("MAX(start, 0x10)", data), (0x2010, rel(".data")));
        assert_eq!(at("ADDR(.text) + 1", data), (0x1001, rel(".text")));
        // Outside every section numbers are absolute addresses.
        assert_eq!(at("0x77", None), (0x77, SymbolSection::Absolute));
        assert_eq!(
            at("MAX(start, 0x10)", None),
            (0x2000, SymbolSection::Absolute)
        );
        assert_eq!(
            at("ADDR(.text) + 1", None),
            (0x1001, SymbolSection::Absolute)
        );
        assert_eq!(at(". + 4", None), (0x2007, SymbolSection::Dot));
        // ld compares unsigned, divides signed, and aligns to any number.
        assert_eq!(at("0xffffffff80000000 > 5", None).0, 1);
        assert_eq!(at("-8 / 2", None).0, (-4i64) as u64);
        assert_eq!(at("ALIGN(10, 3)", None).0, 12);
        assert_eq!(at("ALIGN(~0, 3)", None).0, 0);
    }

    #[test]
    fn constant_subexpressions_fold_like_lds_parser() {
        // A comparison of two numbers is folded to a number before
        // evaluation, so outside sections it is an absolute address, and
        // `start & 1` is computed on the address rather than the offset.
        assert_eq!(parse_expr("(1 == 1) + LOG2CEIL(4)"), Expr::Num(3));
        assert_eq!(
            parse_expr("ALIGN(4)"),
            Expr::Align(None, Box::new(Expr::Num(4)))
        );
        let env = SectionEnv { dot: 0 };
        let e = parse_expr("start & (1 == 1)");
        assert_eq!(
            bald_script_expr::eval::eval_in(&e, &env, None).unwrap().0,
            0
        );
    }

    #[test]
    fn undefined_symbols_are_errors() {
        let e = parse_expr("nope + 1");
        assert!(
            eval(&e, &TestEnv { dot: 0 })
                .unwrap_err()
                .to_string()
                .contains("nope")
        );
    }

    fn parse(src: &str) -> Script {
        super::parse(src).unwrap_or_else(|e| panic!("{src}\n-> {e}"))
    }

    #[test]
    fn expression_references_preserve_order_duplicates_and_both_branches() {
        let script = parse(
            "SECTIONS {
                result = DEFINED(guard)
                    ? ABSOLUTE(ALIGN(value, 16) + ADDR(.text))
                    : LOADADDR(.data) + value;
                other = ALIGN(ADDR(.text)) + SIZEOF(.sized) + ORIGIN(RAM);
            }",
        );
        let sections = script.sections.unwrap();
        assert_eq!(
            sections.symbol_refs(),
            [b"guard".as_slice(), b"value", b"value"]
        );
    }

    #[test]
    fn a_minimal_sections_script_parses() {
        let s = parse(
            "ENTRY(_start)
             SECTIONS {
               . = 0x100000;
               .text : { *(.text .text.*) }
               .rodata : { *(.rodata*) }
               _data_start = .;
               .data : { *(.data*) }
               .bss (NOLOAD) : { *(.bss*) *(COMMON) }
               _end = .;
               /DISCARD/ : { *(.comment) }
             }",
        );
        assert_eq!(s.entry.as_deref(), Some(b"_start".as_slice()));
        let sec = s.sections.unwrap();
        let names: Vec<_> = sec
            .names()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        assert_eq!(names, [".text", ".rodata", ".data", ".bss"]);
        assert_eq!(
            sec.place("a.o", b".text.hot", 0x2),
            Some(Place::Into {
                name: b".text",
                rank: bald_script_sections::InputSpecId::from_u32(0),
                sort: SortKind::None,
                keep: false
            })
        );
        assert_eq!(sec.place("a.o", b".comment", 0x2), Some(Place::Discard));
        assert_eq!(sec.place("a.o", b".debug_info", 0x2), None);
        assert!(matches!(sec.common_place(), Some(Place::Into { name, .. }) if name == b".bss"));
        let syms: Vec<_> = sec.symbols().iter().map(|s| s.0).collect();
        assert_eq!(syms, [b"_data_start".as_slice(), b"_end"]);
    }

    #[test]
    fn input_specs_rank_in_document_order() {
        let s = parse("SECTIONS { .text : { *(.text.hot) *(.text .text.*) } }");
        let sec = s.sections.unwrap();
        let hot = sec.place("a.o", b".text.hot", 0x2).unwrap();
        let cold = sec.place("a.o", b".text.cold", 0x2).unwrap();
        match (hot, cold) {
            (Place::Into { rank: h, .. }, Place::Into { rank: c, .. }) => assert!(h < c),
            _ => panic!("both should be placed"),
        }
    }

    #[test]
    fn keep_sort_and_exclude_file_are_understood() {
        let s = parse(
            "SECTIONS {
               .init_array : {
                 KEEP (*(SORT_BY_NAME(.init_array.*)))
                 KEEP (*(.init_array))
               }
               .text : { *(EXCLUDE_FILE (*crtend.o) .text) }
             }",
        );
        let sec = s.sections.unwrap();
        let p = sec.place("a.o", b".init_array.00100", 0x2).unwrap();
        assert!(matches!(
            p,
            Place::Into {
                sort: SortKind::ByName,
                keep: true,
                ..
            }
        ));
        assert!(sec.has_keep());
        assert!(sec.place("/usr/lib/crtend.o", b".text", 0x2).is_none());
        assert!(sec.place("/usr/lib/crtbegin.o", b".text", 0x2).is_some());
    }

    #[test]
    fn reverse_and_nested_sorts_follow_lds_grammar() {
        let sort = |body: &str| {
            let s = parse(&format!("SECTIONS {{ .t : {{ {body} }} }}"));
            let sec = s.sections.unwrap();
            let rank = bald_script_sections::InputSpecId::from_u32(0);
            (sec.sort_kind(rank), sec.file_sort(rank))
        };
        use bald_script_sections::FileSort;
        for (body, kind) in [
            ("*(REVERSE(.t.*))", SortKind::ByNameReverse),
            ("*(SORT_BY_NAME(REVERSE(.t.*)))", SortKind::ByNameReverse),
            ("*(REVERSE(SORT(.t.*)))", SortKind::ByNameReverse),
            (
                "*(SORT_BY_INIT_PRIORITY(REVERSE(.t.*)))",
                SortKind::ByInitPriorityReverse,
            ),
            (
                "*(SORT_BY_NAME(SORT_BY_ALIGNMENT(.t.*)))",
                SortKind::ByNameThenAlignment,
            ),
            (
                "*(SORT_BY_ALIGNMENT(SORT_BY_NAME(.t.*)))",
                SortKind::ByAlignmentThenName,
            ),
            ("*(SORT_BY_ALIGNMENT(REVERSE(.t.*)))", SortKind::ByAlignment),
            ("*(SORT_NONE(REVERSE(.t.*)))", SortKind::None),
        ] {
            assert_eq!(sort(body), (kind, FileSort::None), "{body}");
        }
        assert_eq!(sort("SORT(*)(.t)"), (SortKind::None, FileSort::ByName));
        assert_eq!(
            sort("REVERSE(*)(SORT(.t.*))"),
            (SortKind::ByName, FileSort::ByNameReverse)
        );
        assert_eq!(
            sort("SORT_BY_NAME(REVERSE(*))(.t)"),
            (SortKind::None, FileSort::ByNameReverse)
        );
        for (src, needle) in [
            ("*(REVERSE(SORT_BY_ALIGNMENT(.t)))", "not a sort ld accepts"),
            ("*(SORT(SORT(SORT(.t))))", "not a sort ld accepts"),
            ("SORT_BY_ALIGNMENT(*)(.t)", "cannot order file names"),
        ] {
            let e = super::parse(&format!("SECTIONS {{ .t : {{ {src} }} }}")).unwrap_err();
            assert!(e.to_string().contains(needle), "{src}\n-> {e}");
        }
    }

    #[test]
    fn asciz_and_linker_version_write_bytes() {
        let bytes = |src: &str, linker_version: bool| -> Vec<u8> {
            let s = super::parse_linking(src, None, linker_version).unwrap();
            let sec = s.sections.unwrap();
            let os = sec.output(b".v").unwrap();
            os.body
                .iter()
                .map(|c| match c {
                    SecCommand::Data(d) => {
                        assert_eq!(d.size, 1);
                        match d.expr {
                            Expr::Num(n) => n as u8,
                            ref e => panic!("{e:?}"),
                        }
                    }
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        // ld's escapes: \n, \r, \t and octal; anything else is itself.
        assert_eq!(
            bytes(
                r#"SECTIONS { .v : { ASCIZ "a\tb\101\1234\x\\" ASCIZ bare } }"#,
                false
            ),
            b"a\tbAS4x\\\0bare\0"
        );
        assert!(bytes("SECTIONS { .v : { LINKER_VERSION } }", false).is_empty());
        let version = bytes("SECTIONS { .v : { LINKER_VERSION; } }", true);
        assert!(version.starts_with(b"bald ") && version.ends_with(b"\0"));
    }

    #[test]
    fn log2ceil_next_and_block_evaluate_like_ld() {
        assert_eq!(ev("LOG2CEIL(0)"), 0);
        assert_eq!(ev("LOG2CEIL(1)"), 0);
        assert_eq!(ev("LOG2CEIL(5)"), 3);
        assert_eq!(ev("LOG2CEIL(0x1000)"), 12);
        assert_eq!(ev("LOG2CEIL(0x1001)"), 13);
        assert_eq!(ev("LOG2CEIL(~0)"), 64);
        assert_eq!(ev("NEXT(0x1000)"), 0x2000);
        assert_eq!(ev("BLOCK(0x100)"), 0x1300);
        assert!(parse_expr("NEXT(0x10)").has_absolute());
    }

    #[test]
    fn align_with_input_is_read_and_excludes_align() {
        let s = parse("SECTIONS { .d : ALIGN_WITH_INPUT { *(.d) } > ram AT> rom }");
        assert!(s.sections.unwrap().output(b".d").unwrap().align_with_input);
        let e = super::parse("SECTIONS { .d : ALIGN(8) ALIGN_WITH_INPUT { *(.d) } }").unwrap_err();
        assert!(e.to_string().contains("ALIGN_WITH_INPUT and ALIGN"), "{e}");
    }

    #[test]
    fn overwrite_sections_replaces_in_place_or_joins_the_built_in_layout() {
        let parse_lld = |text| super::parse_linking_for(text, None, false, true).unwrap();
        let s = parse_lld(
            "SECTIONS { .text : { *(.text) } .foo : { *(.foo) } .data : { *(.data) } }
             OVERWRITE_SECTIONS { .foo : { KEEP(*(.bar)) *(.foo) } }",
        );
        let sec = s.sections.unwrap();
        let names: Vec<_> = sec.names().collect();
        assert_eq!(names, [&b".text"[..], b".foo", b".data"]);
        assert!(sec.insert().is_none());
        // Ranks follow document order again, and KEEP went with its spec.
        let rank = |name: &[u8]| match sec.place("a.o", name, 0x2) {
            Some(Place::Into { rank, keep, .. }) => (rank.get(), keep),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            [rank(b".text"), rank(b".bar"), rank(b".foo"), rank(b".data")],
            [(0, false), (1, true), (2, false), (3, false)]
        );
        assert_eq!(sec.spec_count(), 4);

        let alone = parse_lld("OVERWRITE_SECTIONS { .foo : { *(.foo) *(.bar) } }");
        let alone = alone.sections.unwrap();
        assert!(alone.insert().is_some(), "joins the built-in layout");
        assert!(alone.place("a.o", b".bar", 0x2).is_some());

        for (src, needle) in [
            (
                "OVERWRITE_SECTIONS { x = 1; }",
                "output section descriptions",
            ),
            (
                "OVERWRITE_SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text;",
                "cannot be combined with INSERT",
            ),
        ] {
            let e = super::parse_linking_for(src, None, false, true).unwrap_err();
            assert!(e.to_string().contains(needle), "{src}\n-> {e}");
        }
    }

    #[test]
    fn ld_feature_and_force_group_allocation_are_read() {
        let s = parse("LD_FEATURE(\"SANE_EXPR\") FORCE_GROUP_ALLOCATION");
        assert!(s.force_group_allocation);
        let e = super::parse("LD_FEATURE(\"FAST\")").unwrap_err();
        assert!(e.to_string().contains("unknown feature `FAST`"), "{e}");
    }

    #[test]
    fn archive_members_match_by_either_half() {
        let s = parse("SECTIONS { .text : { *libfoo.a(.text) } .data : { *bar.o(.data) } }");
        let sec = s.sections.unwrap();
        assert!(
            sec.place(
                bald_input_origin::Origin::default()
                    .with_archive_name_len(17)
                    .source("/usr/lib/libfoo.a(x.o)"),
                b".text",
                0x2
            )
            .is_some()
        );
        assert!(sec.place("/tmp/build/bar.o", b".data", 0x2).is_some());
        assert!(sec.place("/tmp/build/baz.o", b".data", 0x2).is_none());
    }

    /// GNU ld's grammar allows a comma after an output section description,
    /// and the kernel's vDSO layout uses one: `} :text =0x90909090,`. Without
    /// it the script fails to parse and every kernel build stops there.
    #[test]
    fn trailing_comma_after_a_section_description() {
        let s = parse(
            "PHDRS { text PT_LOAD FILEHDR PHDRS; }
             SECTIONS {
               .text : { *(.text*) } :text =0x90909090,
               .altinstructions : { *(.altinstructions) } :text
               .data : { *(.data) },
             }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.commands.len(), 3);
        let Command::Output(text) = &sec.commands[0] else {
            panic!("not an output section")
        };
        assert_eq!(text.fill.as_ref().unwrap().bytes, [0x90, 0x90, 0x90, 0x90]);
        assert_eq!(text.phdrs, vec!["text".to_string()]);
        let Command::Output(data) = &sec.commands[2] else {
            panic!("the comma swallowed the next description")
        };
        assert_eq!(data.name, ".data");
    }

    #[test]
    fn output_section_addresses_and_alignment_parse() {
        let s = parse(
            "SECTIONS {
               .text 0x8000 : ALIGN(16) SUBALIGN(4) { *(.text) }
               .data : { . = ALIGN(8); *(.data) . += 0x10; }
             }",
        );
        let sec = s.sections.unwrap();
        let Command::Output(text) = &sec.commands[0] else {
            panic!()
        };
        assert_eq!(text.addr, Some(Expr::Num(0x8000)));
        assert_eq!(text.align, Some(Expr::Num(16)));
        assert_eq!(text.subalign, Some(Expr::Num(4)));
        let Command::Output(data) = &sec.commands[1] else {
            panic!()
        };
        assert_eq!(data.body.len(), 3);
        assert!(matches!(&data.body[0], SecCommand::Assign(a) if a.is_dot()));
        assert!(matches!(&data.body[2], SecCommand::Assign(a) if a.is_dot()));
    }

    #[test]
    fn provide_and_hidden_carry_their_flags() {
        let s = parse(
            "SECTIONS {
               PROVIDE(__heap = .);
               PROVIDE_HIDDEN(__stack = . + 0x1000);
               HIDDEN(__secret = 1);
               plain = 2;
             }",
        );
        let sec = s.sections.unwrap();
        let syms: Vec<_> = sec
            .symbols()
            .into_iter()
            .map(|(name, p, h)| (std::str::from_utf8(name).unwrap(), p, h))
            .collect();
        assert_eq!(
            syms,
            [
                ("__heap", true, false),
                ("__stack", true, true),
                ("__secret", false, true),
                ("plain", false, false),
            ]
        );
    }

    #[test]
    fn unsupported_constructs_say_so() {
        for (src, needle) in [
            // Misplaced rather than unsupported, and the message says which.
            ("OVERLAY 0x10 : { .a { *(.a) } }", "SECTIONS"),
            // A :phdr with no PHDRS command to name.
            ("SECTIONS { .t : { *(.text) } :nodecl }", "PHDRS"),
            ("MEMORY { ram : ORIGIN = 0 }", "LENGTH"),
            (
                "MEMORY { ram (rz) : ORIGIN = 0, LENGTH = 1K }",
                "unknown MEMORY attribute `z`",
            ),
            ("SECTIONS { .t : { *(.text) }", "unterminated"),
            ("frobnicate { }", "unknown script command"),
        ] {
            let e = super::parse(src).unwrap_err();
            assert!(e.to_string().contains(needle), "{src}\n-> {e}");
        }
        // INCLUDE needs somewhere to read from; `-T` always provides one.
        let e = super::parse("SECTIONS { .t : { *(.text) } } INCLUDE \"other.ld\";").unwrap_err();
        assert!(e.to_string().contains("INCLUDE"), "{e}");
    }

    #[test]
    fn version_and_nocrossrefs_are_collected() {
        let s = parse(
            "VERSION { MYLIB_1.0 { global: pub_*; local: *; }; }
             NOCROSSREFS(.a .b)
             SECTIONS {
               .a : { *(.a) }
               .b : { *(.b) }
               OVERLAY 0x100 : NOCROSSREFS { .c { *(.c) } .d { *(.d) } }
             }",
        );
        // The VERSION body is handed on verbatim — it is the same grammar
        // --version-script reads.
        assert_eq!(s.version.len(), 1);
        assert!(s.version[0].windows(9).any(|word| word == b"MYLIB_1.0"));
        assert!(bald_version_script::VersionScript::parse_bytes_with(&s.version[0], false).is_ok());
        // Both the standalone command and the one an OVERLAY implies.
        assert_eq!(s.no_cross_refs.len(), 2);
        assert_eq!(s.no_cross_refs[0].sections, [".a", ".b"]);
        assert!(!s.no_cross_refs[0].to_only);
        assert_eq!(s.no_cross_refs[1].sections, [".c", ".d"]);
    }

    #[test]
    fn overlay_desugars_into_sections_and_load_symbols() {
        let s = parse(
            "SECTIONS {
               OVERLAY 0x1000 : AT ( 0x8000 )
               {
                 .over0 { *(.ov0) }
                 .over1 { *(.ov1) }
               } > ram
             }",
        );
        let sec = s.sections.unwrap();
        let names: Vec<_> = sec
            .names()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        assert_eq!(names, [".over0", ".over1"]);
        let a = sec.output(b".over0").unwrap();
        let b = sec.output(b".over1").unwrap();
        // One group; the first member carries the group's addresses, and
        // both are allocated from the region the group named.
        assert_eq!(a.overlay, b.overlay);
        assert_eq!(a.addr, Some(Expr::Num(0x1000)));
        assert_eq!(a.at, Some(Expr::Num(0x8000)));
        assert_eq!(b.addr, None);
        assert_eq!(b.at, None);
        assert_eq!(a.region.as_deref(), Some("ram"));
        assert_eq!(b.region.as_deref(), Some("ram"));
        // And the symbols ld provides for copying one into place.
        let syms: Vec<_> = sec
            .symbols()
            .iter()
            .map(|s| std::str::from_utf8(s.0).unwrap().to_owned())
            .collect();
        assert_eq!(
            syms,
            [
                "__load_start_over0",
                "__load_stop_over0",
                "__load_start_over1",
                "__load_stop_over1"
            ]
        );
        assert!(sec.symbols().iter().all(|s| s.1), "they are PROVIDEd");
    }

    #[test]
    fn constructors_is_ignored_as_ld_ignores_it_for_elf() {
        // ld's manual: CONSTRUCTORS does nothing for an output format with
        // real sections. Rejecting it would refuse scripts ld accepts.
        let s = parse("SECTIONS { .init_array : { CONSTRUCTORS KEEP(*(.init_array)) } }");
        assert!(s.sections.unwrap().output(b".init_array").is_some());
    }

    #[test]
    fn region_alias_and_input_section_flags_parse() {
        let s = parse(
            "MEMORY { flash : ORIGIN = 0x100, LENGTH = 4K }
             REGION_ALIAS(\"CODE\", \"flash\");
             SECTIONS {
               .text : { *(.text*) } > CODE
               .strings : { *(INPUT_SECTION_FLAGS(SHF_MERGE & SHF_STRINGS) .rodata*) }
               .rodata : { *(.rodata*) }
             }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.region_of("CODE"), "flash");
        assert_eq!(sec.region_of("flash"), "flash");
        // A mergeable string section goes to .strings, a plain one does not.
        const ALLOC: u64 = 0x2;
        const MERGE_STRINGS: u64 = 0x10 | 0x20;
        assert!(matches!(
            sec.place("a.o", b".rodata.str1.1", ALLOC | MERGE_STRINGS),
            Some(Place::Into { name, .. }) if name == b".strings"
        ));
        assert!(matches!(
            sec.place("a.o", b".rodata.cst", ALLOC),
            Some(Place::Into { name, .. }) if name == b".rodata"
        ));
    }

    #[test]
    fn memory_regions_and_load_addresses_parse() {
        let s = parse(
            "MEMORY {
               flash (rx) : ORIGIN = 0x08000000, LENGTH = 512K
               ram  (rwx) : org = 0x20000000, len = 128K
             }
             SECTIONS {
               .text : { *(.text*) } > flash
               .data : { *(.data*) } > ram AT> flash
               .fixed : AT(0x1000) { *(.fixed) }
               .bss (NOLOAD) : { *(.bss*) } > ram
             }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.regions().len(), 2);
        assert_eq!(sec.regions()[1].name, "ram");
        // Unassigned executable/read-only sections select the first `rx`
        // region; writable initialized and NOBITS sections skip it and select
        // `rwx`.
        assert_eq!(sec.implicit_region(false, true, true, true), Some("flash"));
        assert_eq!(sec.implicit_region(false, true, false, true), Some("flash"));
        assert_eq!(sec.implicit_region(true, true, false, true), Some("ram"));
        assert_eq!(sec.implicit_region(true, true, false, false), Some("ram"));
        let data = sec.output(b".data").unwrap();
        assert_eq!(data.region.as_deref(), Some("ram"));
        assert_eq!(data.lma_region.as_deref(), Some("flash"));
        assert_eq!(sec.output(b".fixed").unwrap().at, Some(Expr::Num(0x1000)));
        assert!(sec.output(b".bss").unwrap().noload);
    }

    #[test]
    fn negated_memory_attributes_exclude_executable_sections() {
        let s = parse(
            "MEMORY {
               ram (w!x) : ORIGIN = 0x20000, LENGTH = 64K
               rom (rx)  : ORIGIN = 0x10000, LENGTH = 64K
             }
             SECTIONS { .text : { *(.text) } }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.implicit_region(false, true, true, true), Some("rom"));
        assert_eq!(sec.implicit_region(true, true, false, true), Some("ram"));
        assert_eq!(sec.implicit_region(true, true, false, false), Some("ram"));
        assert_eq!(sec.implicit_region(true, true, true, true), Some("rom"));
    }

    #[test]
    fn data_commands_and_fill_parse() {
        let s = parse(
            "SECTIONS {
               .vectors : { LONG(_stack) BYTE(1) SHORT(2) QUAD(3) } =0x90
               .other : { *(.o) } =0xdeadbeef
             }",
        );
        let sec = s.sections.unwrap();
        let v = sec.output(b".vectors").unwrap();
        let sizes: Vec<u8> = v
            .body
            .iter()
            .filter_map(|c| match c {
                SecCommand::Data(d) => Some(d.size),
                _ => None,
            })
            .collect();
        assert_eq!(sizes, [4, 1, 2, 8]);
        // The fill width comes from how the value was written.
        assert_eq!(v.fill.as_ref().unwrap().bytes, [0x90]);
        assert_eq!(
            sec.output(b".other").unwrap().fill.as_ref().unwrap().bytes,
            [0xde, 0xad, 0xbe, 0xef]
        );
    }

    #[test]
    fn phdrs_and_constraints_parse() {
        let s = parse(
            "PHDRS {
               text PT_LOAD FILEHDR PHDRS FLAGS(5);
               data PT_LOAD;
               note PT_NOTE;
             }
             SECTIONS {
               .text : { *(.text) } :text
               .eh_frame : ONLY_IF_RO { *(.eh_frame) } :text
               .eh_frame_rw : ONLY_IF_RW { *(.eh_frame) } :data
             }",
        );
        let sec = s.sections.unwrap();
        assert_eq!(sec.phdrs().len(), 3);
        assert!(sec.phdrs()[0].filehdr && sec.phdrs()[0].phdrs);
        assert_eq!(sec.phdrs()[2].p_type, 4);
        assert_eq!(sec.output(b".text").unwrap().phdrs, ["text"]);
        // A read-only .eh_frame goes to the first description, a writable
        // one to the second.
        assert!(matches!(
            sec.place("a.o", b".eh_frame", 0x2),
            Some(Place::Into { name, .. }) if name == b".eh_frame"
        ));
        assert!(matches!(
            sec.place("a.o", b".eh_frame", 0x3),
            Some(Place::Into { name, .. }) if name == b".eh_frame_rw"
        ));
    }

    #[test]
    fn data_segment_commands_evaluate_like_ld() {
        // GNU's initial RELRO pass rounds to the next page before measuring.
        let s = parse(
            "SECTIONS {
               . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE));
               .data : { *(.data) }
               . = DATA_SEGMENT_RELRO_END(24, .);
               . = DATA_SEGMENT_END(.);
             }",
        );
        let sec = s.sections.unwrap();
        assert!(sec.marks_relro_end());
        let Command::Assign(a) = &sec.commands[0] else {
            panic!()
        };
        assert_eq!(eval(&a.expr, &TestEnv { dot: 0x4020a8 }).unwrap(), 0x403000);
    }

    #[test]
    fn comments_and_input_lists_survive() {
        let s = parse(
            "/* a comment */ GROUP ( libc.a AS_NEEDED ( libm.so ) )
             INPUT(crt0.o)
             SECTIONS { .text : { *(.text) } }",
        );
        assert_eq!(
            s.inputs,
            [
                ScriptInput {
                    path: "libc.a".into(),
                    as_needed: false,
                    group: 1,
                    binary: false,
                },
                ScriptInput {
                    path: "libm.so".into(),
                    as_needed: true,
                    group: 1,
                    binary: false,
                },
                ScriptInput {
                    path: "crt0.o".into(),
                    as_needed: false,
                    group: 0,
                    binary: false,
                },
            ]
        );
    }

    #[test]
    fn assert_is_checked_where_it_stands() {
        let s = parse("SECTIONS { .text : { *(.text) } ASSERT(. < 0x1000, \"too big\"); }");
        let sec = s.sections.unwrap();
        let Command::Assert(e, msg) = &sec.commands[1] else {
            panic!("{:?}", sec.commands)
        };
        assert_eq!(msg, "too big");
        assert_eq!(eval(e, &TestEnv { dot: 0x100 }).unwrap(), 1);
    }

    #[test]
    fn firmware_script_routes_rodata() {
        let s = super::parse(
            "MEMORY { flash (rx) : ORIGIN = 0x08000000, LENGTH = 512K
                      ram  (rwx) : ORIGIN = 0x20000000, LENGTH = 128K }
             SECTIONS {
               .text : { *(.text*) } > flash
               .rodata : { *(.rodata*) } > flash
               .data : { *(.data*) } > ram AT> flash
               .bss (NOLOAD) : { *(.bss*) } > ram
             }",
        )
        .unwrap();
        let sec = s.sections.unwrap();
        for (name, want) in [
            (&b".rodata"[..], &b".rodata"[..]),
            (b".text", b".text"),
            (b".data", b".data"),
            (b".bss", b".bss"),
        ] {
            match sec.place("a.o", name, 0x2) {
                Some(Place::Into { name: got, .. }) => assert_eq!(
                    got,
                    want,
                    "{} went to {}",
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(got)
                ),
                other => panic!("{}: {other:?}", String::from_utf8_lossy(name)),
            }
        }
    }
}
