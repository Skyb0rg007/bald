//! Script and `--defsym` expression values, script-defined symbols and
//! sections, and placed sections' segments, compared with GNU ld 2.44 and
//! LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::Flavor;

#[test]
fn placed_data_stays_out_of_the_code_segment() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    let data = t.obj("data", ".data\n.quad 7\n.bss\n.zero 8\n.section .note.GNU-stack,\"\",@progbits\n");
    for linker in t.pairs().iter().flatten() {
        for option in ["-Tdata=0x600000", "-Tbss=0x700000", "--section-start=.missing=0x800000"] {
            t.link_ok(linker, &["entry.o", &data, "-z", "separate-code", option]);
            let headers = t.readelf("-lW");
            let first = headers.lines().find(|line| line.contains(" LOAD ")).unwrap();
            assert!(first.contains('R') && !first.contains('E'), "{} {option}: {first}", linker.display());
        }
    }
}

#[test]
fn script_division_of_minus_one_follows_each_reference() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    for (pair, lld) in t.pairs().iter().zip([false, true]) {
        for linker in pair {
            for (op, expected) in [("/", if lld { (1 << 63) - 1 } else { 0 }), ("%", if lld { 1 } else { u64::MAX })] {
                t.link_ok(linker, &["entry.o", &format!("--defsym=result=(-1){op}2")]);
                assert_eq!(t.symbols()["result"], expected, "{} {op}", linker.display());
                t.write("s.ld", &format!("input_value = -1; result = input_value {op} 2;"));
                for form in [&["-T", "s.ld"][..], &["s.ld"]] {
                    t.link_ok(linker, &[&["entry.o"], form].concat());
                    assert_eq!(t.symbols()["result"], expected, "{} {op} {form:?}", linker.display());
                }
            }
        }
    }
}

#[test]
fn lld_sizes_a_missing_section_zero_where_gnu_refuses() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_ok(&linker, &["entry.o", "--defsym=result=SIZEOF(.absent)"]);
        assert_eq!(t.symbols()["result"], 0, "{}", linker.display());
        assert!(!t.link(&linker, &["entry.o", "--defsym=result=ADDR(.absent)"]).status.success());
    }
    assert!(!t.link(&t.bald("bald"), &["entry.o", "--defsym=result=SIZEOF(.absent)"]).status.success());
}

#[test]
fn lld_script_file_patterns_do_not_load_objects() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    let obj = t.obj("extra", ".data\n.globl extra\nextra: .quad 42\n.section .note.GNU-stack,\"\",@progbits\n");
    for name in ["missing.o", &obj] {
        t.write("s.ld", &format!("SECTIONS {{ .extra : {{ {name}(.data) }} }} INSERT AFTER .text;"));
        for linker in t.lld_pair(Flavor::LdLld) {
            t.link_ok(&linker, &["entry.o", "-T", "s.ld"]);
            assert!(!t.symbols().contains_key("extra"), "{} {name}", linker.display());
        }
    }
}

/// GNU retains its octal convention.
#[test]
fn defsym_leading_zeros_are_decimal_to_lld_and_octal_to_gnu() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    for linker in t.lld_pair(Flavor::LdLld) {
        for (text, expected) in [("010", 10), ("017", 17), ("009", 9), ("+020", 20)] {
            let joined = format!("--defsym=value={text}");
            let separate = format!("value={text}");
            for option in [&[joined.as_str()][..], &["--defsym", &separate]] {
                t.link_ok(&linker, &[&["entry.o"], option].concat());
                assert_eq!(t.symbols()["value"], expected, "{} {option:?}", linker.display());
            }
        }
    }
    for linker in [gnu_ld(), t.bald("bald")] {
        t.link_ok(&linker, &["entry.o", "--defsym=value=010"]);
        assert_eq!(t.symbols()["value"], 8, "{}", linker.display());
    }
}

#[test]
fn lld_script_literals_take_decimal_and_suffixed_forms() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    for linker in t.lld_pair(Flavor::LdLld) {
        for (literal, expected) in
            [("010", 10), ("019", 19), ("01K", 1024), ("10K", 10240), ("1m", 1 << 20), ("0x1f", 31)]
        {
            t.write("s.ld", &format!("value = {literal} + 1;"));
            t.link_ok(&linker, &["entry.o", "-T", "s.ld"]);
            assert_eq!(t.symbols()["value"], expected + 1, "{} script {literal}", linker.display());
            t.link_ok(&linker, &["entry.o", &format!("--defsym=value={literal}+1")]);
            assert_eq!(t.symbols()["value"], expected + 1, "{} defsym {literal}", linker.display());
        }
        for literal in ["101b", "17o", "0x10K", "$10", "1G", "0x", "0b101"] {
            t.write("s.ld", &format!("value = {literal};"));
            assert!(!t.link(&linker, &["entry.o", "-T", "s.ld"]).status.success(), "{} {literal}", linker.display());
        }
    }
    t.link_ok(&t.bald("bald"), &["entry.o", "--defsym=value=010+1"]);
    assert_eq!(t.symbols()["value"], 9);
}

#[test]
fn a_script_only_tbss_is_a_tls_section() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    t.write("s.ld", "SECTIONS { . = 0x400000; .text : { *(.text) } .tbss : { . += 0x20; } }");
    for linker in [gnu_ld(), t.bald("bald")] {
        t.link_ok(&linker, &["entry.o", "-T", "s.ld"]);
        let headers = t.readelf("-SW");
        let tbss = headers.lines().find(|line| line.contains(".tbss") && line.contains("NOBITS")).unwrap();
        assert!(tbss.split_whitespace().any(|field| field == "WAT"), "{}: {tbss}", linker.display());
    }
}

#[test]
fn hidden_script_symbols_are_local() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    t.write("s.ld", "HIDDEN(hidden_value = 7); PROVIDE_HIDDEN(provided_value = 9);");
    let user = t.obj("uses", ".data\n.quad provided_value\n");
    for linker in [gnu_ld(), t.bald("bald")] {
        t.link_ok(&linker, &["entry.o", &user, "-T", "s.ld"]);
        for name in ["hidden_value", "provided_value"] {
            assert_eq!(t.symbol(name)[4..], ["LOCAL", "DEFAULT", "ABS", name], "{}", linker.display());
        }
    }
}

#[test]
fn nobits_placed_in_code_is_written_as_zeros() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy", "readelf"], true) else { return };
    let obj = t.obj("zeros", ".text\n.globl _start\n_start: ret\n.bss\n.zero 16\n");
    t.write("s.ld", "SECTIONS { .text : { *(.text) *(.bss) } }");
    let expected = [&[0xc3][..], &[0; 16]].concat();
    for linker in [gnu_ld(), t.bald("bald")] {
        t.link_ok(&linker, &[&obj, "-T", "s.ld", "--oformat=binary"]);
        assert_eq!(std::fs::read(t.path("out")).unwrap(), expected, "{}", linker.display());
        for options in [&[][..], &["-r"]] {
            t.link_ok(&linker, &[options, &[&obj, "-T", "s.ld"]].concat());
            assert_eq!(t.dump(".text"), expected, "{} {options:?}", linker.display());
        }
    }
    let bald = t.bald("bald");
    for count in [1, 2] {
        t.obj("zeros", &format!(".text\n.globl _start\n_start:\n.rept {count}\nnop\n.endr\nret\n.bss\n.zero 16\n"));
        t.link_to_ok(&bald, "out", &["--incremental", &obj, "-T", "s.ld"], true);
        assert!(t.dump(".text").ends_with(&[0; 16]), "{count}");
    }
    let (warm, addresses) = (t.dump(".text"), t.symbols());
    t.link_to_ok(&bald, "out", &["--incremental", &obj, "-T", "s.ld"], false);
    assert_eq!((t.dump(".text"), t.symbols()), (warm, addresses));
}
