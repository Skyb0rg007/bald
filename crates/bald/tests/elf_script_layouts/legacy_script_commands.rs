//! Legacy script commands GNU ld 2.44 and LLD accept or refuse, and the
//! `symbolsrec` output GNU ld writes, through bald's complete-link frontends.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::Flavor;
use std::collections::BTreeMap;
use std::path::Path;

const ENTRY: &str = ".global _start,foo,absolute\n.text\n_start: ret\nfoo: .long 7\nabsolute = 0xabcd\n";

fn text(path: &Path) -> Vec<u8> {
    let image = Image::read(path);
    image.contents(image.expect(".text")).to_vec()
}

/// The `_start`, `foo` and `absolute` records and the S1-S3 data lines.
fn records(path: &Path) -> (BTreeMap<String, u64>, Vec<String>) {
    let data = String::from_utf8(std::fs::read(path).unwrap()).unwrap();
    assert!(data.starts_with("$$ "), "{data}");
    let mut symbols = BTreeMap::new();
    for line in data.lines() {
        let Some((name, value)) = line.strip_prefix("  ").and_then(|row| row.split_once(" $")) else { continue };
        if ["_start", "foo", "absolute"].contains(&name) {
            symbols.insert(name.to_owned(), u64::from_str_radix(value.trim_end(), 16).unwrap());
        }
    }
    assert_eq!(symbols.len(), 3, "{data}");
    let payload = data.lines().filter(|line| ["S1", "S2", "S3"].iter().any(|kind| line.starts_with(kind)));
    (symbols, payload.map(str::to_owned).collect())
}

#[test]
fn legacy_script_commands_and_symbolsrec_output_match_the_references() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.obj("entry", ENTRY);
    let [gnu, bald] = t.pairs()[0].clone();
    let [lld, bald_lld] = t.lld_pair(Flavor::LdLld);
    for command in ["OUTPUT_FORMAT(default)", "HLL()", "HLL(foo,bar)", "SYSLIB()", "FLOAT", "NOFLOAT", "MAP(map.txt)"] {
        t.write("s.ld", &format!("{command} SECTIONS {{ .text : {{ *(.text) }} }}"));
        t.frontend_pair(&bald, &gnu, &["-T", "s.ld", "entry.o"], text);
        t.frontend_pair(&bald_lld, &lld, &["-T", "s.ld", "entry.o"], |_| ());
    }
    t.write("s.ld", "OUTPUT_FORMAT(symbolsrec) SECTIONS { . = 0x10000; .text : { *(.text) } }");
    assert!(t.frontend_pair(&bald, &gnu, &["-T", "s.ld", "entry.o"], records));
}
