//! SPARC64 register reservations (`STT_REGISTER`) in a linked executable's
//! symbol table.

use bald_test_support_base::elf_tools::{available, tools_available};
use bald_test_support_host_tools::asm_links::AsmLinks;
use std::path::PathBuf;

fn be(bytes: &[u8], at: usize, size: usize) -> u64 {
    bytes[at..at + size].iter().fold(0, |value, byte| value << 8 | u64::from(*byte))
}

/// LLVM omits `.register` directives. Turn the absolute symbols valued 2
/// and 3 into the GNU assembler's two nameless `STT_REGISTER` records.
fn make_register_records(path: &std::path::Path) {
    let mut data = std::fs::read(path).unwrap();
    let (table, count) = (be(&data, 40, 8) as usize, be(&data, 60, 2) as usize);
    let mut patched = 0;
    for header in (0..count).map(|index| table + index * 64) {
        if be(&data, header + 4, 4) != 2 {
            continue;
        }
        let (offset, size) = (be(&data, header + 24, 8) as usize, be(&data, header + 32, 8) as usize);
        for at in (offset..offset + size).step_by(24) {
            if [2, 3].contains(&be(&data, at + 8, 8)) && be(&data, at + 6, 2) == 0xfff1 {
                data[at..at + 8].copy_from_slice(&[0, 0, 0, 0, 0x1d, 0, 0, 0]);
                patched += 1;
            }
        }
    }
    assert_eq!(patched, 2);
    std::fs::write(path, data).unwrap();
}

/// LLD does not implement STT_REGISTER. GNU's ABI records have no name,
/// SHN_UNDEF, and st_value equal to the register number.
#[test]
fn register_records_stay_nameless_undefined_and_strip_with_the_table() {
    if !tools_available(&["clang", "readelf"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj_for(
        "registers",
        "sparc64-linux-gnu",
        &[],
        ".globl reg_2, reg_3\n.set reg_2, 2\n.set reg_3, 3\n.text\n.globl _start\n_start: retl\nnop\n",
    );
    make_register_records(&t.path(&object));
    let mut linkers = vec![t.bald("ld.bfd")];
    if available("sparc64-linux-gnu-ld") {
        linkers.insert(0, PathBuf::from("sparc64-linux-gnu-ld"));
    } else {
        eprintln!("skipping: sparc64-linux-gnu-ld missing; checking bald alone");
    }
    for linker in &linkers {
        t.link_ok(linker, &[&object]);
        let symbols = t.readelf("-sW");
        for register in [2, 3] {
            let found = symbols.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.len() >= 7
                    && u64::from_str_radix(fields[1], 16) == Ok(register)
                    && fields[2..7] == ["0", "REGISTER", "GLOBAL", "DEFAULT", "UND"]
            });
            assert!(found, "{linker:?} %g{register}: {symbols}");
        }
    }
    t.link_ok(&t.bald("ld.bfd"), &["-s", &object]);
    assert!(!t.readelf("-sW").contains("REGISTER"));
}
