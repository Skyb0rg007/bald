use bald_demangle_tables::Names;
use std::fmt::Write;
use std::path::Path;
fn main() {
    let path = "src/tables/operators.tsv";
    println!("cargo:rerun-if-changed={path}");
    let mut names = Names::default();
    let mut spans = [(0u16, 0u16); 108];
    for row in std::fs::read_to_string(path).unwrap().lines() {
        let (code, name) = row.split_once('\t').unwrap();
        let (base, byte) = match code.as_bytes() {
            [byte] => (0, *byte),
            [b'_', byte] => (36, *byte),
            [b'_', b'_', byte] => (72, *byte),
            _ => panic!("invalid operator ABI code"),
        };
        let slot = match byte {
            b'0'..=b'9' => byte - b'0',
            b'A'..=b'Z' => byte - b'A' + 10,
            _ => panic!("invalid operator ABI slot"),
        };
        let index = base + usize::from(slot);
        assert_eq!(spans[index].1, 0, "duplicate operator ABI code");
        assert!(!name.is_empty());
        spans[index] = names.intern(name);
    }
    let mut output = String::new();
    writeln!(output, "const OPERATOR_SPANS: &[(u16,u16)] = &{spans:?};").unwrap();
    writeln!(output, "const OPERATOR_NAMES: &str = {:?};", names.text()).unwrap();
    let out = std::env::var_os("OUT_DIR").unwrap();
    std::fs::write(Path::new(&out).join("operators.rs"), output).unwrap();
}
