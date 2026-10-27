use bald_demangle_tables::Names;
use std::fmt::Write;
use std::path::Path;

fn rows(name: &str) -> Vec<Vec<String>> {
    let path = format!("src/tables/{name}.tsv");
    println!("cargo:rerun-if-changed={path}");
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|row| row.split('\t').map(str::to_owned).collect())
        .collect()
}
fn main() {
    let mut names = Names::default();
    let mut output = String::new();
    output.push_str("const BUILTIN_RECORDS: &[(u16,u16,LiteralStyle)] = &[\n");
    for row in rows("builtins") {
        assert_eq!(row.len(), 2);
        let (start, len) = names.intern(&row[0]);
        writeln!(output, "({start},{len},LiteralStyle::{}),", row[1]).unwrap();
    }
    output.push_str("] ;\nconst OPERATOR_RECORDS: &[OperatorRecord] = &[\n");
    let mut previous = None;
    for row in rows("operators") {
        assert_eq!(row.len(), 3);
        let bytes: [u8; 2] = row[0].as_bytes().try_into().unwrap();
        let code = u16::from_be_bytes(bytes);
        assert!(
            previous.is_none_or(|last| last < code),
            "operator ABI codes must be sorted and unique"
        );
        previous = Some(code);
        let code_span = names.intern(&row[0]);
        let name_span = names.intern(&row[1]);
        let arity: u8 = row[2].parse().unwrap();
        assert!(arity <= 3);
        writeln!(output, "({code},{code_span:?},{name_span:?},{arity}),").unwrap();
    }
    output.push_str("] ;\nconst SUBSTITUTION_RECORDS: &[SubstitutionRecord] = &[\n");
    for row in rows("substitutions") {
        assert_eq!(row.len(), 4);
        assert_eq!(row[0].len(), 1);
        let code = row[0].as_bytes()[0];
        let plain = names.intern(&row[1]);
        let full = names.intern(&row[2]);
        let last = names.intern(if row[3] == "\"\"" { "" } else { &row[3] });
        writeln!(output, "({code},{plain:?},{full:?},{last:?}),").unwrap();
    }
    output.push_str("] ;\n");
    writeln!(output, "const TABLE_NAMES: &str = {:?};", names.text()).unwrap();
    let out = std::env::var_os("OUT_DIR").unwrap();
    std::fs::write(Path::new(&out).join("tables.rs"), output).unwrap();
}
