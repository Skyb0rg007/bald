use std::collections::BTreeMap;
use std::path::PathBuf;
fn main() {
    println!("cargo:rerun-if-changed=src/exclusions.tsv");
    let source = std::fs::read_to_string("src/exclusions.tsv").unwrap();
    let mut groups: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in source.lines() {
        let (group, name) = line.split_once('\t').unwrap();
        groups.entry(group).or_default().push(name);
    }
    let (mut names, mut spans, mut declarations) = (String::new(), Vec::new(), String::new());
    for (group, mut rows) in groups {
        rows.sort_unstable();
        let first = spans.len();
        let len = rows.len();
        for name in rows {
            spans.push((
                u16::try_from(names.len()).unwrap(),
                u8::try_from(name.len()).unwrap(),
            ));
            names.push_str(name);
        }
        declarations.push_str(&format!("const {group}:(usize,usize)=({first},{len});\n"));
    }
    let path = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("exclusions.rs");
    std::fs::write(
        path,
        format!("const TEXT:&str={names:?};\nconst NAMES:&[(u16,u8)]=&{spans:?};\n{declarations}"),
    )
    .unwrap();
}
