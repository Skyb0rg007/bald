use std::collections::BTreeMap;
use std::path::PathBuf;
fn main() {
    println!("cargo:rerun-if-changed=src/extensions.txt");
    let source = std::fs::read_to_string("src/extensions.txt").unwrap();
    let rows: Vec<_> = source
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .collect();
    let indices: BTreeMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(i, row)| (row[0], u16::try_from(i).unwrap()))
        .collect();
    let (mut names, mut children, mut entries) = (String::new(), Vec::new(), String::new());
    for row in &rows {
        let at = u16::try_from(names.len()).unwrap();
        let len = u8::try_from(row[0].len()).unwrap();
        names.push_str(row[0]);
        let version = (row[1].parse::<u8>().unwrap(), row[2].parse::<u8>().unwrap());
        let first = u16::try_from(children.len()).unwrap();
        let count = u8::try_from(row.len() - 3).unwrap();
        children.extend(row[3..].iter().map(|child| indices[child]));
        entries.push_str(&format!(
            "Extension{{name:({at},{len}),version:{version:?},children:({first},{count})}},\n"
        ));
    }
    let mut lists = String::new();
    let ids: Vec<_> = [
        "a", "b", "zk", "zkn", "zks", "zvkn", "zvknc", "zvkng", "zvks", "zvksc", "zvksg", "xqci",
        "xsfmm32a",
    ]
    .iter()
    .map(|name| indices[name])
    .collect();
    lists.push_str(&format!("const COMBINATIONS:&[u16]=&{ids:?};\n"));
    let ids: Vec<_> = ["zcmt", "zcmp", "xqccmp", "xqccmt", "xqciac", "xqcicm"]
        .iter()
        .map(|name| indices[name])
        .collect();
    lists.push_str(&format!("const ZCD_OVERLAPS:&[u16]=&{ids:?};\n"));
    let ids: Vec<_> = [
        "zcf", "zclsd", "zilsd", "xwchc", "xqci", "xqcia", "xqciac", "xqcibi", "xqcibm", "xqcicli",
        "xqcicm", "xqcics", "xqcicsr", "xqciint", "xqciio", "xqcilb", "xqcili", "xqcilia",
        "xqcilo", "xqcilsm", "xqcisim", "xqcisls", "xqcisync",
    ]
    .iter()
    .map(|name| indices[name])
    .collect();
    lists.push_str(&format!("const RV32_ONLY:&[u16]=&{ids:?};\n"));
    let output = format!(
        "const NAMES:&str={names:?};\nconst IMPLIED:&[u16]=&{children:?};\nconst EXTENSIONS:&[Extension]=&[{entries}];\n{lists}"
    );
    let path = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("extensions.rs");
    std::fs::write(path, output).unwrap();
}
