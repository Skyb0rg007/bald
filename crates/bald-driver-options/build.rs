use std::path::PathBuf;
fn main() {
    let mut output = String::new();
    for driver in ["elf", "macho", "coff", "mingw"] {
        let path = format!("src/{driver}.txt");
        println!("cargo:rerun-if-changed={path}");
        let source = std::fs::read_to_string(path).unwrap();
        let mut blob = String::new();
        let mut rows = Vec::new();
        let mut prefixes = Vec::new();
        for line in source.lines().filter(|line| !line.starts_with('#')) {
            let (kind, name) = line.split_once(' ').unwrap();
            let kind: u8 = kind.parse().unwrap();
            let start = u16::try_from(blob.len()).unwrap();
            let size = u8::try_from(name.len()).unwrap();
            blob.push_str(name);
            let row = format!("({start},{size},{kind})");
            rows.push(row.clone());
            if matches!(kind, 2 | 3) && !name.ends_with(['=', ':']) {
                prefixes.push((name.len(), row));
            }
        }
        prefixes.sort_by_key(|(length, _)| std::cmp::Reverse(*length));
        let prefixes = prefixes
            .into_iter()
            .map(|(_, row)| row)
            .collect::<Vec<_>>()
            .join(",");
        let name = driver.to_ascii_uppercase();
        output.push_str(&format!("const {name}_NAMES:&str={blob:?};\nconst {name}_OPTIONS:&[(u16,u8,u8)]=&[{}];\nconst {name}_JOINED:&[(u16,u8,u8)]=&[{prefixes}];\n", rows.join(",")));
    }
    let path = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("schema.rs");
    std::fs::write(path, output).unwrap();
}
