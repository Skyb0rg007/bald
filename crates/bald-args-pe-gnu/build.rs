use std::path::PathBuf;
fn main() {
    println!("cargo:rerun-if-changed=src/long-options.txt");
    let source = std::fs::read_to_string("src/long-options.txt").unwrap();
    let (mut names, mut ranges) = (String::new(), Vec::new());
    for name in source.lines() {
        ranges.push((
            u16::try_from(names.len()).unwrap(),
            u8::try_from(name.len()).unwrap(),
        ));
        names.push_str(name);
    }
    let path = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("long_options.rs");
    std::fs::write(
        path,
        format!("const NAMES:&str={names:?};\nconst LONG_OPTIONS:&[(u16,u8)]=&{ranges:?};\n"),
    )
    .unwrap();
}
