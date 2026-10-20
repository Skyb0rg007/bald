use std::collections::BTreeSet;
use std::path::Path;

fn scan(path: &Path, names: &mut BTreeSet<String>) {
    println!("cargo:rerun-if-changed={}", path.display());
    for entry in std::fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            scan(&path, names);
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && path.file_name().unwrap() != "pe.rs"
        {
            let source = std::fs::read_to_string(&path).unwrap();
            for rest in source.split("\"--").skip(1) {
                let length = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
                    .count();
                if length > 1 && matches!(rest.as_bytes().get(length), Some(b'"' | b'=')) {
                    names.insert(rest[..length].to_string());
                }
            }
        }
    }
}

fn main() {
    let crates = Path::new("..");
    let mut names = BTreeSet::new();
    for name in [
        "bald-args",
        "bald-args-parse-a",
        "bald-args-parse-b",
        "bald-args-parse-c",
        "bald-args-lto",
        "bald-lld-lto-options",
    ] {
        scan(&crates.join(name).join("src"), &mut names);
    }
    let patterns = names
        .iter()
        .map(|name| format!("{name:?}"))
        .collect::<Vec<_>>()
        .join(" | ");
    let code =
        format!("fn parsed_long_option(name: &str) -> bool {{ matches!(name, {patterns}) }}\n");
    std::fs::write(
        Path::new(&std::env::var_os("OUT_DIR").unwrap()).join("long_options.rs"),
        code,
    )
    .unwrap();
}
