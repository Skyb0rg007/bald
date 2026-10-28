use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn scan(path: &Path, names: &mut BTreeSet<String>, single: &mut BTreeSet<String>, skip_pe: bool) {
    println!("cargo:rerun-if-changed={}", path.display());
    let entries: Vec<_> = if path.is_file() {
        vec![path.to_path_buf()]
    } else {
        std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    };
    for path in entries {
        if path.is_dir() {
            scan(&path, names, single, skip_pe);
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && (!skip_pe || path.file_name().unwrap() != "pe.rs")
        {
            let source = std::fs::read_to_string(&path).unwrap();
            for rest in source
                .split("\"-")
                .skip(1)
                .filter(|rest| !rest.starts_with('-'))
            {
                let length = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
                    .count();
                if length > 1 && matches!(rest.as_bytes().get(length), Some(b'"' | b'=' | b':')) {
                    single.insert(rest[..length].to_owned());
                }
            }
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
    let mut single = BTreeSet::new();
    for name in [
        "bald-args",
        "bald-args-parser",
        "bald-args-parse-a",
        "bald-args-parse-b",
        "bald-args-parse-c",
        "bald-args-lto",
        "bald-lld-lto-options",
    ] {
        scan(
            &crates.join(name).join("src"),
            &mut names,
            &mut single,
            true,
        );
    }
    // Preserve exact cross-format options before attempting GNU abbreviations.
    let mut other = BTreeSet::new();
    scan(
        &crates.join("bald-args-parse-macho/src"),
        &mut other,
        &mut single,
        true,
    );
    scan(
        &crates.join("bald-args-parse-b/src/pe.rs"),
        &mut other,
        &mut single,
        false,
    );
    single.extend(other);
    let option_file = Path::new("src/gnu-options.txt");
    println!("cargo:rerun-if-changed={}", option_file.display());
    let options = std::fs::read_to_string(option_file).unwrap();
    let single_patterns = single
        .iter()
        .map(|name| format!("{name:?}"))
        .collect::<Vec<_>>()
        .join(" | ");
    let patterns = names
        .iter()
        .map(|name| format!("{name:?}"))
        .collect::<Vec<_>>()
        .join(" | ");
    for line in options.lines().filter(|line| !line.starts_with('#')) {
        if let Some((name, _)) = line.split_once(' ')
            && single.contains(name)
        {
            names.insert(name.to_owned());
        }
    }
    let help = names
        .iter()
        .map(|name| format!("  --{name}\n"))
        .collect::<String>();
    // Integer slices into one blob avoid hundreds of PIE loader relocations.
    let mut option_names = String::new();
    let mut identities = BTreeMap::new();
    let options = options
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(' '))
        .map(|(name, identity)| {
            let start = u16::try_from(option_names.len()).expect("GNU option blob exceeds u16");
            let len = u8::try_from(name.len()).expect("GNU option name exceeds u8");
            option_names.push_str(name);
            let next = u16::try_from(identities.len() * 2).expect("too many GNU option identities")
                | u16::from(identity.starts_with("two@"));
            let identity = *identities.entry(identity).or_insert(next);
            format!("({start},{len},{identity})")
        })
        .collect::<Vec<_>>()
        .join(",");
    let output = Path::new(&std::env::var_os("OUT_DIR").unwrap()).to_path_buf();
    std::fs::write(
        output.join("long_options.rs"),
        format!("fn parsed_long_option(name: &str) -> bool {{ matches!(name, {patterns}) }}\n"),
    )
    .unwrap();
    std::fs::write(output.join("driver_options.rs"),
        format!("fn parsed_single_option(name: &str) -> bool {{ matches!(name, {single_patterns}) }}\npub const LONG_OPTIONS_HELP: &str = {help:?};\nconst GNU_LONG_OPTIONS: &[(u16, u8, u16)] = &[{options}];\nconst GNU_OPTION_NAMES: &str = {option_names:?};\n")).unwrap();
}
