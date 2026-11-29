use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn main() {
    // tests/parsed_options.rs scans the parsers' sources and keeps this current.
    let parsed_file = Path::new("src/parsed-options.txt");
    println!("cargo:rerun-if-changed={}", parsed_file.display());
    let mut names = BTreeSet::new();
    let mut single = BTreeSet::new();
    for line in std::fs::read_to_string(parsed_file).unwrap().lines().filter(|line| !line.starts_with('#')) {
        match line.split_once(' ') {
            Some(("long", name)) => names.insert(name.to_owned()),
            Some(("single", name)) => single.insert(name.to_owned()),
            _ => panic!("malformed line in {}: {line}", parsed_file.display()),
        };
    }
    let option_file = Path::new("src/gnu-options.txt");
    println!("cargo:rerun-if-changed={}", option_file.display());
    let options = std::fs::read_to_string(option_file).unwrap();
    let single_patterns = single.iter().map(|name| format!("{name:?}")).collect::<Vec<_>>().join(" | ");
    let patterns = names.iter().map(|name| format!("{name:?}")).collect::<Vec<_>>().join(" | ");
    for line in options.lines().filter(|line| !line.starts_with('#')) {
        if let Some((name, _)) = line.split_once(' ')
            && single.contains(name)
        {
            names.insert(name.to_owned());
        }
    }
    let help = names.iter().map(|name| format!("  --{name}\n")).collect::<String>();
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
