//! LLD collects remapping rules before opening driver option files.
use anyhow::Result;
use bald_args_elf::OptimizationArgs;
use std::path::Path;

pub fn option_files<'a>(
    argv: &mut [&'a str],
    root: Option<&Path>,
) -> Result<Option<bald_args_elf::InputRemap>> {
    if !argv
        .iter()
        .any(|arg| arg.trim_start_matches('-').starts_with("remap-inputs"))
    {
        return Ok(None);
    }
    let mut remap_rules = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i];
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') {
            i += 1;
            continue;
        }
        let (option, joined) = arg
            .split_once('=')
            .map_or((arg, None), |(a, b)| (a, Some(b)));
        let option = option.strip_prefix('-').unwrap_or(option);
        let option = option.strip_prefix('-').unwrap_or(option);
        if matches!(option, "remap-inputs" | "remap-inputs-file") {
            let value = if let Some(value) = joined {
                value
            } else {
                i += 1;
                let Some(value) = argv.get(i) else { break };
                value
            };
            if option == "remap-inputs" {
                let (from, to) = bald_args_values::parse_remap_rule(value)?;
                remap_rules.push((from, to, 0));
            } else {
                let mut files = Vec::new();
                let mut rules = Vec::new();
                bald_args_script::read_remap_file(&mut files, root, value, &mut rules, &mut 0)?;
                remap_rules.extend(rules.into_iter().map(|(a, b)| (a, b, 0)));
            }
        } else if joined.is_none() && takes_operand(arg) {
            i += 1;
        }
        i += 1;
    }
    let Some(remap) = OptimizationArgs::remap_rules(&remap_rules) else {
        return Ok(None);
    };
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i];
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') {
            i += 1;
            continue;
        }
        let (option, joined) = arg
            .split_once('=')
            .map_or((arg, None), |(a, b)| (a, Some(b)));
        let name = option.trim_start_matches('-');
        let file_option = matches!(
            name,
            "version-script"
                | "dynamic-list"
                | "export-dynamic-symbol-list"
                | "symbol-ordering-file"
                | "section-ordering-file"
                | "retain-symbols-file"
                | "call-graph-ordering-file"
                | "call-graph-profile-file"
                | "irpgo-profile"
        );
        let (prefix, value) = if file_option {
            if let Some(value) = joined {
                (Some(format!("{option}=")), value)
            } else {
                i += 1;
                let Some(value) = argv.get(i) else { break };
                (None, *value)
            }
        } else {
            i += 1 + usize::from(joined.is_none() && takes_operand(arg));
            continue;
        };
        if let Some(path) = remap(Path::new(value), usize::MAX) {
            let path = path
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("remapped option filename is not UTF-8"))?;
            argv[i] =
                Box::leak(format!("{}{path}", prefix.as_deref().unwrap_or("")).into_boxed_str());
        }
        i += 1;
    }
    Ok(Some(remap))
}

// Query the same option vocabulary as dispatch, so an operand that looks
// like a switch cannot be mistaken for a file option or a remapping rule.
fn takes_operand(arg: &str) -> bool {
    use bald_driver_options::{Driver, validate};
    if validate(Driver::Elf, arg).is_some_and(|m| m.short_joined) {
        return false;
    }
    validate(Driver::Elf, &format!("{arg}=")).is_some()
        || arg.len() == 2
            && validate(Driver::Elf, &format!("{arg}x")).is_some_and(|m| m.short_joined)
}

#[cfg(test)]
mod tests {
    #[test]
    fn all_driver_files_use_exact_before_glob_and_late_rules() {
        for option in [
            "--version-script",
            "--dynamic-list",
            "--export-dynamic-symbol-list",
            "--symbol-ordering-file",
            "--section-ordering-file",
            "--retain-symbols-file",
        ] {
            let mut argv = [
                option,
                "old",
                "--remap-inputs=*=wild",
                "--remap-inputs=old=new",
            ];
            super::option_files(&mut argv, None).unwrap();
            assert_eq!(argv[1], "new", "{option}");
        }
        let mut operands = [
            "-o",
            "--script",
            "--",
            "--remap-inputs=old=new",
            "--script=old",
        ];
        super::option_files(&mut operands, None).unwrap();
        assert_eq!(operands[1], "--script");
        assert_eq!(operands[4], "--script=old");
        for arg in ["--dynamic-list=old", "--version-script=old"] {
            let mut argv = [arg, "--remap-inputs=old=new"];
            super::option_files(&mut argv, None).unwrap();
            assert!(argv[0].ends_with("new"));
        }
    }
}

#[cfg(test)]
mod parser_rules {
    #[test]
    fn script_options_retain_their_spelling_until_the_parser_resolves_them() {
        for mut argv in [
            vec!["-T", "old", "--remap-inputs=old=new"],
            vec!["-Told", "--remap-inputs=old=new"],
            vec!["--script=old", "--remap-inputs=old=new"],
            vec!["--default-script=old", "--remap-inputs=old=new"],
        ] {
            let original = argv.clone();
            let remap = super::option_files(&mut argv, None).unwrap().unwrap();
            assert_eq!(argv, original);
            assert_eq!(remap(std::path::Path::new("old"), usize::MAX), Some("new".into()));
        }
    }
}
