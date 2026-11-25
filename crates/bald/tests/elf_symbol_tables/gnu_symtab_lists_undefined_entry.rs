#![cfg(target_os = "linux")]
//! GNU ld 2.44 treats the entry symbol as a `-u` name: when nothing defines
//! it, `.symtab` lists it as `GLOBAL UND`. `-shared` does so only for an
//! explicit `-e`, and `-r` output never does.

use crate::support::Dir;

#[test]
fn gnu_symtab_lists_undefined_entry() {
    let d = Dir::new("bald-undef-entry");
    d.assemble("a", ".globl main\nmain: ret\n.section .note.GNU-stack,\"\",@progbits\n");
    let undefined = |args: &[&str]| {
        d.link("gnu", &[args, &["a.o", "-o", "out"]].concat());
        let names: Vec<String> = d
            .readelf(&["-sW", "out"])
            .lines()
            .filter(|line| line.split_whitespace().nth(6) == Some("UND"))
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() > 7).then(|| format!("{} {}", fields[4], fields[7]))
            })
            .collect();
        names
    };
    assert_eq!(undefined(&[]), ["GLOBAL _start"]);
    assert_eq!(undefined(&["-pie"]), ["GLOBAL _start"]);
    assert_eq!(undefined(&["-e", "nosym"]), ["GLOBAL nosym"]);
    assert_eq!(undefined(&["-shared", "-e", "nosym"]), ["GLOBAL nosym"]);
    assert!(undefined(&["-shared"]).is_empty());
    assert!(undefined(&["-e", "main"]).is_empty());
    assert!(undefined(&["-r"]).is_empty());
}
