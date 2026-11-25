//! Script definitions and automatic start/stop marker visibility are distinct.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::read_at_va;
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const START: &str = "__start_foo_set";
const STOP: &str = "__stop_foo_set";

fn available() -> bool {
    let available = cfg!(target_arch = "x86_64")
        && system_ld().is_some()
        && ["gcc", "readelf"]
            .iter()
            .all(|tool| Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success()));
    if !available {
        eprintln!("skipping: needs an x86-64 host with GNU ld, gcc and readelf");
    }
    available
}

fn object(t: &TestDir, name: &str, referenced: bool, defined: bool) -> PathBuf {
    let mut source = String::from(
        ".data\n.local anchor\nanchor: .long 99\n.section foo_set,\"a\",@progbits\n.balign 4\n.long 1,2\n.text\n",
    );
    source.push_str(".globl count\n.type count,@function\ncount:\n");
    if referenced {
        source.push_str(
            "mov __start_foo_set@GOTPCREL(%rip),%rax\n\
             mov __stop_foo_set@GOTPCREL(%rip),%rdx\nsub %rax,%rdx\nmov %edx,%eax\n",
        );
    }
    source.push_str("ret\n");
    if defined {
        source.push_str(
            ".data\n.globl __start_foo_set,__stop_foo_set\n\
             __start_foo_set:\n.long 17,29\n__stop_foo_set:\n",
        );
    }
    source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    let input = t.path(&format!("{name}.s"));
    let output = t.path(&format!("{name}.o"));
    std::fs::write(&input, source).unwrap();
    output_ok(Command::new("gcc").args(["-fPIC", "-c"]).arg(input).arg("-o").arg(&output), "gcc");
    output
}

fn linkers(t: &TestDir) -> Vec<(&'static str, PathBuf)> {
    let mut linkers = vec![
        ("gnu-reference", PathBuf::from(system_ld().expect("GNU ld was checked"))),
        ("lld-reference", reference_lld_path(Flavor::LdLld)),
    ];
    for (label, personality) in [("bald-gnu", "ld"), ("bald-lld", "ld.lld")] {
        let link = t.path(personality);
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        linkers.push((label, link));
    }
    linkers
}

fn link(t: &TestDir, linker: &Path, object: &Path, script: Option<&str>, policy: &str) -> PathBuf {
    let image = t.path("image.so");
    let mut command = Command::new(linker);
    command.env("BALD_CACHE", "0").arg("-shared").arg(object);
    if let Some(script) = script {
        let path = t.path("fragment.ld");
        std::fs::write(&path, script).unwrap();
        command.arg("-T").arg(path);
    }
    if !policy.is_empty() {
        command.arg("-z").arg(format!("start-stop-visibility={policy}"));
    }
    output_ok(command.arg("-o").arg(&image), "link marker fixture");
    image
}

fn symbols(image: &Path) -> BTreeMap<String, u64> {
    let output = output_ok(Command::new("readelf").args(["-W", "--syms"]).arg(image), "readelf");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 8 || !matches!(fields[7], START | STOP) || fields[6] == "UND" {
                return None;
            }
            Some((fields[7].to_string(), u64::from_str_radix(fields[1], 16).unwrap()))
        })
        .collect()
}

fn bounds(image: &Path) -> BTreeMap<String, u64> {
    let symbols = symbols(image);
    assert_eq!(symbols[STOP] - symbols[START], 8, "{symbols:?}");
    symbols
}

#[test]
fn provide_activation_and_object_definitions_are_preserved() {
    if !available() {
        return;
    }
    let t = TestDir::new();
    let unused = object(&t, "unused", false, false);
    let defined = object(&t, "defined", true, true);
    let script = "SECTIONS { PROVIDE(__start_foo_set = .); foo_set : { KEEP(*(foo_set)) } PROVIDE(__stop_foo_set = .); } INSERT AFTER .data;\n";
    for (label, linker) in linkers(&t) {
        let image = link(&t, &linker, &unused, Some(script), "protected");
        assert!(symbols(&image).is_empty(), "{label}: unused PROVIDE became active");
        let image = link(&t, &linker, &defined, Some(script), "protected");
        let symbols = bounds(&image);
        assert_eq!(read_at_va(&image, symbols[START], 8), [17u32.to_le_bytes(), 29u32.to_le_bytes()].concat());
    }
}
