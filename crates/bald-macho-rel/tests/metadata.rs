use bald_macho_input::parse_bytes;
use bald_macho_rel::build_reusing;
use std::{fs, process::Command};

fn compile(dir: &std::path::Path, name: &str, source: &str, assembly: bool, dwarf: u8) -> Vec<u8> {
    let input = dir.join(format!("{name}.{}", if assembly { "s" } else { "c" }));
    let output = dir.join(format!("{name}.o"));
    fs::write(&input, source).unwrap();
    let result = Command::new("clang")
        .args(["--target=x86_64-apple-macos13", "-g", "-O0", "-c"])
        .arg(format!("-gdwarf-{dwarf}"))
        .arg(input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    fs::read(output).unwrap()
}
fn check(dwarf: u8) {
    let dir = std::env::temp_dir().join(format!(
        "bald-partial-metadata-{}-{dwarf}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let a = compile(&dir, "a", "int one(int x) { return x + 1; }", false, dwarf);
    let b = compile(&dir, "b", "int two(int x) { return x + 2; }", false, dwarf);
    let code = compile(
        &dir,
        "code",
        ".text\n.globl _entry\n_entry: ret\n.data_region jt32\n.long 123\n.end_data_region\n.data\n.globl _weak\n.private_extern _weak\n.weak_definition _weak\n_weak: .long 42\n.globl _strong\n.private_extern _strong\n_strong: .long 1\n",
        true,
        dwarf,
    );
    let mut objects = [
        parse_bytes("a.o".into(), &a).unwrap(),
        parse_bytes("b.o".into(), &b).unwrap(),
        parse_bytes("code.o".into(), &code).unwrap(),
    ];
    let bytes = build_reusing(
        &mut objects,
        (1, 0x000d0000, 0x000d0000),
        false,
        false,
        false,
        false,
        None,
    )
    .unwrap();
    let partial = dir.join("partial.o");
    fs::write(&partial, &bytes).unwrap();
    let object = parse_bytes("partial.o".into(), &bytes).unwrap();
    assert!(
        object
            .sections
            .iter()
            .filter(|s| s.segname == "__DWARF")
            .count()
            >= 3
    );
    assert!(
        !object
            .symbols
            .iter()
            .any(|s| s.n_type == bald_macho_types::N_OSO)
    );
    let weak = object
        .symbols
        .iter()
        .find(|s| object.sym_name(s) == b"_weak")
        .unwrap();
    assert!(weak.is_ext() && weak.is_weak_def());
    let strong = object
        .symbols
        .iter()
        .find(|s| object.sym_name(s) == b"_strong")
        .unwrap();
    assert!(!strong.is_ext());
    let entries: Vec<_> = object.data_in_code().collect();
    assert_eq!(entries.len(), 1);
    let (address, length, _) = entries[0];
    assert_eq!(length, 4);
    let section = object
        .sections
        .iter()
        .find(|s| s.addr <= u64::from(address) && u64::from(address) < s.addr + s.size)
        .unwrap();
    let within = (u64::from(address) - section.addr) as usize;
    assert_eq!(
        &object.section_bytes(section)[within..within + 4],
        &123u32.to_le_bytes()
    );
    for file in ["a.o", "b.o", "code.o"] {
        fs::remove_file(dir.join(file)).unwrap();
    }
    let verify = Command::new("llvm-dwarfdump")
        .arg("--verify")
        .arg(&partial)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    let dump = Command::new("llvm-dwarfdump")
        .arg("--debug-info")
        .arg(&partial)
        .output()
        .unwrap();
    let dump = String::from_utf8_lossy(&dump.stdout);
    assert!(dump.contains("one") && dump.contains("two"));
    let mut again = [parse_bytes("partial.o".into(), &bytes).unwrap()];
    let bytes = build_reusing(
        &mut again,
        (1, 0x000d0000, 0x000d0000),
        false,
        false,
        false,
        false,
        None,
    )
    .unwrap();
    fs::write(&partial, &bytes).unwrap();
    let library = dir.join("debug.dylib");
    let linked = Command::new("ld64.lld")
        .args([
            "-arch",
            "x86_64",
            "-platform_version",
            "macos",
            "13",
            "13",
            "-dylib",
            "-undefined",
            "dynamic_lookup",
            "-no_adhoc_codesign",
            "-o",
        ])
        .arg(&library)
        .arg(&partial)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let bundle = dir.join("debug.dSYM");
    let dsym = Command::new("dsymutil")
        .arg(&library)
        .arg("-o")
        .arg(&bundle)
        .output()
        .unwrap();
    assert!(
        dsym.status.success(),
        "{}",
        String::from_utf8_lossy(&dsym.stderr)
    );
    let dump = Command::new("llvm-dwarfdump")
        .arg("--debug-info")
        .arg(&bundle)
        .output()
        .unwrap();
    let dump = String::from_utf8_lossy(&dump.stdout);
    assert!(dump.contains("one") && dump.contains("two"), "{dump}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dwarf4_partial_output_is_self_contained_and_preserves_coalescing() {
    check(4);
}
#[test]
fn dwarf5_partial_output_is_self_contained_and_preserves_coalescing() {
    check(5);
}
