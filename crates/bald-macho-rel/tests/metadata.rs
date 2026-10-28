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
fn check(dwarf: u8, mixed: bool) {
    let dir = std::env::temp_dir().join(format!(
        "bald-partial-metadata-{}-{dwarf}-{mixed}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let a = compile(
        &dir,
        "a",
        "__attribute__((weak,visibility(\"hidden\"),noinline)) int shared(int x) { return x + 1; } __attribute__((weak,visibility(\"hidden\"))) int variable = 3; int one(int x) { return shared(x) + variable; }",
        false,
        dwarf,
    );
    let b = compile(
        &dir,
        "b",
        "__attribute__((weak,visibility(\"hidden\"),noinline)) int shared(int x) { return x + 1; } __attribute__((weak,visibility(\"hidden\"))) int variable = 3; int two(int x) { return shared(x) + variable; }",
        false,
        dwarf,
    );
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
    if mixed {
        for object in &mut objects {
            for section in &mut object.sections {
                if section.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0 {
                    section.flags = (section.flags & !bald_macho_types::S_ATTR_PURE_INSTRUCTIONS)
                        | bald_macho_types::S_ATTR_SOME_INSTRUCTIONS;
                }
            }
        }
    }
    let bytes = build_reusing(
        &mut objects,
        (1, 0x000d0000, 0x000d0000),
        false,
        false,
        false,
        (false, 15),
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
    for name in [b"_shared".as_slice(), b"_variable"] {
        let symbols: Vec<_> = object
            .symbols
            .iter()
            .filter(|symbol| object.sym_name(symbol) == name)
            .collect();
        assert_eq!(
            symbols.len(),
            1,
            "weak atom was resurrected by its DWARF: {name:?}"
        );
        assert!(symbols[0].is_ext() && symbols[0].is_weak_def());
    }
    let data_size: u64 = object
        .sections
        .iter()
        .filter(|section| section.segname == "__DATA" && section.sectname == "__data")
        .map(|section| section.size)
        .sum();
    assert_eq!(
        data_size, 12,
        "one weak variable plus the assembly's two data words"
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
        (false, 15),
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
    check(4, false);
}
#[test]
fn dwarf5_partial_output_is_self_contained_and_preserves_coalescing() {
    check(5, false);
}

#[test]
fn hidden_inline_static_has_one_storage_and_debug_location_after_repeated_partial_links() {
    let dir = std::env::temp_dir().join(format!("bald-hidden-static-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let mut inputs = Vec::new();
    for name in ["one", "two"] {
        let source = dir.join(format!("{name}.cpp"));
        let object = dir.join(format!("{name}.o"));
        fs::write(&source, format!("inline int *counter(){{ static int c = 3; return &c; }}\nextern \"C\" __attribute__((visibility(\"default\"))) int *{name}(){{ return counter(); }}\n")).unwrap();
        let compiled = Command::new("clang++")
            .args([
                "--target=arm64-apple-macos13",
                "-g",
                "-O0",
                "-fvisibility=hidden",
                "-c",
            ])
            .arg(source)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        inputs.push(fs::read(object).unwrap());
    }
    let build = |objects: &mut [_]| {
        build_reusing(
            objects,
            (1, 0x000d0000, 0x000d0000),
            false,
            false,
            false,
            (false, 15),
            None,
        )
        .unwrap()
    };
    let first = build(&mut [parse_bytes("one.o".into(), &inputs[0]).unwrap()]);
    let combined = build(&mut [
        parse_bytes("first.o".into(), &first).unwrap(),
        parse_bytes("two.o".into(), &inputs[1]).unwrap(),
    ]);
    let object = parse_bytes("combined.o".into(), &combined).unwrap();
    let variable: Vec<_> = object
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| object.sym_name(symbol) == b"__ZZ7countervE1c")
        .collect();
    assert_eq!(variable.len(), 1);
    assert!(variable[0].1.is_ext() && variable[0].1.is_weak_def());
    assert_eq!(
        object
            .sections
            .iter()
            .filter(|s| s.segname == "__DATA" && s.sectname == "__data")
            .map(|s| s.size)
            .sum::<u64>(),
        4
    );
    let address_references = object
        .sections
        .iter()
        .filter(|s| s.segname == "__TEXT")
        .flat_map(|s| &s.relocs)
        .filter(|r| r.is_extern() && r.symbolnum() as usize == variable[0].0)
        .count();
    assert!(
        address_references >= 4,
        "both getters must resolve the canonical storage"
    );
    let partial = dir.join("combined.o");
    fs::write(&partial, combined).unwrap();
    for name in ["one.o", "two.o"] {
        fs::remove_file(dir.join(name)).unwrap();
    }
    let library = dir.join("counter.dylib");
    let linked = Command::new("ld64.lld")
        .args([
            "-arch",
            "arm64",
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
    let symbols = Command::new("llvm-nm").arg(&library).output().unwrap();
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    let addresses: Vec<_> = symbols
        .lines()
        .filter(|line| line.ends_with(" __ZZ7countervE1c"))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
        .collect();
    assert_eq!(addresses.len(), 1, "{symbols}");
    let bundle = dir.join("counter.dSYM");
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
    let locations: Vec<_> = dump
        .lines()
        .filter_map(|line| line.split("DW_OP_addr 0x").nth(1))
        .map(|value| u64::from_str_radix(value.trim_end_matches(')'), 16).unwrap())
        .collect();
    assert!(
        !locations.is_empty() && locations.iter().all(|&address| address == addresses[0]),
        "{dump}"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mixed_instruction_sections_preserve_weak_debug_ranges() {
    check(4, true);
}
